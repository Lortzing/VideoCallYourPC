package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

// One instance per outgoing call. Drive the blocking operations from a single
// background worker. Cancellation can race any network operation.
final class RendezvousDial {
    private final RendezvousClient client;
    private final DeviceKey key;
    private final TrustedPeers peers;
    private final Presence.Target target;
    private final Presence.Clock clock;
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final AtomicBoolean hangupSent = new AtomicBoolean();
    private volatile RendezvousClient.Call call;
    private enum State { NEW, WAITING, OFFER, ANSWER, CONNECTED }
    private volatile State state = State.NEW;
    private long last;
    private long acceptedGeneration;
    private boolean displayed;

    RendezvousDial(RendezvousClient.Endpoint endpoint, String route, DeviceKey key,
                   TrustedPeers peers, Presence.Target target, Presence.Clock clock) {
        this.key = key;
        this.peers = peers;
        this.target = target;
        this.acceptedGeneration = target.generation();
        this.clock = clock;
        client = new RendezvousClient(endpoint, route, RendezvousClient.presenceSigner(key, peers, target, clock), clock);
    }

    private synchronized void trust() throws IOException {
        try {
            Presence.Target live = Presence.target(key, target.localPublicKey(), peers,
                target.fingerprintHex(), target.publicKey(), target.pairedAtMs());
            if (live.generation() != acceptedGeneration) throw new IOException("pairing changed");
        } catch (PresenceException error) { throw new IOException("pairing unavailable"); }
    }

    private synchronized void check() throws IOException {
        try {
            long now = clock.nowMs();
            if (now < last || now < target.pairedAtMs() || (call != null && state != State.CONNECTED &&
                (call.expiresAt() <= now || call.expiresAt() - now > 30000))) throw new IOException("expired");
            last = now;
            trust();
            if (cancelled.get()) throw new IOException("closed");
        } catch (IOException error) { cancel(); throw error; }
    }

    RendezvousClient.Kind dial() throws IOException {
        if (state != State.NEW) throw new IOException("unexpected step");
        check();
        RendezvousClient.Outcome result = client.dial();
        if (result.kind() != RendezvousClient.Kind.DIALED) {
            cancel();
            return result.kind();
        }
        call = result.call();
        state = State.WAITING;
        try { check(); } catch (IOException stopped) {
            try { hangup(); } catch (Exception ignored) {}
            throw stopped;
        }
        return result.kind();
    }

    private RendezvousClient.UnverifiedDescription snapshot() throws IOException {
        check();
        RendezvousClient.Outcome result = client.lookup();
        check();
        RendezvousClient.Call current = result.call();
        if (result.kind() != RendezvousClient.Kind.PENDING_CALL || current == null ||
            !call.session().equals(current.session()) || call.expiresAt() != current.expiresAt()) {
            cancel();
            throw new IOException("call ended");
        }
        return current.unverifiedDescription();
    }

    // Use this exact verifier in DirectPeer. Never feed an unverified offer to the SDK.
    SignedDescription verifier() throws IOException {
        if (state != State.WAITING) throw new IOException("unexpected step");
        check();
        return new SignedDescription(DeviceKeyPublic.parse(target.publicKey()),
            DeviceKeyPublic.parse(target.localPublicKey()), call.session(), call.expiresAt(), clock::nowMs);
    }

    RendezvousClient.UnverifiedDescription pollOffer() throws IOException {
        if (state != State.WAITING) throw new IOException("unexpected step");
        RendezvousClient.UnverifiedDescription packet = snapshot();
        if (packet != null) state = State.OFFER;
        return packet;
    }

    void answer(SignedDescription.Envelope answer) throws IOException {
        if (state != State.OFFER) throw new IOException("unexpected step");
        check();
        RendezvousClient.Outcome result = client.submit(call,answer.message(),answer.signature());
        check();
        if (result.kind() != RendezvousClient.Kind.ACCEPTED) {
            cancel();
            throw new IOException("answer rejected");
        }
        state = State.ANSWER;
    }

    void claim() throws IOException {
        if (state != State.ANSWER) throw new IOException("unexpected step");
        if (snapshot() == null) { cancel(); throw new IOException("missing offer"); }
        state = State.CONNECTED;
    }

    boolean isCurrent() {
        if (state != State.CONNECTED) return false;
        try { check(); return true; } catch (IOException error) { return false; }
    }

    // Only the reader may call this after a visible frame and a successful ACK. Updating a
    // separate store would invalidate this call's pinned generation at the very next check.
    synchronized void firstDisplayedAck() throws IOException {
        if (displayed) return;
        if (state != State.CONNECTED) throw new IOException("not connected");
        check();
        try {
            TrustedPeers.Peer saved = peers.recordSuccess(DeviceKeyPublic.parse(target.publicKey()), last);
            if (saved.pairedAtMs() != target.pairedAtMs()) throw new IOException("pairing changed");
            acceptedGeneration = peers.generation();
            displayed = true;
        } catch (TrustedPeersException error) { throw new IOException("pairing unavailable"); }
    }

    void cancel() { cancelled.set(true); }
    boolean cancelled() { return cancelled.get(); }
    long pairedAtMs() { return target.pairedAtMs(); }

    // Cancel locally before touching the network. After negotiation expiry the
    // slot is already gone; the owner still closes the peer independently.
    void hangup() throws IOException {
        cancel();
        RendezvousClient.Call old = call;
        if (old == null || old.expiresAt() <= clock.nowMs() || !hangupSent.compareAndSet(false,true)) return;
        trust();
        byte[] message = ("{\"seq\":2,\"session\":\"" + old.session() + "\",\"type\":\"hangup\"}")
            .getBytes(StandardCharsets.US_ASCII);
        byte[] input = SignalInput.encode(DeviceKeyPublic.parse(target.publicKey()),
            DeviceKeyPublic.parse(target.localPublicKey()), old.session(), old.expiresAt(), message);
        try {
            if (client.submit(old,message,key.sign(input)).kind() != RendezvousClient.Kind.ACCEPTED)
                throw new IOException("hangup rejected");
        } catch (DeviceKeyException error) { throw new IOException("key unavailable"); }
    }
}
