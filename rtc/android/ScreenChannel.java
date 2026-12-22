package com.lortzing.videocall;

import java.io.IOException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

// Attach before accepting the signed offer. Never wait for the UI or call
// DirectPeer.send from the SDK listener's serial thread.
final class ScreenChannel implements DirectPeer.Listener, ScreenSession {
    private final DirectPeer peer;
    private final ScreenReceiver receiver = new ScreenReceiver();
    private final ArrayBlockingQueue<byte[]> ready = new ArrayBlockingQueue<>(1);
    private final AtomicBoolean closed = new AtomicBoolean();
    private boolean first = true;
    private final RendezvousDial dial;
    private final BooleanSupplier resumeCheck;
    private volatile Runnable pathChange;
    private volatile ToolReceiver tools;

    // On a background worker, after dial() returns DIALED. Pass the returned
    // session to the activity only after the signed answer is accepted.
    static ScreenChannel answer(RendezvousDial dial, DeviceKey key,
            org.webrtc.PeerConnectionFactory factory, String stunHost, int stunPort, BooleanSupplier resumeCheck)
            throws IOException, InterruptedException {
        ScreenChannel channel = null;
        try {
            SignedDescription verifier = dial.verifier();
            RendezvousClient.UnverifiedDescription offer;
            while ((offer = dial.pollOffer()) == null) Thread.sleep(500);
            DirectPeer peer = new DirectPeer(factory,key,verifier,stunHost,stunPort);
            channel = new ScreenChannel(peer, dial, resumeCheck);
            dial.answer(peer.receiveOffer(offer.unverifiedMessage(),offer.unverifiedSignature()));
            dial.claim();
            if (!channel.isOpen() || !dial.isCurrent()) throw new IOException("closed");
            return channel;
        } catch (IOException | RuntimeException | InterruptedException error) {
            if (channel != null) channel.close();
            else {
                try { dial.hangup(); } catch (IOException ignored) {}
            }
            throw error;
        }
    }

    ScreenChannel(DirectPeer peer, BooleanSupplier resumeCheck) { this(peer, null, resumeCheck); }
    private ScreenChannel(DirectPeer peer, RendezvousDial dial, BooleanSupplier resumeCheck) {
        this.dial = dial;
        this.resumeCheck = java.util.Objects.requireNonNull(resumeCheck);
        this.peer = peer;
        peer.setListener(this);
        if (peer.state() == DirectPeer.State.CLOSED) close();
    }
    @Override public boolean isOpen() {
        return !closed.get() && (dial == null || !dial.cancelled()) && peer.state() != DirectPeer.State.CLOSED;
    }
    @Override public long pairedAtMs() { return dial == null ? 0 : dial.pairedAtMs(); }
    @Override public String directPath() { return peer.directPath(); }
    private boolean current() {
        return isOpen() && (dial == null || dial.isCurrent());
    }
    @Override public boolean permitResume() {
        // Called on DirectPeer's worker. Recheck liveness after the storage reads too.
        return isOpen() && resumeCheck.getAsBoolean() && current();
    }
    @Override public void onPathChange(Runnable changed) { pathChange = changed; }
    @Override public void onPathChanged() {
        Runnable changed = pathChange;
        if (changed != null) changed.run();
    }
    @Override public long reconnectMillis() { return peer.reconnectMillis(); }
    @Override public boolean reconnectTimedOut() { return "reconnect-timeout".equals(peer.closeCode()); }
    @Override public void awaitReady() throws IOException {
        try {
            peer.awaitResumed();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("closed");
        }
        if (!current()) throw new IOException("revoked");
    }
    @Override public void onMessage(byte[] message, boolean binary) {
        if (closed.get()) return;
        try {
            if (!binary) throw new IOException();
            if (message.length > 0 && message[0] == 0x31) {
                ToolReceiver target = tools;
                if (target == null || message.length > ToolWire.MAX_PACKET || !current()) throw new IOException();
                target.receive(message);
                return;
            }
            byte[] jpeg = receiver.receive(message);
            if (jpeg != null && !ready.offer(jpeg)) close();
        } catch (IOException ignored) {
            close();
        }
    }
    @Override public void onTool(ToolReceiver target) { tools = target; }
    @Override public void sendTool(byte[] packet, BooleanSupplier valid) throws IOException {
        ToolWire.validateSend(packet);
        if (!valid.getAsBoolean() || reconnectMillis() != 0) return;
        if (!current()) throw new IOException("revoked");
        try {
            peer.send(packet, true, valid);
        } catch (DirectPeer.Rejected failure) {
            if (!"reconnecting".equals(failure.code())) throw failure;
        }
    }
    @Override public byte[] frame() throws Exception {
        if (closed.get()) throw new IOException();
        byte[] jpeg = ready.poll(first ? 75 : 15, TimeUnit.SECONDS);
        if (jpeg == null && reconnectMillis() > 0) {
            awaitReady();
            jpeg = ready.poll(15, TimeUnit.SECONDS);
        }
        if (closed.get() || jpeg == null || jpeg.length == 0) throw new IOException();
        awaitReady();
        first = false;
        return jpeg;
    }
    @Override public void ack() throws IOException {
        if (closed.get()) throw new IOException();
        sendReceipt(receiver.displayed(), true);
    }
    @Override public void backgroundReceipt(boolean resume) throws IOException {
        if (closed.get()) throw new IOException();
        sendReceipt(receiver.backgroundReceipt(resume), false);
    }
    private void sendReceipt(byte[] receipt, boolean displayed) throws IOException {
        while (true) {
            awaitReady();
            try {
                peer.send(receipt, true);
                if (displayed && dial != null) dial.firstDisplayedAck();
                return;
            } catch (DirectPeer.Rejected failure) {
                // Only retry when the peer guarantees it never submitted this ACK.
                if (!"reconnecting".equals(failure.code())) throw failure;
            }
        }
    }
    @Override public void onClosed(String code) {
        Runnable changed = pathChange;
        close();
        if (changed != null) changed.run();
    }
    @Override public void close() {
        if (!closed.compareAndSet(false,true)) return;
        pathChange = null;
        tools = null;
        if (dial != null) {
            dial.cancel();
            new Thread(() -> {
                try { dial.hangup(); } catch (IOException ignored) {}
            }, "screen-hangup").start();
        }
        receiver.close();
        ready.clear();
        ready.offer(new byte[0]);
        peer.close();
    }
}
