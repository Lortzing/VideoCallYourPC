package com.lortzing.videocall;

import java.io.IOException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

// Attach before accepting the signed offer. Never wait for the UI or call
// DirectPeer.send from the SDK listener's serial thread.
final class ScreenChannel implements DirectPeer.Listener, ScreenSession {
    private final DirectPeer peer;
    private final ScreenReceiver receiver = new ScreenReceiver();
    private final ArrayBlockingQueue<byte[]> ready = new ArrayBlockingQueue<>(1);
    private final AtomicBoolean closed = new AtomicBoolean();
    private boolean first = true;
    private final RendezvousDial dial;

    // On a background worker, after dial() returns DIALED. Pass the returned
    // session to the activity only after the signed answer is accepted.
    static ScreenChannel answer(RendezvousDial dial, DeviceKey key,
            org.webrtc.PeerConnectionFactory factory, String stunHost, int stunPort)
            throws IOException, InterruptedException {
        ScreenChannel channel = null;
        try {
            SignedDescription verifier = dial.verifier();
            RendezvousClient.UnverifiedDescription offer;
            while ((offer = dial.pollOffer()) == null) Thread.sleep(500);
            DirectPeer peer = new DirectPeer(factory,key,verifier,stunHost,stunPort);
            channel = new ScreenChannel(peer,dial);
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

    ScreenChannel(DirectPeer peer) { this(peer,null); }
    private ScreenChannel(DirectPeer peer, RendezvousDial dial) {
        this.dial = dial;
        this.peer = peer;
        peer.setListener(this);
        if (peer.state() == DirectPeer.State.CLOSED) close();
    }
    @Override public boolean isOpen() {
        return !closed.get() && (dial == null || !dial.cancelled()) && peer.state() != DirectPeer.State.CLOSED;
    }
    @Override public void onMessage(byte[] message, boolean binary) {
        if (closed.get()) return;
        try {
            if (!binary) throw new IOException();
            byte[] jpeg = receiver.receive(message);
            if (jpeg != null && !ready.offer(jpeg)) close();
        } catch (IOException ignored) {
            close();
        }
    }
    @Override public byte[] frame() throws Exception {
        if (closed.get()) throw new IOException();
        byte[] jpeg = ready.poll(first ? 75 : 15, TimeUnit.SECONDS);
        if (closed.get() || jpeg == null || jpeg.length == 0) throw new IOException();
        if (dial != null && !dial.isCurrent()) throw new IOException("revoked");
        first = false;
        return jpeg;
    }
    @Override public void ack() throws IOException {
        if (closed.get()) throw new IOException();
        if (dial != null && !dial.isCurrent()) throw new IOException("revoked");
        peer.send(receiver.displayed(), true);
    }
    @Override public void onClosed(String code) { close(); }
    @Override public void close() {
        if (!closed.compareAndSet(false,true)) return;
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
