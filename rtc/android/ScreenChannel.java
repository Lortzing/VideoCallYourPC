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

    ScreenChannel(DirectPeer peer) {
        this.peer = peer;
        peer.setListener(this);
        if (peer.state() == DirectPeer.State.CLOSED) close();
    }
    @Override public boolean isOpen() {
        return !closed.get() && peer.state() != DirectPeer.State.CLOSED;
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
        first = false;
        return jpeg;
    }
    @Override public void ack() throws IOException {
        if (closed.get()) throw new IOException();
        peer.send(receiver.displayed(), true);
    }
    @Override public void onClosed(String code) { close(); }
    @Override public void close() {
        if (!closed.compareAndSet(false,true)) return;
        receiver.close();
        ready.clear();
        ready.offer(new byte[0]);
        peer.close();
    }
}
