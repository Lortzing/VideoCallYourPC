package com.lortzing.videocall;

import java.io.IOException;
import java.util.function.BooleanSupplier;

/** Keep the VC1 handshake and framing unchanged. Only 0x31 records bypass the JPEG decoder. */
final class TemporaryScreen implements ScreenSession {
    private final Direct direct = new Direct();
    private volatile ToolReceiver tools;
    private volatile boolean closed;
    private boolean first = true;

    void connect(String text) throws Exception { direct.connect(text, 18944); }
    @Override public boolean isOpen() { return !closed; }
    @Override public void onTool(ToolReceiver target) { tools = target; }
    @Override public byte[] frame() throws Exception {
        long deadline = System.nanoTime() + (first ? 75_000_000_000L : 15_000_000_000L);
        while (!closed) {
            byte[] packet = direct.frame();
            if (!dispatch(packet, tools)) { first = false; return packet; }
            if (System.nanoTime() >= deadline) throw new java.net.SocketTimeoutException("screen timeout");
        }
        throw new IOException("closed");
    }
    static boolean dispatch(byte[] packet, ToolReceiver target) throws IOException {
        if (packet.length == 0 || packet[0] != 0x31) return false;
        if (target == null || packet.length > ToolWire.MAX_PACKET) throw new IOException("invalid extension");
        target.receive(packet);
        return true;
    }
    @Override public void ack() throws Exception { direct.ack(); }
    @Override public void backgroundReceipt(boolean resume) throws Exception {
        direct.receipt((byte)(resume ? 4 : 3));
    }
    @Override public void sendTool(byte[] packet, BooleanSupplier valid) throws Exception {
        ToolWire.validateSend(packet);
        direct.sendTool(packet, valid);
    }
    @Override public void close() {
        closed = true;
        tools = null;
        direct.close();
    }
}
