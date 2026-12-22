package com.lortzing.videocall;

import java.io.Closeable;

// One background reader. The activity acknowledges only an applied image.
interface ScreenSession extends Closeable {
    interface ToolReceiver { void receive(byte[] packet) throws java.io.IOException; }
    default void onTool(ToolReceiver receiver) {}
    default void sendTool(byte[] packet, java.util.function.BooleanSupplier valid) throws Exception {
        throw new java.io.IOException("unsupported");
    }
    default boolean isOpen() { return true; }
    default String directPath() { return null; }
    default long pairedAtMs() { return 0; }
    default long reconnectMillis() { return 0; }
    default boolean reconnectTimedOut() { return false; }
    default void onPathChange(Runnable changed) {}
    default void awaitReady() throws Exception {}
    byte[] frame() throws Exception;
    void ack() throws Exception;
    // Consumes one outstanding frame without reporting a display. Only a heartbeat can resume.
    default void backgroundReceipt(boolean resume) throws Exception { throw new java.io.IOException(); }
    @Override void close();
}
