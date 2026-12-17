package com.lortzing.videocall;

import java.io.Closeable;

// One background reader. The activity acknowledges only an applied image.
interface ScreenSession extends Closeable {
    default boolean isOpen() { return true; }
    byte[] frame() throws Exception;
    void ack() throws Exception;
    @Override void close();
}
