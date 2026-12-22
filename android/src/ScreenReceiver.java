package com.lortzing.videocall;

import java.io.IOException;
import java.util.Arrays;

/**
 * JPEG 画面分片重组。
 *
 * 只做顺序重组：数据消息 0x11 + uint32be 帧号 + uint32be 总字节数 + uint32be 起始偏移 + 净载荷，
 * 帧号从 1 起逐帧加一，偏移从 0 起连续，每片净载荷恰好 min(16384, 剩余)。
 * 整帧凑齐后返回原字节，由宿主解码并显示；宿主确认显示成功后调用 displayed() 取得 0x12 + uint32be 帧号。
 *
 * 不判断图片内容或 JPEG 合法性。任何违例（重放、乱序、等待确认期间的数据、越界长度、
 * 分片长度或偏移不符、报文类型或长度不符）都会终止本接收器，之后的调用一律抛出 IOException。
 * 任何时刻只持有一个未完成帧的缓冲，最多 2097152 字节；close() 清除缓冲并终止。
 */
public final class ScreenReceiver {
    public static final int TYPE_DATA = 0x11;
    public static final int TYPE_ACK = 0x12;
    public static final int HEADER_BYTES = 13;
    public static final int CHUNK_BYTES = 16384;
    public static final int MAX_FRAME_BYTES = 2097152;
    public static final int ACK_BYTES = 5;

    private enum State { READY, AWAITING_ACK, FAILED, CLOSED }

    private State state = State.READY;
    /** 最近接受的帧号，0 表示尚未接受任何帧。 */
    private long lastFrame;
    /** 进行中帧的总字节数，0 表示没有进行中的帧。 */
    private int total;
    /** 进行中帧已连续写入的字节数。 */
    private int filled;
    /** 进行中帧的缓冲；整帧交付后即交出引用。 */
    private byte[] buffer;
    /** 已交付、等待 displayed() 确认的帧号。 */
    private long pendingFrame;

    public ScreenReceiver() {}

    /**
     * 送入一条数据消息。帧未凑齐返回 null；凑齐返回整帧原字节，并进入等待确认状态，
     * 此后直到 displayed() 之前不再接受任何数据。
     */
    public synchronized byte[] receive(byte[] packet) throws IOException {
        if (state == State.FAILED || state == State.CLOSED) throw new IOException("screen: closed");
        if (state == State.AWAITING_ACK) throw fail("screen: data-before-ack");
        if (packet == null || packet.length < HEADER_BYTES) throw fail("screen: short-packet");
        if (packet[0] != TYPE_DATA) throw fail("screen: bad-type");

        long frame = uint32(packet, 1);
        long size = uint32(packet, 5);
        long offset = uint32(packet, 9);
        int payload = packet.length - HEADER_BYTES;
        if (frame < 1 || (lastFrame == 0 && frame != 1)) throw fail("screen: bad-frame");
        if (total != 0) {
            if (frame != lastFrame) throw fail(frame < lastFrame ? "screen: replay" : "screen: frame-interrupted");
            if (size != total) throw fail("screen: bad-length");
            if (offset != filled) throw fail("screen: bad-offset");
        } else {
            if (frame != lastFrame + 1) throw fail("screen: replay");
            if (offset != 0) throw fail("screen: bad-offset");
        }
        if (size < 1 || size > MAX_FRAME_BYTES) throw fail("screen: bad-length");
        int wanted = (int) Math.min(CHUNK_BYTES, size - offset);
        if (payload != wanted) throw fail("screen: bad-chunk");

        if (buffer == null) {
            buffer = new byte[(int) size];
            total = (int) size;
        }
        System.arraycopy(packet, HEADER_BYTES, buffer, filled, payload);
        filled += payload;
        lastFrame = frame;
        if (filled < total) return null;

        byte[] image = buffer;
        buffer = null;
        total = 0;
        filled = 0;
        pendingFrame = frame;
        state = State.AWAITING_ACK;
        return image;
    }

    /** 宿主确认整帧已成功显示后调用，返回 0x12 + uint32be 帧号。没有待确认的帧时终止。 */
    public byte[] displayed() throws IOException { return receipt(TYPE_ACK); }
    public byte[] backgroundReceipt(boolean resume) throws IOException { return receipt(resume ? 0x14 : 0x13); }
    private synchronized byte[] receipt(int kind) throws IOException {
        if (state == State.AWAITING_ACK) {
            byte[] ack = new byte[ACK_BYTES];
            ack[0] = (byte) kind;
            putUint32(ack, 1, pendingFrame);
            pendingFrame = 0;
            state = State.READY;
            return ack;
        }
        if (state == State.FAILED || state == State.CLOSED) throw new IOException("screen: closed");
        throw fail("screen: no-pending-frame");
    }

    /** 清除未完成帧的缓冲并终止。可重复调用。 */
    public synchronized void close() {
        if (state == State.CLOSED) return;
        release();
        pendingFrame = 0;
        state = State.CLOSED;
    }

    private IOException fail(String code) {
        release();
        state = State.FAILED;
        return new IOException(code);
    }

    private void release() {
        if (buffer != null) Arrays.fill(buffer, (byte) 0);
        buffer = null;
        total = 0;
        filled = 0;
    }

    private static long uint32(byte[] bytes, int at) {
        return ((long) (bytes[at] & 0xFF) << 24) | ((bytes[at + 1] & 0xFF) << 16)
            | ((bytes[at + 2] & 0xFF) << 8) | (bytes[at + 3] & 0xFF);
    }

    private static void putUint32(byte[] bytes, int at, long value) {
        bytes[at] = (byte) (value >>> 24);
        bytes[at + 1] = (byte) (value >>> 16);
        bytes[at + 2] = (byte) (value >>> 8);
        bytes[at + 3] = (byte) value;
    }
}
