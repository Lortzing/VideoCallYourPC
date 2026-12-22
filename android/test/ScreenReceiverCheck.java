package com.lortzing.videocall;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.Arrays;

/** ScreenReceiver 的小型针对性自测。合成字节，不涉及图片内容、JPEG 合法性或网络。 */
public final class ScreenReceiverCheck {
    private ScreenReceiverCheck() {}

    static void check(boolean result) { if (!result) throw new AssertionError(); }

    static byte[] packet(long frame, long total, long offset, byte[] payload) {
        byte[] out = new byte[ScreenReceiver.HEADER_BYTES + (payload == null ? 0 : payload.length)];
        out[0] = (byte) ScreenReceiver.TYPE_DATA;
        put(out, 1, frame);
        put(out, 5, total);
        put(out, 9, offset);
        if (payload != null) System.arraycopy(payload, 0, out, ScreenReceiver.HEADER_BYTES, payload.length);
        return out;
    }

    static void put(byte[] out, int at, long value) {
        out[at] = (byte) (value >>> 24);
        out[at + 1] = (byte) (value >>> 16);
        out[at + 2] = (byte) (value >>> 8);
        out[at + 3] = (byte) value;
    }

    /** 合成一帧，内容与位置相关，便于发现错位或覆盖。 */
    static byte[] image(int size, int seed) {
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++) bytes[i] = (byte) (seed + i * 31 + (i >>> 8));
        return bytes;
    }

    /** 把一帧切成合法分片，feed 逐条交给接收器，返回最后一包的结果。 */
    static byte[] deliver(ScreenReceiver receiver, long frame, byte[] image) throws IOException {
        int total = image.length;
        int offset = 0;
        byte[] result = null;
        while (offset < total) {
            int len = Math.min(ScreenReceiver.CHUNK_BYTES, total - offset);
            byte[] chunk = Arrays.copyOfRange(image, offset, offset + len);
            result = receiver.receive(packet(frame, total, offset, chunk));
            offset += len;
        }
        return result;
    }

    static byte[] slice(byte[] image, int offset, int len) {
        return Arrays.copyOfRange(image, offset, offset + len);
    }

    static byte[] bufferOf(ScreenReceiver receiver) throws Exception {
        Field field = ScreenReceiver.class.getDeclaredField("buffer");
        field.setAccessible(true);
        return (byte[]) field.get(receiver);
    }

    /** 违例必须抛 IOException，且此后合法输入也一律被拒绝。 */
    static void rejects(ScreenReceiver receiver, byte[] offending) throws IOException {
        try {
            receiver.receive(offending);
            throw new AssertionError("accepted a rejected packet");
        } catch (IOException expected) {
            check(expected.getMessage() != null && expected.getMessage().startsWith("screen: "));
        }
        try {
            receiver.receive(packet(99, 1, 0, new byte[]{7}));
            throw new AssertionError("continued after a rejection");
        } catch (IOException expected) {
            check("screen: closed".equals(expected.getMessage()));
        }
        try {
            receiver.displayed();
            throw new AssertionError("acknowledged after a rejection");
        } catch (IOException expected) {
            check("screen: closed".equals(expected.getMessage()));
        }
    }

    static void assembly() throws Exception {
        // 三片帧：前两片 null，最后一片返回原字节。
        ScreenReceiver receiver = new ScreenReceiver();
        byte[] image = image(40000, 3);
        check(receiver.receive(packet(1, 40000, 0, slice(image, 0, 16384))) == null);
        check(receiver.receive(packet(1, 40000, 16384, slice(image, 16384, 16384))) == null);
        check(Arrays.equals(image, receiver.receive(packet(1, 40000, 32768, slice(image, 32768, 7232)))));

        // 确认帧号；确认后接受下一帧，且新帧不覆盖已交付的旧帧。
        check(Arrays.equals(new byte[]{0x12, 0, 0, 0, 1}, receiver.displayed()));
        byte[] next = image(20000, 9);
        check(Arrays.equals(next, deliver(receiver, 2, next)));
        check(Arrays.equals(image, image(40000, 3)));
        check(Arrays.equals(new byte[]{0x12, 0, 0, 0, 2}, receiver.displayed()));

        // 边界：1 字节、恰好一片、最大总长 2097152（128 片）。
        for (int size : new int[]{1, 16384, 2097152}) {
            ScreenReceiver sized = new ScreenReceiver();
            byte[] bytes = image(size, size);
            check(Arrays.equals(bytes, deliver(sized, 1, bytes)));
            check(Arrays.equals(new byte[]{0x12, 0, 0, 0, 1}, sized.displayed()));
        }

        // 帧号逐帧加一，拒绝跳号。
        ScreenReceiver gaps = new ScreenReceiver();
        check(Arrays.equals(image(10, 1), deliver(gaps, 1, image(10, 1))));
        check(Arrays.equals(new byte[]{0x12, 0, 0, 0, 1}, gaps.displayed()));
        rejects(gaps, packet(5, 10, 0, image(10, 2)));
        rejects(new ScreenReceiver(), packet(4294967295L, 4, 0, image(4, 5)));
    }

    static void rejections() throws Exception {
        byte[] image = image(40000, 3);
        byte[] head = slice(image, 0, 16384);
        byte[] middle = slice(image, 16384, 16384);
        byte[] tail = slice(image, 32768, 7232);

        // 重放：整帧已确认后重发。
        ScreenReceiver replay = new ScreenReceiver();
        deliver(replay, 1, image);
        replay.displayed();
        rejects(replay, packet(1, 40000, 0, head));

        // 重放：进行中的帧重复首片。
        ScreenReceiver repeat = new ScreenReceiver();
        repeat.receive(packet(1, 40000, 0, head));
        rejects(repeat, packet(1, 40000, 0, head));

        // 乱序：帧 2 之后来帧 1。
        ScreenReceiver order = new ScreenReceiver();
        deliver(order, 1, image);
        order.displayed();
        deliver(order, 2, image);
        order.displayed();
        rejects(order, packet(1, 40000, 0, head));

        // 首帧不是 1，帧号为 0。
        rejects(new ScreenReceiver(), packet(2, 40000, 0, head));
        rejects(new ScreenReceiver(), packet(0, 40000, 0, head));

        // 等待确认期间的数据。
        ScreenReceiver waiting = new ScreenReceiver();
        deliver(waiting, 1, image);
        rejects(waiting, packet(2, 40000, 0, head));

        // 进行中的帧被跳过。
        ScreenReceiver interrupted = new ScreenReceiver();
        interrupted.receive(packet(1, 40000, 0, head));
        rejects(interrupted, packet(2, 40000, 0, head));

        // 总字节数越界。
        rejects(new ScreenReceiver(), packet(1, 0, 0, new byte[0]));
        rejects(new ScreenReceiver(), packet(1, 2097153, 0, new byte[16384]));
        rejects(new ScreenReceiver(), packet(1, 4294967296L, 0, new byte[16384]));

        // 分片净载荷长度不符。
        rejects(new ScreenReceiver(), packet(1, 40000, 0, slice(image, 0, 16383)));
        rejects(new ScreenReceiver(), packet(1, 40000, 0, slice(image, 0, 16385)));
        rejects(new ScreenReceiver(), packet(1, 16384, 0, slice(image, 0, 16383)));
        rejects(new ScreenReceiver(), packet(1, 1, 0, new byte[2]));
        rejects(new ScreenReceiver(), packet(1, 1, 0, new byte[0]));

        // 偏移不连续或越界。
        rejects(new ScreenReceiver(), packet(1, 40000, 1, head));
        rejects(new ScreenReceiver(), packet(1, 40000, 16384, head));
        ScreenReceiver skipped = new ScreenReceiver();
        skipped.receive(packet(1, 40000, 0, head));
        rejects(skipped, packet(1, 40000, 32768, tail));
        ScreenReceiver overlap = new ScreenReceiver();
        overlap.receive(packet(1, 40000, 0, head));
        rejects(overlap, packet(1, 40000, 0, middle));

        // 帧内总字节数变化。
        ScreenReceiver resized = new ScreenReceiver();
        resized.receive(packet(1, 40000, 0, head));
        rejects(resized, packet(1, 40001, 16384, middle));

        // 报文类型或长度不符。
        rejects(new ScreenReceiver(), new byte[]{0x12, 0, 0, 0, 1});
        byte[] wrongType = packet(1, 1, 0, new byte[]{1});
        wrongType[0] = 0x10;
        rejects(new ScreenReceiver(), wrongType);
        rejects(new ScreenReceiver(), new byte[]{0x11, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0});
        rejects(new ScreenReceiver(), new byte[0]);
        rejects(new ScreenReceiver(), null);

        // 违例后缓冲已清除。
        ScreenReceiver cleared = new ScreenReceiver();
        cleared.receive(packet(1, 40000, 0, head));
        rejects(cleared, packet(1, 40000, 0, head));
        check(bufferOf(cleared) == null);
    }

    static void acknowledgement() throws Exception {
        // 没有待确认的帧。
        ScreenReceiver early = new ScreenReceiver();
        try {
            early.displayed();
            throw new AssertionError("acknowledged without a frame");
        } catch (IOException expected) {
            check("screen: no-pending-frame".equals(expected.getMessage()));
        }

        // 重复确认。
        ScreenReceiver twice = new ScreenReceiver();
        deliver(twice, 1, image(100, 1));
        twice.displayed();
        try {
            twice.displayed();
            throw new AssertionError("acknowledged twice");
        } catch (IOException expected) {
            check("screen: no-pending-frame".equals(expected.getMessage()));
        }

        // 帧未凑齐时不能确认。
        ScreenReceiver partial = new ScreenReceiver();
        partial.receive(packet(1, 40000, 0, slice(image(40000, 3), 0, 16384)));
        try {
            partial.displayed();
            throw new AssertionError("acknowledged a partial frame");
        } catch (IOException expected) {
            check("screen: no-pending-frame".equals(expected.getMessage()));
        }

        // 宿主不确认时，后续数据被拒绝。
        rejects(partial, packet(1, 40000, 16384, slice(image(40000, 3), 16384, 16384)));
    }

    static void closing() throws Exception {
        // 未完成帧的缓冲被清除，之后拒绝输入。
        ScreenReceiver partial = new ScreenReceiver();
        partial.receive(packet(1, 40000, 0, slice(image(40000, 3), 0, 16384)));
        check(bufferOf(partial).length == 40000);
        partial.close();
        check(bufferOf(partial) == null);
        rejects(partial, packet(1, 40000, 16384, slice(image(40000, 3), 16384, 16384)));

        // 等待确认时关闭：不能再确认。
        ScreenReceiver waiting = new ScreenReceiver();
        deliver(waiting, 1, image(100, 1));
        waiting.close();
        try {
            waiting.displayed();
            throw new AssertionError("acknowledged after close");
        } catch (IOException expected) {
            check("screen: closed".equals(expected.getMessage()));
        }

        // 空闲时关闭、重复关闭、关闭后输入。
        ScreenReceiver idle = new ScreenReceiver();
        idle.close();
        idle.close();
        check(bufferOf(idle) == null);
        rejects(idle, packet(1, 1, 0, new byte[]{1}));

        // 已交付的整帧不归接收器所有，关闭后仍保持原样。
        ScreenReceiver delivered = new ScreenReceiver();
        byte[] image = image(100, 1);
        byte[] frame = deliver(delivered, 1, image);
        delivered.close();
        check(Arrays.equals(image, frame));
        check(bufferOf(delivered) == null);
    }

    public static void main(String[] args) throws Exception {
        ScreenReceiver bg = new ScreenReceiver();
        for (int i = 1; i <= 4; i++) {
            deliver(bg, i, new byte[]{4});
            byte[] receipt = i == 1 || i == 4 ? bg.displayed() : bg.backgroundReceipt(i == 3);
            check(Arrays.equals(receipt, new byte[]{(byte)(i == 2 ? 0x13 : i == 3 ? 0x14 : 0x12),0,0,0,(byte)i}));
        }
        try { bg.backgroundReceipt(false); throw new AssertionError(); } catch (IOException expected) {}
        assembly();
        rejections();
        acknowledgement();
        closing();
        System.out.println("Java screen receiver checks passed");
    }
}
