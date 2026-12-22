package com.lortzing.videocall;

import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.UUID;

public final class ScreenAVCCheck {
    private static int checks;
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("video invariant");
        checks++;
    }
    private static void reject(byte[] input) {
        try {
            new ScreenAVC(input);
            throw new AssertionError("malformed VCH1 accepted");
        } catch (IOException expected) { checks++; }
    }
    private static void verify(DataInputStream input, int width, int height) throws Exception {
        int size = input.readInt();
        check(size > 16 && size <= 2097152);
        byte[] data = new byte[size];
        input.readFully(data);
        ScreenAVC frame = new ScreenAVC(data);
        check(frame.width == width && frame.height == height);
        check(frame.sps[3] == 1 && frame.pps[3] == 1 && frame.annexB[3] == 1);
        int second = 8 + frame.sps.length;
        int access = second + frame.pps.length;
        check(size == access + frame.annexB.length);
        for (int offset : new int[]{8, second, access}) {
            for (int n : new int[]{-1, 0, data.length}) {
                byte[] changed = data.clone();
                ByteBuffer.wrap(changed).putInt(offset, n);
                reject(changed);
            }
            for (int n : new int[]{0, 0x61, 0x81}) {
                byte[] changed = data.clone();
                changed[offset + 4] = (byte)n;
                reject(changed);
            }
        }
        for (int n : new int[]{1, 4, 7, 8, 12, second, access, access + 4, size - 1})
            reject(Arrays.copyOf(data, n));
        for (int n : new int[]{14, width - 2, 101, 1282}) {
            byte[] changed = data.clone();
            ByteBuffer.wrap(changed).putShort(4, (short)n);
            reject(changed);
        }
        reject(Arrays.copyOf(data, 2097153));
        byte[] extra = Arrays.copyOf(data, size + 64 * 6);
        ByteBuffer bytes = ByteBuffer.wrap(extra);
        bytes.position(size);
        for (int i = 0; i < 64; i++) bytes.putInt(2).putShort((short)0x09f0);
        reject(extra);
        byte[] embedded = data.clone();
        ByteBuffer.wrap(embedded).putInt(access + 5, 1);
        reject(embedded);
        byte[] noIdr = Arrays.copyOf(data, access + 6);
        ByteBuffer.wrap(noIdr).putInt(access, 2).putShort(access + 4, (short)0x09f0);
        reject(noIdr);
    }

    private static void rgb() throws Exception {
        byte[] y = new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 81, 81, 0, 0, (byte)235, 16};
        ByteBuffer cb = ByteBuffer.wrap(new byte[]{0, 0, 0, 0, 0, 0, 90, 0});
        ByteBuffer cr = ByteBuffer.wrap(new byte[]{0, 0, 0, 0, 0, 0, (byte)240, 0});
        int[] rgb = ScreenPixels.argb(2, 2, 2, 2, ByteBuffer.wrap(y), 4, 1, cb, 4, 2, cr, 4, 2);
        check((rgb[0] & 0xff0000) >= 0xf00000 && (rgb[0] & 255) < 8);
        int[] bw = ScreenPixels.argb(2, 2, 0, 0, ByteBuffer.wrap(new byte[]{16, (byte)235, 0, 0}),
            2, 1, ByteBuffer.wrap(new byte[]{-128}), 1, 1, ByteBuffer.wrap(new byte[]{-128}), 1, 1);
        check(bw[0] == 0xff000000 && bw[1] == 0xffffffff);
        try {
            ScreenPixels.argb(2, 2, 0, 0, ByteBuffer.allocate(1), 2, 1, cb, 2, 2, cr, 2, 2);
            throw new AssertionError("short plane");
        } catch (IOException expected) { checks++; }
    }

    private static void diagnostics() {
        long[] now = {1000000};
        CallDiagnostics calls = new CallDiagnostics(() -> now[0]);
        CallDiagnostics.Attempt first = calls.start(true);
        first.finish(first.failure(), false);
        CallDiagnostics.Attempt second = calls.start(true);
        second.connected();
        second.received("host/srflx", false);
        second.decoded();
        now[0] += 27000000;
        second.drawn();
        second.acknowledged();
        second.path(true);
        second.path(true);
        second.path(false);
        second.received("private-material", true);
        second.micStarted();
        second.micChunk();
        second.speech(CallDiagnostics.Speech.MISSING);
        second.finish(second.failure(), true);
        second.speech(CallDiagnostics.Speech.DONE);
        second.micChunk();
        second.finish(CallDiagnostics.End.HANGUP, true);
        String text = calls.summary();
        check(text.contains("录音启动 1 · 采集音频块 1"));
        check(text.contains(CallDiagnostics.Speech.MISSING.message) && !text.contains(CallDiagnostics.Speech.DONE.message));
        check(text.contains("拨号 2") && text.contains("认证 1") && text.contains("恢复次数 1"));
        check(text.contains("首次绘制 1") && text.contains("首帧 ACK 1") && text.contains("27 ms"));
        check(text.contains("host/srflx") && !text.contains("private-material"));
        check(text.contains("DIAL_FAILED") && text.contains("DECODE_FAILED"));
    }

    public static void main(String[] args) throws Exception {
        check(ScreenAVC.negotiated(1280, 720) && ScreenAVC.negotiated(720, 1280));
        check(ScreenAVC.negotiated(64, 64) && ScreenAVC.negotiated(64, 1280));
        check(!ScreenAVC.negotiated(1280, 722) && !ScreenAVC.negotiated(1280, 800));
        check(!ScreenAVC.negotiated(1281, 720) && !ScreenAVC.negotiated(64, 63));
        check(!ScreenAVC.negotiated(640, 351) && !ScreenAVC.negotiated(720, 1282));
        check(!ScreenAVC.covers(4, 2, (h, min, max) -> true));
        check(!ScreenAVC.covers(2, 16, (h, min, max) -> true));
        check(!ScreenAVC.covers(2, 2, (h, min, max) -> h != 722));
        check(!ScreenAVC.covers(2, 2, (h, min, max) -> h >= 128));
        check(!ScreenAVC.covers(2, 2, (h, min, max) -> max <= 720));
        int[] rows = {0};
        check(ScreenAVC.covers(2, 2, (h, min, max) -> {
            rows[0]++;
            return min == 64 && max == (h <= 720 ? 1280 : 720) && (h & 1) == 0;
        }));
        check(rows[0] == 609);
        DataInputStream input = new DataInputStream(System.in);
        verify(input, 640, 360);
        verify(input, 1280, 722);
        verify(input, 360, 640);
        check(input.read() == -1);
        UUID id = new UUID(1, 2);
        byte[] packet = ToolWire.avc(id);
        ToolWire.validateSend(packet);
        check(Arrays.equals(packet, ByteBuffer.allocate(18).put((byte)0x31).put((byte)'H').putLong(1).putLong(2).array()));
        try { ToolWire.validateSend(Arrays.copyOf(packet, 19)); throw new AssertionError("H body"); }
        catch (IOException expected) { checks++; }
        rgb();
        diagnostics();
        System.out.println("Android synthetic AVC, pixel and diagnostic checks passed: " + checks);
    }
}
