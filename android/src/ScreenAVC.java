package com.lortzing.videocall;

import java.io.IOException;
import java.nio.ByteBuffer;

/** Validate VCH1 before passing its baseline IDR access unit to a platform decoder. */
final class ScreenAVC {
    final int width, height;
    final byte[] sps, pps, annexB;

    // H has no resolution field. One decoder must support every dimension the Mac may send,
    // including portrait and cropped windows. Keep the VCH1 wire parser independent.
    interface Widths { boolean includes(int height, int minWidth, int maxWidth); }
    static boolean covers(int widthAlignment, int heightAlignment, Widths widths) {
        if (widthAlignment < 1 || widthAlignment > 2 || heightAlignment < 1 || heightAlignment > 2) return false;
        for (int height = 64; height <= 1280; height += 2)
            if (!widths.includes(height, 64, height <= 720 ? 1280 : 720)) return false;
        return true;
    }

    static boolean negotiated(int width, int height) {
        return width >= 64 && height >= 64 && width <= 1280 && height <= 1280
            && Math.min(width, height) <= 720 && ((width | height) & 1) == 0;
    }

    static boolean matches(byte[] data) {
        return data != null && data.length >= 4 && data[0] == 'V' && data[1] == 'C'
            && data[2] == 'H' && data[3] == '1';
    }

    private static void require(boolean value) throws IOException {
        if (!value) throw new IOException("invalid VCH1");
    }

    ScreenAVC(byte[] data) throws IOException {
        require(matches(data) && data.length >= 8 && data.length <= 2097152);
        ByteBuffer input = ByteBuffer.wrap(data);
        input.position(4);
        width = input.getShort() & 65535;
        height = input.getShort() & 65535;
        require(width >= 16 && height >= 16 && width <= 1280 && height <= 1280 && ((width | height) & 1) == 0);
        sps = parameter(input, 7);
        pps = parameter(input, 8);
        int seq = dimensions();
        Bits picture = new Bits(pps, 5, pps.length);
        int pic = picture.ue();
        require(pic <= 255 && picture.ue() == seq);
        ByteBuffer output = ByteBuffer.allocate(input.remaining());
        int count = 0;
        boolean key = false;
        while (input.hasRemaining()) {
            require(++count <= 64);
            int size = length(input, data.length);
            int start = input.position();
            int type = data[start] & 31;
            require(type == 5 || type == 6 || type == 9);
            if (type == 5) {
                Bits slice = new Bits(data, start + 1, start + size);
                int first = slice.ue();
                require((key ? first > 0 : first == 0) && first < 6400);
                int kind = slice.ue();
                require((kind == 2 || kind == 7) && slice.ue() == pic);
                key = true;
            }
            output.putInt(1).put(data, start, size);
            input.position(start + size);
        }
        require(key);
        annexB = output.array();
    }

    private static int length(ByteBuffer in, int max) throws IOException {
        require(in.remaining() >= 4);
        int len = in.getInt();
        require(len > 0 && len <= max && len <= in.remaining() && (in.get(in.position()) & 128) == 0);
        // Conversion to Annex B must not introduce additional, unvalidated NALs.
        for (int i = in.position() + 2; i < in.position() + len; i++)
            require(in.get(i) != 1 || in.get(i - 1) != 0 || in.get(i - 2) != 0);
        return len;
    }

    private static byte[] parameter(ByteBuffer in, int type) throws IOException {
        int len = length(in, 4096);
        require((in.get(in.position()) & 31) == type);
        byte[] bytes = new byte[4 + len];
        bytes[3] = 1;
        in.get(bytes, 4, len);
        return bytes;
    }

    // The Mac encoder uses progressive baseline (4:2:0). Check the actual decoder
    // allocation, not just the VCH1 header or the cropped output dimensions.
    private int dimensions() throws IOException {
        Bits b = new Bits(sps, 5, sps.length);
        require(b.read(8) == 66);
        b.read(16);
        int seq = b.ue();
        require(seq <= 31 && b.ue() <= 12);
        int order = b.ue();
        require(order <= 2);
        if (order == 0) require(b.ue() <= 12);
        if (order == 1) {
            b.read(1); b.ue(); b.ue();
            int cycle = b.ue();
            require(cycle <= 255);
            for (int i = 0; i < cycle; i++) b.ue();
        }
        require(b.ue() <= 16);
        b.read(1);
        int cols = b.ue() + 1, rows = b.ue() + 1;
        require(cols <= 80 && rows <= 80 && b.read(1) == 1);
        b.read(1);
        long x = 0, y = 0;
        if (b.read(1) != 0) {
            x = (long)b.ue() + b.ue();
            y = (long)b.ue() + b.ue();
        }
        require(cols * 16 - 2 * x == width && rows * 16 - 2 * y == height);
        return seq;
    }

    private static final class Bits {
        final byte[] src;
        final int end;
        int next, remaining, value, zeros;
        Bits(byte[] src, int next, int end) { this.src = src; this.next = next; this.end = end; }
        int read(int n) throws IOException {
            int out = 0;
            for (int i = 0; i < n; i++) {
                if (remaining == 0) {
                    require(next < end);
                    if (zeros >= 2 && src[next] == 3) {
                        zeros = 0;
                        require(++next < end && (src[next] & 255) <= 3);
                    }
                    value = src[next++] & 255;
                    zeros = value == 0 ? zeros + 1 : 0;
                    remaining = 8;
                }
                out = (out << 1) | ((value >> --remaining) & 1);
            }
            return out;
        }
        int ue() throws IOException {
            int n = 0;
            while (read(1) == 0) require(++n <= 24);
            return (1 << n) - 1 + read(n);
        }
    }
}
