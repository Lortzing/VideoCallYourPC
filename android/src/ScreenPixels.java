package com.lortzing.videocall;

import java.io.IOException;
import java.nio.ByteBuffer;

/** YUV_420_888 can use independent row strides and interleaved chroma. */
final class ScreenPixels {
    static int[] argb(int w, int h, int left, int top,
                      ByteBuffer y, int ys, int yp, ByteBuffer u, int us, int up, ByteBuffer v, int vs, int vp)
            throws IOException {
        if (w <= 0 || h <= 0 || w > 1280 || h > 1280 || left < 0 || top < 0 ||
                left > 1280 - w || top > 1280 - h || ((w | h | left | top) & 1) != 0) throw new IOException();
        Plane luminance = new Plane(y, ys, yp, w, left, top);
        Plane blue = new Plane(u, us, up, w / 2, left / 2, top / 2);
        Plane red = new Plane(v, vs, vp, w / 2, left / 2, top / 2);
        int[] rgb = new int[w * h];
        for (int row = 0; row < h; row++) {
            luminance.read(row);
            if ((row & 1) == 0) { blue.read(row / 2); red.read(row / 2); }
            for (int col = 0; col < w; col++) {
                int l = 298 * (luminance.get(col) - 16) + 128;
                int cb = blue.get(col / 2) - 128, cr = red.get(col / 2) - 128;
                rgb[row * w + col] = 0xff000000 | (clip(l + 409 * cr) << 16)
                    | (clip(l - 100 * cb - 208 * cr) << 8) | clip(l + 516 * cb);
            }
        }
        return rgb;
    }

    private static int clip(int value) { return Math.min(255, Math.max(0, value >> 8)); }

    private static final class Plane {
        final ByteBuffer data;
        final int stride, pixel, start;
        final byte[] row;
        Plane(ByteBuffer data, int stride, int pixel, int w, int left, int top) throws IOException {
            if (pixel < 1 || pixel > 4 || stride < (w + left - 1) * pixel + 1 || stride > 65536)
                throw new IOException();
            this.data = data.duplicate();
            this.stride = stride;
            this.pixel = pixel;
            start = data.position() + top * stride + left * pixel;
            row = new byte[(w - 1) * pixel + 1];
        }
        void read(int index) throws IOException {
            int offset = start + index * stride;
            if (offset < 0 || offset > data.limit() - row.length) throw new IOException();
            data.position(offset);
            data.get(row);
        }
        int get(int column) { return row[column * pixel] & 255; }
    }
}
