package com.lortzing.videocall;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.ResultPoint;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.multi.qrcode.QRCodeMultiReader;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

/**
 * Offline single-invitation QR check. Nothing here opens a socket or writes a log.
 *
 * 两种邀请严格分开，只在这里共用"恰好一个二维码"的识别：
 *   VC1   临时通话邀请，canonical 只接受 VC1，地址规则沿用原有通话通道。
 *   VCP2  首次配对邀请，canonicalPairing 只接受 VCP2，地址必须是私网或全局单播
 *         （与 PairingTransport 的正式规则一致：回环、链路本地、组播一律拒绝）。
 * extract 返回二维码里的那一种规范文本，前缀决定它能去哪里：VC1 只能进通话通道，
 * VCP2 只能进配对通道，两边各自拒绝对方的文本。图片里同时出现两个不同的二维码一律拒绝。
 */
final class InvitationQR {
    static final int MAX_BYTES = 12 * 1024 * 1024;
    static final int MAX_EDGE = 10000;
    static final int MAX_PIXELS = 32_000_000;
    static final int DECODE_EDGE = 2048;
    static final int MAX_TEXT_BYTES = 160;

    private InvitationQR() {}

    static void checkBytes(int byteLength) throws IOException {
        if (byteLength < 1 || byteLength > MAX_BYTES) throw new IOException();
    }

    static void checkDimensions(int width, int height) throws IOException {
        if (width < 1 || height < 1 || width > MAX_EDGE || height > MAX_EDGE) throw new IOException();
        if ((long) width * (long) height > MAX_PIXELS) throw new IOException();
    }

    static int sampleSize(int width, int height) throws IOException {
        checkDimensions(width, height);
        int sample = 1;
        while (longest(width, height, sample) > DECODE_EDGE && sample < 64) sample *= 2;
        return sample;
    }

    static void checkPayload(byte[] data) throws IOException {
        if (data == null) throw new IOException();
        checkBytes(data.length);
        int gif = gifFrames(data);
        if (gif == -2 || (gif >= 0 && gif != 1)) throw new IOException();
        if (webpAnimated(data) || pngAnimated(data)) throw new IOException();
    }

    static byte[] readLimited(InputStream in) throws IOException {
        if (in == null) throw new IOException();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        try {
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > MAX_BYTES - total) throw new IOException();
                total += n;
                out.write(buf, 0, n);
            }
        } finally {
            for (int i = 0; i < buf.length; i++) buf[i] = 0;
        }
        if (total < 1) throw new IOException();
        return out.toByteArray();
    }

    static String canonical(String raw) throws IOException {
        String[] parts = split(raw);
        if (parts.length != 3 || !"VC1".equals(parts[0])) throw new IOException();
        if (parseAddress(parts[1]) == null) throw new IOException();
        byte[] key;
        try {
            key = Base64.getDecoder().decode(parts[2]);
        } catch (IllegalArgumentException ex) {
            throw new IOException();
        }
        if (key.length != 32) throw new IOException();
        String out = "VC1|" + parts[1] + "|" + Base64.getEncoder().encodeToString(key);
        if (out.getBytes(StandardCharsets.UTF_8).length > MAX_TEXT_BYTES) throw new IOException();
        return out;
    }

    /** 一次性配对邀请的规范文本：VCP2|数字地址|Base64(32 字节一次性传输密钥)。 */
    static String canonicalPairing(String raw) throws IOException {
        String[] parts = split(raw);
        if (parts.length != 3 || !"VCP2".equals(parts[0])) throw new IOException();
        if (parsePairingAddress(parts[1]) == null) throw new IOException();
        byte[] key;
        try {
            key = Base64.getDecoder().decode(parts[2]);
        } catch (IllegalArgumentException ex) {
            throw new IOException();
        }
        if (key.length != 32) throw new IOException();
        String out = "VCP2|" + parts[1] + "|" + Base64.getEncoder().encodeToString(key);
        if (out.getBytes(StandardCharsets.UTF_8).length > MAX_TEXT_BYTES) throw new IOException();
        return out;
    }

    /** 恰好一个二维码，然后是它那一种邀请的规范文本；其他内容一律拒绝。 */
    static String extract(int[] pixels, int width, int height) throws IOException {
        if (pixels == null || width < 1 || height < 1 || Math.max(width, height) > DECODE_EDGE) throw new IOException();
        if ((long) width * (long) height != pixels.length) throw new IOException();
        return extract(new RGBLuminanceSource(width, height, pixels));
    }

    static String camera(java.nio.ByteBuffer luma, int width, int height, int stride) throws IOException {
        if (luma == null || width < 1 || height < 1 || stride < width || Math.max(width, height) > DECODE_EDGE
                || (long)(height - 1) * stride + width > luma.remaining()) throw new IOException();
        byte[] pixels = new byte[width * height];
        try {
            int start = luma.position();
            for (int y = 0; y < height; y++) {
                luma.position(start + y * stride);
                luma.get(pixels, y * width, width);
            }
            return extract(new PlanarYUVLuminanceSource(pixels, width, height, 0, 0, width, height, false));
        } finally { java.util.Arrays.fill(pixels, (byte)0); }
    }

    private static String extract(com.google.zxing.LuminanceSource source) throws IOException {
        List<Result> found = new ArrayList<Result>();
        collect(found, new HybridBinarizer(source));
        collect(found, new GlobalHistogramBinarizer(source));
        List<Result> codes = distinct(found);
        if (codes.size() != 1 || codes.get(0).getText() == null) throw new IOException();
        String text = codes.get(0).getText();
        return text.trim().startsWith("VCP2|") ? canonicalPairing(text) : canonical(text);
    }

    private static void collect(List<Result> into, com.google.zxing.Binarizer binarizer) {
        Map<DecodeHintType, Object> hints = new EnumMap<DecodeHintType, Object>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, EnumSet.of(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        hints.put(DecodeHintType.ALSO_INVERTED, Boolean.TRUE);
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        try {
            Result[] results = new QRCodeMultiReader().decodeMultiple(new BinaryBitmap(binarizer), hints);
            if (results == null) return;
            for (Result result : results) {
                if (result != null && result.getText() != null) into.add(result);
            }
        } catch (ReaderException ignored) {
            // Detector failures stay empty. Their text is not retained.
        }
    }

    private static List<Result> distinct(List<Result> found) {
        List<Result> unique = new ArrayList<Result>();
        for (Result result : found) {
            boolean same = false;
            for (Result kept : unique) {
                if (sameCode(result, kept)) { same = true; break; }
            }
            if (!same) unique.add(result);
        }
        return unique;
    }

    private static boolean sameCode(Result a, Result b) {
        ResultPoint[] pa = a.getResultPoints();
        ResultPoint[] pb = b.getResultPoints();
        if (pa == null || pb == null || pa.length == 0 || pb.length == 0) {
            return a.getText().equals(b.getText());
        }
        float ax = 0, ay = 0, bx = 0, by = 0;
        for (ResultPoint p : pa) { ax += p.getX(); ay += p.getY(); }
        for (ResultPoint p : pb) { bx += p.getX(); by += p.getY(); }
        ax /= pa.length; ay /= pa.length; bx /= pb.length; by /= pb.length;
        float dx = ax - bx, dy = ay - by;
        return dx * dx + dy * dy < 24f * 24f;
    }

    private static int longest(int width, int height, int sample) {
        int w = (width + sample - 1) / sample;
        int h = (height + sample - 1) / sample;
        return Math.max(w, h);
    }

    /** 去空白并按管道分成三段；过长或含 NUL 的文本直接拒绝。 */
    private static String[] split(String raw) throws IOException {
        if (raw == null || raw.getBytes(StandardCharsets.UTF_8).length > MAX_TEXT_BYTES) throw new IOException();
        String text = raw.trim();
        if (text.indexOf('\0') >= 0) throw new IOException();
        return text.split("\\|", -1);
    }

    /**
     * 配对地址：字面量数字地址，且必须是私网或全局单播。
     * IPv4 拒绝 0/8、回环、链路本地、组播与保留段，并拒绝带前导零的写法；
     * IPv6 只接受 2000::/3 与 fc00::/7，因此回环、链路本地、组播、映射地址都落在范围外。
     */
    private static byte[] parsePairingAddress(String address) {
        if (address == null || address.isEmpty() || address.length() > 39) return null;
        if (address.indexOf('%') >= 0 || address.indexOf('\0') >= 0) return null;
        if (address.indexOf(':') >= 0) {
            if (address.indexOf('.') >= 0) return null;
            byte[] v6 = parseV6(address);
            if (v6 == null) return null;
            int first = v6[0] & 0xff;
            return (first & 0xe0) == 0x20 || (first & 0xfe) == 0xfc ? v6 : null;
        }
        byte[] v4 = parseV4(address);
        if (v4 == null) return null;
        int first = v4[0] & 0xff;
        if (first == 0 || first == 127 || first >= 224 || (first == 169 && (v4[1] & 0xff) == 254)) return null;
        for (String part : address.split("\\.", -1)) {
            if (part.length() > 1 && part.charAt(0) == '0') return null;
        }
        return v4;
    }

    private static byte[] parseAddress(String address) {
        if (address == null || address.isEmpty() || address.length() > 39) return null;
        if (address.indexOf('%') >= 0 || address.indexOf('\0') >= 0) return null;
        if (address.indexOf(':') >= 0) {
            if (address.indexOf('.') >= 0) return null;
            byte[] v6 = parseV6(address);
            if (v6 == null || allZero(v6) || (v6[0] & 0xff) == 0xff || ipv4Mapped(v6)) return null;
            return v6;
        }
        byte[] v4 = parseV4(address);
        if (v4 == null || (v4[0] & 0xff) == 0 || (v4[0] & 0xff) >= 224) return null;
        return v4;
    }

    private static byte[] parseV4(String address) {
        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) return null;
            int value = 0;
            for (int c = 0; c < part.length(); c++) {
                char ch = part.charAt(c);
                if (ch < '0' || ch > '9') return null;
                value = value * 10 + (ch - '0');
            }
            if (value > 255) return null;
            out[i] = (byte) value;
        }
        return out;
    }

    private static byte[] parseV6(String address) {
        if (address.length() < 2) return null;
        int compress = address.indexOf("::");
        if (compress >= 0 && address.indexOf("::", compress + 2) >= 0) return null;
        String head = compress < 0 ? address : address.substring(0, compress);
        String tail = compress < 0 ? "" : address.substring(compress + 2);
        int[] left = groups(head);
        int[] right = groups(tail);
        if (left == null || right == null) return null;
        if (compress < 0) {
            if (left.length != 8) return null;
        } else if (left.length + right.length > 7) {
            return null;
        }
        byte[] out = new byte[16];
        int pos = 0;
        for (int group : left) {
            out[pos++] = (byte) (group >> 8);
            out[pos++] = (byte) group;
        }
        pos = 16 - right.length * 2;
        if (pos < left.length * 2) return null;
        for (int group : right) {
            out[pos++] = (byte) (group >> 8);
            out[pos++] = (byte) group;
        }
        return out;
    }

    private static int[] groups(String text) {
        if (text.isEmpty()) return new int[0];
        if (text.charAt(0) == ':' || text.charAt(text.length() - 1) == ':') return null;
        String[] parts = text.split(":", -1);
        int[] groups = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 4) return null;
            int value = 0;
            for (int c = 0; c < part.length(); c++) {
                int digit = Character.digit(part.charAt(c), 16);
                if (digit < 0) return null;
                value = (value << 4) | digit;
            }
            groups[i] = value;
        }
        return groups;
    }

    private static boolean allZero(byte[] data) {
        for (byte b : data) if (b != 0) return false;
        return true;
    }

    private static boolean ipv4Mapped(byte[] data) {
        for (int i = 0; i < 10; i++) if (data[i] != 0) return false;
        return data[10] == (byte) 0xff && data[11] == (byte) 0xff;
    }

    /** -1 when the bytes are not a GIF, -2 when a GIF cannot be counted, otherwise the frame count. */
    static int gifFrames(byte[] data) {
        if (data == null || data.length < 6) return -1;
        if (data[0] != 'G' || data[1] != 'I' || data[2] != 'F' || data[3] != '8' || data[5] != 'a') return -1;
        if (data[4] != '7' && data[4] != '9') return -1;
        if (data.length < 13) return -2;
        int packed = data[10] & 0xff;
        int table = (packed & 0x80) != 0 ? 3 * (1 << ((packed & 7) + 1)) : 0;
        int i = 13 + table;
        if (i > data.length) return -2;
        int frames = 0;
        while (i < data.length) {
            int marker = data[i] & 0xff;
            if (marker == 0x3b) return frames;
            if (marker == 0x2c) {
                if (i + 10 > data.length) return -2;
                int local = data[i + 9] & 0xff;
                int colors = (local & 0x80) != 0 ? 3 * (1 << ((local & 7) + 1)) : 0;
                i += 10 + colors;
                if (i >= data.length) return -2;
                i++;
                i = skipSubBlocks(data, i);
                if (i < 0) return -2;
                frames++;
            } else if (marker == 0x21) {
                if (i + 2 >= data.length) return -2;
                i += 2;
                i = skipSubBlocks(data, i);
                if (i < 0) return -2;
            } else {
                return -2;
            }
        }
        return -2;
    }

    private static int skipSubBlocks(byte[] data, int i) {
        while (i < data.length) {
            int size = data[i] & 0xff;
            i++;
            if (size == 0) return i;
            if (size > data.length - i) return -1;
            i += size;
        }
        return -1;
    }

    static boolean webpAnimated(byte[] data) {
        if (data == null || data.length < 21) return false;
        if (data[0] != 'R' || data[1] != 'I' || data[2] != 'F' || data[3] != 'F') return false;
        if (data[8] != 'W' || data[9] != 'E' || data[10] != 'B' || data[11] != 'P') return false;
        int i = 12;
        while (i + 8 <= data.length) {
            boolean vp8x = data[i] == 'V' && data[i + 1] == 'P' && data[i + 2] == '8' && data[i + 3] == 'X';
            boolean anim = data[i] == 'A' && data[i + 1] == 'N' && data[i + 2] == 'I' && data[i + 3] == 'M';
            int size = (data[i + 4] & 0xff) | ((data[i + 5] & 0xff) << 8)
                | ((data[i + 6] & 0xff) << 16) | ((data[i + 7] & 0xff) << 24);
            if (anim) return true;
            i += 8;
            if (vp8x) return i < data.length && (data[i] & 0x02) != 0;
            if (size < 0 || size > data.length - i) return false;
            i += size + (size & 1);
        }
        return false;
    }

    static boolean pngAnimated(byte[] data) {
        if (data == null || data.length < 8) return false;
        int[] signature = {137, 80, 78, 71, 13, 10, 26, 10};
        for (int i = 0; i < signature.length; i++) if ((data[i] & 0xff) != signature[i]) return false;
        int i = 8;
        while (i + 8 <= data.length) {
            int size = ((data[i] & 0xff) << 24) | ((data[i + 1] & 0xff) << 16)
                | ((data[i + 2] & 0xff) << 8) | (data[i + 3] & 0xff);
            boolean actl = data[i + 4] == 'a' && data[i + 5] == 'c' && data[i + 6] == 'T' && data[i + 7] == 'L';
            boolean stop = (data[i + 4] == 'I' && data[i + 5] == 'D' && data[i + 6] == 'A' && data[i + 7] == 'T')
                || (data[i + 4] == 'I' && data[i + 5] == 'E' && data[i + 6] == 'N' && data[i + 7] == 'D');
            if (actl) return true;
            if (stop) return false;
            if (size < 0 || size > data.length - (i + 12)) return false;
            i += 12 + size;
        }
        return false;
    }
}
