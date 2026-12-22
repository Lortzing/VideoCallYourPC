package com.lortzing.videocall;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Map;

public class InvitationQRTest {
    public static void main(String[] args) {
        try {
            run();
        } catch (AssertionError ex) {
            String label = ex.getMessage() == null ? "assertion" : ex.getMessage();
            System.err.println("synthetic invitation QR check failed: " + label);
            System.exit(1);
        } catch (Exception ex) {
            System.err.println("synthetic invitation QR check failed: " + ex.getClass().getSimpleName());
            System.exit(1);
        }
        System.out.println("synthetic invitation QR checks passed");
    }

    private static void run() throws Exception {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        String secret = java.util.Base64.getEncoder().encodeToString(key);
        String v4 = "VC1|192.168.0.1|" + secret;
        String ula = "VC1|fd00::2|" + secret;
        String global = "VC1|2001:db8::1|" + secret;
        accept("canonical-v4", v4, v4);
        accept("canonical-ula", ula, ula);
        accept("canonical-global", global, global);
        accept("canonical-trim", " \n" + v4 + "\n ", v4);
        accept("canonical-loopback", "VC1|127.0.0.1|" + secret, "VC1|127.0.0.1|" + secret);
        accept("canonical-loop6", "VC1|::1|" + secret, "VC1|::1|" + secret);
        accept("canonical-link", "VC1|fe80::1|" + secret, "VC1|fe80::1|" + secret);
        accept("canonical-upper", "VC1|FD00::2|" + secret, "VC1|FD00::2|" + secret);
        rejectText("empty", "");
        rejectText("foreign", "not an invitation");
        rejectText("version", "VC2|192.168.0.1|" + secret);
        rejectText("lower", "vc1|192.168.0.1|" + secret);
        rejectText("short", "VC1|192.168.0.1");
        rejectText("extra", v4 + "|more");
        rejectText("any-v4", "VC1|0.0.0.0|" + secret);
        rejectText("zero-net", "VC1|0.1.2.3|" + secret);
        rejectText("multicast-v4", "VC1|224.0.0.1|" + secret);
        rejectText("class-e", "VC1|240.0.0.1|" + secret);
        rejectText("octet", "VC1|256.1.1.1|" + secret);
        rejectText("host", "VC1|example.com|" + secret);
        rejectText("any-v6", "VC1|::|" + secret);
        rejectText("multicast-v6", "VC1|ff02::1|" + secret);
        rejectText("mapped", "VC1|::ffff:0:0|" + secret);
        rejectText("zone", "VC1|fe80::1%eth0|" + secret);
        rejectText("v4-tail", "VC1|2001:db8::1.2.3.4|" + secret);
        rejectText("bad-key", "VC1|192.168.0.1|@@@@");
        rejectText("short-key", "VC1|192.168.0.1|" + java.util.Base64.getEncoder().encodeToString(new byte[31]));
        rejectText("long-text", repeat('A', 161));
        if (InvitationQR.sampleSize(2048, 1000) != 1) throw new AssertionError("sample-fit");
        if (InvitationQR.sampleSize(2049, 10) != 2) throw new AssertionError("sample-2");
        if (InvitationQR.sampleSize(4097, 10) != 4) throw new AssertionError("sample-4");
        if (InvitationQR.sampleSize(10000, 3200) != 8) throw new AssertionError("sample-8");
        expectThrow("edge-width", () -> InvitationQR.checkDimensions(10001, 1));
        expectThrow("zero-width", () -> InvitationQR.checkDimensions(0, 1));
        expectThrow("pixels", () -> InvitationQR.checkDimensions(10000, 3201));
        InvitationQR.checkDimensions(10000, 3200);
        InvitationQR.checkBytes(InvitationQR.MAX_BYTES);
        expectThrow("too-many-bytes", () -> InvitationQR.checkBytes(InvitationQR.MAX_BYTES + 1));
        expectThrow("empty-bytes", () -> InvitationQR.checkBytes(0));
        InvitationQR.checkPayload(gif(1));
        expectThrow("gif-two", () -> InvitationQR.checkPayload(gif(2)));
        expectThrow("gif-zero", () -> InvitationQR.checkPayload(gif(0)));
        expectThrow("gif-broken", () -> InvitationQR.checkPayload("GIF89a????".getBytes(StandardCharsets.US_ASCII)));
        InvitationQR.checkPayload(webp(false));
        expectThrow("webp-anim", () -> InvitationQR.checkPayload(webp(true)));
        InvitationQR.checkPayload(png(false));
        expectThrow("png-anim", () -> InvitationQR.checkPayload(png(true)));
        byte[] small = new byte[] {9, 8, 7};
        byte[] read = InvitationQR.readLimited(new ByteArrayInputStream(small));
        if (read.length != 3 || read[2] != 7) throw new AssertionError("read-small");
        expectThrow("read-empty", () -> InvitationQR.readLimited(new ByteArrayInputStream(new byte[0])));
        expectThrow("read-over", () -> InvitationQR.readLimited(new ByteArrayInputStream(new byte[InvitationQR.MAX_BYTES + 1])));
        roundTrip("qr-v4", v4);
        roundTrip("qr-ula", ula);
        roundTrip("qr-global", global);
        roundTrip("qr-trim", " \n" + v4 + "\n ", v4);
        rejectImage("qr-foreign", qr("not an invitation"));
        rejectImage("qr-long", qr(repeat('B', 161)));
        rejectImage("qr-two", beside(qr(v4), qr(ula)));
        rejectImage("qr-mixed", beside(qr(v4), qr("not an invitation")));
        rejectImage("qr-same-twice", beside(qr(v4), qr(v4)));
        rejectImage("qr-blank", new Image(new int[64 * 64], 64, 64));
        int[] wide = new int[InvitationQR.DECODE_EDGE + 1];
        Arrays.fill(wide, 0xffffffff);
        rejectImage("qr-edge", new Image(wide, wide.length, 1));
        pairing(v4, ula, global, secret);
    }

    /** VCP2 首次配对邀请：与 VC1 严格分开，回环、链路本地、组播一律拒绝。 */
    private static void pairing(String v4, String ula, String global, String secret) throws Exception {
        String p4 = "VCP2|192.168.0.1|" + secret;
        String pula = "VCP2|fd00::2|" + secret;
        String pglobal = "VCP2|2001:db8::1|" + secret;
        acceptPairing("pair-canonical-v4", p4, p4);
        acceptPairing("pair-canonical-ula", pula, pula);
        acceptPairing("pair-canonical-global", pglobal, pglobal);
        acceptPairing("pair-canonical-trim", " \n" + p4 + "\n ", p4);
        acceptPairing("pair-canonical-upper", "VCP2|FD00::2|" + secret, "VCP2|FD00::2|" + secret);
        rejectPairing("pair-empty", "");
        rejectPairing("pair-foreign", "not an invitation");
        rejectPairing("pair-vc1", v4);
        rejectPairing("pair-version", "VCP3|192.168.0.1|" + secret);
        rejectPairing("pair-lower", "vcp2|192.168.0.1|" + secret);
        rejectPairing("pair-short", "VCP2|192.168.0.1");
        rejectPairing("pair-extra", p4 + "|more");
        rejectPairing("pair-any-v4", "VCP2|0.0.0.0|" + secret);
        rejectPairing("pair-loopback", "VCP2|127.0.0.1|" + secret);
        rejectPairing("pair-loop6", "VCP2|::1|" + secret);
        rejectPairing("pair-link-v4", "VCP2|169.254.1.1|" + secret);
        rejectPairing("pair-link-v6", "VCP2|fe80::1|" + secret);
        rejectPairing("pair-multicast-v4", "VCP2|224.0.0.1|" + secret);
        rejectPairing("pair-class-e", "VCP2|240.0.0.1|" + secret);
        rejectPairing("pair-octet", "VCP2|256.1.1.1|" + secret);
        rejectPairing("pair-leading-zero", "VCP2|192.168.000.1|" + secret);
        rejectPairing("pair-host", "VCP2|example.com|" + secret);
        rejectPairing("pair-any-v6", "VCP2|::|" + secret);
        rejectPairing("pair-multicast-v6", "VCP2|ff02::1|" + secret);
        rejectPairing("pair-mapped", "VCP2|::ffff:0:0|" + secret);
        rejectPairing("pair-zone", "VCP2|fd00::2%eth0|" + secret);
        rejectPairing("pair-v4-tail", "VCP2|2001:db8::1.2.3.4|" + secret);
        rejectPairing("pair-bad-key", "VCP2|192.168.0.1|@@@@");
        rejectPairing("pair-short-key", "VCP2|192.168.0.1|" + java.util.Base64.getEncoder().encodeToString(new byte[31]));
        rejectPairing("pair-long-text", repeat('A', 161));
        // 两种邀请互不通用：VC1 的规范文本拒绝 VCP2，反之亦然。
        rejectText("vc1-rejects-vcp2", p4);
        rejectPairing("vcp2-rejects-vc1", ula);
        // 相册识别：VCP2 原样通过，VC1 行为不变。
        roundTrip("pair-qr-v4", p4);
        roundTrip("pair-qr-ula", pula);
        roundTrip("pair-qr-global", pglobal);
        roundTrip("pair-qr-trim", " \n" + p4 + "\n ", p4);
        roundTrip("pair-qr-vc1", v4);
        rejectImage("pair-qr-foreign", qr("not an invitation"));
        rejectImage("pair-qr-version", qr("VCP2|192.168.0.1"));
        rejectImage("pair-qr-loopback", qr("VCP2|127.0.0.1|" + secret));
        rejectImage("pair-qr-mixed", beside(qr(v4), qr(p4)));
        rejectImage("pair-qr-two", beside(qr(p4), qr(pula)));
        rejectImage("pair-qr-same-twice", beside(qr(p4), qr(p4)));
    }

    private static void roundTrip(String label, String text) throws Exception {
        String trimmed = text.trim();
        String expected = trimmed.startsWith("VC1|") ? canonicalOf(text)
            : trimmed.startsWith("VCP2|") ? canonicalPairingOf(text) : text;
        roundTrip(label, text, expected);
    }

    private static String canonicalPairingOf(String raw) {
        try {
            return InvitationQR.canonicalPairing(raw);
        } catch (java.io.IOException ex) {
            throw new AssertionError("canonical-pairing");
        }
    }

    private static void acceptPairing(String label, String raw, String expected) {
        try {
            String got = InvitationQR.canonicalPairing(raw);
            if (!expected.equals(got)) throw new AssertionError(label);
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            throw new AssertionError(label);
        }
    }

    private static void rejectPairing(String label, String raw) {
        try {
            InvitationQR.canonicalPairing(raw);
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            return;
        }
        throw new AssertionError(label);
    }

    private static void roundTrip(String label, String encoded, String expected) throws Exception {
        Image image = qr(encoded);
        try {
            String got = InvitationQR.extract(image.pixels, image.width, image.height);
            if (!expected.equals(got)) throw new AssertionError(label);
            if (!expected.equals(camera(image))) throw new AssertionError("camera frame");
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            throw new AssertionError(label);
        }
    }

    private static String canonicalOf(String raw) {
        try {
            return InvitationQR.canonical(raw);
        } catch (java.io.IOException ex) {
            throw new AssertionError("canonical");
        }
    }

    private static void accept(String label, String raw, String expected) {
        try {
            String got = InvitationQR.canonical(raw);
            if (!expected.equals(got)) throw new AssertionError(label);
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            throw new AssertionError(label);
        }
    }

    private static void rejectText(String label, String raw) {
        try {
            InvitationQR.canonical(raw);
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            return;
        }
        throw new AssertionError(label);
    }

    private static String camera(Image image) throws java.io.IOException {
        int stride = image.width + 8;
        java.nio.ByteBuffer plane = java.nio.ByteBuffer.allocate(3 + stride * image.height);
        for (int y = 0; y < image.height; y++)
            for (int x = 0; x < image.width; x++)
                plane.put(3 + y * stride + x, (byte)image.pixels[y * image.width + x]);
        plane.position(3);
        return InvitationQR.camera(plane, image.width, image.height, stride);
    }

    private static void rejectImage(String label, Image image) {
        expectThrow("camera rejects invalid QR", () -> camera(image));
        try {
            InvitationQR.extract(image.pixels, image.width, image.height);
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            return;
        }
        throw new AssertionError(label);
    }

    private static void expectThrow(String label, Throwing call) {
        try {
            call.run();
        } catch (java.io.IOException ex) {
            if (ex.getMessage() != null) throw new AssertionError("leak");
            return;
        } catch (Exception ex) {
            throw new AssertionError(label);
        }
        throw new AssertionError(label);
    }

    private static Image qr(String text) throws Exception {
        Map<EncodeHintType, Object> hints = new EnumMap<EncodeHintType, Object>(EncodeHintType.class);
        hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
        hints.put(EncodeHintType.MARGIN, 4);
        hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
        BitMatrix matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints);
        return render(matrix, 4);
    }

    private static Image render(BitMatrix matrix, int scale) {
        int modulesWide = matrix.getWidth();
        int modulesHigh = matrix.getHeight();
        int width = modulesWide * scale;
        int height = modulesHigh * scale;
        int[] pixels = new int[width * height];
        Arrays.fill(pixels, 0xffffffff);
        for (int y = 0; y < modulesHigh; y++) {
            for (int x = 0; x < modulesWide; x++) {
                if (!matrix.get(x, y)) continue;
                for (int dy = 0; dy < scale; dy++) {
                    int row = (y * scale + dy) * width + x * scale;
                    for (int dx = 0; dx < scale; dx++) pixels[row + dx] = 0xff000000;
                }
            }
        }
        return new Image(pixels, width, height);
    }

    private static Image beside(Image left, Image right) {
        int gap = 64;
        int width = left.width + gap + right.width;
        int height = Math.max(left.height, right.height);
        int[] pixels = new int[width * height];
        Arrays.fill(pixels, 0xffffffff);
        blit(pixels, width, left, 0, 0);
        blit(pixels, width, right, left.width + gap, 0);
        return new Image(pixels, width, height);
    }

    private static void blit(int[] dest, int stride, Image image, int ox, int oy) {
        for (int y = 0; y < image.height; y++) {
            System.arraycopy(image.pixels, y * image.width, dest, (oy + y) * stride + ox, image.width);
        }
    }

    private static byte[] gif(int frames) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write('G'); out.write('I'); out.write('F'); out.write('8'); out.write('9'); out.write('a');
        out.write(new byte[] {1, 0, 1, 0, 0, 0, 0}, 0, 7);
        for (int frame = 0; frame < frames; frame++) {
            out.write(0x2c);
            out.write(new byte[] {0, 0, 0, 0, 1, 0, 1, 0, 0}, 0, 9);
            out.write(0x02);
            out.write(0x00);
        }
        out.write(0x3b);
        return out.toByteArray();
    }

    private static byte[] webp(boolean animated) {
        byte flags = (byte) (animated ? 0x02 : 0x00);
        byte[] chunk = new byte[] {
            'V', 'P', '8', 'X', 10, 0, 0, 0,
            flags, 0, 0, 0, 0, 0, 0, 0, 0, 0
        };
        int payload = 4 + chunk.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {
            'R', 'I', 'F', 'F', (byte) payload, (byte) (payload >> 8), (byte) (payload >> 16), (byte) (payload >> 24),
            'W', 'E', 'B', 'P'
        }, 0, 12);
        out.write(chunk, 0, chunk.length);
        return out.toByteArray();
    }

    private static byte[] png(boolean animated) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[] {(byte) 137, 80, 78, 71, 13, 10, 26, 10}, 0, 8);
        chunk(out, "IHDR", new byte[13]);
        if (animated) chunk(out, "acTL", new byte[] {0, 0, 0, 2, 0, 0, 0, 0});
        chunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    private static void chunk(ByteArrayOutputStream out, String type, byte[] data) throws Exception {
        int size = data.length;
        out.write(new byte[] {(byte) (size >>> 24), (byte) (size >>> 16), (byte) (size >>> 8), (byte) size}, 0, 4);
        out.write(type.getBytes(StandardCharsets.US_ASCII));
        out.write(data);
        out.write(new byte[4]);
    }

    private static String repeat(char value, int count) {
        char[] chars = new char[count];
        Arrays.fill(chars, value);
        return new String(chars);
    }

    private interface Throwing { void run() throws Exception; }

    private static final class Image {
        final int[] pixels;
        final int width;
        final int height;
        Image(int[] pixels, int width, int height) {
            this.pixels = pixels;
            this.width = width;
            this.height = height;
        }
    }
}
