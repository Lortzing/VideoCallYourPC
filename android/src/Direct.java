package com.lortzing.videocall;

import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

final class Direct implements Closeable {
    private final Socket socket = new Socket(Proxy.NO_PROXY);
    private final SecureRandom rng = new SecureRandom();
    private Framing framing;
    private final Object output = new Object();
    private volatile boolean ackDue;

    void connect(String text, int port) throws Exception {
        String[] parts = text.trim().split("[|]", -1);
        if (parts.length != 3 || !parts[0].equals("VC1")) throw new IOException();
        byte[] literal = numericAddress(parts[1]);
        if (literal == null) throw new IOException();
        byte[] key = Base64.getDecoder().decode(parts[2]);
        if (key.length != 32) throw new IOException();
        InetAddress address = InetAddress.getByAddress(literal);
        if (address.getAddress().length != literal.length || address.isAnyLocalAddress() || address.isMulticastAddress()) throw new IOException();
        socket.connect(new InetSocketAddress(address, port), 12000);
        socket.setTcpNoDelay(true);
        socket.setSoTimeout(10000);
        framing = new Framing(socket, rng);
        framing.useKey(key);
        byte[] challenge = framing.read(32, 32);
        if (challenge.length != 32) throw new IOException();
        byte[] nonce = new byte[32];
        rng.nextBytes(nonce);
        byte[] transcript = ByteBuffer.allocate(64).put(challenge).put(nonce).array();
        framing.send(transcript);
        if (!MessageDigest.isEqual(nonce, framing.read(32, 32))) throw new IOException();
        // HKDF-SHA256, one output block, matching the Swift session context.
        framing.useKey(Framing.hkdf(key, transcript, "VideoCallYourPC/1"));
        socket.setSoTimeout(75000);
    }

    byte[] frame() throws Exception {
        byte[] frame = framing.read(0, 2097152);
        socket.setSoTimeout(15000);
        return frame;
    }
    void ack() throws Exception { receipt((byte)2); }
    void receipt(byte kind) throws Exception {
        ackDue = true;
        synchronized (output) {
            try { framing.send(new byte[]{kind}); }
            finally { ackDue = false; output.notifyAll(); }
        }
    }
    void sendTool(byte[] packet, java.util.function.BooleanSupplier valid) throws Exception {
        synchronized (output) {
            while (ackDue) output.wait();
            if (valid.getAsBoolean() && !socket.isClosed()) framing.send(packet);
        }
    }
    public void close() { try { socket.close(); } catch (IOException ignored) {} }

    /**
     * VC1 与 VCP2 共用的加密分帧。它是 Direct 自己的嵌套类，Direct 不依赖任何其他文件。
     * AES-256-GCM，12 字节随机 nonce，四字节大端密文长度头；方向位和 64 位序号写进 AAD，
     * 方向位 1 表示 Mac 发出、0 表示手机发出。VC1 的收发与原来逐字节相同。
     */
    static final class Framing {
        private static final int NONCE_BYTES = 12;
        private static final int TAG_BYTES = 16;

        private final SecureRandom rng;
        private final DataInputStream input;
        private final DataOutputStream output;
        private byte[] key;
        private long sent, received;

        Framing(Socket socket, SecureRandom rng) throws IOException {
            this.rng = rng;
            this.input = new DataInputStream(socket.getInputStream());
            this.output = new DataOutputStream(socket.getOutputStream());
        }

        /** 换密钥。序号不重置，两把密钥共用一条连续序号。 */
        void useKey(byte[] key) {
            this.key = key.clone();
        }

        /** 丢弃密钥并清零。 */
        void clear() {
            if (key != null) Arrays.fill(key, (byte) 0);
            key = null;
        }

        private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            boolean incoming = mode == Cipher.DECRYPT_MODE;
            c.updateAAD(ByteBuffer.allocate(10).put((byte)1).put((byte)(incoming ? 1 : 0))
                .putLong(incoming ? received++ : sent++).array());
            return c;
        }

        /** 读一帧并解密。密文长度必须在 [min + 28, max + 28] 之内，28 是 nonce 加认证标签。 */
        byte[] read(int min, int max) throws IOException {
            int size = input.readInt();
            if (size < min + NONCE_BYTES + TAG_BYTES || size > max + NONCE_BYTES + TAG_BYTES) throw new IOException();
            byte[] nonce = new byte[NONCE_BYTES], data = new byte[size - NONCE_BYTES];
            input.readFully(nonce);
            input.readFully(data);
            try {
                return cipher(Cipher.DECRYPT_MODE, nonce).doFinal(data);
            } catch (GeneralSecurityException | RuntimeException error) {
                throw new IOException();
            }
        }

        void send(byte[] bytes) throws IOException {
            byte[] nonce = new byte[NONCE_BYTES];
            rng.nextBytes(nonce);
            byte[] data;
            try {
                data = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(bytes);
            } catch (GeneralSecurityException | RuntimeException error) {
                throw new IOException();
            }
            if (bytes.length <= 16018) {
                // Avoid a tiny header followed by separate nonce and ACK writes.
                output.write(ByteBuffer.allocate(4 + NONCE_BYTES + data.length)
                    .putInt(NONCE_BYTES + data.length).put(nonce).put(data).array());
            } else {
                output.writeInt(NONCE_BYTES + data.length);
                output.write(nonce);
                output.write(data);
            }
            output.flush();
        }

        /** HKDF-SHA256，提取一次、展开一个输出块：HMAC(salt, key) 得到 PRK，再 HMAC(PRK, info || 0x01)。 */
        static byte[] hkdf(byte[] key, byte[] salt, String info) throws IOException {
            try {
                Mac hmac = Mac.getInstance("HmacSHA256");
                hmac.init(new SecretKeySpec(salt, "HmacSHA256"));
                byte[] prk = hmac.doFinal(key);
                hmac.init(new SecretKeySpec(prk, "HmacSHA256"));
                hmac.update(info.getBytes(StandardCharsets.UTF_8));
                hmac.update((byte)1);
                return hmac.doFinal();
            } catch (GeneralSecurityException | RuntimeException error) {
                throw new IOException();
            }
        }
    }

    // MARK: - 字面量地址

    /**
     * 只接受字面量数字地址：IPv4 为四段十进制（无前导零），IPv6 为十六进制分组（最多一处 ::）。
     * 返回 4 或 16 字节；任何其他写法返回 null。不调用任何解析器。
     */
    static byte[] numericAddress(String text) {
        if (text == null || text.isEmpty() || text.length() > 45) return null;
        return text.indexOf(':') >= 0 ? ipv6(text) : ipv4(text);
    }

    private static byte[] ipv4(String text) {
        byte[] out = new byte[4];
        int index = 0;
        for (int part = 0; part < 4; part++) {
            if (part > 0) {
                if (index >= text.length() || text.charAt(index) != '.') return null;
                index++;
            }
            int start = index;
            int value = 0;
            while (index < text.length() && isDigit(text.charAt(index))) {
                value = value * 10 + (text.charAt(index) - '0');
                index++;
                if (index - start > 3) return null;
            }
            int digits = index - start;
            if (digits == 0 || value > 255) return null;
            if (digits > 1 && text.charAt(start) == '0') return null;
            out[part] = (byte) value;
        }
        return index == text.length() ? out : null;
    }

    private static byte[] ipv6(String text) {
        if (text.indexOf('.') >= 0) return null;
        byte[] out = new byte[16];
        int index = 0;
        int groups = 0;
        // gap 是 "::" 所在的位置（按字节计），-1 表示没有。
        int gap = -1;
        if (text.startsWith("::")) {
            gap = 0;
            index = 2;
        } else if (text.charAt(0) == ':') {
            return null;
        }
        while (index < text.length()) {
            if (groups >= 8) return null;
            int start = index;
            int value = 0;
            while (index < text.length() && isHex(text.charAt(index))) {
                value = (value << 4) | hexValue(text.charAt(index));
                index++;
                if (index - start > 4) return null;
            }
            if (index == start) return null;
            out[groups * 2] = (byte) (value >>> 8);
            out[groups * 2 + 1] = (byte) value;
            groups++;
            if (index == text.length()) break;
            if (text.charAt(index) != ':') return null;
            index++;
            if (index < text.length() && text.charAt(index) == ':') {
                if (gap >= 0) return null;
                gap = groups * 2;
                index++;
                if (index == text.length()) break;
            } else if (index == text.length()) {
                return null;
            }
        }
        if (gap < 0) return groups == 8 ? out : null;
        // "::" 至少代表一个全零分组。
        if (groups >= 8) return null;
        int tail = groups * 2 - gap;
        System.arraycopy(out, gap, out, 16 - tail, tail);
        Arrays.fill(out, gap, 16 - tail, (byte) 0);
        return out;
    }

    private static boolean isDigit(char value) {
        return value >= '0' && value <= '9';
    }

    private static boolean isHex(char value) {
        return isDigit(value) || (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F');
    }

    private static int hexValue(char value) {
        if (value <= '9') return value - '0';
        return (value | 0x20) - 'a' + 10;
    }
}
