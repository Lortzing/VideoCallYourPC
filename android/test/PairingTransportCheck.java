package com.lortzing.videocall;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// VCP2 配对通道的合成测试。只用回环地址和随机端口、合成密钥和合成负载，
// 不访问真实设备、UI、公网或任何文件，不打印邀请、密钥或负载。
// Mac 一侧是测试内的临时实现，分帧、密钥派生、挑战都在这里独立写一遍，不复用 Direct.Framing。

public final class PairingTransportCheck {
    private static final SecureRandom RNG = new SecureRandom();
    static {
        // Keep direct JVM runs isolated even outside the shell test runner.
        if (System.getProperty("jdk.net.hosts.file") == null)
            System.setProperty("jdk.net.hosts.file", "/dev/null");
    }
    private static final InetAddress LOOPBACK = loopback();

    private static InetAddress loopback() {
        try {
            return InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        } catch (UnknownHostException error) {
            throw new IllegalStateException(error);
        }
    }
    private static final int OVERHEAD = 12 + 16;

    private static int passed;
    private static int failed;

    private PairingTransportCheck() {
    }

    public static void main(String[] args) throws Exception {
        roundTrip();
        framing();
        handshake();
        invitations();
        addressParsing();
        timeouts();
        surface();

        System.out.println("PairingTransport checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - 断言

    private static synchronized void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    private interface Call {
        void run() throws Exception;
    }

    private static String failureText(IOException error) {
        return error.getClass() == IOException.class && error.getCause() == null ? error.getMessage() : null;
    }

    private static void expectFailure(String stage, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + stage + ", nothing thrown");
        } catch (IOException error) {
            check(("pairing transport: " + stage).equals(failureText(error)), label + ": expected " + stage);
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    private static void expectTimeout(String stage, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + stage + " timeout, nothing thrown");
        } catch (SocketTimeoutException error) {
            check(("pairing transport: " + stage + " timeout").equals(error.getMessage())
                    && error.getCause() == null, label + ": expected " + stage + " timeout");
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    private static byte[] randomKey() {
        byte[] key = new byte[32];
        RNG.nextBytes(key);
        return key;
    }

    private static byte[] pattern(int size, int seed) {
        byte[] out = new byte[size];
        for (int index = 0; index < size; index++) out[index] = (byte) (seed + index);
        return out;
    }

    private static byte[] random(int size) {
        byte[] out = new byte[size];
        RNG.nextBytes(out);
        return out;
    }

    private static String base64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static String invitation(String address, byte[] key) {
        return "VCP2|" + address + "|" + base64(key);
    }

    private static Thread background(final Call body, final AtomicReference<Throwable> failure) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    body.run();
                } catch (Throwable error) {
                    failure.set(error);
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    // MARK: - 测试内的 Mac

    /** 临时 Mac：回环随机端口，自己实现 VCP2 的密钥派生、挑战和分帧。 */
    private static final class Mac implements Closeable {
        final ServerSocket server;
        final byte[] transportKey;
        final boolean bootstrap;
        final SecureRandom rng = new SecureRandom();
        final byte[] challenge = new byte[32];
        final byte[] nonce = new byte[32];
        Socket socket;
        DataInputStream in;
        DataOutputStream out;
        byte[] key;
        long sent;
        long received;
        byte[] lastSentFrame;
        byte[] lastReceivedFrame;

        Mac(byte[] transportKey) throws IOException {
            this(transportKey, LOOPBACK, true);
        }

        Mac(byte[] transportKey, InetAddress bind, boolean bootstrap) throws IOException {
            this.transportKey = transportKey;
            this.bootstrap = bootstrap;
            this.server = new ServerSocket(0, 4, bind);
            this.server.setSoTimeout(5000);
        }

        int port() {
            return server.getLocalPort();
        }

        void accept() throws IOException {
            socket = server.accept();
            socket.setSoTimeout(5000);
            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());
        }

        /** 没有任何连接到达。 */
        boolean nobody() throws IOException {
            server.setSoTimeout(200);
            try {
                server.accept();
                return false;
            } catch (SocketTimeoutException expected) {
                return true;
            }
        }

        /** 用 RST 关闭连接：对端之后的写入立即失败。 */
        void reset() throws IOException {
            socket.setSoLinger(true, 0);
            socket.close();
        }

        /** 对端已关闭连接。手机带未读数据关闭时内核会发 RST，这里读到的是连接被重置而不是 -1。 */
        boolean eof() throws IOException {
            try {
                return in.read() < 0;
            } catch (SocketException reset) {
                return true;
            }
        }

        static byte[] hkdf(byte[] key, byte[] salt, String info) throws Exception {
            javax.crypto.Mac hmac = javax.crypto.Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(salt, "HmacSHA256"));
            byte[] prk = hmac.doFinal(key);
            hmac.init(new SecretKeySpec(prk, "HmacSHA256"));
            hmac.update(info.getBytes(StandardCharsets.UTF_8));
            hmac.update((byte) 1);
            return hmac.doFinal();
        }

        private byte[] seal(int mode, byte[] nonce, byte[] data) throws Exception {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            boolean incoming = mode == Cipher.DECRYPT_MODE;
            ByteBuffer aad = ByteBuffer.allocate(10);
            // 方向位 1 表示 Mac 发出，0 表示手机发出。
            aad.put((byte) 1).put((byte) (incoming ? 0 : 1));
            aad.putLong(incoming ? received++ : sent++);
            cipher.updateAAD(aad.array());
            return cipher.doFinal(data);
        }

        /** 封好一帧但不写出。 */
        byte[] sealFrame(byte[] plain) throws Exception {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            byte[] sealed = seal(Cipher.ENCRYPT_MODE, nonce, plain);
            ByteBuffer frame = ByteBuffer.allocate(4 + 12 + sealed.length);
            frame.putInt(12 + sealed.length).put(nonce).put(sealed);
            return frame.array();
        }

        byte[] send(byte[] plain) throws Exception {
            lastSentFrame = sealFrame(plain);
            out.write(lastSentFrame);
            out.flush();
            return lastSentFrame;
        }

        byte[] read(int min, int max) throws Exception {
            int size = in.readInt();
            if (size < min + OVERHEAD || size > max + OVERHEAD) throw new IOException("mac: frame size");
            byte[] body = new byte[size];
            in.readFully(body);
            lastReceivedFrame = ByteBuffer.allocate(4 + size).putInt(size).put(body).array();
            return seal(Cipher.DECRYPT_MODE, Arrays.copyOf(body, 12), Arrays.copyOfRange(body, 12, size));
        }

        /** 不经分帧直接写出长度头和给定的字节。 */
        void sendRaw(int declared, byte[] body) throws Exception {
            ByteBuffer frame = ByteBuffer.allocate(4 + body.length);
            frame.putInt(declared).put(body);
            out.write(frame.array());
            out.flush();
        }

        void sendRaw(byte[] frame) throws Exception {
            out.write(frame);
            out.flush();
        }

        /** 挑战用的第一把密钥：VCP2 从第一帧起就用 bootstrap 派生密钥，VC1 直接用传输密钥。 */
        void deriveBootstrap() throws Exception {
            key = bootstrap ? hkdf(transportKey, new byte[32], "VideoCallYourPC/pair/2/bootstrap")
                : transportKey.clone();
        }

        /** 挑战的前半段：发出挑战，读回挑战||手机 nonce。 */
        byte[] challengeStep() throws Exception {
            deriveBootstrap();
            rng.nextBytes(challenge);
            send(challenge);
            byte[] transcript = read(64, 64);
            if (!Arrays.equals(Arrays.copyOf(transcript, 32), challenge)) throw new IOException("mac: challenge");
            System.arraycopy(transcript, 32, nonce, 0, 32);
            return transcript;
        }

        void authenticate() throws Exception {
            byte[] transcript = challengeStep();
            send(nonce);
            key = bootstrap ? hkdf(key, transcript, "VideoCallYourPC/pair/2/session")
                : hkdf(transportKey, transcript, "VideoCallYourPC/1");
        }

        @Override
        public void close() {
            try {
                if (socket != null) socket.close();
            } catch (IOException ignored) {
            }
            try {
                server.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static final class Outcome {
        Throwable phone;
        Throwable mac;
    }

    /** 手机在后台连接，Mac 在前台按脚本应答；返回两侧的结果。 */
    private static Outcome exchange(Mac mac, PairingTransport phone, String invitation, Call script) throws Exception {
        final AtomicReference<Throwable> phoneFailure = new AtomicReference<Throwable>();
        final Mac server = mac;
        final PairingTransport client = phone;
        final String text = invitation;
        Thread thread = background(new Call() {
            @Override
            public void run() throws Exception {
                client.connect(text, server.port());
            }
        }, phoneFailure);
        Outcome outcome = new Outcome();
        try {
            mac.accept();
            script.run();
        } catch (Throwable error) {
            outcome.mac = error;
        }
        thread.join(10000);
        check(!thread.isAlive(), "connect returns");
        outcome.phone = phoneFailure.get();
        return outcome;
    }

    private static PairingTransport phone() {
        return PairingTransport.loopbackForTest(2000, 2000, 2000);
    }

    /** 连接并完成挑战，要求两侧都没有失败。 */
    private static void connect(Mac mac, PairingTransport client, String invitation) throws Exception {
        Outcome outcome = exchange(mac, client, invitation, new Call() {
            @Override
            public void run() throws Exception {
                mac.authenticate();
            }
        });
        check(outcome.phone == null && outcome.mac == null, "connect completes the challenge");
    }

    private static void expectClosed(String label, PairingTransport client) {
        expectFailure("closed", label + ": receive after the failure", () -> client.receive());
        expectFailure("closed", label + ": send after the failure", () -> client.send(new byte[1]));
    }

    // MARK: - 正常收发

    private static void roundTrip() throws Exception {
        byte[] key = randomKey();
        Mac mac = new Mac(key);
        PairingTransport client = phone();
        connect(mac, client, invitation("127.0.0.1", key));
        for (int size : new int[] {1, 2, 217, 511, 1024}) {
            byte[] payload = pattern(size, size);
            client.send(payload);
            check(Arrays.equals(mac.read(1, 1024), payload), "phone sends " + size + " bytes");
            check(mac.lastReceivedFrame.length == 4 + OVERHEAD + size, "frame of " + size + " bytes is the ciphertext length only");
            mac.send(payload);
            check(Arrays.equals(client.receive(), payload), "phone receives " + size + " bytes");
            check(mac.lastSentFrame.length == 4 + OVERHEAD + size, "mac frame of " + size + " bytes is the ciphertext length only");
        }
        for (int round = 0; round < 64; round++) {
            byte[] payload = random(1 + RNG.nextInt(1024));
            client.send(payload);
            check(Arrays.equals(mac.read(1, 1024), payload), "round " + round + " phone to mac");
            mac.send(payload);
            check(Arrays.equals(client.receive(), payload), "round " + round + " mac to phone");
        }
        mac.close();
        expectFailure("receive", "receive after the peer closed", () -> client.receive());
        expectClosed("receive after the peer closed", client);
        client.close();

        // 邀请文本首尾的空白（扫码结果常带换行）不影响解析。
        byte[] other = randomKey();
        Mac second = new Mac(other);
        PairingTransport padded = phone();
        connect(second, padded, " \n" + invitation("127.0.0.1", other) + "\t\n");
        padded.close();
        second.close();

        // IPv6 回环：系统没有 IPv6 回环时跳过。
        InetAddress loopback6 = InetAddress.getByAddress(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
        Mac sixth = null;
        try {
            sixth = new Mac(randomKey(), loopback6, true);
        } catch (IOException unavailable) {
            sixth = null;
        }
        if (sixth != null) {
            PairingTransport client6 = phone();
            connect(sixth, client6, invitation("::1", sixth.transportKey));
            byte[] payload = pattern(300, 7);
            client6.send(payload);
            check(Arrays.equals(sixth.read(1, 1024), payload), "phone sends over IPv6 loopback");
            sixth.send(payload);
            check(Arrays.equals(client6.receive(), payload), "phone receives over IPv6 loopback");
            client6.close();
            sixth.close();
        }
    }

    // MARK: - 分帧与长度

    /** 已连接后，Mac 一侧先做一件事，手机随后必须以指定的固定阶段失败并关闭。 */
    private static void frameCase(String label, String stage, final Call macScript, final Call phoneScript) throws Exception {
        byte[] key = randomKey();
        Mac mac = new Mac(key);
        PairingTransport client = phone();
        MAC = mac;
        PHONE = client;
        connect(mac, client, invitation("127.0.0.1", key));
        macScript.run();
        try {
            phoneScript.run();
            check(false, label + ": expected " + stage + ", nothing thrown");
        } catch (IOException error) {
            check(("pairing transport: " + stage).equals(failureText(error)), label + ": expected " + stage);
        }
        expectClosed(label, client);
        if (!mac.socket.isClosed()) check(mac.eof(), label + ": the connection is released");
        mac.close();
        client.close();
        MAC = null;
        PHONE = null;
    }

    private static void framing() throws Exception {
        frameCase("empty frame", "receive", () -> mac_send(new byte[0]), () -> receive());
        frameCase("1025 byte frame", "receive", () -> mac_send(new byte[1025]), () -> receive());
        frameCase("length header below the minimum", "receive", () -> raw(27, random(27)), () -> receive());
        frameCase("zero length header", "receive", () -> raw(0, new byte[0]), () -> receive());
        frameCase("negative length header", "receive", () -> raw(-1, new byte[0]), () -> receive());
        frameCase("huge length header", "receive", () -> raw(Integer.MAX_VALUE, new byte[0]), () -> receive());
        frameCase("declared larger than the body", "receive", () -> {
            raw(1000, random(10));
            MAC.close();
        }, () -> receive());
        frameCase("frame of random bytes", "receive", () -> raw(60, random(60)), () -> receive());
        frameCase("frame with a flipped ciphertext byte", "receive", () -> {
            byte[] frame = MAC.sealFrame(pattern(100, 3));
            frame[frame.length - 1] ^= 0x01;
            rawFrame(frame);
        }, () -> receive());
        frameCase("replayed frame", "receive", () -> {
            mac_send(pattern(100, 4));
            rawFrame(MAC.lastSentFrame);
        }, () -> {
            PHONE.receive();
            PHONE.receive();
        });
        frameCase("frame under another key", "receive", () -> {
            MAC.key = randomKey();
            mac_send(pattern(100, 5));
        }, () -> receive());
        frameCase("null message", "message size", () -> { }, () -> PHONE.send(null));
        frameCase("empty message", "message size", () -> { }, () -> PHONE.send(new byte[0]));
        frameCase("1025 byte message", "message size", () -> { }, () -> PHONE.send(new byte[1025]));
    }

    // frameCase 的脚本需要访问当前的 Mac 和手机；用两个静态槽位传入，避免为每个用例再写一层类。
    private static Mac MAC;
    private static PairingTransport PHONE;

    private static byte[] mac_send(byte[] plain) throws Exception {
        return MAC.send(plain);
    }

    private static void raw(int declared, byte[] body) throws Exception {
        MAC.sendRaw(declared, body);
    }

    private static void rawFrame(byte[] frame) throws Exception {
        MAC.sendRaw(frame);
    }

    private static byte[] receive() throws Exception {
        return PHONE.receive();
    }

    // MARK: - 挑战

    private static void handshakeCase(String label, byte[] macKey, byte[] phoneKey, boolean bootstrap, String stage,
                                      Call script) throws Exception {
        Mac mac = new Mac(macKey, LOOPBACK, bootstrap);
        PairingTransport client = PairingTransport.loopbackForTest(2000, 300, 2000);
        MAC = mac;
        Outcome outcome = exchange(mac, client, invitation("127.0.0.1", phoneKey), script);
        Throwable failure = outcome.phone;
        boolean matched;
        if (stage.endsWith(" timeout")) {
            String text = "pairing transport: " + stage;
            matched = failure instanceof SocketTimeoutException && text.equals(failure.getMessage());
        } else {
            matched = failure instanceof IOException && failure.getClass() == IOException.class
                && ("pairing transport: " + stage).equals(failure.getMessage()) && failure.getCause() == null;
        }
        check(matched, label + ": expected " + stage + ", got "
            + (failure == null ? "nothing" : failure.getClass().getSimpleName()));
        expectClosed(label, client);
        // Mac 没有主动关闭时，应当看到手机已释放连接。
        if (mac.socket != null && !mac.socket.isClosed()) check(mac.eof(), label + ": the connection is released");
        mac.close();
        client.close();
        MAC = null;
    }

    private static void handshake() throws Exception {
        byte[] key = randomKey();
        handshakeCase("Mac with another transport key", key, randomKey(), true, "handshake", () -> MAC.authenticate());
        handshakeCase("VC1 key schedule", key, key, false, "handshake", () -> MAC.authenticate());
        handshakeCase("Mac closes before the challenge", key, key, true, "handshake", () -> MAC.close());
        handshakeCase("33 byte challenge", key, key, true, "handshake", () -> {
            MAC.deriveBootstrap();
            MAC.send(random(33));
        });
        handshakeCase("16 byte challenge", key, key, true, "handshake", () -> {
            MAC.deriveBootstrap();
            MAC.send(random(16));
        });
        handshakeCase("challenge under another key", key, key, true, "handshake", () -> {
            MAC.key = randomKey();
            MAC.send(random(32));
        });
        handshakeCase("wrong nonce echo", key, key, true, "handshake", () -> {
            MAC.challengeStep();
            MAC.send(random(32));
        });
        handshakeCase("31 byte nonce echo", key, key, true, "handshake", () -> {
            MAC.challengeStep();
            MAC.send(random(31));
        });
        handshakeCase("64 byte nonce echo", key, key, true, "handshake", () -> {
            MAC.challengeStep();
            MAC.send(random(64));
        });
        handshakeCase("silent Mac", key, key, true, "handshake timeout", () -> { });
    }

    // MARK: - 邀请

    private static void invitations() throws Exception {
        byte[] key = randomKey();
        String text = base64(key);
        String[] rejected = {
            null, "", "VCP2", "VCP2|127.0.0.1", "VCP2|127.0.0.1|" + text + "|x", "VCP2||" + text,
            "VCP2|127.0.0.1|", "VCP2|127.0.0.1| ", "VCP2 |127.0.0.1|" + text, "VCP2| 127.0.0.1|" + text,
            "VC1|127.0.0.1|" + text, "VC1|localhost|" + text, "vcp2|127.0.0.1|" + text, "VCP3|127.0.0.1|" + text,
            "VCP2|localhost|" + text, "VCP2|example.invalid|" + text, "VCP2|127.0.0.1.test.invalid|" + text,
            "VCP2|ip6-localhost|" + text, "VCP2|broadcasthost|" + text, "VCP2|localhost.localdomain|" + text,
            "VCP2|0x7f000001|" + text, "VCP2|0x7f.0.0.1|" + text, "VCP2|2130706433|" + text,
            "VCP2|127.1|" + text, "VCP2|127.0.1|" + text, "VCP2|0177.0.0.1|" + text, "VCP2|127.0.0.01|" + text,
            "VCP2|127.0.0.1.|" + text, "VCP2|.127.0.0.1|" + text, "VCP2|127.0.0.256|" + text,
            "VCP2|1.2.3.4.5|" + text, "VCP2|127.0.0.-1|" + text, "VCP2|127.0.0.+1|" + text,
            "VCP2|127.0.0.1 |" + text, "VCP2| 127.0.0.1|" + text, "VCP2|127.0.0.1\t|" + text,
            "VCP2|127.0.0.1:18945|" + text, "VCP2|127.0.0.1/32|" + text, "VCP2|user@127.0.0.1|" + text,
            "VCP2|①②⑦.0.0.1|" + text, "VCP2|1.2.3.4%eth0|" + text, "VCP2|127.0.0.1%lo0|" + text,
            "VCP2|[::1]|" + text, "VCP2|::1%lo0|" + text, "VCP2|::ffff:127.0.0.1|" + text,
            "VCP2|::ffff:7f00:1|" + text, "VCP2|::|" + text, "VCP2|0:0:0:0:0:0:0:0|" + text,
            "VCP2|ff02::1|" + text, "VCP2|1:2:3:4:5:6:7:8:9|" + text, "VCP2|1:2:3:4:5:6:7|" + text,
            "VCP2|1::2::3|" + text, "VCP2|:1|" + text, "VCP2|1:|" + text, "VCP2|:::|" + text,
            "VCP2|1:2:3:4:5:6:7::8|" + text, "VCP2|::1:2:3:4:5:6:7:8|" + text, "VCP2|12345::1|" + text,
            "VCP2|::g|" + text, "VCP2|fe80::1%en0|" + text, "VCP2|1.2.3.4::|" + text, "VCP2|::1 |" + text,
            "VCP2| ::1|" + text, "VCP2|0.0.0.0|" + text, "VCP2|224.0.0.1|" + text, "VCP2|255.255.255.255|" + text,
            "VCP2|127.0.0.1|" + base64(new byte[31]), "VCP2|127.0.0.1|" + base64(new byte[33]),
            "VCP2|127.0.0.1|" + base64(new byte[16]), "VCP2|127.0.0.1|" + base64(new byte[0]),
            "VCP2|127.0.0.1|!!!!", "VCP2|127.0.0.1|AAAA AAAA", "VCP2|127.0.0.1|AAAA\nAAAA",
            "VCP2|127.0.0.1|====", "VCP2|127.0.0.1|A===", "VCP2|127.0.0.1|" + text.substring(0, 43) + "!",
        };
        for (int index = 0; index < rejected.length; index++) {
            final String invitation = rejected[index];
            Mac mac = new Mac(key);
            final PairingTransport client = phone();
            final int port = mac.port();
            expectFailure("invitation", "invitation variant " + index, () -> client.connect(invitation, port));
            expectClosed("invitation variant " + index, client);
            check(mac.nobody(), "invitation variant " + index + ": no connection is attempted");
            mac.close();
            client.close();
        }
        for (String ip : new String[]{"127.0.0.1", "::1"}) {
            PairingTransport production = new PairingTransport();
            expectFailure("invitation", "production rejects local host",
                () -> production.connect(invitation(ip, key), 0));
        }
        for (int port : new int[] {0, -1, 65536}) {
            Mac mac = new Mac(key);
            final PairingTransport client = phone();
            final int target = port;
            expectFailure("port", "port " + port, () -> client.connect(invitation("127.0.0.1", key), target));
            expectClosed("port " + port, client);
            check(mac.nobody(), "port " + port + ": no connection is attempted");
            mac.close();
            client.close();
        }
    }

    // MARK: - 地址解析

    private static boolean usable(byte[] literal) throws Exception {
        Method method = PairingTransport.class.getDeclaredMethod("usable", byte[].class);
        method.setAccessible(true);
        return (Boolean) method.invoke(null, (Object) literal);
    }

    private static byte[] bytes(int... values) {
        byte[] out = new byte[values.length];
        for (int index = 0; index < values.length; index++) out[index] = (byte) values[index];
        return out;
    }

    /** 字面量解析的逐项核对：合法写法得到预期字节，其他写法一律得不到地址。 */
    private static void addressParsing() throws Exception {
        for (String address : new String[]{"0.1.2.3", "127.0.0.2", "169.254.1.1", "fe80::1", "fec0::1"})
            check(!usable(Direct.numericAddress(address)), "production address excluded");
        for (String address : new String[]{"192.168.1.1", "2001:db8::2", "fc00::1", "fd12::4"})
            check(usable(Direct.numericAddress(address)), "production address eligible");
        String[] literals = {
            "127.0.0.1", "10.20.30.40", "255.255.255.255", "0.0.0.0", "223.255.255.255", "224.0.0.1",
            "::1", "::", "1::", "2001:db8::1", "1:2:3:4:5:6:7:8", "fe80::1", "ABCD::EF", "0:0:0:0:0:0:0:1",
            "::ffff:0:0", "::ffff:7f00:1", "ff02::1", "fd00::1",
        };
        byte[][] expected = {
            bytes(127, 0, 0, 1), bytes(10, 20, 30, 40), bytes(255, 255, 255, 255), bytes(0, 0, 0, 0),
            bytes(223, 255, 255, 255), bytes(224, 0, 0, 1),
            bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1), bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            bytes(0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            bytes(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            bytes(0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8),
            bytes(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            bytes(0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xef),
            bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0),
            bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x7f, 0, 0, 1),
            bytes(0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            bytes(0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
        };
        boolean[] allowed = {
            false, true, false, false, true, false,
            false, false, false, true, false, false, false, false,
            false, false, false, true,
        };
        for (int index = 0; index < literals.length; index++) {
            byte[] parsed = Direct.numericAddress(literals[index]);
            check(Arrays.equals(parsed, expected[index]), "literal " + index + " parses to the expected bytes");
            check(parsed != null && usable(parsed) == allowed[index], "literal " + index + " has the expected range");
        }

        String[] refused = {
            "", "1.2.3", "1.2.3.4.5", "1.2.3.256", "01.2.3.4", "1.2.3.04", "1..2.3", ".1.2.3", "1.2.3.",
            "1.2.3.-4", "1.2.3.+4", "1.2.3.4 ", " 1.2.3.4", "1.2.3.4%eth0", "1.2.3.4:80", "1.2.3.4/32",
            ":::", "::1::2", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8", "::1:2:3:4:5:6:7:8",
            ":1", "1:", "12345::", "::g", "1.2.3.4::", "::ffff:1.2.3.4", "fe80::1%en0", "[::1]", "0x7f.0.0.1",
            "localhost", "example.invalid", "1234567890123456789012345678901234567890123456",
        };
        for (int index = 0; index < refused.length; index++) {
            check(Direct.numericAddress(refused[index]) == null, "refused literal " + index + " yields no address");
        }
        check(Direct.numericAddress(null) == null, "null yields no address");
    }

    // MARK: - 超时与释放

    private static void timeouts() throws Exception {
        byte[] key = randomKey();

        // 挑战阶段对端不响应。
        Mac silent = new Mac(key);
        PairingTransport waiting = PairingTransport.loopbackForTest(2000, 300, 2000);
        long started = System.nanoTime();
        Outcome outcome = exchange(silent, waiting, invitation("127.0.0.1", key), () -> { });
        long elapsed = (System.nanoTime() - started) / 1000000L;
        check(outcome.phone instanceof SocketTimeoutException
                && "pairing transport: handshake timeout".equals(outcome.phone.getMessage()),
            "silent Mac during the challenge times out");
        check(elapsed < 3000, "handshake timeout is the configured one");
        expectClosed("handshake timeout", waiting);
        check(silent.eof(), "handshake timeout releases the connection");
        silent.close();
        waiting.close();

        // 连接成功后对端不发送。
        // 挑战超时 5 秒、读取超时 0.3 秒：读取超时必须是单独设置的那一个。
        Mac idle = new Mac(key);
        PairingTransport reading = PairingTransport.loopbackForTest(2000, 5000, 300);
        connect(idle, reading, invitation("127.0.0.1", key));
        long readStarted = System.nanoTime();
        expectTimeout("receive", "silent Mac after the challenge", () -> reading.receive());
        check((System.nanoTime() - readStarted) / 1000000L < 2000, "read timeout is the configured one");
        expectClosed("receive timeout", reading);
        check(idle.eof(), "receive timeout releases the connection");
        idle.close();
        reading.close();

        // 发送失败：Mac 用 RST 关闭连接后，手机的写入失败并且通道随之关闭。
        byte[] resetKey = randomKey();
        Mac resetting = new Mac(resetKey);
        PairingTransport sending = phone();
        connect(resetting, sending, invitation("127.0.0.1", resetKey));
        resetting.reset();
        Thread.sleep(200);
        String sendStage = null;
        for (int attempt = 0; attempt < 3 && sendStage == null; attempt++) {
            try {
                sending.send(pattern(64, attempt));
            } catch (IOException error) {
                sendStage = failureText(error);
            }
        }
        check("pairing transport: send".equals(sendStage), "send to a reset connection fails with the send stage");
        expectClosed("send failure", sending);
        resetting.close();
        sending.close();

        // 端口无人监听。
        ServerSocket closed = new ServerSocket(0, 1, LOOPBACK);
        int deadPort = closed.getLocalPort();
        closed.close();
        PairingTransport refused = phone();
        expectFailure("connect", "connection refused", () -> refused.connect(invitation("127.0.0.1", key), deadPort));
        expectClosed("connection refused", refused);
        refused.close();

        // close() 唤醒阻塞中的 receive。
        Mac blocking = new Mac(key);
        final PairingTransport blocked = phone();
        connect(blocking, blocked, invitation("127.0.0.1", key));
        AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        Thread thread = background(() -> blocked.receive(), failure);
        Thread.sleep(100);
        blocked.close();
        thread.join(5000);
        check(!thread.isAlive() && failure.get() instanceof IOException, "close unblocks a pending receive");
        blocking.close();

        // 未连接、重复连接、已关闭。
        PairingTransport fresh = phone();
        expectFailure("not connected", "send before connect", () -> fresh.send(new byte[1]));
        expectFailure("closed", "connect after an early send", () -> fresh.connect(invitation("127.0.0.1", key), 1));
        fresh.close();

        Mac twice = new Mac(key);
        PairingTransport again = phone();
        connect(twice, again, invitation("127.0.0.1", key));
        expectFailure("connected", "second connect", () -> again.connect(invitation("127.0.0.1", key), twice.port()));
        expectClosed("second connect", again);
        check(twice.eof(), "second connect releases the first connection");
        twice.close();
        again.close();

        PairingTransport shut = phone();
        shut.close();
        shut.close();
        expectFailure("closed", "connect after close", () -> shut.connect(invitation("127.0.0.1", key), 1));
        expectFailure("closed", "send after close", () -> shut.send(new byte[1]));
        expectFailure("closed", "receive after close", () -> shut.receive());

        boolean rejected = false;
        try {
            PairingTransport.loopbackForTest(0, 1, 1);
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check(rejected, "non-positive timeouts are refused");
    }

    // MARK: - 接口面

    private static void surface() throws Exception {
        check(Closeable.class.isAssignableFrom(PairingTransport.class), "transport is closeable");
        check(PairingTransport.DEFAULT_PORT == 18945, "default port is 18945");
        check(PairingTransport.MAX_MESSAGE_BYTES == 1024, "message cap is 1024 bytes");

        boolean noMedia = true;
        for (Method method : PairingTransport.class.getDeclaredMethods()) {
            String name = method.getName();
            if (name.equals("frame") || name.equals("ack")) noMedia = false;
            if (Modifier.isPublic(method.getModifiers())
                    && !(name.equals("close") && method.getParameterTypes().length == 0)) noMedia = false;
        }
        check(noMedia, "no public method besides close, and no frame or ack");
        boolean noFields = true;
        for (Field field : PairingTransport.class.getDeclaredFields()) {
            if (Modifier.isPublic(field.getModifiers())) noFields = false;
        }
        check(noFields, "no public fields");

        // 默认代理选择器不影响连接：通道直连。
        ProxySelector previous = ProxySelector.getDefault();
        byte[] key = randomKey();
        Mac mac = new Mac(key);
        PairingTransport client = phone();
        try {
            ProxySelector.setDefault(new ProxySelector() {
                @Override
                public List<Proxy> select(URI uri) {
                    return Arrays.asList(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 1)));
                }

                @Override
                public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
                }
            });
            connect(mac, client, invitation("127.0.0.1", key));
            byte[] payload = pattern(64, 1);
            client.send(payload);
            check(Arrays.equals(mac.read(1, 1024), payload), "the default proxy selector is not consulted");
        } finally {
            ProxySelector.setDefault(previous);
            client.close();
            mac.close();
        }
    }
}
