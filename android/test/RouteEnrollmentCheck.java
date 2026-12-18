package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// 合成单元测试：JVM 内存密钥替身、临时目录、127.0.0.1 随机端口上的 /v1 替身和测试内 mac。
// 不访问真实 Keystore、真实设备、外网或 UI。输出只有通过与失败计数和固定的检查名，
// 不打印会话号、路由、指纹、公钥、帧内容或邀请。

public final class RouteEnrollmentCheck {
    private static final PairingWire.Role MAC = PairingWire.Role.MAC;
    private static final PairingWire.Role PHONE = PairingWire.Role.PHONE;
    private static final long NOW = 1_700_000_000_000L;
    private static final long PAIRED_AT = NOW - 60_000L;
    private static final String STORAGE = "https://Signal.test:443/v1";
    private static final String SESSION_A = repeat("a", 64);
    private static final String SESSION_B = repeat("b", 64);
    private static final String BOOTSTRAP_INFO = "VideoCallYourPC/pair/2/bootstrap";
    private static final String SESSION_INFO = "VideoCallYourPC/pair/2/session";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static int passed;
    private static int failed;

    private RouteEnrollmentCheck() {
    }

    public static void main(String[] args) throws Exception {
        configuration();
        success();
        ticketOnly();
        pendingAndExpiry();
        serverFailures();
        identityChanges();
        cancellation();
        supersede();
        storeFailure();
        pairingFlow();
        secrecy();
        System.out.println("Route enrollment checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - 断言与工具

    private static void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    private interface Body {
        void run() throws Exception;
    }

    private static void expectIllegal(String message, String label, Body body) {
        try {
            body.run();
            check(false, label + ": expected IllegalArgumentException, nothing thrown");
        } catch (IllegalArgumentException error) {
            check(message.equals(error.getMessage()), label + ": fixed message");
        } catch (Exception other) {
            check(false, label + ": expected IllegalArgumentException, got " + other.getClass().getSimpleName());
        }
    }

    private interface EnrollmentCall {
        RouteEnrollment.Result run() throws Exception;
    }

    private static void expectStatus(RouteEnrollment.Status status, String label, EnrollmentCall body) {
        try {
            RouteEnrollment.Result result = body.run();
            check(result.status() == status && result.route() == null && !result.routeAvailable(),
                label + ": expected " + status + ", got " + result);
        } catch (Exception error) {
            check(false, label + ": expected " + status + ", threw " + error.getClass().getSimpleName());
        }
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String randomId() {
        return hex(random(32));
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static byte[] x963(ECPublicKey key) {
        byte[] out = new byte[DeviceKeyPublic.X963_LENGTH];
        out[0] = 0x04;
        System.arraycopy(fixed32(key.getW().getAffineX()), 0, out, 1, 32);
        System.arraycopy(fixed32(key.getW().getAffineY()), 0, out, 33, 32);
        return out;
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, out.length);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (!file.delete()) file.deleteOnExit();
    }

    /** 注入时钟。 */
    private static final class TestClock implements Presence.Clock {
        volatile long value = NOW;
        volatile boolean broken;

        @Override
        public long nowMs() {
            if (broken) throw new IllegalStateException("clock");
            return value;
        }
    }

    /** JVM 内存密钥替身：临时软件密钥，不接触真实 Keystore。 */
    private static final class InMemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<>();
        DeviceKeyException loadFault;

        @Override
        public DeviceKeyMatch lookup(byte[] tag) {
            return keys.containsKey(DeviceKeyLabel.aliasFor(tag)) ? DeviceKeyMatch.SINGLE : DeviceKeyMatch.MISSING;
        }

        @Override
        public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
            if (loadFault != null) throw loadFault;
            KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "publicKey");
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
            String alias = DeviceKeyLabel.aliasFor(tag);
            if (keys.containsKey(alias)) throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "generate");
            KeyPair pair = softwareKeyQuietly();
            keys.put(alias, pair);
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "sign");
            try {
                Signature signer = Signature.getInstance("SHA256withECDSA");
                signer.initSign(pair.getPrivate());
                signer.update(data);
                return signer.sign();
            } catch (java.security.GeneralSecurityException error) {
                throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, "sign");
            }
        }

        void lose() {
            keys.clear();
        }

        void replace() {
            keys.put(DeviceKeyLabel.aliasFor("synthetic".getBytes(StandardCharsets.UTF_8)), softwareKeyQuietly());
        }
    }

    private static KeyPair softwareKeyQuietly() {
        try {
            return softwareKey();
        } catch (Exception error) {
            throw new IllegalStateException("cannot generate a synthetic key", error);
        }
    }

    // MARK: - /v1 替身

    private static final class Reply {
        final int status;
        final String json;
        final boolean hang;

        private Reply(int status, String json, boolean hang) {
            this.status = status;
            this.json = json;
            this.hang = hang;
        }

        static Reply ok(String json) {
            return new Reply(200, json, false);
        }

        static Reply status(int status, String json) {
            return new Reply(status, json, false);
        }

        static Reply hang() {
            return new Reply(0, null, true);
        }
    }

    /**
     * enrollOnly 的 /v1 替身：每个连接一个线程；按 direct/enrollment.js 的 read、agree、poll 验签并应答。
     * 轮次由测试打开；macAgreed 表示 Mac 一侧是否已同意；pendingPolls 让 poll 先回若干次 pending。
     */
    private static final class StubV1 implements Closeable {
        private final ServerSocket server;
        private final Thread thread;
        private final TestClock clock;
        private final DeviceKeyPublic mac;
        private final DeviceKeyPublic phone;
        /** session → {期限, 手机是否已同意, 路由}。 */
        private final Map<String, Object[]> rounds = new ConcurrentHashMap<>();
        final AtomicInteger requests = new AtomicInteger();
        final AtomicInteger agrees = new AtomicInteger();
        final AtomicInteger polls = new AtomicInteger();
        volatile boolean macAgreed = true;
        final AtomicInteger pendingPolls = new AtomicInteger();
        volatile Function<byte[], Reply> override;
        volatile Runnable beforeRoute;
        volatile String holdSession;
        volatile CountDownLatch hold;
        volatile boolean holding;
        private volatile boolean closed;

        StubV1(TestClock clock, DeviceKeyPublic mac, DeviceKeyPublic phone) throws IOException {
            this.clock = clock;
            this.mac = mac;
            this.phone = phone;
            server = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::serve, "vcypc-enroll-stub");
            thread.setDaemon(true);
            thread.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getLocalPort() + "/v1";
        }

        void openRound(String session, long expiresAt) {
            openRound(session, expiresAt, randomId());
        }

        void openRound(String session, long expiresAt, String route) {
            rounds.put(session, new Object[] {expiresAt, Boolean.FALSE, route});
        }

        String routeOf(String session) {
            return (String) rounds.get(session)[2];
        }

        @Override
        public void close() {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
                // 关闭失败不影响结果。
            }
        }

        private void serve() {
            while (!closed) {
                final Socket socket;
                try {
                    socket = server.accept();
                } catch (IOException closed) {
                    return;
                }
                Thread worker = new Thread(() -> handle(socket), "vcypc-enroll-stub-conn");
                worker.setDaemon(true);
                worker.start();
            }
        }

        private void handle(Socket socket) {
            try (Socket client = socket) {
                client.setSoTimeout(10000);
                byte[] body = readRequest(client.getInputStream());
                requests.incrementAndGet();
                Reply reply = override == null ? null : override.apply(body);
                if (reply == null) reply = dispatch(body);
                if (reply.hang) {
                    Thread.sleep(30000);
                    return;
                }
                OutputStream output = client.getOutputStream();
                byte[] content = utf8(reply.json);
                StringBuilder head = new StringBuilder("HTTP/1.1 ").append(reply.status)
                    .append(reply.status == 200 ? " OK" : " Error").append("\r\nContent-Type: application/json\r\n")
                    .append("Content-Length: ").append(content.length).append("\r\nConnection: close\r\n\r\n");
                output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
                output.write(content);
                output.flush();
            } catch (Exception ignored) {
                // 对端提前关闭或测试结束。
            }
        }

        private static byte[] readRequest(InputStream input) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            while (matched < 4) {
                int value = input.read();
                if (value < 0) throw new IOException();
                head.write(value);
                char expected = matched % 2 == 0 ? '\r' : '\n';
                matched = value == expected ? matched + 1 : (value == '\r' ? 1 : 0);
                if (head.size() > 16384) throw new IOException();
            }
            String[] lines = new String(head.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n");
            int size = 0;
            for (int index = 1; index < lines.length; index++) {
                int colon = lines[index].indexOf(':');
                if (colon > 0 && lines[index].substring(0, colon).trim().toLowerCase(Locale.US)
                    .equals("content-length")) {
                    size = Integer.parseInt(lines[index].substring(colon + 1).trim());
                }
            }
            if (size < 0 || size > 262144) throw new IOException();
            byte[] body = new byte[size];
            new DataInputStream(input).readFully(body);
            return body;
        }

        @SuppressWarnings("unchecked")
        private Reply dispatch(byte[] body) throws Exception {
            Map<String, Object> root = (Map<String, Object>) RendezvousWire.parseAny(body);
            RendezvousWire.fields(root, "op", "packet");
            String op = RendezvousWire.string(root, "op");
            if (!"enroll-agree".equals(op) && !"enroll-poll".equals(op)) return rejected();
            Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(root, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            String session = RendezvousWire.string(packet, "session");
            long expiresAt = RendezvousWire.integer(packet, "expiresAt");
            byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
            byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
            if (!"vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))
                || !"phone".equals(RendezvousWire.string(packet, "role"))) {
                return rejected();
            }
            if (expiresAt <= clock.value) return rejected();
            Object[] round = rounds.get(session);
            if (round == null || (Long) round[0] != expiresAt) return rejected();
            boolean agree = "enroll-agree".equals(op);
            if (!Arrays.equals(message, utf8("vcdirect-enroll/1/" + (agree ? "agree" : "poll")))) {
                return rejected();
            }
            if (!verify(session, expiresAt, message, signature)) return rejected();
            synchronized (round) {
                boolean agreed = (Boolean) round[1];
                if (agree) {
                    agrees.incrementAndGet();
                    if (agreed) return rejected();
                    round[1] = Boolean.TRUE;
                    return Reply.ok("{\"agreed\":true,\"complete\":" + macAgreed + "}");
                }
                polls.incrementAndGet();
                if (!agreed) return rejected();
            }
            if (!macAgreed || pendingPolls.getAndUpdate(value -> value > 0 ? value - 1 : 0) > 0) {
                return Reply.ok("{\"pending\":true}");
            }
            if (session.equals(holdSession)) {
                CountDownLatch latch = hold;
                if (latch != null) {
                    holding = true;
                    latch.await(15, java.util.concurrent.TimeUnit.SECONDS);
                    holding = false;
                }
            }
            Runnable hook = beforeRoute;
            if (hook != null) hook.run();
            return Reply.ok("{\"route\":\"" + round[2] + "\"}");
        }

        /** 独立于被测代码的 vcdirect-sig/1 编码，按 direct/signed-session.js 的字段顺序重写一遍。 */
        private boolean verify(String session, long expiresAt, byte[] message, byte[] signature)
                throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            field(out, utf8("vcdirect-sig/1"));
            field(out, utf8("vcdirect/1"));
            field(out, utf8("phone"));
            field(out, mac.fingerprint());
            field(out, phone.fingerprint());
            field(out, utf8(session));
            out.writeLong(expiresAt);
            field(out, message);
            return phone.verify(signature, bytes.toByteArray());
        }

        private static void field(DataOutputStream out, byte[] value) throws IOException {
            out.writeInt(value.length);
            out.write(value);
        }

        private static Reply rejected() {
            return Reply.status(400, "{\"error\":\"rejected\"}");
        }
    }

    // MARK: - 测试内的 mac（配对通道）

    private enum MacScript {
        /** 双方确认后发一帧合法交接帧。 */
        FRAME,
        /** 双方确认后直接关闭，不发帧。 */
        NO_FRAME,
        /** 确认阶段拒绝。 */
        DECLINE
    }

    /** mac 一侧的加密分帧：方向位按手机视角（1 = mac 发出），序号跨换密钥连续。 */
    private static final class MacFraming {
        private final SecureRandom rng = new SecureRandom();
        private final DataInputStream input;
        private final DataOutputStream output;
        private byte[] key;
        private long sent;
        private long received;

        MacFraming(Socket socket) throws IOException {
            input = new DataInputStream(socket.getInputStream());
            output = new DataOutputStream(socket.getOutputStream());
        }

        void useKey(byte[] key) {
            this.key = key.clone();
        }

        private byte[] seal(int mode, byte[] nonce, byte[] data) throws Exception {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            boolean incoming = mode == Cipher.DECRYPT_MODE;
            ByteBuffer aad = ByteBuffer.allocate(10);
            aad.put((byte) 1).put((byte) (incoming ? 0 : 1));
            aad.putLong(incoming ? received++ : sent++);
            cipher.updateAAD(aad.array());
            return cipher.doFinal(data);
        }

        void send(byte[] plain) throws Exception {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            byte[] sealed = seal(Cipher.ENCRYPT_MODE, nonce, plain);
            output.writeInt(12 + sealed.length);
            output.write(nonce);
            output.write(sealed);
            output.flush();
        }

        byte[] read(int min, int max) throws Exception {
            int size = input.readInt();
            if (size < min + 28 || size > max + 28) throw new IOException("mac: frame size");
            byte[] body = new byte[size];
            input.readFully(body);
            return seal(Cipher.DECRYPT_MODE, Arrays.copyOf(body, 12), Arrays.copyOfRange(body, 12, size));
        }
    }

    /** mac 一侧：真实分帧和 PairingWire 消息；确认阶段先接受，收到手机 accept 后按脚本发帧或关闭。 */
    private static final class MacPeer implements Closeable {
        final ServerSocket server;
        final KeyPair pair;
        final byte[] key;
        final String pairing = "route-enrollment";
        final byte[] nonce = random(32);
        final byte[] commitment;
        final byte[] transportKey = random(32);
        final String invitation = "VCP2|127.0.0.1|" + Base64.getEncoder().encodeToString(transportKey);
        final TestClock clock;
        final MacScript script;
        final String session;
        final Thread thread;
        volatile String failure;
        volatile boolean frameSent;
        volatile boolean phoneRejected;
        volatile long deadline;

        MacPeer(TestClock clock, MacScript script, String session, KeyPair pair) throws Exception {
            this.clock = clock;
            this.script = script;
            this.session = session;
            this.pair = pair;
            this.key = x963((ECPublicKey) pair.getPublic());
            this.commitment = PairingWire.commitment(PairingWire.PROTOCOL, pairing, MAC, key, nonce);
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::run, "vcypc-enroll-mac");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        void settle() {
            try {
                thread.join(5000);
            } catch (InterruptedException host) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void close() {
            try {
                server.close();
            } catch (IOException ignored) {
                // 关闭失败不影响结果。
            }
        }

        private byte[] message(PairingWire.Step step, byte[] nonce, byte[] previous) throws Exception {
            PairingWire.Message unsigned = new PairingWire.Message(PairingWire.PROTOCOL, pairing, MAC, step, key,
                commitment, nonce, previous, null);
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(pair.getPrivate());
            signature.update(PairingWire.signingInput(unsigned));
            return PairingWire.encode(unsigned.withSignature(signature.sign()));
        }

        private PairingWire.Message expect(byte[] raw, PairingWire.Step step, byte[] head) throws Exception {
            PairingWire.Message parts = PairingWire.decode(raw);
            if (!PairingWire.verify(parts) || parts.role() != PHONE || parts.step() != step
                || !PairingWire.sameBytes(parts.previous(), head)) {
                throw new IOException("mac message");
            }
            return parts;
        }

        private void run() {
            String stage = "connect";
            try (Socket socket = server.accept()) {
                socket.setTcpNoDelay(true);
                socket.setSoTimeout(15000);
                MacFraming channel = new MacFraming(socket);
                byte[] bootstrap = Direct.Framing.hkdf(transportKey, new byte[32], BOOTSTRAP_INFO);
                channel.useKey(bootstrap);
                byte[] challenge = random(32);
                channel.send(challenge);
                byte[] transcript = channel.read(64, 64);
                if (!Arrays.equals(Arrays.copyOf(transcript, 32), challenge)) throw new IOException("mac challenge");
                channel.send(Arrays.copyOfRange(transcript, 32, 64));
                channel.useKey(Direct.Framing.hkdf(bootstrap, transcript, SESSION_INFO));
                Arrays.fill(bootstrap, (byte) 0);

                stage = "handshake";
                List<byte[]> held = new ArrayList<>();
                byte[] head = new byte[32];
                byte[] invite = message(PairingWire.Step.INVITE, null, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(invite)));
                held.add(head);
                channel.send(invite);
                PairingWire.Message offer = expect(channel.read(1, 1024), PairingWire.Step.OFFER, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(offer));
                held.add(head);
                byte[] answer = message(PairingWire.Step.ANSWER, nonce, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(answer)));
                held.add(head);
                channel.send(answer);
                PairingWire.Message reveal = expect(channel.read(1, 1024), PairingWire.Step.REVEAL, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(reveal));
                held.add(head);

                stage = "confirm";
                if (script == MacScript.DECLINE) {
                    channel.send(message(PairingWire.Step.REJECT, null, head));
                    return;
                }
                byte[] accepted = message(PairingWire.Step.ACCEPT, null, head);
                channel.send(accepted);
                stage = "decision";
                PairingWire.Message decision = PairingWire.decode(channel.read(1, 1024));
                if (!PairingWire.verify(decision) || decision.role() != PHONE) throw new IOException("mac decision");
                if (decision.step() == PairingWire.Step.REJECT) {
                    boolean known = false;
                    for (byte[] value : held) known |= PairingWire.sameBytes(value, decision.previous());
                    if (!known) throw new IOException("mac decision");
                    phoneRejected = true;
                    return;
                }
                if (decision.step() != PairingWire.Step.ACCEPT
                    || !PairingWire.sameBytes(decision.previous(), head)) {
                    throw new IOException("mac decision");
                }
                stage = "final";
                channel.send(MacConfirmation.reply(pair,accepted,PairingWire.encode(decision),channel.read(1,1024)));
                stage = "frame";
                if (script == MacScript.FRAME) {
                    deadline = clock.value + PairingSession.ENROLL_TTL_MS;
                    byte[] ticket = utf8("VCER1|" + session + "|" + deadline);
                    channel.send(ticket);
                    stage = "receipt";
                    MacConfirmation.checkAck(ticket,channel.read(1,1024));
                    frameSent = true;
                }
            } catch (Exception error) {
                // 手机先结束后的读写失败是预期的；其余记为 mac 侧失败。
                if (!stage.equals("decision") && !stage.equals("frame")) {
                    failure = stage + ": " + error.getClass().getSimpleName();
                }
            }
        }
    }

    // MARK: - 环境

    private static final class Fixture implements Closeable {
        final File directory = Files.createTempDirectory("route-enrollment").toFile();
        final InMemoryBackend backend = new InMemoryBackend();
        final DeviceKey key;
        final DeviceKeyPublic localKey;
        final TrustedPeers peers;
        final TestClock clock = new TestClock();
        final KeyPair macPair = softwareKey();
        final DeviceKeyPublic mac;
        final TrustedPeers.Peer peer;
        final StubV1 stub;
        final RouteEnrollment enrollment;

        Fixture() throws Exception { this(true); }

        Fixture(boolean paired) throws Exception {
            key = new DeviceKey("synthetic", new DeviceKeyService(backend));
            localKey = key.create();
            peers = new TrustedPeers(directory);
            mac = DeviceKeyPublic.parse(x963((ECPublicKey) macPair.getPublic()));
            peer = paired ? peers.pair(mac, "Mac", PAIRED_AT) : null;
            stub = new StubV1(clock, mac, localKey);
            enrollment = new RouteEnrollment(stub.url(), true, STORAGE, directory, key, localKey.x963(), peers,
                clock);
        }

        /** 一张期限为 clock + offsetMs 的挑战，并让替身打开对应轮次。 */
        PairingSession.Ticket ticket(String session, long offsetMs) {
            long expiresAt = clock.value + offsetMs;
            stub.openRound(session, expiresAt);
            return PairingSession.parseTicket(utf8("VCER1|" + session + "|" + expiresAt));
        }

        String stored() throws Exception {
            TrustedPeers.Peer peer = peers.find(mac);
            Presence.Target target = Presence.target(key, localKey.x963(), peers, peer.fingerprintHex(),
                peer.publicKey().x963(), peer.pairedAtMs());
            return new PairedRouteStore(directory, key, localKey.x963(), peers).load(target, STORAGE);
        }

        String storeSummary() throws Exception {
            return new PairedRouteStore(directory, key, localKey.x963(), peers).toString();
        }

        int registered() throws Exception {
            return new TrustedPeers(directory).list().size();
        }

        @Override
        public void close() {
            stub.close();
            deleteTree(directory);
        }
    }

    /** 在后台线程里跑一次登记，结果和异常留在数组里。 */
    private static final class Attempt {
        final Thread thread;
        final RouteEnrollment.Result[] result = new RouteEnrollment.Result[1];
        final Exception[] error = new Exception[1];
        final boolean[] interrupted = new boolean[1];

        Attempt(String name, Fixture fixture, PairingSession.Ticket ticket) {
            thread = new Thread(() -> {
                try {
                    result[0] = fixture.enrollment.enroll(fixture.peer, ticket);
                } catch (Exception failure) {
                    error[0] = failure;
                } finally {
                    interrupted[0] = Thread.currentThread().isInterrupted();
                }
            }, name);
            thread.setDaemon(true);
            thread.start();
        }

        void join() throws InterruptedException {
            thread.join(30000);
        }
    }

    private static void awaitPolls(StubV1 stub, int count) throws InterruptedException {
        long deadline = System.nanoTime() + 10000000000L;
        while (stub.polls.get() < count && System.nanoTime() < deadline) Thread.sleep(10);
    }

    // MARK: - 配置

    private static void configuration() throws Exception {
        Fixture f = new Fixture();
        try {
            byte[] local = f.localKey.x963();
            expectIllegal("route-enrollment: invalid configuration", "config: null endpoint",
                () -> new RouteEnrollment(null, false, STORAGE, f.directory, f.key, local, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null storage endpoint",
                () -> new RouteEnrollment(f.stub.url(), true, null, f.directory, f.key, local, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null directory",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, null, f.key, local, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null key",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, f.directory, null, local, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null public key",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, f.directory, f.key, null, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null peers",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, f.directory, f.key, local, null, f.clock));
            expectIllegal("route-enrollment: invalid configuration", "config: null clock",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, f.directory, f.key, local, f.peers, null));
            expectIllegal("route-enrollment: invalid configuration", "config: malformed public key",
                () -> new RouteEnrollment(f.stub.url(), true, STORAGE, f.directory, f.key,
                    Arrays.copyOf(local, 64), f.peers, f.clock));

            // 没有默认端点；明文只在显式允许时接受，且只接受精确的回环地址。
            expectIllegal("rendezvous-client: invalid endpoint", "config: plaintext without opt-in",
                () -> new RouteEnrollment("http://example.test/v1", false, STORAGE, f.directory, f.key, local,
                    f.peers, f.clock));
            expectIllegal("rendezvous-client: invalid endpoint", "config: plaintext loopback without opt-in",
                () -> new RouteEnrollment(f.stub.url(), false, STORAGE, f.directory, f.key, local, f.peers,
                    f.clock));
            expectIllegal("rendezvous-client: invalid endpoint", "config: plaintext non-loopback with opt-in",
                () -> new RouteEnrollment("http://example.test/v1", true, STORAGE, f.directory, f.key, local,
                    f.peers, f.clock));
            expectIllegal("rendezvous-client: invalid endpoint", "config: missing endpoint",
                () -> new RouteEnrollment("", true, STORAGE, f.directory, f.key, local, f.peers, f.clock));
            // 存储键永远是 HTTPS /v1：明文回环也不行。
            expectIllegal("route-enrollment: invalid endpoint", "config: plaintext storage key",
                () -> new RouteEnrollment(f.stub.url(), true, f.stub.url(), f.directory, f.key, local, f.peers,
                    f.clock));
            expectIllegal("route-enrollment: invalid endpoint", "config: storage key path",
                () -> new RouteEnrollment(f.stub.url(), true, "https://example.test/v2", f.directory, f.key,
                    local, f.peers, f.clock));
            expectIllegal("route-enrollment: invalid endpoint", "config: storage key query",
                () -> new RouteEnrollment(f.stub.url(), true, "https://example.test/v1?x=1", f.directory, f.key,
                    local, f.peers, f.clock));

            for (boolean allowLoopback : new boolean[]{true, false}) {
                expectIllegal("route-enrollment: invalid endpoint", "config: HTTPS mismatch",
                    () -> new RouteEnrollment("https://example.test/v1", allowLoopback,
                        "https://other.test/v1", f.directory, f.key, local, f.peers, f.clock));
                new RouteEnrollment("https://example.test/v1", allowLoopback,
                    "https://EXAMPLE.test:443/v1", f.directory, f.key, local, f.peers, f.clock);
            }

            // 正式配置：一个 HTTPS /v1 端点，不接受明文。
            new RouteEnrollment("https://example.test/v1", f.directory, f.key, local, f.peers, f.clock);
            expectIllegal("rendezvous-client: invalid endpoint", "config: production constructor refuses plaintext",
                () -> new RouteEnrollment(f.stub.url(), f.directory, f.key, local, f.peers, f.clock));
            check(true, "config: explicit HTTPS configuration is accepted");
        } finally {
            f.close();
        }
    }

    // MARK: - 成功

    private static void success() throws Exception {
        Fixture f = new Fixture();
        try {
            PairingSession.Ticket ticket = f.ticket(SESSION_A, 15000);
            RouteEnrollment.Result result = f.enrollment.enroll(f.peer, ticket);
            check(result.status() == RouteEnrollment.Status.ENROLLED && result.routeAvailable()
                && f.stub.routeOf(SESSION_A).equals(result.route()), "success: enrolled with the allocated route");
            check(f.stub.agrees.get() == 1 && f.stub.polls.get() == 1, "success: one agree, one poll");
            check(f.stub.routeOf(SESSION_A).equals(f.stored()), "success: the route is in the store");
            check(f.registered() == 1, "success: the pairing is kept");

            // 存储键按规范化形式保存：另一种写法也能读到同一条。
            Presence.Target target = Presence.target(f.key, f.localKey.x963(), f.peers, f.peer.fingerprintHex(),
                f.peer.publicKey().x963(), f.peer.pairedAtMs());
            String reopened = new PairedRouteStore(f.directory, f.key, f.localKey.x963(), f.peers)
                .load(target, "https://signal.test/v1");
            check(f.stub.routeOf(SESSION_A).equals(reopened), "success: a reopened store loads the route");

            // 同一对端的新一轮登记覆盖旧路由。
            PairingSession.Ticket next = f.ticket(SESSION_B, 15000);
            RouteEnrollment.Result again = f.enrollment.enroll(f.peer, next);
            check(again.status() == RouteEnrollment.Status.ENROLLED
                && f.stub.routeOf(SESSION_B).equals(again.route()) && f.stub.routeOf(SESSION_B).equals(f.stored()),
                "success: a new round replaces the stored route");
        } finally {
            f.close();
        }

        // 有限退避：先回若干次 pending，再给路由。
        Fixture backoff = new Fixture();
        try {
            backoff.stub.pendingPolls.set(3);
            long start = System.nanoTime();
            RouteEnrollment.Result result = backoff.enrollment.enroll(backoff.peer,
                backoff.ticket(SESSION_A, 15000));
            long elapsed = (System.nanoTime() - start) / 1000000L;
            check(result.status() == RouteEnrollment.Status.ENROLLED && backoff.stub.polls.get() == 4,
                "backoff: keeps polling until the route");
            check(elapsed >= 1750 && elapsed < 8000, "backoff: waits between polls");
            check(backoff.stub.routeOf(SESSION_A).equals(backoff.stored()), "backoff: the route is stored");
        } finally {
            backoff.close();
        }

        // Mac 一侧还没同意：agree 之后轮询，对端同意后拿到路由。
        Fixture waiting = new Fixture();
        try {
            waiting.stub.macAgreed = false;
            PairingSession.Ticket ticket = waiting.ticket(SESSION_A, 15000);
            Attempt attempt = new Attempt("waiting", waiting, ticket);
            awaitPolls(waiting.stub, 1);
            waiting.stub.macAgreed = true;
            attempt.join();
            check(attempt.error[0] == null && attempt.result[0].status() == RouteEnrollment.Status.ENROLLED
                && waiting.stub.polls.get() >= 2, "waiting: enrolled once the peer agrees");
        } finally {
            waiting.close();
        }
    }

    // MARK: - 只有 ticket 不是路由

    private static void ticketOnly() throws Exception {
        Fixture f = new Fixture();
        try {
            RouteEnrollment.Result result = f.enrollment.enroll(f.peer, null);
            check(result.status() == RouteEnrollment.Status.PAIRED_ONLY && result.route() == null
                && !result.routeAvailable(), "ticket only: no ticket means no route");
            check(f.stub.requests.get() == 0 && "PairedRouteStore[0 routes]".equals(f.storeSummary()),
                "ticket only: nothing is requested or stored");
            expectIllegal("route-enrollment: invalid peer", "ticket only: null peer",
                () -> f.enrollment.enroll(null, f.ticket(SESSION_A, 15000)));
            expectIllegal("route-enrollment: invalid handoff", "ticket only: null handoff",
                () -> f.enrollment.enroll((PairingSession.Handoff) null));
            check(f.registered() == 1, "ticket only: the pairing is kept");
        } finally {
            f.close();
        }
    }

    // MARK: - 等待与过期

    private static void pendingAndExpiry() throws Exception {
        // 对端一直不同意：有限次轮询后返回 PENDING，不存路由。
        Fixture pending = new Fixture();
        try {
            pending.stub.macAgreed = false;
            long start = System.nanoTime();
            RouteEnrollment.Result result = pending.enrollment.enroll(pending.peer,
                pending.ticket(SESSION_A, 15000));
            long elapsed = (System.nanoTime() - start) / 1000000L;
            check(result.status() == RouteEnrollment.Status.PENDING && result.route() == null,
                "pending: no route within the bounded polls");
            check(pending.stub.polls.get() == RouteEnrollment.POLL_DELAYS_MS.length,
                "pending: the number of polls is fixed");
            check(elapsed >= 5750 && elapsed < 12000, "pending: the wait is bounded");
            check("PairedRouteStore[0 routes]".equals(pending.storeSummary()) && pending.registered() == 1,
                "pending: nothing stored, pairing kept");
        } finally {
            pending.close();
        }

        Fixture expired = new Fixture();
        try {
            int before = expired.stub.requests.get();
            expectStatus(RouteEnrollment.Status.EXPIRED, "expiry: deadline is now",
                () -> expired.enrollment.enroll(expired.peer, expired.ticket(SESSION_A, 0)));
            expectStatus(RouteEnrollment.Status.EXPIRED, "expiry: deadline already passed",
                () -> expired.enrollment.enroll(expired.peer, expired.ticket(SESSION_A, -1)));
            expectStatus(RouteEnrollment.Status.EXPIRED, "expiry: beyond 15000 ms",
                () -> expired.enrollment.enroll(expired.peer, expired.ticket(SESSION_A, 15001)));
            check(expired.stub.requests.get() == before, "expiry: nothing is sent for a stale challenge");
            check("PairedRouteStore[0 routes]".equals(expired.storeSummary()), "expiry: nothing stored");

            // 退避期间到期：下一轮之前发现，不再轮询。
            expired.stub.pendingPolls.set(100);
            PairingSession.Ticket ticket = expired.ticket(SESSION_B, 15000);
            Attempt attempt = new Attempt("expiring", expired, ticket);
            awaitPolls(expired.stub, 1);
            expired.clock.value = NOW + 15000;
            attempt.join();
            int polls = expired.stub.polls.get();
            check(attempt.error[0] == null && attempt.result[0].status() == RouteEnrollment.Status.EXPIRED
                && polls <= 3, "expiry: stops polling once the challenge expired");
            check("PairedRouteStore[0 routes]".equals(expired.storeSummary()), "expiry: nothing stored");

            // 时钟抛错：不可用，不当作过期。
            expired.clock.broken = true;
            expectStatus(RouteEnrollment.Status.UNAVAILABLE, "expiry: clock failure",
                () -> expired.enrollment.enroll(expired.peer, expired.ticket(SESSION_A, 15000)));
        } finally {
            expired.close();
        }
    }

    // MARK: - 服务端失败

    private static void serverFailures() throws Exception {
        Fixture rejected = new Fixture();
        try {
            rejected.stub.override = body -> Reply.status(400, "{\"error\":\"rejected\"}");
            expectStatus(RouteEnrollment.Status.REJECTED, "server: refused",
                () -> rejected.enrollment.enroll(rejected.peer, rejected.ticket(SESSION_A, 15000)));
            check("PairedRouteStore[0 routes]".equals(rejected.storeSummary()) && rejected.registered() == 1,
                "server: refusal stores nothing and keeps the pairing");

            // 挑战不在替身里（未知轮次）：拒绝。
            rejected.stub.override = null;
            PairingSession.Ticket unknown = PairingSession.parseTicket(
                utf8("VCER1|" + repeat("c",64) + "|" + (rejected.clock.value + 15000)));
            expectStatus(RouteEnrollment.Status.REJECTED, "server: unknown round",
                () -> rejected.enrollment.enroll(rejected.peer, unknown));

            // 重放：轮次已经同意过。
            PairingSession.Ticket replayed = rejected.ticket(SESSION_B, 15000);
            rejected.enrollment.enroll(rejected.peer, replayed);
            rejected.stub.override = body -> Reply.status(400, "{\"error\":\"rejected\"}");
            expectStatus(RouteEnrollment.Status.REJECTED, "server: replayed agree",
                () -> rejected.enrollment.enroll(rejected.peer, replayed));
        } finally {
            rejected.close();
        }

        Fixture broken = new Fixture();
        try {
            broken.stub.override = body -> Reply.status(500, "{}");
            expectStatus(RouteEnrollment.Status.UNAVAILABLE, "server: status",
                () -> broken.enrollment.enroll(broken.peer, broken.ticket(SESSION_A, 15000)));
            broken.stub.override = body -> Reply.ok("{\"agreed\":true}");
            expectStatus(RouteEnrollment.Status.UNAVAILABLE, "server: malformed response",
                () -> broken.enrollment.enroll(broken.peer, broken.ticket(SESSION_A, 15000)));
            broken.stub.override = body -> new String(body, StandardCharsets.UTF_8).contains("enroll-poll")
                ? Reply.hang() : null;
            long start = System.nanoTime();
            expectStatus(RouteEnrollment.Status.UNAVAILABLE, "server: read timeout",
                () -> broken.enrollment.enroll(broken.peer, broken.ticket(SESSION_A, 15000)));
            check((System.nanoTime() - start) / 1000000L < 12000, "server: the timeout is bounded");
            check("PairedRouteStore[0 routes]".equals(broken.storeSummary()) && broken.registered() == 1,
                "server: failures store nothing and keep the pairing");
        } finally {
            broken.close();
        }
    }

    // MARK: - 身份变化

    private static void identityChanges() throws Exception {
        Fixture revoked = new Fixture();
        try {
            revoked.peers.revoke(revoked.mac, NOW - 1);
            int before = revoked.stub.requests.get();
            expectStatus(RouteEnrollment.Status.IDENTITY_CHANGED, "identity: revoked before start",
                () -> revoked.enrollment.enroll(revoked.peer, revoked.ticket(SESSION_A, 15000)));
            check(revoked.stub.requests.get() == before, "identity: nothing is sent for a revoked peer");
            check(revoked.registered() == 1, "identity: the revoked record is kept");
        } finally {
            revoked.close();
        }

        Fixture forgotten = new Fixture();
        try {
            forgotten.peers.forget(forgotten.mac);
            expectStatus(RouteEnrollment.Status.IDENTITY_CHANGED, "identity: forgotten before start",
                () -> forgotten.enrollment.enroll(forgotten.peer, forgotten.ticket(SESSION_A, 15000)));
        } finally {
            forgotten.close();
        }

        Fixture lost = new Fixture();
        try {
            lost.backend.lose();
            expectStatus(RouteEnrollment.Status.IDENTITY_CHANGED, "identity: local key lost",
                () -> lost.enrollment.enroll(lost.peer, lost.ticket(SESSION_A, 15000)));
            check(lost.registered() == 1, "identity: the pairing is kept");
        } finally {
            lost.close();
        }

        // 轮询期间撤销：下一轮之前发现，不再轮询，不存路由。
        Fixture during = new Fixture();
        try {
            during.stub.pendingPolls.set(100);
            Attempt attempt = new Attempt("revoked-during", during, during.ticket(SESSION_A, 15000));
            awaitPolls(during.stub, 1);
            during.peers.revoke(during.mac, NOW - 1);
            attempt.join();
            int polls = during.stub.polls.get();
            check(attempt.error[0] == null
                && attempt.result[0].status() == RouteEnrollment.Status.IDENTITY_CHANGED && polls <= 3,
                "identity: revoked while polling");
            check("PairedRouteStore[0 routes]".equals(during.storeSummary()) && during.registered() == 1,
                "identity: nothing stored, record kept");
        } finally {
            during.close();
        }

        // 路由到达之后、提交之前换钥或撤销：提交时重新核对，不写记录。
        Fixture swapped = new Fixture();
        try {
            swapped.stub.beforeRoute = swapped.backend::replace;
            expectStatus(RouteEnrollment.Status.IDENTITY_CHANGED, "identity: key replaced before commit",
                () -> swapped.enrollment.enroll(swapped.peer, swapped.ticket(SESSION_A, 15000)));
            check("PairedRouteStore[0 routes]".equals(swapped.storeSummary()) && swapped.registered() == 1,
                "identity: replaced key stores nothing, pairing kept");
        } finally {
            swapped.close();
        }

        Fixture late = new Fixture();
        try {
            late.stub.beforeRoute = () -> {
                try {
                    late.peers.revoke(late.mac, NOW - 1);
                } catch (TrustedPeersException error) {
                    throw new IllegalStateException(error);
                }
            };
            expectStatus(RouteEnrollment.Status.IDENTITY_CHANGED, "identity: revoked before commit",
                () -> late.enrollment.enroll(late.peer, late.ticket(SESSION_A, 15000)));
            check("PairedRouteStore[0 routes]".equals(late.storeSummary()) && late.registered() == 1,
                "identity: late revocation stores nothing, record kept");
        } finally {
            late.close();
        }

        // 可信记录读不到（实例落后于磁盘）：不能确认身份，按不可用处理。
        Fixture stale = new Fixture();
        try {
            new TrustedPeers(stale.directory).rename(stale.mac, "Renamed");
            expectStatus(RouteEnrollment.Status.UNAVAILABLE, "identity: trusted store is stale",
                () -> stale.enrollment.enroll(stale.peer, stale.ticket(SESSION_A, 15000)));
            check("PairedRouteStore[0 routes]".equals(stale.storeSummary()), "identity: stale store stores nothing");
        } finally {
            stale.close();
        }
    }

    // MARK: - 取消

    private static void cancellation() throws Exception {
        // 退避期间取消：立即返回，不存路由。
        Fixture backoff = new Fixture();
        try {
            backoff.stub.pendingPolls.set(100);
            Attempt attempt = new Attempt("cancel-backoff", backoff, backoff.ticket(SESSION_A, 15000));
            awaitPolls(backoff.stub, 1);
            long start = System.nanoTime();
            backoff.enrollment.cancel();
            attempt.join();
            check(attempt.error[0] == null && attempt.result[0].status() == RouteEnrollment.Status.CANCELLED
                && (System.nanoTime() - start) / 1000000L < 1000, "cancel: returns promptly during backoff");
            check("PairedRouteStore[0 routes]".equals(backoff.storeSummary()) && backoff.registered() == 1,
                "cancel: nothing stored, pairing kept");

            // 没有进行中的轮次时取消什么也不做；之后的新一轮照常成功。
            backoff.enrollment.cancel();
            backoff.stub.pendingPolls.set(0);
            RouteEnrollment.Result next = backoff.enrollment.enroll(backoff.peer,
                backoff.ticket(SESSION_B, 15000));
            check(next.status() == RouteEnrollment.Status.ENROLLED, "cancel: a later round still works");
        } finally {
            backoff.close();
        }

        // 轮询请求已在路上：取消之后才到的路由不写记录。
        Fixture inFlight = new Fixture();
        try {
            inFlight.stub.holdSession = SESSION_A;
            inFlight.stub.hold = new CountDownLatch(1);
            Attempt attempt = new Attempt("cancel-inflight", inFlight, inFlight.ticket(SESSION_A, 15000));
            long deadline = System.nanoTime() + 10000000000L;
            while (!inFlight.stub.holding && System.nanoTime() < deadline) Thread.sleep(10);
            inFlight.enrollment.cancel();
            inFlight.stub.hold.countDown();
            attempt.join();
            check(attempt.error[0] == null && attempt.result[0].status() == RouteEnrollment.Status.CANCELLED
                && attempt.result[0].route() == null, "cancel: a route arriving after cancel is dropped");
            check("PairedRouteStore[0 routes]".equals(inFlight.storeSummary()), "cancel: nothing stored");
        } finally {
            inFlight.close();
        }

        // 宿主打断等待：按取消处理，中断标志保留。
        Fixture interrupted = new Fixture();
        try {
            interrupted.stub.pendingPolls.set(100);
            Attempt attempt = new Attempt("interrupted", interrupted, interrupted.ticket(SESSION_A, 15000));
            awaitPolls(interrupted.stub, 1);
            attempt.thread.interrupt();
            attempt.join();
            check(attempt.error[0] == null && attempt.result[0].status() == RouteEnrollment.Status.CANCELLED
                && attempt.interrupted[0], "cancel: host interrupt cancels and keeps the flag");
        } finally {
            interrupted.close();
        }
    }

    // MARK: - 旧一轮不得覆盖新路由

    private static void supersede() throws Exception {
        Fixture f = new Fixture();
        try {
            f.stub.holdSession = SESSION_A;
            f.stub.hold = new CountDownLatch(1);
            Attempt older = new Attempt("older", f, f.ticket(SESSION_A, 15000));
            long deadline = System.nanoTime() + 10000000000L;
            while (!f.stub.holding && System.nanoTime() < deadline) Thread.sleep(10);

            // 新的一轮开始即取代旧的一轮，并写入自己的路由。
            RouteEnrollment.Result newer = f.enrollment.enroll(f.peer, f.ticket(SESSION_B, 15000));
            check(newer.status() == RouteEnrollment.Status.ENROLLED
                && f.stub.routeOf(SESSION_B).equals(f.stored()), "supersede: the newer round is stored");

            // 旧一轮的路由此时才到：不得写入，也不得覆盖。
            f.stub.hold.countDown();
            older.join();
            check(older.error[0] == null && older.result[0].status() == RouteEnrollment.Status.CANCELLED
                && older.result[0].route() == null, "supersede: the older round cannot commit");
            check(f.stub.routeOf(SESSION_B).equals(f.stored()), "supersede: the newer route is untouched");
            check(f.registered() == 1, "supersede: the pairing is kept");
        } finally {
            f.close();
        }

        // 超时之后才到的结果：旧一轮已结束，新一轮的路由不被覆盖。
        Fixture timedOut = new Fixture();
        try {
            timedOut.stub.holdSession = SESSION_A;
            timedOut.stub.hold = new CountDownLatch(1);
            Attempt older = new Attempt("timed-out", timedOut, timedOut.ticket(SESSION_A, 15000));
            long deadline = System.nanoTime() + 10000000000L;
            while (!timedOut.stub.holding && System.nanoTime() < deadline) Thread.sleep(10);
            // 旧一轮的请求卡在传输层读超时上；它返回之后才开始新的一轮。
            older.join();
            check(older.error[0] == null && older.result[0].status() == RouteEnrollment.Status.UNAVAILABLE,
                "supersede: the timed-out round reports unavailable");
            timedOut.stub.hold.countDown();
            RouteEnrollment.Result newer = timedOut.enrollment.enroll(timedOut.peer,
                timedOut.ticket(SESSION_B, 15000));
            check(newer.status() == RouteEnrollment.Status.ENROLLED
                && timedOut.stub.routeOf(SESSION_B).equals(timedOut.stored()),
                "supersede: a round after a timeout stores its own route");
        } finally {
            timedOut.close();
        }
    }

    // MARK: - 记录层失败

    private static void storeFailure() throws Exception {
        Fixture f = new Fixture();
        try {
            File file = new File(f.directory, PairedRouteStore.FILE_NAME);
            Files.write(file.toPath(), utf8("videocall-paired-routes\t1\n"));
            byte[] before = Files.readAllBytes(file.toPath());
            expectStatus(RouteEnrollment.Status.STORE_UNAVAILABLE, "store: corrupt file",
                () -> f.enrollment.enroll(f.peer, f.ticket(SESSION_A, 15000)));
            check(Arrays.equals(before, Files.readAllBytes(file.toPath())),
                "store: a corrupt file is not rewritten");
            check(f.registered() == 1, "store: the pairing is kept");
        } finally {
            f.close();
        }

        // 记录文件所在目录不可写：写入失败，不留下路由。
        Fixture blocked = new Fixture();
        try {
            blocked.directory.setWritable(false, false);
            if (blocked.directory.canWrite()) {
                check(true, "store: read-only directory cannot be simulated here");
            } else {
                expectStatus(RouteEnrollment.Status.STORE_UNAVAILABLE, "store: write failure",
                    () -> blocked.enrollment.enroll(blocked.peer, blocked.ticket(SESSION_A, 15000)));
                check(!new File(blocked.directory, PairedRouteStore.FILE_NAME).exists(),
                    "store: no record file after a failed write");
            }
        } finally {
            blocked.directory.setWritable(true, true);
            blocked.close();
        }
    }

    // MARK: - 与配对通道联动的完整一轮

    private static void pairingFlow() throws Exception {
        // Mac 的 provider 已申请挑战并先 agree：手机配对后收到帧，agree，poll，保存。
        Fixture f = new Fixture(false);
        MacPeer mac = new MacPeer(f.clock, MacScript.FRAME, SESSION_A, f.macPair);
        try {
            f.stub.openRound(SESSION_A, f.clock.value + PairingSession.ENROLL_TTL_MS);
            RouteEnrollment.Result result = f.enrollment.pairAndEnroll(
                PairingTransport.loopbackForTest(3000, 5000, 5000), mac.invitation, mac.port(), "Mac", null,
                code -> code);
            mac.settle();
            check(result.status() == RouteEnrollment.Status.ENROLLED && mac.frameSent && mac.failure == null,
                "pairing: enrolled through the pairing channel" + (mac.failure == null ? "" : " (" + mac.failure + ")"));
            check(f.stub.routeOf(SESSION_A).equals(result.route()) && f.stub.routeOf(SESSION_A).equals(f.stored()),
                "pairing: the route from the handoff is stored");
            check(f.stub.agrees.get() == 1 && f.registered() == 1, "pairing: one agree, pairing kept");
        } finally {
            mac.close();
            f.close();
        }

        // 对端没有交接到挑战：配对保留，路由不可用。
        Fixture none = new Fixture(false);
        MacPeer silent = new MacPeer(none.clock, MacScript.NO_FRAME, SESSION_A, none.macPair);
        try {
            RouteEnrollment.Result result = none.enrollment.pairAndEnroll(
                PairingTransport.loopbackForTest(3000, 5000, 5000), silent.invitation, silent.port(), "Mac", null,
                code -> code);
            silent.settle();
            check(result.status() == RouteEnrollment.Status.PAIRED_ONLY && result.route() == null
                && silent.failure == null, "pairing: no ticket means no route");
            check(none.registered() == 1 && none.stub.requests.get() == 0,
                "pairing: the pairing is kept and nothing is sent");
        } finally {
            silent.close();
            none.close();
        }

        // 配对本身失败（本机拒绝）：按 PairingSession 的约定抛错，不登记，不发登记请求。
        Fixture declined = new Fixture(false);
        MacPeer rejecting = new MacPeer(declined.clock, MacScript.FRAME, SESSION_A, declined.macPair);
        try {
            boolean[] thrown = {false};
            try {
                declined.enrollment.pairAndEnroll(PairingTransport.loopbackForTest(3000, 5000, 5000),
                    rejecting.invitation, rejecting.port(), "Mac", null, code -> null);
            } catch (IOException | PairingHandshake.PairingException expected) {
                thrown[0] = true;
            }
            rejecting.settle();
            check(thrown[0] && rejecting.phoneRejected && declined.registered() == 0
                && declined.stub.requests.get() == 0, "pairing: a declined pairing enrolls nothing");
        } finally {
            rejecting.close();
            declined.close();
        }
    }

    // MARK: - 不泄露

    private static void secrecy() throws Exception {
        Fixture f = new Fixture();
        try {
            RouteEnrollment.Result enrolled = f.enrollment.enroll(f.peer, f.ticket(SESSION_A, 15000));
            // 替身里没有这一轮：结果是被拒绝，不带路由。
            RouteEnrollment.Result pending = f.enrollment.enroll(f.peer, PairingSession.parseTicket(
                utf8("VCER1|" + SESSION_B + "|" + (f.clock.value + 15000))));
            check("RouteEnrollment.Result[ENROLLED]".equals(enrolled.toString())
                && "RouteEnrollment.Result[REJECTED]".equals(pending.toString()), "secrecy: result text is fixed");
            for (String text : new String[] {enrolled.toString(), pending.toString()}) {
                check(!text.contains(SESSION_A) && !text.contains(SESSION_B) && !text.contains(enrolled.route())
                    && !text.contains(f.stub.url()) && !text.contains(STORAGE),
                    "secrecy: text omits session, route and endpoints");
            }
            check(enrolled.route() != null && pending.route() == null, "secrecy: only an enrolled result has a route");
        } finally {
            f.close();
        }
    }
}
