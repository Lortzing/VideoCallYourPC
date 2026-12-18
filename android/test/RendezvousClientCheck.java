package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

// 合成单元测试：只用 JVM 内存密钥替身、临时目录、注入时钟和 127.0.0.1 随机端口上的 HTTP 桩，
// 不访问真实 Keystore、真实设备、外网或 UI，不触发任何系统自动化。真实适配层
// AndroidKeyStoreBackend 不在这里加载。输出只有通过与失败计数和固定的检查名，
// 不打印路由标识、会话、签名、密钥、SDP 或响应内容。

public final class RendezvousClientCheck {
    private static final String LABEL = "video-call-your-pc.rendezvous.synthetic";
    private static final long PAIRED_AT = 1_700_000_000_000L;
    private static final long NOW = PAIRED_AT + 60_000L;
    private static final String ROUTE = repeat("a", 64);
    private static final String OTHER_ROUTE = repeat("c", 64);
    private static final String SESSION = repeat("b", 64);
    private static final long CALL_EXPIRES = NOW + 20_000L;
    /** 登记轮次：从配对通道取得的挑战及其期限。 */
    private static final String ROUND = repeat("d", 64);
    private static final long ROUND_EXPIRES = NOW + Presence.ENROLL_TTL_MS;
    private static final String CRLF = "\r\n";
    private static final List<String> WIRE_CODES = Arrays.asList("rendezvous-wire: shape",
        "rendezvous-wire: trailing", "rendezvous-wire: value", "rendezvous-wire: structure",
        "rendezvous-wire: string", "rendezvous-wire: number", "rendezvous-wire: depth",
        "rendezvous-wire: duplicate-key", "rendezvous-wire: utf8", "rendezvous-wire: truncated");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static int passed;
    private static int failed;
    private static Path root;
    private static int directoryCounter;

    private RendezvousClientCheck() {
    }

    public static void main(String[] args) throws Exception {
        root = Files.createTempDirectory("rendezvous-client-check");
        try {
            wire();
            endpoints();
            configuration();
            requestShape();
            snapshots();
            malformed();
            dialResults();
            challenges();
            transport();
            identity();
            submit();
            secrecy();
            session();
            enrollShape();
            enrollResponses();
            enrollChallenges();
            enrollIdentity();
            enrollSecrecy();
        } finally {
            deleteTree(root.toFile());
        }
        System.out.println("Rendezvous client checks: " + passed + " passed, " + failed + " failed");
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

    private static void expect(RendezvousClient.Outcome outcome, RendezvousClient.Kind kind, String label) {
        check(outcome.kind() == kind && outcome.reason() == RendezvousClient.Reason.NONE
            && outcome.presenceError() == null && !outcome.isFailed(), label + ": expected " + kind
            + ", got " + outcome);
    }

    private static void expectFailure(RendezvousClient.Outcome outcome, RendezvousClient.Reason reason,
                                      String label) {
        expectFailure(outcome, reason, null, label);
    }

    private static void expect(RendezvousClient.Enrollment.Result result,
                               RendezvousClient.Enrollment.State state, String label) {
        check(result.state() == state && result.reason() == RendezvousClient.Reason.NONE
            && result.presenceError() == null && !result.isFailed(), label + ": expected " + state
            + ", got " + result);
    }

    private static void expectEnrollFailure(RendezvousClient.Enrollment.Result result,
                                            RendezvousClient.Reason reason, String label) {
        expectEnrollFailure(result, reason, null, label);
    }

    private static void expectEnrollFailure(RendezvousClient.Enrollment.Result result,
                                            RendezvousClient.Reason reason, PresenceError presenceError,
                                            String label) {
        check(result.state() == RendezvousClient.Enrollment.State.FAILED && result.reason() == reason
            && result.presenceError() == presenceError && result.route() == null && !result.complete()
            && result.isFailed(), label + ": expected FAILED " + reason + ", got " + result);
    }

    private static void expectFailure(RendezvousClient.Outcome outcome, RendezvousClient.Reason reason,
                                      PresenceError presenceError, String label) {
        check(outcome.kind() == RendezvousClient.Kind.FAILED && outcome.reason() == reason
            && outcome.presenceError() == presenceError && outcome.call() == null && outcome.isFailed(),
            label + ": expected FAILED " + reason + ", got " + outcome);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) text.append(String.format("%02x", value & 0xff));
        return text.toString();
    }

    private static String base64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] bytes(int length, int seed) {
        byte[] out = new byte[length];
        for (int index = 0; index < length; index++) out[index] = (byte) (seed + index * 31);
        return out;
    }

    private static String packet(String protocol, String role, String session, String expiresAt,
                                 String signature, String message) {
        return "{\"protocol\":\"" + protocol + "\",\"session\":\"" + session + "\",\"role\":\"" + role
            + "\",\"expiresAt\":" + expiresAt + ",\"signature\":\"" + signature + "\",\"message\":\"" + message
            + "\"}";
    }

    /** packetJson 为 null 时省略 packet 键；空串表示 JSON null。 */
    private static String call(String session, String expiresAt, String packetJson) {
        return "{\"session\":\"" + session + "\",\"expiresAt\":" + expiresAt
            + (packetJson == null ? "" : ",\"packet\":" + packetJson) + "}";
    }

    private static String ticket(String session, String role, String action, long expiresAt) {
        return "{\"session\":\"" + session + "\",\"role\":\"" + role + "\",\"action\":\"" + action
            + "\",\"expiresAt\":" + expiresAt + "}";
    }

    private static String snapshot(String online, String expiresAt, String callJson) {
        return "{\"online\":" + online + ",\"expiresAt\":" + expiresAt + ",\"call\":" + callJson + "}";
    }

    private static String validPacket() {
        return packet("vcdirect/1", "mac", SESSION, Long.toString(CALL_EXPIRES), base64(bytes(8, 1)),
            base64(utf8("synthetic-offer")));
    }

    private static String validCall() {
        return call(SESSION, Long.toString(CALL_EXPIRES), validPacket());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value) {
        return (Map<String, Object>) value;
    }

    private static String action(Request request) {
        try {
            return RendezvousWire.string(object(RendezvousWire.parseAny(request.body)), "action");
        } catch (RendezvousWire.WireException error) {
            return null;
        }
    }

    private static String op(Request request) {
        try {
            return RendezvousWire.string(object(RendezvousWire.parseAny(request.body)), "op");
        } catch (RendezvousWire.WireException error) {
            return null;
        }
    }

    /** 登记请求一律返回给定响应，其余请求交给替身。 */
    private static Function<Request, Reply> enrollReply(Reply reply) {
        return request -> op(request) == null ? null : reply;
    }

    /** 挑战照常由替身回答，其余请求一律返回给定响应。 */
    private static Function<Request, Reply> presenceReply(Reply reply) {
        return request -> "challenge".equals(action(request)) ? null : reply;
    }

    private static File freshDirectory() {
        File directory = new File(root.toFile(), "store-" + (directoryCounter++));
        if (!directory.mkdir()) throw new IllegalStateException("cannot create test directory");
        return directory;
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (!file.delete()) file.deleteOnExit();
    }

    // MARK: - 密钥、可信记录与签名器

    /** JVM 内存密钥替身：临时软件密钥，不接触真实 Keystore。 */
    private static final class InMemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<>();

        @Override
        public DeviceKeyMatch lookup(byte[] tag) {
            return keys.containsKey(DeviceKeyLabel.aliasFor(tag)) ? DeviceKeyMatch.SINGLE : DeviceKeyMatch.MISSING;
        }

        @Override
        public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
            KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "publicKey");
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
            String alias = DeviceKeyLabel.aliasFor(tag);
            if (keys.containsKey(alias)) throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "generate");
            KeyPair pair = softwareKey();
            keys.put(alias, pair);
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            return signWith(keys.get(DeviceKeyLabel.aliasFor(tag)), data);
        }

        /** 模拟丢钥后重建或被替换：换一把新的软件密钥。 */
        void replace() {
            keys.put(DeviceKeyLabel.aliasFor(LABEL.getBytes(StandardCharsets.UTF_8)), softwareKey());
        }
    }

    private static KeyPair softwareKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("cannot generate a synthetic key", error);
        }
    }

    private static byte[] signWith(KeyPair pair, byte[] data) {
        try {
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(pair.getPrivate());
            signer.update(data);
            return signer.sign();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("cannot sign synthetic data", error);
        }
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

    /** 注入时钟。 */
    private static final class FakeClock implements Presence.Clock {
        long now = NOW;

        @Override
        public long nowMs() {
            return now;
        }
    }

    /** 记录每次签名的签名器，内部仍是真实的 Presence.sign。 */
    private static final class RecordingSigner implements RendezvousClient.Signer {
        final List<Presence.Operation> operations = new ArrayList<>();
        final List<String> sessions = new ArrayList<>();
        final List<Long> expiries = new ArrayList<>();
        private final RendezvousClient.Signer bound;

        RecordingSigner(RendezvousClient.Signer bound) {
            this.bound = bound;
        }

        @Override
        public Presence.Envelope sign(Presence.Operation operation, String session, long expiresAt)
            throws PresenceException {
            operations.add(operation);
            sessions.add(session);
            expiries.add(expiresAt);
            return bound.sign(operation, session, expiresAt);
        }
    }

    /** 记录每次登记签名的签名器，内部仍是真实的 Presence.signEnrollment。 */
    private static final class RecordingEnrollmentSigner implements RendezvousClient.EnrollmentSigner {
        final List<Presence.EnrollAction> actions = new ArrayList<>();
        final List<String> sessions = new ArrayList<>();
        final List<Long> expiries = new ArrayList<>();
        private final RendezvousClient.EnrollmentSigner bound;

        RecordingEnrollmentSigner(RendezvousClient.EnrollmentSigner bound) {
            this.bound = bound;
        }

        @Override
        public Presence.Envelope sign(Presence.EnrollAction action, String session, long expiresAt)
            throws PresenceException {
            actions.add(action);
            sessions.add(session);
            expiries.add(expiresAt);
            return bound.sign(action, session, expiresAt);
        }
    }

    /** 一套独立的测试环境：内存密钥、本机身份、临时目录里的可信记录和注入时钟。 */
    private static final class Fixture {
        final InMemoryBackend backend = new InMemoryBackend();
        final DeviceKey local;
        final DeviceKeyPublic localKey;
        final File directory;
        final TrustedPeers peers;
        final FakeClock clock = new FakeClock();
        final KeyPair macPair = softwareKey();
        final DeviceKeyPublic mac = DeviceKeyPublic.parse(x963((ECPublicKey) macPair.getPublic()));
        final String macId = hex(mac.fingerprint());
        final Presence.Target target;
        final RecordingSigner signer;
        final RecordingEnrollmentSigner enrollmentSigner;

        Fixture() throws Exception {
            local = new DeviceKey(LABEL, new DeviceKeyService(backend));
            localKey = local.create();
            directory = freshDirectory();
            peers = new TrustedPeers(directory);
            peers.pair(mac, "Mac", PAIRED_AT);
            target = Presence.target(local, localKey.x963(), peers, macId, mac.x963(), PAIRED_AT);
            signer = new RecordingSigner(RendezvousClient.presenceSigner(local, peers, target, clock));
            enrollmentSigner = new RecordingEnrollmentSigner(
                RendezvousClient.presenceEnrollmentSigner(local, peers, target, clock));
        }

        void close() {
            deleteTree(directory);
        }
    }

    // MARK: - HTTP 桩

    private static final class Request {
        final String method;
        final String path;
        final Map<String, String> headers;
        final byte[] body;

        Request(String method, String path, Map<String, String> headers, byte[] body) {
            this.method = method;
            this.path = path;
            this.headers = headers;
            this.body = body;
        }
    }

    private static final class Reply {
        static final int NORMAL = 0;
        static final int HANG = 1;
        static final int CLOSE = 2;
        static final int GARBAGE = 3;

        final int status;
        final String contentType;
        final byte[] body;
        final String location;
        final int mode;

        private Reply(int status, String contentType, byte[] body, String location, int mode) {
            this.status = status;
            this.contentType = contentType;
            this.body = body;
            this.location = location;
            this.mode = mode;
        }

        static Reply ok(String json) {
            return new Reply(200, "application/json", utf8(json), null, NORMAL);
        }

        static Reply status(int status, String json) {
            return new Reply(status, "application/json", utf8(json), null, NORMAL);
        }

        static Reply raw(int status, String contentType, byte[] body, String location) {
            return new Reply(status, contentType, body, location, NORMAL);
        }

        static Reply mode(int mode) {
            return new Reply(0, null, new byte[0], null, mode);
        }
    }

    private interface Responder {
        Reply reply(Request request);
    }

    /** 只监听 127.0.0.1 随机端口的最小 HTTP/1.1 桩，逐个连接处理，不记录请求内容。 */
    private static final class Stub {
        private final ServerSocket server;
        private final Thread thread;
        private final Responder responder;
        final List<Request> requests = Collections.synchronizedList(new ArrayList<Request>());
        private volatile boolean closed;

        Stub(Responder responder) throws IOException {
            this.responder = responder;
            server = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::serve, "rendezvous-stub");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        String url() {
            return "http://127.0.0.1:" + port() + "/v1";
        }

        void close() {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
                // 关闭失败不影响结果。
            }
        }

        private void serve() {
            while (!closed) {
                Socket socket = null;
                try {
                    socket = server.accept();
                    socket.setSoTimeout(5000);
                    Request request = read(socket.getInputStream());
                    requests.add(request);
                    Reply reply = responder.reply(request);
                    if (reply.mode == Reply.HANG) {
                        Thread.sleep(1000);
                    } else if (reply.mode == Reply.GARBAGE) {
                        OutputStream output = socket.getOutputStream();
                        output.write(utf8("not-http" + CRLF + CRLF));
                        output.flush();
                    } else if (reply.mode == Reply.NORMAL) {
                        write(socket.getOutputStream(), reply);
                    }
                } catch (IOException | InterruptedException | RuntimeException ignored) {
                    // 连接中断或对端提前关闭：与本测试无关。
                } finally {
                    if (socket != null) {
                        try {
                            socket.close();
                        } catch (IOException ignored) {
                            // 同上。
                        }
                    }
                }
            }
        }

        private static Request read(InputStream input) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            while (matched < 4) {
                int value = input.read();
                if (value < 0) throw new EOFException();
                head.write(value);
                char expected = matched % 2 == 0 ? '\r' : '\n';
                matched = value == expected ? matched + 1 : (value == '\r' ? 1 : 0);
                if (head.size() > 16384) throw new IOException();
            }
            String[] lines = new String(head.toByteArray(), StandardCharsets.ISO_8859_1).split(CRLF);
            String[] requestLine = lines[0].split(" ");
            if (requestLine.length < 2) throw new IOException();
            Map<String, String> headers = new LinkedHashMap<>();
            for (int index = 1; index < lines.length; index++) {
                int colon = lines[index].indexOf(':');
                if (colon > 0) {
                    headers.put(lines[index].substring(0, colon).trim().toLowerCase(Locale.US),
                        lines[index].substring(colon + 1).trim());
                }
            }
            String length = headers.get("content-length");
            if (length == null) throw new IOException();
            int size = Integer.parseInt(length);
            if (size < 0 || size > 262144) throw new IOException();
            byte[] body = new byte[size];
            int total = 0;
            while (total < size) {
                int count = input.read(body, total, size - total);
                if (count < 0) throw new EOFException();
                total += count;
            }
            return new Request(requestLine[0], requestLine[1], headers, body);
        }

        private static void write(OutputStream output, Reply reply) throws IOException {
            StringBuilder head = new StringBuilder("HTTP/1.1 ").append(reply.status).append(' ')
                .append(reply.status == 200 ? "OK" : "Error").append(CRLF);
            if (reply.location != null) head.append("Location: ").append(reply.location).append(CRLF);
            if (reply.contentType != null) head.append("Content-Type: ").append(reply.contentType).append(CRLF);
            head.append("Content-Length: ").append(reply.body.length).append(CRLF)
                .append("Connection: close").append(CRLF).append(CRLF);
            output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            output.write(reply.body);
            output.flush();
        }
    }

    // MARK: - /v1 替身

    /**
     * 按 direct/rendezvous.js 的 /v1 逻辑回答手机侧请求：每次挑战一次性使用，
     * 登记和描述都按 vcdirect-sig/1 独立重算签名输入后验签。
     */
    private static final class FakeV1 {
        private final Fixture fixture;
        private final String routeId;
        private final Map<String, Object[]> pending = new HashMap<>();
        final List<String> issued = new ArrayList<>();
        final List<String> shapeErrors = new ArrayList<>();
        int port;
        /** 服务端时钟；默认与客户端共用，测试里可以拨开。 */
        FakeClock now;
        long until;
        String callSession;
        long callExpiresAt;
        String macMessage;
        String macSignature;
        String phoneMessage;
        String phoneSignature;
        int challenges;
        int presences;
        int signals;
        int delivered;
        /** 登记轮次：session → {期限, 手机是否已同意}；路由标识在替身创建时随机生成。 */
        final Map<String, Object[]> rounds = new HashMap<>();
        final String enrolledRoute = randomId();
        boolean macAgreed;
        int enrolled;
        Function<Request, Reply> override;

        FakeV1(Fixture fixture, String routeId) {
            this.fixture = fixture;
            this.routeId = routeId;
            this.now = fixture.clock;
        }

        void online(long leaseMs) {
            until = now.now + leaseMs;
        }

        void openRound(String session, long expiresAt) {
            rounds.put(session, new Object[] {expiresAt, Boolean.FALSE});
        }

        /** Mac 角色投递一份已签名的描述。 */
        void macOffer(byte[] message) throws Exception {
            byte[] input = SignalInput.encode(fixture.mac, fixture.localKey, SignalInput.ROLE_MAC,
                callSession, callExpiresAt, message);
            macMessage = base64(message);
            macSignature = base64(signWith(fixture.macPair, input));
        }

        Reply reply(Request request) {
            if (override != null) {
                Reply forced = override.apply(request);
                if (forced != null) return forced;
            }
            try {
                return dispatch(request);
            } catch (RendezvousWire.WireException | IOException error) {
                return error("rejected");
            }
        }

        private Reply dispatch(Request request) throws RendezvousWire.WireException, IOException {
            Map<String, Object> root = object(RendezvousWire.parseAny(request.body));
            if (!"POST".equals(request.method) || !"/v1".equals(request.path)
                || !("127.0.0.1:" + port).equals(request.headers.get("host"))
                || !"application/json".equals(request.headers.get("content-type"))
                || request.headers.containsKey("origin") || request.headers.containsKey("content-encoding")
                || request.headers.containsKey("transfer-encoding")) {
                shapeErrors.add("http");
                return error("rejected");
            }
            // 登记请求没有路由标识，只有 op 和信封。
            if (root.containsKey("op")) return enroll(root);
            String action = RendezvousWire.string(root, "action");
            // 挑战之外的每个请求都算一次投递，即使随后因路由或格式被拒。
            if (!"challenge".equals(action)) delivered++;
            if (!routeId.equals(RendezvousWire.string(root, "id"))) return error("rejected");
            if ("challenge".equals(action)) {
                RendezvousWire.fields(root, "id", "action", "operation");
                String operation = RendezvousWire.string(root, "operation");
                String role;
                if ("lookup".equals(operation) || "dial".equals(operation)) {
                    role = "phone";
                } else if ("register".equals(operation) || "offline".equals(operation)) {
                    role = "mac";
                } else {
                    return error("rejected");
                }
                // 有外部应答器接管时，替身不保留票据：这些用例不经过它的信箱。
                if (override != null) pending.clear();
                if (pending.size() >= 32) return error("too-many-challenges");
                String session = randomId();
                long expiresAt = now.now + Presence.CHALLENGE_TTL_MS;
                pending.put(session, new Object[] {role, operation, expiresAt});
                issued.add(session);
                challenges++;
                return Reply.ok("{\"session\":\"" + session + "\",\"role\":\"" + role + "\",\"action\":\""
                    + operation + "\",\"expiresAt\":" + expiresAt + "}");
            }
            RendezvousWire.fields(root, "id", "action", "packet");
            Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(root, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            String session = RendezvousWire.string(packet, "session");
            String role = RendezvousWire.string(packet, "role");
            long expiresAt = RendezvousWire.integer(packet, "expiresAt");
            byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
            byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
            if (!"vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))) return error("rejected");
            long time = now.now;
            if (until != 0 && time >= until) until = 0;
            if (callSession != null && time >= callExpiresAt) clearCall();
            if ("presence".equals(action)) {
                presences++;
                if (expiresAt <= time) return error("rejected");
                Object[] ticket = pending.remove(session);
                if (ticket == null) return error("rejected");
                if (!ticket[0].equals(role) || (Long) ticket[2] != expiresAt
                    || !Arrays.equals(message, utf8(Presence.MESSAGE_PREFIX + ticket[1]))) {
                    return error("rejected");
                }
                if (!verify(role, session, expiresAt, message, signature)) return error("rejected");
                if ("lookup".equals(ticket[1])) return Reply.ok(pollBody(time));
                if (until == 0) return error("offline");
                if (callSession != null) return error("busy");
                callSession = randomId();
                callExpiresAt = Math.min(until, time + 30000);
                return Reply.ok("{\"session\":\"" + callSession + "\",\"expiresAt\":" + callExpiresAt + "}");
            }
            if ("signal".equals(action)) {
                signals++;
                if (callSession == null || !callSession.equals(session) || callExpiresAt != expiresAt) {
                    return error("rejected");
                }
                if (!"phone".equals(role) || phoneMessage != null) return error("rejected");
                if (!verify(role, session, expiresAt, message, signature)) return error("rejected");
                phoneMessage = base64(message);
                phoneSignature = base64(signature);
                return Reply.ok("{\"accepted\":true}");
            }
            return error("rejected");
        }

        /** direct/enrollment.js 的 read、agree、poll：先验签，再核对轮次、期限和精确消息。 */
        private Reply enroll(Map<String, Object> root) throws RendezvousWire.WireException, IOException {
            enrolled++;
            RendezvousWire.fields(root, "op", "packet");
            String op = RendezvousWire.string(root, "op");
            if (!"enroll-agree".equals(op) && !"enroll-poll".equals(op)) return error("rejected");
            Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(root, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            String session = RendezvousWire.string(packet, "session");
            String role = RendezvousWire.string(packet, "role");
            long expiresAt = RendezvousWire.integer(packet, "expiresAt");
            byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
            byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
            if (!"vcdirect/1".equals(RendezvousWire.string(packet, "protocol")) || !"phone".equals(role)) {
                return error("rejected");
            }
            if (expiresAt <= now.now) return error("expired");
            Object[] round = rounds.get(session);
            if (round == null || (Long) round[0] != expiresAt) return error("rejected");
            boolean agree = "enroll-agree".equals(op);
            if (!Arrays.equals(message, utf8("vcdirect-enroll/1/" + (agree ? "agree" : "poll")))) {
                return error("rejected");
            }
            if (!verify(role, session, expiresAt, message, signature)) return error("rejected");
            boolean agreed = (Boolean) round[1];
            if (agree) {
                if (agreed) return error("rejected");
                round[1] = Boolean.TRUE;
                return Reply.ok("{\"agreed\":true,\"complete\":" + macAgreed + "}");
            }
            if (!agreed) return error("rejected");
            if (!macAgreed) return Reply.ok("{\"pending\":true}");
            return Reply.ok("{\"route\":\"" + enrolledRoute + "\"}");
        }

        private String pollBody(long time) {
            boolean online = until > time;
            String callText = "null";
            if (callSession != null) {
                String packetText = macMessage == null ? "null"
                    : packet("vcdirect/1", "mac", callSession, Long.toString(callExpiresAt), macSignature,
                        macMessage);
                callText = call(callSession, Long.toString(callExpiresAt), packetText);
            }
            return snapshot(Boolean.toString(online), Long.toString(online ? until : 0), callText);
        }

        private void clearCall() {
            callSession = null;
            callExpiresAt = 0;
            macMessage = null;
            macSignature = null;
            phoneMessage = null;
            phoneSignature = null;
        }

        /** 独立于被测代码的 vcdirect-sig/1 编码，按 direct/signed-session.js 的字段顺序重写一遍。 */
        private boolean verify(String role, String session, long expiresAt, byte[] message, byte[] signature)
            throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            field(out, utf8("vcdirect-sig/1"));
            field(out, utf8("vcdirect/1"));
            field(out, utf8(role));
            field(out, fixture.mac.fingerprint());
            field(out, fixture.localKey.fingerprint());
            field(out, utf8(session));
            out.writeLong(expiresAt);
            field(out, message);
            DeviceKeyPublic key = "mac".equals(role) ? fixture.mac : fixture.localKey;
            return key.verify(signature, bytes.toByteArray());
        }

        private static void field(DataOutputStream out, byte[] value) throws IOException {
            out.writeInt(value.length);
            out.write(value);
        }

        private static String randomId() {
            byte[] raw = new byte[32];
            RANDOM.nextBytes(raw);
            return hex(raw);
        }

        private static Reply error(String code) {
            return Reply.status(400, "{\"error\":\"" + code + "\"}");
        }
    }

    private static final class Harness {
        final Fixture fixture;
        final FakeV1 fake;
        final Stub stub;
        final RendezvousClient client;
        final RendezvousClient.Enrollment enrollment;

        Harness(Fixture fixture, FakeV1 fake, Stub stub, RendezvousClient client,
                RendezvousClient.Enrollment enrollment) {
            this.fixture = fixture;
            this.fake = fake;
            this.stub = stub;
            this.client = client;
            this.enrollment = enrollment;
        }

        void close() {
            stub.close();
            fixture.close();
        }
    }

    private static Harness harness() throws Exception {
        return harness(1000, 300);
    }

    private static Harness harness(int connectTimeoutMs, int readTimeoutMs) throws Exception {
        Fixture fixture = new Fixture();
        FakeV1 fake = new FakeV1(fixture, ROUTE);
        Stub stub = new Stub(fake::reply);
        fake.port = stub.port();
        RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(stub.url(), true);
        RendezvousClient client = new RendezvousClient(endpoint, ROUTE, fixture.signer, fixture.clock,
            connectTimeoutMs, readTimeoutMs);
        RendezvousClient.Enrollment enrollment = RendezvousClient.enrollment(endpoint,
            fixture.enrollmentSigner, fixture.clock, connectTimeoutMs, readTimeoutMs);
        return new Harness(fixture, fake, stub, client, enrollment);
    }

    private static boolean rejectsEndpoint(String spec, boolean allowLoopback) {
        try {
            RendezvousClient.endpoint(spec, allowLoopback);
            return false;
        } catch (IllegalArgumentException error) {
            return "rendezvous-client: invalid endpoint".equals(error.getMessage());
        }
    }

    // MARK: - 线上编码

    private static void wire() throws Exception {
        check(Arrays.equals(RendezvousWire.unbase64("QUJD"), utf8("ABC")), "wire: base64 round trip");
        for (String value : new String[] {null, "", "QUJ", "QUJ=", "QUJD=", "QU JD", "QUJD\n", "=QUJ",
            "QUJDQUJDQ"}) {
            boolean rejected;
            try {
                RendezvousWire.unbase64(value);
                rejected = false;
            } catch (RendezvousWire.WireException error) {
                rejected = "rendezvous-wire: base64".equals(error.getMessage());
            }
            check(rejected, "wire: non-canonical base64 is rejected");
        }
        check(RendezvousWire.isId(SESSION) && !RendezvousWire.isId(SESSION.toUpperCase())
            && !RendezvousWire.isId(SESSION.substring(1)) && !RendezvousWire.isId(SESSION + "0")
            && !RendezvousWire.isId(null) && !RendezvousWire.isId(""), "wire: id format");

        Map<String, Object> parsed = RendezvousWire.parseObject(utf8(
            " { \"a\" : \"x\\u0041\\/y\\n\" , \"b\" : 9007199254740991 , \"c\" : true , \"d\" : null ,"
                + " \"e\" : { \"f\" : 0 } } "));
        RendezvousWire.fields(parsed, "a", "b", "c", "d", "e");
        check("xA/y\n".equals(RendezvousWire.string(parsed, "a")), "wire: string escapes decode");
        check(RendezvousWire.integer(parsed, "b") == 9007199254740991L, "wire: largest safe integer");
        check(RendezvousWire.bool(parsed, "c") && RendezvousWire.value(parsed, "d") == RendezvousWire.NULL
            && RendezvousWire.integer(object(RendezvousWire.value(parsed, "e")), "f") == 0,
            "wire: literals and nesting");

        String[] invalid = {"", "{", "null", "[]", "42", "\"x\"", "{\"a\":1,}", "{\"a\":}", "{\"a\" 1}",
            "{\"a\":1 \"b\":2}", "{\"a\":1,\"a\":2}", "{\"a\":9007199254740992}", "{\"a\":1.0}", "{\"a\":-1}",
            "{\"a\":1e2}", "{\"a\":01}", "{\"a\":00}", "{\"a\":12345678901234567}", "{\"a\":[1]}",
            "{\"a\":\"\\x\"}", "{\"a\":\"\\u12\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":\"\n\"}", "{\"a\":1}x",
            "{\"a\":{\"b\":{\"c\":{\"d\":1}}}}", "{\"a\":1,\"b\":}", "{,}", "{\"a\":tru}", "{\"a\":nul}",
            "{\"a\":1,\"b\":2", "\ufeff{\"a\":1}"};
        for (String text : invalid) {
            boolean rejected;
            try {
                RendezvousWire.parseObject(utf8(text));
                rejected = false;
            } catch (RendezvousWire.WireException error) {
                rejected = WIRE_CODES.contains(error.getMessage());
            }
            check(rejected, "wire: invalid JSON is rejected");
        }
        boolean badUtf8;
        try {
            RendezvousWire.parseObject(new byte[] {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'});
            badUtf8 = false;
        } catch (RendezvousWire.WireException error) {
            badUtf8 = "rendezvous-wire: utf8".equals(error.getMessage());
        }
        check(badUtf8, "wire: invalid UTF-8 is rejected");
    }

    // MARK: - 端点与配置

    private static void endpoints() {
        for (String spec : new String[] {"https://example.test/v1", "https://example.test:8443/v1",
            "https://192.0.2.10/v1", "https://[2001:db8::1]/v1"}) {
            try {
                check(!RendezvousClient.endpoint(spec, false).isLoopbackHttp(), "endpoint: https accepted");
                check(!RendezvousClient.endpoint(spec, true).isLoopbackHttp(), "endpoint: https stays https");
            } catch (IllegalArgumentException error) {
                check(false, "endpoint: https accepted");
            }
        }
        try {
            check(RendezvousClient.endpoint("http://127.0.0.1:18787/v1", true).isLoopbackHttp(),
                "endpoint: loopback http with explicit opt-in");
        } catch (IllegalArgumentException error) {
            check(false, "endpoint: loopback http with explicit opt-in");
        }
        for (String spec : new String[] {"http://127.0.0.1/v1",
            "http://localhost:18787/v1", "http://[::1]:18787/v1", "http://127.0.0.2:18787/v1",
            "http://127.1:18787/v1", "http://2130706433:18787/v1", "http://127.0.0.1:18787/v2",
            "http://127.0.0.1:18787/v1?x=1", "http://127.0.0.1:18787/v1#f",
            "http://user:pass@127.0.0.1:18787/v1", "http://127.0.0.1:0/v1", "http://127.0.0.1:65536/v1",
            "http://127.0.0.1:18787/v1/", "http://127.0.0.1:18787//v1", "http://127.0.0.1:18787",
            "ftp://127.0.0.1:18787/v1", "https://example.test/v1?x=1", "https://example.test/v1#f",
            "https://user:pass@example.test/v1", "https://example.test/v1/", "https://example.test/",
            "https://example.test/v1/../v1", "https:///v1", "https://:443/v1", "not a url", "", " ",
            "https://example.test:0/v1", "https://example.test:70000/v1"}) {
            check(rejectsEndpoint(spec, false), "endpoint: rejected without loopback opt-in");
            check(rejectsEndpoint(spec, true), "endpoint: rejected with loopback opt-in");
        }
        check(rejectsEndpoint(null, true), "endpoint: null rejected");
        check("Endpoint[https]".equals(RendezvousClient.endpoint("https://example.test/v1", true).toString()),
            "endpoint: text hides the address");
        check("Endpoint[loopback-http]".equals(
            RendezvousClient.endpoint("http://127.0.0.1:18787/v1", true).toString()),
            "endpoint: loopback text hides the address");
    }

    private static void configuration() throws Exception {
        Harness h = harness();
        try {
            RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(h.stub.url(), true);
            RendezvousClient.Signer signer = h.fixture.signer;
            Presence.Clock clock = h.fixture.clock;
            Object[][] bad = {
                {null, ROUTE, signer, clock, 1000, 300},
                {endpoint, null, signer, clock, 1000, 300},
                {endpoint, ROUTE.toUpperCase(), signer, clock, 1000, 300},
                {endpoint, ROUTE.substring(1), signer, clock, 1000, 300},
                {endpoint, ROUTE + "0", signer, clock, 1000, 300},
                {endpoint, repeat("g", 64), signer, clock, 1000, 300},
                {endpoint, ROUTE, null, clock, 1000, 300},
                {endpoint, ROUTE, signer, null, 1000, 300},
                {endpoint, ROUTE, signer, clock, 99, 300},
                {endpoint, ROUTE, signer, clock, 1000, 99},
                {endpoint, ROUTE, signer, clock, 10001, 300},
                {endpoint, ROUTE, signer, clock, 1000, 10001},
            };
            for (Object[] item : bad) {
                boolean rejected = false;
                try {
                    new RendezvousClient((RendezvousClient.Endpoint) item[0], (String) item[1],
                        (RendezvousClient.Signer) item[2], (Presence.Clock) item[3], (Integer) item[4],
                        (Integer) item[5]);
                } catch (IllegalArgumentException error) {
                    rejected = error.getMessage().startsWith("rendezvous-client: invalid ")
                        && !error.getMessage().contains(ROUTE);
                }
                check(rejected, "configuration: invalid client is rejected");
            }
            new RendezvousClient(endpoint, ROUTE, signer, clock, 100, 100);
            new RendezvousClient(endpoint, ROUTE, signer, clock, 10000, 10000);
            check(true, "configuration: timeout bounds are inclusive");
            boolean signerRejected = false;
            try {
                RendezvousClient.presenceSigner(null, h.fixture.peers, h.fixture.target, clock);
            } catch (IllegalArgumentException error) {
                signerRejected = "rendezvous-client: invalid signer".equals(error.getMessage());
            }
            check(signerRejected, "configuration: signer needs key, store, target and clock");
        } finally {
            h.close();
        }
    }

    // MARK: - 正确请求

    private static void requestShape() throws Exception {
        Harness h = harness();
        try {
            FakeV1 fake = h.fake;
            fake.online(90000);
            expect(h.client.lookup(), RendezvousClient.Kind.ONLINE, "shape: first lookup");
            expect(h.client.lookup(), RendezvousClient.Kind.ONLINE, "shape: second lookup");
            expect(h.client.dial(), RendezvousClient.Kind.DIALED, "shape: dial");
            List<Request> requests = h.stub.requests;
            check(requests.size() == 6, "shape: every operation asks for a fresh challenge first");
            check(fake.challenges == 3 && fake.presences == 3 && fake.signals == 0, "shape: server view");
            check(fake.shapeErrors.isEmpty(), "shape: HTTP request line and headers: " + fake.shapeErrors);
            String[] actions = {"challenge", "presence", "challenge", "presence", "challenge", "presence"};
            String[] operations = {"lookup", "lookup", "dial"};
            List<String> ticketSessions = new ArrayList<>();
            for (int index = 0; index < requests.size(); index++) {
                Request request = requests.get(index);
                Map<String, Object> body = object(RendezvousWire.parseAny(request.body));
                String label = "shape: request " + index;
                check("POST".equals(request.method) && "/v1".equals(request.path), label + " line");
                check(("127.0.0.1:" + h.stub.port()).equals(request.headers.get("host")), label + " host");
                check("application/json".equals(request.headers.get("content-type")), label + " type");
                check(!request.headers.containsKey("origin"), label + " has no origin");
                check(ROUTE.equals(RendezvousWire.string(body, "id")), label + " route");
                check(actions[index].equals(RendezvousWire.string(body, "action")), label + " action");
                if (index % 2 == 0) {
                    RendezvousWire.fields(body, "id", "action", "operation");
                    check(operations[index / 2].equals(RendezvousWire.string(body, "operation")),
                        label + " operation");
                    ticketSessions.add(fake.issued.get(index / 2));
                } else {
                    RendezvousWire.fields(body, "id", "action", "packet");
                    Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(body, "packet"),
                        "protocol", "session", "role", "expiresAt", "signature", "message");
                    check("vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))
                        && "phone".equals(RendezvousWire.string(packet, "role")), label + " envelope");
                    check(ticketSessions.get(index / 2).equals(RendezvousWire.string(packet, "session"))
                        && RendezvousWire.integer(packet, "expiresAt") == NOW + Presence.CHALLENGE_TTL_MS,
                        label + " uses the fresh ticket");
                    byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
                    check(Arrays.equals(message, utf8("vcdirect-presence/1/" + operations[index / 2])),
                        label + " message");
                    byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
                    check(signature.length >= 8 && signature.length <= 72, label + " signature size");
                }
            }
            check(fake.issued.size() == 3 && !fake.issued.get(0).equals(fake.issued.get(1))
                && !fake.issued.get(1).equals(fake.issued.get(2)) && !fake.issued.get(0).equals(fake.issued.get(2)),
                "shape: challenges are distinct");
            check(h.fixture.signer.sessions.equals(fake.issued), "shape: signer signs each fresh challenge");
            check(h.fixture.signer.operations.equals(Arrays.asList(Presence.Operation.LOOKUP,
                Presence.Operation.LOOKUP, Presence.Operation.DIAL)), "shape: signer operations");
            check(h.fixture.signer.expiries.equals(Arrays.asList(NOW + Presence.CHALLENGE_TTL_MS,
                NOW + Presence.CHALLENGE_TTL_MS, NOW + Presence.CHALLENGE_TTL_MS)), "shape: signer deadlines");
        } finally {
            h.close();
        }
    }

    // MARK: - 轮询快照

    private static void snapshots() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            long lease = NOW + 90000;

            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease), "null")));
            RendezvousClient.Outcome online = h.client.lookup();
            expect(online, RendezvousClient.Kind.ONLINE, "snapshot: online");
            check(online.expiresAt() == lease && online.call() == null, "snapshot: online lease");

            h.fake.override = presenceReply(Reply.ok(snapshot("false", "0", "null")));
            RendezvousClient.Outcome offline = h.client.lookup();
            expect(offline, RendezvousClient.Kind.OFFLINE, "snapshot: offline");
            check(offline.expiresAt() == 0 && offline.call() == null, "snapshot: offline lease");

            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease),
                call(SESSION, Long.toString(CALL_EXPIRES), "null"))));
            RendezvousClient.Outcome ringing = h.client.lookup();
            expect(ringing, RendezvousClient.Kind.PENDING_CALL, "snapshot: pending call without description");
            check(ringing.expiresAt() == lease && ringing.call().session().equals(SESSION)
                && ringing.call().expiresAt() == CALL_EXPIRES
                && ringing.call().unverifiedDescription() == null, "snapshot: pending call fields");

            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease),
                call(SESSION, Long.toString(CALL_EXPIRES), null))));
            expect(h.client.lookup(), RendezvousClient.Kind.PENDING_CALL, "snapshot: packet key may be absent");

            byte[] message = bytes(300, 7);
            byte[] signature = bytes(70, 3);
            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease),
                call(SESSION, Long.toString(CALL_EXPIRES), packet("vcdirect/1", "mac", SESSION,
                    Long.toString(CALL_EXPIRES), base64(signature), base64(message))))));
            RendezvousClient.Outcome pending = h.client.lookup();
            expect(pending, RendezvousClient.Kind.PENDING_CALL, "snapshot: pending call with description");
            RendezvousClient.UnverifiedDescription description = pending.call().unverifiedDescription();
            check(Arrays.equals(description.unverifiedMessage(), message)
                && Arrays.equals(description.unverifiedSignature(), signature),
                "snapshot: raw bytes are preserved");
            byte[] copy = description.unverifiedMessage();
            copy[0] ^= 0x01;
            check(Arrays.equals(description.unverifiedMessage(), message), "snapshot: bytes are copied out");

            h.fake.override = presenceReply(Reply.ok("{\"call\":" + validCall() + ",\"expiresAt\":"
                + lease + ",\"online\":true}"));
            expect(h.client.lookup(), RendezvousClient.Kind.PENDING_CALL, "snapshot: key order is free");
            h.fake.override = presenceReply(Reply.ok(" { \"online\" : true , \"expiresAt\" : " + lease
                + " , \"call\" : " + call(SESSION, Long.toString(CALL_EXPIRES),
                packet("vcdirect\\u002f1", "mac", SESSION, Long.toString(CALL_EXPIRES), base64(signature),
                    base64(message))) + " } "));
            expect(h.client.lookup(), RendezvousClient.Kind.PENDING_CALL, "snapshot: JSON whitespace and escapes");

            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease),
                call(SESSION, Long.toString(NOW), "null"))));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.EXPIRED, "snapshot: call already expired");
            h.fake.override = presenceReply(Reply.ok(snapshot("true", Long.toString(lease),
                call(SESSION, Long.toString(NOW - 1), packet("vcdirect/1", "mac", SESSION,
                    Long.toString(NOW - 1), base64(bytes(8, 1)), base64(utf8("synthetic-offer")))))));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.EXPIRED,
                "snapshot: description already expired");
            h.fake.override = presenceReply(Reply.ok(snapshot("false", "0",
                call(SESSION, Long.toString(CALL_EXPIRES), "null"))));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED,
                "snapshot: no call while offline");
        } finally {
            h.close();
        }
    }

    // MARK: - 非法响应

    private static void malformed() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            String expires = Long.toString(CALL_EXPIRES);
            String sig = base64(bytes(8, 1));
            String msg = base64(utf8("synthetic-offer"));
            String[] bodies = {
                "", "{", "null", "[]", "42", "\"x\"", "{}", "true",
                "{\"online\":true,\"expiresAt\":1}",
                "{\"online\":true,\"expiresAt\":1,\"call\":null,\"extra\":1}",
                "{\"online\":\"true\",\"expiresAt\":1,\"call\":null}",
                "{\"online\":true,\"expiresAt\":\"1\",\"call\":null}",
                "{\"online\":true,\"expiresAt\":1.5,\"call\":null}",
                "{\"online\":true,\"expiresAt\":-1,\"call\":null}",
                "{\"online\":true,\"expiresAt\":1e3,\"call\":null}",
                "{\"online\":true,\"expiresAt\":01,\"call\":null}",
                "{\"online\":true,\"expiresAt\":9007199254740992,\"call\":null}",
                "{\"online\":true,\"expiresAt\":1,\"call\":null}{\"online\":true,\"expiresAt\":1,\"call\":null}",
                "{\"online\":true,\"online\":false,\"expiresAt\":1,\"call\":null}",
                "{\"online\":true,\"expiresAt\":1,\"call\":\"x\"}",
                "{\"online\":true,\"expiresAt\":1,\"call\":[]}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + SESSION + "\"}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + SESSION + "\",\"expiresAt\":1,\"x\":1}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + SESSION + "\",\"expiresAt\":\"1\"}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + SESSION.toUpperCase()
                    + "\",\"expiresAt\":1}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + SESSION.substring(1)
                    + "\",\"expiresAt\":1}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":\"" + repeat("z", 64)
                    + "\",\"expiresAt\":1}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":{\"session\":1,\"expiresAt\":1}}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1", "\"x\"") + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1", "[]") + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/2", "mac", SESSION, "1", sig, msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "phone", SESSION, "1", sig, msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "Mac", SESSION, "1", sig, msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", repeat("d", 64), "1", sig, msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "2", sig, msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", base64(bytes(7, 1)), msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", base64(bytes(73, 1)), msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", "AB==", msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", sig, "")) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", sig, base64(bytes(131073, 1)))) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", "1", msg)) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", sig, "1")) + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    "{\"protocol\":\"vcdirect/1\",\"role\":\"mac\",\"session\":\"" + SESSION
                        + "\",\"expiresAt\":1,\"signature\":\"" + sig + "\"}") + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    packet("vcdirect/1", "mac", SESSION, "1", sig, msg) + ",\"x\":1") + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, "1",
                    "{\"session\":\"" + SESSION + "\",\"expiresAt\":1,\"packet\":{\"protocol\":{\"a\":1},"
                        + "\"role\":\"mac\",\"session\":\"" + SESSION + "\",\"expiresAt\":1,"
                        + "\"signature\":\"" + sig + "\",\"message\":\"" + msg + "\"}}") + "}",
                "{\"online\":true,\"expiresAt\":1,\"call\":" + call(SESSION, expires, validPacket())
                    + ",\"call\":null}",
            };
            for (int index = 0; index < bodies.length; index++) {
                h.fake.override = presenceReply(Reply.ok(bodies[index]));
                expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "malformed: body " + index);
            }
            h.fake.override = presenceReply(Reply.raw(200, "application/json",
                new byte[] {'{', '"', 'o', 'n', 'l', 'i', 'n', 'e', '"', ':', '"', (byte) 0xc3, (byte) 0x28,
                    '"', '}'}, null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "malformed: invalid UTF-8");
        } finally {
            h.close();
        }
    }

    // MARK: - 拨号结果

    private static void dialResults() throws Exception {
        Harness h = harness();
        try {
            String expires = Long.toString(CALL_EXPIRES);
            h.fake.override = presenceReply(Reply.ok("{\"session\":\"" + SESSION + "\",\"expiresAt\":" + expires
                + "}"));
            RendezvousClient.Outcome dialed = h.client.dial();
            expect(dialed, RendezvousClient.Kind.DIALED, "dial: result");
            check(dialed.call().session().equals(SESSION) && dialed.call().expiresAt() == CALL_EXPIRES
                && dialed.call().unverifiedDescription() == null, "dial: session and deadline");

            h.fake.override = presenceReply(Reply.ok("{\"expiresAt\":" + expires + ",\"session\":\"" + SESSION
                + "\"}"));
            expect(h.client.dial(), RendezvousClient.Kind.DIALED, "dial: key order is free");
            h.fake.override = presenceReply(Reply.ok("{\"session\":\"" + SESSION + "\",\"expiresAt\":"
                + NOW + "}"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.EXPIRED, "dial: deadline already passed");
            for (String body : new String[] {"{}", "{\"session\":\"" + SESSION + "\"}",
                "{\"session\":\"" + SESSION + "\",\"expiresAt\":1,\"online\":true}",
                "{\"session\":\"" + SESSION.toUpperCase() + "\",\"expiresAt\":" + expires + "}",
                "{\"session\":\"" + SESSION + "\",\"expiresAt\":\"" + expires + "\"}",
                snapshot("true", expires, "null"), "{\"error\":\"rejected\"}"}) {
                h.fake.override = presenceReply(Reply.ok(body));
                expectFailure(h.client.dial(), RendezvousClient.Reason.MALFORMED, "dial: malformed " + body);
            }

            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"offline\"}"));
            expect(h.client.dial(), RendezvousClient.Kind.OFFLINE, "dial: offline");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"busy\"}"));
            expect(h.client.dial(), RendezvousClient.Kind.BUSY, "dial: busy");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"rejected\"}"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.REJECTED, "dial: rejected");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"too-many-challenges\"}"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.TOO_MANY_CHALLENGES, "dial: too many");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"teapot\"}"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.REJECTED, "dial: unknown error code");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":5}"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.MALFORMED, "dial: error code type");
            h.fake.override = presenceReply(Reply.status(400, "x"));
            expectFailure(h.client.dial(), RendezvousClient.Reason.MALFORMED, "dial: error body");

            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"offline\"}"));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.REJECTED, "lookup: refusal is a failure");
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"busy\"}"));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.REJECTED, "lookup: busy is a failure");
        } finally {
            h.close();
        }
    }

    // MARK: - 挑战核对

    private static void challenges() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            int signs = h.fixture.signer.sessions.size();
            int delivered = h.fake.delivered;
            String[] roles = {"mac", "MAC", "Mac", "", "phone "};
            String[] actions = {"dial", "register", "offline", "lookup ", "", "LOOKUP"};
            for (String role : roles) {
                h.fake.override = request -> Reply.ok("{\"session\":\"" + SESSION + "\",\"role\":\"" + role
                    + "\",\"action\":\"lookup\",\"expiresAt\":" + (NOW + 5000) + "}");
                expectFailure(h.client.lookup(), RendezvousClient.Reason.CHALLENGE, "challenge: role " + role);
            }
            for (String action : actions) {
                h.fake.override = request -> Reply.ok("{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                    + "\"action\":\"" + action + "\",\"expiresAt\":" + (NOW + 5000) + "}");
                expectFailure(h.client.lookup(), RendezvousClient.Reason.CHALLENGE, "challenge: action " + action);
            }
            for (long deadline : new long[] {NOW, NOW - 1, 0}) {
                h.fake.override = request -> Reply.ok("{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                    + "\"action\":\"lookup\",\"expiresAt\":" + deadline + "}");
                expectFailure(h.client.lookup(), RendezvousClient.Reason.EXPIRED, "challenge: deadline " + deadline);
            }
            h.fake.override = request -> Reply.ok("{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                + "\"action\":\"lookup\",\"expiresAt\":" + (NOW + Presence.CHALLENGE_TTL_MS + 1) + "}");
            expectFailure(h.client.lookup(), RendezvousClient.Reason.CHALLENGE, "challenge: deadline too far");
            h.fake.override = request -> Reply.ok("{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                + "\"action\":\"lookup\",\"expiresAt\":9007199254740991}");
            expectFailure(h.client.lookup(), RendezvousClient.Reason.CHALLENGE, "challenge: far future deadline");
            for (String session : new String[] {SESSION.toUpperCase(), SESSION.substring(1), repeat("z", 64),
                ""}) {
                h.fake.override = request -> Reply.ok("{\"session\":\"" + session + "\",\"role\":\"phone\","
                    + "\"action\":\"lookup\",\"expiresAt\":" + (NOW + 5000) + "}");
                expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "challenge: session format");
            }
            for (String body : new String[] {"{}", "{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                + "\"action\":\"lookup\"}", "{\"session\":\"" + SESSION + "\",\"role\":\"phone\","
                + "\"action\":\"lookup\",\"expiresAt\":" + (NOW + 5000) + ",\"x\":1}",
                "{\"session\":\"" + SESSION + "\",\"role\":\"phone\",\"action\":\"lookup\",\"expiresAt\":\""
                    + (NOW + 5000) + "\"}", "{\"session\":1,\"role\":\"phone\",\"action\":\"lookup\","
                + "\"expiresAt\":" + (NOW + 5000) + "}", "[]"}) {
                h.fake.override = request -> Reply.ok(body);
                expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "challenge: shape " + body);
            }
            h.fake.override = request -> Reply.status(400, "{\"error\":\"rejected\"}");
            expectFailure(h.client.lookup(), RendezvousClient.Reason.REJECTED, "challenge: rejected");
            h.fake.override = request -> Reply.status(400, "{\"error\":\"too-many-challenges\"}");
            expectFailure(h.client.lookup(), RendezvousClient.Reason.TOO_MANY_CHALLENGES,
                "challenge: too many");
            h.fake.override = request -> Reply.status(500, "{}");
            expectFailure(h.client.lookup(), RendezvousClient.Reason.STATUS, "challenge: server error");
            check(h.fixture.signer.sessions.size() == signs, "challenge: nothing is signed on a bad challenge");
            check(h.fake.delivered == delivered, "challenge: nothing is delivered on a bad challenge");

            h.fake.override = null;
            FakeClock serverClock = new FakeClock();
            serverClock.now = NOW - 20000;
            h.fake.now = serverClock;
            expectFailure(h.client.lookup(), RendezvousClient.Reason.EXPIRED, "challenge: local clock ran past");
            h.fixture.clock.now = -1;
            expectFailure(h.client.lookup(), RendezvousClient.Reason.IDENTITY, PresenceError.CLOCK,
                "challenge: invalid local clock");
            check(h.fixture.signer.sessions.size() == signs, "challenge: still nothing signed");

            h.fake.now = h.fixture.clock;
            h.fixture.clock.now = NOW;
            h.fake.override = request -> "challenge".equals(action(request))
                ? Reply.ok(ticket(SESSION, "phone", "lookup", NOW + Presence.CHALLENGE_TTL_MS)) : null;
            expectFailure(h.client.lookup(), RendezvousClient.Reason.REJECTED,
                "challenge: accepted at the deadline bound, then refused by the mailbox");
        } finally {
            h.close();
        }
    }

    // MARK: - 传输

    private static void transport() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            int[] hits = {0};
            Stub target = new Stub(request -> {
                hits[0]++;
                return Reply.ok(snapshot("true", "1", "null"));
            });
            try {
                for (int status : new int[] {301, 302, 303, 307, 308}) {
                    h.fake.override = presenceReply(Reply.raw(status, "application/json", utf8("{}"), target.url()));
                    expectFailure(h.client.lookup(), RendezvousClient.Reason.STATUS, "transport: redirect "
                        + status);
                }
                check(hits[0] == 0 && target.requests.isEmpty(), "transport: redirects are never followed");
            } finally {
                target.close();
            }
            for (int status : new int[] {201, 204, 401, 403, 404, 500, 503}) {
                h.fake.override = presenceReply(Reply.status(status, snapshot("true", "1", "null")));
                expectFailure(h.client.lookup(), RendezvousClient.Reason.STATUS, "transport: status " + status);
            }
            h.fake.override = presenceReply(Reply.raw(200, "text/html", utf8(snapshot("true", "1", "null")), null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "transport: wrong media type");
            h.fake.override = presenceReply(Reply.raw(200, null, utf8(snapshot("true", "1", "null")), null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "transport: missing media type");
            h.fake.override = presenceReply(Reply.raw(400, "text/plain", utf8("{\"error\":\"rejected\"}"), null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.MALFORMED, "transport: refusal media type");
            h.fake.override = presenceReply(Reply.raw(200, "Application/JSON; charset=utf-8",
                utf8(snapshot("true", "1", "null")), null));
            expect(h.client.lookup(), RendezvousClient.Kind.ONLINE, "transport: media type parameters");

            String padding = snapshot("true", "1", "null");
            byte[] exact = utf8(padding + repeat(" ", RendezvousClient.MAX_RESPONSE_BYTES - padding.length()));
            h.fake.override = presenceReply(Reply.raw(200, "application/json", exact, null));
            expect(h.client.lookup(), RendezvousClient.Kind.ONLINE, "transport: response at the size limit");
            byte[] over = new byte[RendezvousClient.MAX_RESPONSE_BYTES + 1];
            Arrays.fill(over, (byte) ' ');
            h.fake.override = presenceReply(Reply.raw(200, "application/json", over, null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.OVERSIZED, "transport: response too large");
            h.fake.override = presenceReply(Reply.raw(400, "application/json", over, null));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.OVERSIZED, "transport: refusal too large");

            h.fake.override = presenceReply(Reply.mode(Reply.HANG));
            long start = System.nanoTime();
            expectFailure(h.client.lookup(), RendezvousClient.Reason.TRANSPORT, "transport: read timeout");
            check((System.nanoTime() - start) / 1_000_000L < 2500, "transport: timeout is bounded");
            h.fake.override = presenceReply(Reply.mode(Reply.CLOSE));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.TRANSPORT, "transport: closed by peer");
            h.fake.override = presenceReply(Reply.mode(Reply.GARBAGE));
            expectFailure(h.client.lookup(), RendezvousClient.Reason.TRANSPORT, "transport: not HTTP");

            RendezvousClient secure = new RendezvousClient(
                RendezvousClient.endpoint("https://127.0.0.1:" + h.stub.port() + "/v1", false), ROUTE,
                h.fixture.signer, h.fixture.clock, 1000, 300);
            expectFailure(secure.lookup(), RendezvousClient.Reason.TRANSPORT,
                "transport: https never falls back to plain http");

            ServerSocket closed = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            int port = closed.getLocalPort();
            closed.close();
            RendezvousClient refused = new RendezvousClient(
                RendezvousClient.endpoint("http://127.0.0.1:" + port + "/v1", true), ROUTE, h.fixture.signer,
                h.fixture.clock, 1000, 300);
            expectFailure(refused.lookup(), RendezvousClient.Reason.TRANSPORT, "transport: connection refused");
            RendezvousClient unreachable = new RendezvousClient(
                RendezvousClient.endpoint("http://127.0.0.1:" + port + "/v1", true), ROUTE, h.fixture.signer,
                h.fixture.clock, 100, 100);
            expectFailure(unreachable.dial(), RendezvousClient.Reason.TRANSPORT,
                "transport: dial has the same limits");
        } finally {
            h.close();
        }
    }

    // MARK: - 身份不匹配

    private static void identity() throws Exception {
        Harness revoked = harness();
        try {
            revoked.fake.online(90000);
            expect(revoked.client.lookup(), RendezvousClient.Kind.ONLINE, "identity: baseline");
            int delivered = revoked.fake.delivered;
            int challenges = revoked.fake.challenges;
            revoked.fixture.peers.revoke(revoked.fixture.mac, NOW);
            expectFailure(revoked.client.lookup(), RendezvousClient.Reason.IDENTITY, PresenceError.REVOKED,
                "identity: revoked peer");
            expectFailure(revoked.client.dial(), RendezvousClient.Reason.IDENTITY, PresenceError.REVOKED,
                "identity: revoked peer on dial");
            check(revoked.fake.delivered == delivered && revoked.fake.challenges == challenges + 2,
                "identity: a refused signature never reaches the mailbox");
        } finally {
            revoked.close();
        }

        Harness repaired = harness();
        try {
            repaired.fake.online(90000);
            repaired.fixture.peers.revoke(repaired.fixture.mac, NOW);
            repaired.fixture.peers.repair(repaired.fixture.mac, "Mac", NOW + 1);
            expectFailure(repaired.client.lookup(), RendezvousClient.Reason.IDENTITY, PresenceError.PEER_CHANGED,
                "identity: re-paired peer");
        } finally {
            repaired.close();
        }

        Harness replaced = harness();
        try {
            replaced.fake.online(90000);
            replaced.fixture.backend.replace();
            expectFailure(replaced.client.lookup(), RendezvousClient.Reason.IDENTITY,
                PresenceError.LOCAL_KEY_CHANGED, "identity: local key replaced");
        } finally {
            replaced.close();
        }

        Harness generation = harness();
        try {
            generation.fake.online(90000);
            generation.fixture.peers.pair(DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic())),
                "Other", NOW);
            expectFailure(generation.client.lookup(), RendezvousClient.Reason.IDENTITY,
                PresenceError.GENERATION_CHANGED, "identity: store generation changed");
        } finally {
            generation.close();
        }

        Harness h = harness();
        try {
            h.fake.online(90000);
            RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(h.stub.url(), true);
            Fixture f = h.fixture;
            int delivered = h.fake.delivered;
            h.fake.override = request -> {
                if (!"challenge".equals(action(request))) return null;
                try {
                    Map<String, Object> body = object(RendezvousWire.parseAny(request.body));
                    return Reply.ok(ticket(SESSION, "phone", RendezvousWire.string(body, "operation"),
                        NOW + 5000));
                } catch (RendezvousWire.WireException error) {
                    return null;
                }
            };

            RendezvousClient unknownRoute = new RendezvousClient(endpoint, OTHER_ROUTE, f.signer, f.clock);
            expectFailure(unknownRoute.lookup(), RendezvousClient.Reason.REJECTED, "identity: unknown route");
            expectFailure(unknownRoute.dial(), RendezvousClient.Reason.REJECTED, "identity: unknown route on dial");
            check(h.fake.delivered == delivered + 2, "identity: unknown route is refused by the mailbox");

            RendezvousClient.Signer[] wrong = {
                (operation, session, expiresAt) -> Presence.sign(f.local, f.peers, f.target,
                    operation == Presence.Operation.LOOKUP ? Presence.Operation.DIAL : Presence.Operation.LOOKUP,
                    session, expiresAt, f.clock),
                (operation, session, expiresAt) -> Presence.sign(f.local, f.peers, f.target, operation,
                    repeat("e", 64), expiresAt, f.clock),
                (operation, session, expiresAt) -> Presence.sign(f.local, f.peers, f.target, operation, session,
                    expiresAt + 1, f.clock),
                (operation, session, expiresAt) -> null,
            };
            String[] labels = {"other operation", "other challenge", "other deadline", "no envelope"};
            for (int index = 0; index < wrong.length; index++) {
                RendezvousClient client = new RendezvousClient(endpoint, ROUTE, wrong[index], f.clock);
                expectFailure(client.lookup(), RendezvousClient.Reason.IDENTITY, null,
                    "identity: signer returned " + labels[index]);
            }
            check(h.fake.delivered == delivered + 2, "identity: a mismatched envelope is never delivered");
        } finally {
            h.close();
        }
    }

    // MARK: - 提交本端描述

    private static void submit() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            RendezvousClient.Call call = h.client.dial().call();
            check(call != null, "submit: dial first");

            byte[] message = utf8("synthetic-answer");
            byte[] signature = signWith(h.fixture.macPair, utf8("unrelated"));
            check(h.client.submit(null, message, signature).isFailed(), "submit: null call");
            check(h.client.submit(call, null, signature).isFailed(), "submit: null message");
            check(h.client.submit(call, message, null).isFailed(), "submit: null signature");
            check(h.client.submit(call, new byte[0], signature).isFailed(), "submit: empty message");
            check(h.client.submit(call, new byte[131073], signature).isFailed(), "submit: message too large");
            check(h.client.submit(call, message, new byte[7]).isFailed(), "submit: signature too short");
            check(h.client.submit(call, message, new byte[73]).isFailed(), "submit: signature too long");
            check(h.fake.signals == 0, "submit: invalid input never reaches the mailbox");

            expectFailure(h.client.submit(call, message, signature), RendezvousClient.Reason.REJECTED,
                "submit: signature is checked by the mailbox");
            check(h.fake.phoneMessage == null, "submit: a bad signature is not stored");

            byte[] large = bytes(131072, 5);
            byte[] largeInput = SignalInput.encode(h.fixture.mac, h.fixture.localKey, SignalInput.ROLE_PHONE,
                call.session(), call.expiresAt(), large);
            expect(h.client.submit(call, large, h.fixture.local.sign(largeInput)), RendezvousClient.Kind.ACCEPTED,
                "submit: largest message");
            check(Arrays.equals(RendezvousWire.unbase64(h.fake.phoneMessage), large)
                && h.fake.shapeErrors.isEmpty(), "submit: raw bytes reach the mailbox");

            h.fake.override = presenceReply(Reply.ok("{\"accepted\":true}"));
            expect(h.client.submit(call, message, signature), RendezvousClient.Kind.ACCEPTED,
                "submit: accepted");
            for (String body : new String[] {"{\"accepted\":false}", "{\"accepted\":1}", "{}", "true",
                "{\"accepted\":true,\"x\":1}", ""}) {
                h.fake.override = presenceReply(Reply.ok(body));
                expectFailure(h.client.submit(call, message, signature), RendezvousClient.Reason.MALFORMED,
                    "submit: malformed " + body);
            }
            h.fake.override = presenceReply(Reply.status(400, "{\"error\":\"rejected\"}"));
            expectFailure(h.client.submit(call, message, signature), RendezvousClient.Reason.REJECTED,
                "submit: rejected");
            h.fake.override = presenceReply(Reply.status(500, "{}"));
            expectFailure(h.client.submit(call, message, signature), RendezvousClient.Reason.STATUS,
                "submit: server error");
        } finally {
            h.close();
        }
    }

    // MARK: - 不泄露

    private static void secrecy() throws Exception {
        Harness h = harness();
        try {
            h.fake.online(90000);
            RendezvousClient.Outcome dialed = h.client.dial();
            byte[] message = utf8("synthetic-offer-bytes");
            h.fake.macOffer(message);
            RendezvousClient.Outcome pending = h.client.lookup();
            RendezvousClient.Call call = pending.call();
            byte[] signature = call.unverifiedDescription().unverifiedSignature();
            h.fake.override = presenceReply(Reply.ok("{\"online\":true,\"expiresAt\":1,\"call\":" + validCall()
                + ",\"leak\":\"" + SESSION + "\"}"));
            RendezvousClient.Outcome failedOutcome = h.client.lookup();
            String[] texts = {h.client.toString(), dialed.toString(), pending.toString(), call.toString(),
                call.unverifiedDescription().toString(), failedOutcome.toString(),
                RendezvousClient.endpoint(h.stub.url(), true).toString()};
            String[] secrets = {ROUTE, call.session(), base64(message), hex(signature), base64(signature),
                h.stub.url()};
            for (String text : texts) {
                for (String secret : secrets) {
                    check(!text.contains(secret), "secrecy: text omits identifiers, bytes and the address");
                }
            }
            String callText = "Call[expiresAt=" + call.expiresAt() + ", description=unverified]";
            check(callText.equals(call.toString()), "secrecy: call text is fixed");
            check("RendezvousClient[loopback-http]".equals(h.client.toString()), "secrecy: client text is fixed");
            check("Outcome[FAILED, MALFORMED]".equals(failedOutcome.toString()), "secrecy: failure text is fixed");
        } finally {
            h.close();
        }
    }

    // MARK: - 与 SignedDescription 联动的完整一轮

    private static String host(int n) {
        return "candidate:" + n + " 1 udp 2122260223 192.0.2.10 " + (50000 + n) + " typ host";
    }

    private static String sdp(String... candidates) {
        StringBuilder text = new StringBuilder("v=0\r\no=- 1 2 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n"
            + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:AbC1\r\n");
        for (String candidate : candidates) text.append("a=").append(candidate).append(CRLF);
        return text.toString();
    }

    private static void session() throws Exception {
        Harness h = harness();
        try {
            Fixture f = h.fixture;
            FakeV1 fake = h.fake;

            expect(h.client.lookup(), RendezvousClient.Kind.OFFLINE, "session: lookup while offline");
            expect(h.client.dial(), RendezvousClient.Kind.OFFLINE, "session: dial while offline");

            fake.online(90000);
            RendezvousClient.Outcome online = h.client.lookup();
            expect(online, RendezvousClient.Kind.ONLINE, "session: lookup while online");
            check(online.expiresAt() == NOW + 90000, "session: lease deadline");

            RendezvousClient.Outcome dialed = h.client.dial();
            expect(dialed, RendezvousClient.Kind.DIALED, "session: dial");
            RendezvousClient.Call call = dialed.call();
            check(RendezvousWire.isId(call.session()) && call.expiresAt() == NOW + 30000
                && call.unverifiedDescription() == null, "session: dial result");
            expect(h.client.dial(), RendezvousClient.Kind.BUSY, "session: second dial is busy");
            RendezvousClient.Outcome ringing = h.client.lookup();
            expect(ringing, RendezvousClient.Kind.PENDING_CALL, "session: pending call");
            check(ringing.call().session().equals(call.session()) && ringing.call().expiresAt() == NOW + 30000
                && ringing.call().unverifiedDescription() == null, "session: pending call fields");

            String offerText = sdp(host(1));
            byte[] offer = SignedDescription.message(offerText, SignedDescription.SEQUENCE, call.session());
            fake.macOffer(offer);
            RendezvousClient.Outcome pending = h.client.lookup();
            expect(pending, RendezvousClient.Kind.PENDING_CALL, "session: pending call with offer");
            RendezvousClient.UnverifiedDescription unverified = pending.call().unverifiedDescription();
            check(Arrays.equals(unverified.unverifiedMessage(), offer)
                && Arrays.equals(unverified.unverifiedSignature(),
                RendezvousWire.unbase64(fake.macSignature)), "session: offer bytes are preserved");

            // 客户端没有验签：改动一个字节或换成手机自己签的包，都由 SignedDescription 拒绝。
            byte[] tampered = unverified.unverifiedMessage();
            tampered[0] ^= 0x01;
            check(rejectedOffer(f, call, tampered, unverified.unverifiedSignature(), "bad-signature"),
                "session: tampered offer is refused by SignedDescription");
            byte[] phoneInput = SignalInput.encode(f.mac, f.localKey, SignalInput.ROLE_PHONE, call.session(),
                call.expiresAt(), offer);
            check(rejectedOffer(f, call, offer, f.local.sign(phoneInput), "wrong-role"),
                "session: phone-signed offer is refused by SignedDescription");

            SignedDescription description = new SignedDescription(f.mac, f.localKey, call.session(),
                call.expiresAt(), () -> f.clock.now);
            SignedDescription.Offer verified = description.receiveOffer(unverified.unverifiedMessage(),
                unverified.unverifiedSignature());
            check(offerText.equals(verified.sdp()) && verified.seq() == SignedDescription.SEQUENCE,
                "session: verified offer");
            SignedDescription.Envelope answer = description.signAnswer(f.local, sdp(host(2)));
            expect(h.client.submit(pending.call(), answer.message(), answer.signature()),
                RendezvousClient.Kind.ACCEPTED, "session: answer accepted");
            check(Arrays.equals(RendezvousWire.unbase64(fake.phoneMessage), answer.message())
                && fake.shapeErrors.isEmpty(), "session: answer bytes reach the mailbox");
            expectFailure(h.client.submit(pending.call(), answer.message(), answer.signature()),
                RendezvousClient.Reason.REJECTED, "session: a second answer is refused");

            f.clock.now = NOW + 30000;
            expect(h.client.lookup(), RendezvousClient.Kind.ONLINE, "session: expired call disappears");
            expectFailure(h.client.submit(call, answer.message(), answer.signature()),
                RendezvousClient.Reason.REJECTED, "session: old call cannot be reused");
            f.clock.now = NOW + 90000;
            expect(h.client.lookup(), RendezvousClient.Kind.OFFLINE, "session: expired lease");

            f.clock.now = NOW + 200000;
            fake.online(10000);
            RendezvousClient.Outcome shortDial = h.client.dial();
            expect(shortDial, RendezvousClient.Kind.DIALED, "session: dial near lease end");
            check(shortDial.call().expiresAt() == NOW + 210000, "session: deadline is bounded by the lease");
            expect(h.client.lookup(), RendezvousClient.Kind.PENDING_CALL, "session: still pending");
            f.clock.now = NOW + 210000;
            expect(h.client.lookup(), RendezvousClient.Kind.OFFLINE, "session: lease and call end together");
        } finally {
            h.close();
        }
    }

    // MARK: - 路由登记：正确请求

    private static void enrollShape() throws Exception {
        Harness h = harness();
        try {
            FakeV1 fake = h.fake;
            Fixture f = h.fixture;
            fake.openRound(ROUND, ROUND_EXPIRES);
            int before = h.stub.requests.size();

            RendezvousClient.Enrollment.Result agreed = h.enrollment.agree(ROUND, ROUND_EXPIRES);
            expect(agreed, RendezvousClient.Enrollment.State.AGREED, "enroll: agree");
            check(!agreed.complete() && agreed.route() == null, "enroll: not complete before the Mac agrees");
            check(h.stub.requests.size() == before + 1, "enroll: one request, no challenge round trip");
            Request request = h.stub.requests.get(before);
            check("POST".equals(request.method) && "/v1".equals(request.path)
                && ("127.0.0.1:" + h.stub.port()).equals(request.headers.get("host"))
                && "application/json".equals(request.headers.get("content-type"))
                && !request.headers.containsKey("origin"), "enroll: HTTP request line and headers");
            Map<String, Object> body = object(RendezvousWire.parseAny(request.body));
            // 恰好两个键：没有路由标识，也没有 action。
            RendezvousWire.fields(body, "op", "packet");
            check("enroll-agree".equals(RendezvousWire.string(body, "op")), "enroll: agree op");
            Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(body, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            check("vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))
                && "phone".equals(RendezvousWire.string(packet, "role"))
                && ROUND.equals(RendezvousWire.string(packet, "session"))
                && RendezvousWire.integer(packet, "expiresAt") == ROUND_EXPIRES, "enroll: agree envelope");
            byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
            byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
            check(Arrays.equals(message, utf8("vcdirect-enroll/1/agree")), "enroll: agree message is exact ASCII");
            check(signature.length >= 8 && signature.length <= 72
                && fake.verify("phone", ROUND, ROUND_EXPIRES, message, signature),
                "enroll: agree signature verifies over the round");
            check(f.enrollmentSigner.actions.equals(Arrays.asList(Presence.EnrollAction.AGREE))
                && f.enrollmentSigner.sessions.equals(Arrays.asList(ROUND))
                && f.enrollmentSigner.expiries.equals(Arrays.asList(ROUND_EXPIRES)),
                "enroll: signer signs the round it was given");
            check(fake.enrolled == 1 && fake.shapeErrors.isEmpty(), "enroll: mailbox view after agree");

            RendezvousClient.Enrollment.Result pending = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            expect(pending, RendezvousClient.Enrollment.State.PENDING, "enroll: poll before the Mac agrees");
            check(pending.route() == null && !pending.complete(), "enroll: pending carries nothing");
            Map<String, Object> pollBody = object(RendezvousWire.parseAny(h.stub.requests.get(before + 1).body));
            RendezvousWire.fields(pollBody, "op", "packet");
            Map<String, Object> pollPacket = RendezvousWire.fields(RendezvousWire.value(pollBody, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            check("enroll-poll".equals(RendezvousWire.string(pollBody, "op"))
                && Arrays.equals(RendezvousWire.unbase64(RendezvousWire.string(pollPacket, "message")),
                utf8("vcdirect-enroll/1/poll")), "enroll: poll op and message");

            fake.macAgreed = true;
            RendezvousClient.Enrollment.Result routed = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            expect(routed, RendezvousClient.Enrollment.State.ROUTE, "enroll: route after both agree");
            check(fake.enrolledRoute.equals(routed.route()) && RendezvousWire.isId(routed.route()),
                "enroll: route is the one the mailbox assigned");
            check(h.stub.requests.size() == before + 3 && fake.enrolled == 3 && fake.shapeErrors.isEmpty(),
                "enroll: one request per operation");

            expectEnrollFailure(h.enrollment.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.REJECTED,
                "enroll: agreeing twice is refused");
            expectEnrollFailure(h.enrollment.poll(repeat("f", 64), ROUND_EXPIRES),
                RendezvousClient.Reason.REJECTED, "enroll: unknown round");
            String second = repeat("e", 64);
            fake.openRound(second, ROUND_EXPIRES);
            expectEnrollFailure(h.enrollment.poll(second, ROUND_EXPIRES), RendezvousClient.Reason.REJECTED,
                "enroll: poll needs the phone's own agreement");
            RendezvousClient.Enrollment.Result complete = h.enrollment.agree(second, ROUND_EXPIRES);
            expect(complete, RendezvousClient.Enrollment.State.AGREED, "enroll: agree on a second round");
            check(complete.complete(), "enroll: complete once the Mac has agreed");
            expect(h.enrollment.poll(second, ROUND_EXPIRES), RendezvousClient.Enrollment.State.ROUTE,
                "enroll: second round has its own route");
            check(fake.enrolledRoute.equals(h.enrollment.poll(second, ROUND_EXPIRES).route()),
                "enroll: route is stable across polls");

            // 服务端时钟已过期限：请求到达时被拒，客户端不能把它当成成功。
            FakeClock ahead = new FakeClock();
            ahead.now = ROUND_EXPIRES;
            fake.now = ahead;
            expectEnrollFailure(h.enrollment.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.REJECTED,
                "enroll: round expired at the mailbox");
        } finally {
            h.close();
        }
    }

    // MARK: - 路由登记：响应

    private static void enrollResponses() throws Exception {
        Harness h = harness();
        try {
            h.fake.openRound(ROUND, ROUND_EXPIRES);
            int before = h.stub.requests.size();
            String route = repeat("9", 64);

            String[] agreeBodies = {"{\"agreed\":true,\"complete\":false}",
                "{\"agreed\":true,\"complete\":true}", " { \"complete\" : true , \"agreed\" : true } "};
            boolean[] completes = {false, true, true};
            for (int index = 0; index < agreeBodies.length; index++) {
                h.fake.override = enrollReply(Reply.ok(agreeBodies[index]));
                RendezvousClient.Enrollment.Result result = h.enrollment.agree(ROUND, ROUND_EXPIRES);
                expect(result, RendezvousClient.Enrollment.State.AGREED, "enroll: agree response " + index);
                check(result.complete() == completes[index] && result.route() == null,
                    "enroll: agree complete flag " + index);
            }
            String[] agreeBad = {"{\"agreed\":false,\"complete\":true}", "{\"agreed\":true,\"complete\":1}",
                "{\"agreed\":true,\"complete\":\"true\"}", "{\"agreed\":true}", "{\"complete\":true}",
                "{\"agreed\":true,\"complete\":true,\"route\":\"" + route + "\"}",
                "{\"agreed\":1,\"complete\":true}", "{\"agreed\":null,\"complete\":true}",
                "{\"pending\":true}", "{\"route\":\"" + route + "\"}", "{}", "true", "",
                "{\"agreed\":true,\"complete\":true}{\"agreed\":true,\"complete\":true}",
                "{\"agreed\":true,\"agreed\":true,\"complete\":true}", "{\"agreed\":true,\"complete\":null}"};
            for (int index = 0; index < agreeBad.length; index++) {
                h.fake.override = enrollReply(Reply.ok(agreeBad[index]));
                expectEnrollFailure(h.enrollment.agree(ROUND, ROUND_EXPIRES),
                    RendezvousClient.Reason.MALFORMED, "enroll: malformed agree response " + index);
            }

            h.fake.override = enrollReply(Reply.ok("{\"pending\":true}"));
            expect(h.enrollment.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Enrollment.State.PENDING,
                "enroll: pending response");
            h.fake.override = enrollReply(Reply.ok("{\"route\":\"" + route + "\"}"));
            RendezvousClient.Enrollment.Result routed = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            expect(routed, RendezvousClient.Enrollment.State.ROUTE, "enroll: route response");
            check(route.equals(routed.route()), "enroll: route is returned exactly");
            h.fake.override = enrollReply(Reply.ok(" { \"route\" : \"" + route + "\" } "));
            check(route.equals(h.enrollment.poll(ROUND, ROUND_EXPIRES).route()), "enroll: route with whitespace");
            String[] pollBad = {"{\"pending\":false}", "{\"pending\":1}", "{\"pending\":null}",
                "{\"pending\":true,\"route\":\"" + route + "\"}",
                "{\"route\":\"" + repeat("ab", 32).toUpperCase() + "\"}",
                "{\"route\":\"" + route.substring(1) + "\"}",
                "{\"route\":\"" + route + "0\"}", "{\"route\":\"" + repeat("z", 64) + "\"}",
                "{\"route\":1}", "{\"route\":null}", "{\"route\":[\"" + route + "\"]}", "{}",
                "{\"agreed\":true,\"complete\":true}", "{\"route\":\"" + route + "\",\"x\":1}",
                "{\"pending\":true,\"x\":1}", "{\"route\":\"" + route + "\"}{\"route\":\"" + route + "\"}"};
            for (int index = 0; index < pollBad.length; index++) {
                h.fake.override = enrollReply(Reply.ok(pollBad[index]));
                expectEnrollFailure(h.enrollment.poll(ROUND, ROUND_EXPIRES),
                    RendezvousClient.Reason.MALFORMED, "enroll: malformed poll response " + index);
            }

            Object[][] statuses = {
                {Reply.status(400, "{\"error\":\"rejected\"}"), RendezvousClient.Reason.REJECTED},
                {Reply.status(400, "{\"error\":\"too-many-challenges\"}"),
                    RendezvousClient.Reason.TOO_MANY_CHALLENGES},
                {Reply.status(400, "{\"error\":\"too-many-pairs\"}"), RendezvousClient.Reason.REJECTED},
                {Reply.status(400, "{\"error\":\"not-agreed\"}"), RendezvousClient.Reason.REJECTED},
                {Reply.status(400, "{\"error\":5}"), RendezvousClient.Reason.MALFORMED},
                {Reply.status(400, "x"), RendezvousClient.Reason.MALFORMED},
                {Reply.status(500, "{}"), RendezvousClient.Reason.STATUS},
                {Reply.status(204, "{}"), RendezvousClient.Reason.STATUS},
                {Reply.raw(302, "application/json", utf8("{}"), "http://127.0.0.1:1/v1"),
                    RendezvousClient.Reason.STATUS},
                {Reply.raw(200, "text/html", utf8("{\"pending\":true}"), null),
                    RendezvousClient.Reason.MALFORMED},
                {Reply.mode(Reply.HANG), RendezvousClient.Reason.TRANSPORT},
                {Reply.mode(Reply.CLOSE), RendezvousClient.Reason.TRANSPORT},
                {Reply.mode(Reply.GARBAGE), RendezvousClient.Reason.TRANSPORT},
            };
            for (int index = 0; index < statuses.length; index++) {
                h.fake.override = enrollReply((Reply) statuses[index][0]);
                expectEnrollFailure(h.enrollment.poll(ROUND, ROUND_EXPIRES),
                    (RendezvousClient.Reason) statuses[index][1], "enroll: transport and status " + index);
            }
            byte[] over = new byte[RendezvousClient.MAX_RESPONSE_BYTES + 1];
            Arrays.fill(over, (byte) ' ');
            h.fake.override = enrollReply(Reply.raw(200, "application/json", over, null));
            expectEnrollFailure(h.enrollment.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.OVERSIZED,
                "enroll: response too large");

            int calls = agreeBodies.length + agreeBad.length + 3 + pollBad.length + statuses.length + 1;
            check(h.stub.requests.size() == before + calls, "enroll: every operation is exactly one request");

            ServerSocket closed = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            int port = closed.getLocalPort();
            closed.close();
            RendezvousClient.Enrollment refused = RendezvousClient.enrollment(
                RendezvousClient.endpoint("http://127.0.0.1:" + port + "/v1", true), h.fixture.enrollmentSigner,
                h.fixture.clock, 1000, 300);
            expectEnrollFailure(refused.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.TRANSPORT,
                "enroll: connection refused");
            RendezvousClient.Enrollment secure = RendezvousClient.enrollment(
                RendezvousClient.endpoint("https://127.0.0.1:" + h.stub.port() + "/v1", false),
                h.fixture.enrollmentSigner, h.fixture.clock, 1000, 300);
            expectEnrollFailure(secure.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.TRANSPORT,
                "enroll: https never falls back to plain http");
        } finally {
            h.close();
        }
    }

    // MARK: - 路由登记：挑战核对

    private static void enrollChallenges() throws Exception {
        Harness h = harness();
        try {
            h.fake.openRound(ROUND, ROUND_EXPIRES);
            int signs = h.fixture.enrollmentSigner.sessions.size();
            int sent = h.fake.enrolled;
            for (String session : new String[] {null, "", ROUND.toUpperCase(), ROUND.substring(1), ROUND + "0",
                repeat("z", 64), repeat("0", 63) + "/"}) {
                expectEnrollFailure(h.enrollment.agree(session, ROUND_EXPIRES),
                    RendezvousClient.Reason.CHALLENGE, "enroll: challenge format");
                expectEnrollFailure(h.enrollment.poll(session, ROUND_EXPIRES),
                    RendezvousClient.Reason.CHALLENGE, "enroll: challenge format on poll");
            }
            for (long deadline : new long[] {NOW, NOW - 1, 0}) {
                expectEnrollFailure(h.enrollment.agree(ROUND, deadline), RendezvousClient.Reason.EXPIRED,
                    "enroll: deadline already passed");
            }
            expectEnrollFailure(h.enrollment.poll(ROUND, NOW + Presence.ENROLL_TTL_MS + 1),
                RendezvousClient.Reason.CHALLENGE, "enroll: deadline beyond 15000 ms");
            expectEnrollFailure(h.enrollment.agree(ROUND, Long.MAX_VALUE), RendezvousClient.Reason.CHALLENGE,
                "enroll: far future deadline");
            h.fixture.clock.now = -1;
            expectEnrollFailure(h.enrollment.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.IDENTITY,
                PresenceError.CLOCK, "enroll: invalid local clock");
            check(h.fixture.enrollmentSigner.sessions.size() == signs, "enroll: nothing is signed on a bad round");
            check(h.fake.enrolled == sent, "enroll: nothing is delivered on a bad round");

            h.fixture.clock.now = NOW;
            expect(h.enrollment.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Enrollment.State.AGREED,
                "enroll: accepted at the 15000 ms bound");
            h.fixture.clock.now = ROUND_EXPIRES;
            expectEnrollFailure(h.enrollment.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.EXPIRED,
                "enroll: local clock ran past the deadline");
            h.fixture.clock.now = NOW;
            expect(h.enrollment.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Enrollment.State.PENDING,
                "enroll: the same round is still live");
        } finally {
            h.close();
        }
    }

    // MARK: - 路由登记：身份不匹配

    private static void enrollIdentity() throws Exception {
        Harness revoked = harness();
        try {
            revoked.fake.openRound(ROUND, ROUND_EXPIRES);
            expect(revoked.enrollment.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Enrollment.State.AGREED,
                "enroll identity: baseline");
            int sent = revoked.fake.enrolled;
            revoked.fixture.peers.revoke(revoked.fixture.mac, NOW);
            expectEnrollFailure(revoked.enrollment.agree(ROUND, ROUND_EXPIRES),
                RendezvousClient.Reason.IDENTITY, PresenceError.REVOKED, "enroll identity: revoked peer");
            expectEnrollFailure(revoked.enrollment.poll(ROUND, ROUND_EXPIRES),
                RendezvousClient.Reason.IDENTITY, PresenceError.REVOKED, "enroll identity: revoked peer on poll");
            check(revoked.fake.enrolled == sent, "enroll identity: a refused signature is never delivered");
        } finally {
            revoked.close();
        }

        Harness repaired = harness();
        try {
            repaired.fake.openRound(ROUND, ROUND_EXPIRES);
            repaired.fixture.peers.revoke(repaired.fixture.mac, NOW);
            repaired.fixture.peers.repair(repaired.fixture.mac, "Mac", NOW + 1);
            expectEnrollFailure(repaired.enrollment.agree(ROUND, ROUND_EXPIRES),
                RendezvousClient.Reason.IDENTITY, PresenceError.PEER_CHANGED, "enroll identity: re-paired peer");
        } finally {
            repaired.close();
        }

        Harness replaced = harness();
        try {
            replaced.fake.openRound(ROUND, ROUND_EXPIRES);
            replaced.fixture.backend.replace();
            expectEnrollFailure(replaced.enrollment.poll(ROUND, ROUND_EXPIRES),
                RendezvousClient.Reason.IDENTITY, PresenceError.LOCAL_KEY_CHANGED,
                "enroll identity: local key replaced");
            check(replaced.fake.enrolled == 0, "enroll identity: replaced key never reaches the mailbox");
        } finally {
            replaced.close();
        }

        Harness generation = harness();
        try {
            generation.fake.openRound(ROUND, ROUND_EXPIRES);
            generation.fixture.peers.pair(DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic())),
                "Other", NOW);
            expectEnrollFailure(generation.enrollment.agree(ROUND, ROUND_EXPIRES),
                RendezvousClient.Reason.IDENTITY, PresenceError.GENERATION_CHANGED,
                "enroll identity: store generation changed");
        } finally {
            generation.close();
        }

        Harness h = harness();
        try {
            h.fake.openRound(ROUND, ROUND_EXPIRES);
            Fixture f = h.fixture;
            RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(h.stub.url(), true);
            int sent = h.fake.enrolled;
            RendezvousClient.EnrollmentSigner[] wrong = {
                (action, session, expiresAt) -> Presence.signEnrollment(f.local, f.peers, f.target,
                    action == Presence.EnrollAction.AGREE ? Presence.EnrollAction.POLL
                        : Presence.EnrollAction.AGREE, session, expiresAt, f.clock),
                (action, session, expiresAt) -> Presence.signEnrollment(f.local, f.peers, f.target, action,
                    repeat("e", 64), expiresAt, f.clock),
                (action, session, expiresAt) -> Presence.signEnrollment(f.local, f.peers, f.target, action,
                    session, expiresAt - 1, f.clock),
                // 在线登记的消息不能当作登记信封：客户端不接受任何别的字节。
                (action, session, expiresAt) -> Presence.sign(f.local, f.peers, f.target,
                    Presence.Operation.LOOKUP, session, expiresAt, f.clock),
                (action, session, expiresAt) -> Presence.sign(f.local, f.peers, f.target,
                    Presence.Operation.DIAL, session, expiresAt, f.clock),
                (action, session, expiresAt) -> null,
            };
            String[] labels = {"other action", "other round", "other deadline", "presence lookup message",
                "presence dial message", "no envelope"};
            for (int index = 0; index < wrong.length; index++) {
                RendezvousClient.Enrollment client = RendezvousClient.enrollment(endpoint, wrong[index],
                    f.clock);
                expectEnrollFailure(client.agree(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.IDENTITY, null,
                    "enroll identity: signer returned " + labels[index]);
                expectEnrollFailure(client.poll(ROUND, ROUND_EXPIRES), RendezvousClient.Reason.IDENTITY, null,
                    "enroll identity: signer returned " + labels[index] + " on poll");
            }
            check(h.fake.enrolled == sent, "enroll identity: a mismatched envelope is never delivered");

            Object[][] bad = {{null, f.enrollmentSigner, f.clock, 1000, 300},
                {endpoint, null, f.clock, 1000, 300}, {endpoint, f.enrollmentSigner, null, 1000, 300},
                {endpoint, f.enrollmentSigner, f.clock, 99, 300},
                {endpoint, f.enrollmentSigner, f.clock, 1000, 99},
                {endpoint, f.enrollmentSigner, f.clock, 10001, 300},
                {endpoint, f.enrollmentSigner, f.clock, 1000, 10001}};
            for (Object[] item : bad) {
                boolean rejected = false;
                try {
                    RendezvousClient.enrollment((RendezvousClient.Endpoint) item[0],
                        (RendezvousClient.EnrollmentSigner) item[1], (Presence.Clock) item[2],
                        (Integer) item[3], (Integer) item[4]);
                } catch (IllegalArgumentException error) {
                    rejected = error.getMessage().startsWith("rendezvous-client: invalid ")
                        && !error.getMessage().contains(ROUND);
                }
                check(rejected, "enroll identity: invalid enrollment client is rejected");
            }
            RendezvousClient.enrollment(endpoint, f.enrollmentSigner, f.clock, 100, 100);
            RendezvousClient.enrollment(endpoint, f.enrollmentSigner, f.clock, 10000, 10000);
            check(true, "enroll identity: timeout bounds are inclusive");
            boolean signerRejected = false;
            try {
                RendezvousClient.presenceEnrollmentSigner(null, f.peers, f.target, f.clock);
            } catch (IllegalArgumentException error) {
                signerRejected = "rendezvous-client: invalid signer".equals(error.getMessage());
            }
            check(signerRejected, "enroll identity: signer needs key, store, target and clock");
            // 旧入口不变：没有路由标识的构造仍然被拒。
            boolean routeStillRequired = false;
            try {
                new RendezvousClient(endpoint, null, f.signer, f.clock);
            } catch (IllegalArgumentException error) {
                routeStillRequired = "rendezvous-client: invalid configuration".equals(error.getMessage());
            }
            check(routeStillRequired, "enroll identity: the route client still needs its route");
            expect(h.client.lookup(), RendezvousClient.Kind.OFFLINE, "enroll identity: presence client unaffected");
        } finally {
            h.close();
        }
    }

    // MARK: - 路由登记：不泄露

    private static void enrollSecrecy() throws Exception {
        Harness h = harness();
        try {
            String second = repeat("7", 64);
            h.fake.openRound(ROUND, ROUND_EXPIRES);
            h.fake.openRound(second, ROUND_EXPIRES);
            RendezvousClient.Enrollment.Result agreed = h.enrollment.agree(second, ROUND_EXPIRES);
            RendezvousClient.Enrollment.Result pending = h.enrollment.poll(second, ROUND_EXPIRES);
            h.fake.macAgreed = true;
            h.enrollment.agree(ROUND, ROUND_EXPIRES);
            RendezvousClient.Enrollment.Result routed = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            h.fake.override = enrollReply(Reply.status(400, "{\"error\":\"rejected\"}"));
            RendezvousClient.Enrollment.Result failedResult = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            h.fake.override = enrollReply(Reply.ok("{\"route\":\"" + h.fake.enrolledRoute + "\",\"leak\":\""
                + ROUND + "\"}"));
            RendezvousClient.Enrollment.Result malformed = h.enrollment.poll(ROUND, ROUND_EXPIRES);
            String[] texts = {h.enrollment.toString(), agreed.toString(), pending.toString(),
                routed.toString(), failedResult.toString(), malformed.toString()};
            for (String text : texts) {
                check(!text.contains(ROUND) && !text.contains(h.fake.enrolledRoute)
                    && !text.contains(h.stub.url()), "enroll secrecy: text omits the round, route and address");
            }
            check("Enrollment[loopback-http]".equals(h.enrollment.toString()), "enroll secrecy: client text");
            check("Enrollment.Result[AGREED, complete=false]".equals(agreed.toString()),
                "enroll secrecy: agreed text");
            check("Enrollment.Result[PENDING]".equals(pending.toString()), "enroll secrecy: pending text");
            check("Enrollment.Result[ROUTE]".equals(routed.toString()), "enroll secrecy: route text");
            check("Enrollment.Result[FAILED, REJECTED]".equals(failedResult.toString()),
                "enroll secrecy: failure text");
            check("Enrollment.Result[FAILED, MALFORMED]".equals(malformed.toString()),
                "enroll secrecy: malformed text");
        } finally {
            h.close();
        }
    }

    private static boolean rejectedOffer(Fixture f, RendezvousClient.Call call, byte[] message,
                                         byte[] signature, String code) {
        SignedDescription description = new SignedDescription(f.mac, f.localKey, call.session(),
            call.expiresAt(), () -> f.clock.now);
        try {
            description.receiveOffer(message, signature);
            return false;
        } catch (SignedDescription.Rejected error) {
            return code.equals(error.code());
        }
    }
}
