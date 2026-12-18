package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

// N03/N05 原生 /v1 信令客户端：Android 手机角色，单步操作，不轮询、不自动重试。
//
// 一次操作是一组同步的 HTTP 请求：lookup 和 dial 每次都先向 /v1 申请新挑战，核对挑战的
// 角色、操作和期限，再用注入的 Presence 签名器签出 vcdirect-presence/1 信封投递；
// submit 投递调用方已用 SignedDescription 签好的本端描述，核对 accepted。
// 服务端是 direct/rendezvous.js 的 /v1：请求体和响应体与它逐字段对应。
//
// 路由登记走另一个入口 {@link Enrollment}：它不需要已分配的路由标识，session 和 expiresAt
// 由调用方从配对通道取得，agree 和 poll 各发一次 {op, packet} 请求。客户端只签
// vcdirect-enroll/1/agree 和 vcdirect-enroll/1/poll 两种精确字节，签名仍由绑定到可信目标的
// Presence 完成；登记信封与在线登记、描述使用同一个 vcdirect/1 信封格式。
//
// 结果是一个 Outcome，区分在线、离线、忙线、失败、待接来电、拨号结果和已接受。
// 操作不抛异常：传输、格式、期限、身份和拒绝都落在 Outcome 里，错误只有固定种类。
//
// 传输只用 HTTPS 和系统默认信任，不安装任何信任管理器、主机名校验器或代理设置；
// 唯一的明文例外是测试显式开启的精确 http://127.0.0.1:<端口>/v1。不跟随重定向，
// 响应体有长度上限，连接和读取都有超时。模块不记录任何内容，toString 不含路由标识、
// 会话、签名或消息。
//
// Java 8 语法，兼容 Android API 26；不依赖 android.*、JSON 库或第三方依赖，
// 可在普通 JVM 上测试。调用会阻塞，不要在主线程上执行。

public final class RendezvousClient {
    /** 信封协议，与 direct/signed-session.js 一致。 */
    public static final String PROTOCOL = Presence.PROTOCOL;
    /** 本端角色：Android 只签 phone。 */
    public static final String ROLE = Presence.ROLE;
    /** 对端角色：收到的描述必须由 mac 签发。 */
    public static final String PEER_ROLE = "mac";
    /** /v1 的固定路径。 */
    public static final String PATH = "/v1";
    /** 响应体字节上限，与 direct/rendezvous.js 的请求上限相同。 */
    public static final int MAX_RESPONSE_BYTES = 180224;
    /** 已签名消息的字节上限，与 SignalInput、SignedDescription 相同。 */
    public static final int MAX_MESSAGE_BYTES = 131072;
    public static final int MIN_SIGNATURE_BYTES = 8;
    public static final int MAX_SIGNATURE_BYTES = 72;
    /** 路由标识长度：32 字节的小写十六进制。 */
    public static final int ROUTE_ID_LENGTH = 64;
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 3000;
    public static final int DEFAULT_READ_TIMEOUT_MS = 5000;
    public static final int MIN_TIMEOUT_MS = 100;
    public static final int MAX_TIMEOUT_MS = 10000;

    private static final String ACTION_CHALLENGE = "challenge";
    private static final String ACTION_PRESENCE = "presence";
    private static final String ACTION_SIGNAL = "signal";
    /** 路由登记的两个操作名：请求体只有 op 和信封，没有路由标识。 */
    private static final String OP_ENROLL_AGREE = "enroll-agree";
    private static final String OP_ENROLL_POLL = "enroll-poll";
    private static final String ERROR_OFFLINE = "offline";
    private static final String ERROR_BUSY = "busy";
    private static final String ERROR_TOO_MANY_CHALLENGES = "too-many-challenges";
    private static final String JSON_MEDIA_TYPE = "application/json";

    /** 结果种类。 */
    public enum Kind {
        /** 查询：Mac 的在线租约有效，当前没有通话。 */
        ONLINE,
        /** 查询：Mac 不在线。拨号：Mac 不在线。 */
        OFFLINE,
        /** 拨号：Mac 正在另一通协商里。 */
        BUSY,
        /** 任何操作：没有拿到可用结果，原因见 {@link Outcome#reason()}。 */
        FAILED,
        /** 查询：Mac 在线且有一通尚未结束的协商；对端描述可能还没到。 */
        PENDING_CALL,
        /** 拨号成功：会话和期限见 {@link Outcome#call()}。 */
        DIALED,
        /** 本端描述已被 /v1 接受。 */
        ACCEPTED
    }

    /** 失败原因。固定种类，不含任何输入。 */
    public enum Reason {
        /** 没有失败。 */
        NONE,
        /** 连接、TLS、超时或 HTTP 读写失败。 */
        TRANSPORT,
        /** HTTP 状态不是 200 或 400，包括任何重定向。 */
        STATUS,
        /** 响应体超过长度上限。 */
        OVERSIZED,
        /** 响应体不是本协议的 JSON：结构、字段、类型或取值不符。 */
        MALFORMED,
        /** 挑战的格式、角色、操作或期限范围与本次操作不符。 */
        CHALLENGE,
        /** 挑战或通话的期限已经过去。 */
        EXPIRED,
        /** 本端身份或可信记录拒绝签名，具体种类见 {@link Outcome#presenceError()}。 */
        IDENTITY,
        /** /v1 明确拒绝：路由未知、签名不符、状态不允许等。 */
        REJECTED,
        /** /v1 报告未完成的挑战过多。 */
        TOO_MANY_CHALLENGES
    }

    /**
     * 带绑定信息的 Presence 签名器：只签手机操作，签名时重新核对可信记录和本机密钥。
     * 调用方用 {@link #presenceSigner} 把已固定的目标（Presence.Target）连同本机密钥、
     * 可信记录和时钟包成一个签名器注入。
     */
    public interface Signer {
        Presence.Envelope sign(Presence.Operation operation, String session, long expiresAt)
            throws PresenceException;
    }

    /**
     * 带绑定信息的登记签名器：只签 agree 和 poll 两种动作，签名时重新核对可信记录、写入代数
     * 和本机密钥。调用方用 {@link #presenceEnrollmentSigner} 把已固定的目标（Presence.Target）
     * 连同本机密钥、可信记录和时钟包成一个签名器注入。接口不接受任意字节。
     */
    public interface EnrollmentSigner {
        Presence.Envelope sign(Presence.EnrollAction action, String session, long expiresAt)
            throws PresenceException;
    }

    /**
     * 对端发来的描述的原始字节。
     * <p>
     * 这里的字节<strong>尚未验证</strong>：本类只核对了协议、对端角色、会话、期限和尺寸，
     * 没有验签，也没有解析。调用方必须把 {@link #unverifiedMessage()} 和
     * {@link #unverifiedSignature()} 原样交给 {@link SignedDescription#receiveOffer}，
     * 验签通过后才能使用。
     */
    public static final class UnverifiedDescription {
        private final byte[] message;
        private final byte[] signature;

        private UnverifiedDescription(byte[] message, byte[] signature) {
            this.message = message;
            this.signature = signature;
        }

        /** 线上收到的 message 原始字节，尚未验证。每次返回副本。 */
        public byte[] unverifiedMessage() {
            return message.clone();
        }

        /** 线上收到的 signature 原始字节，尚未验证。每次返回副本。 */
        public byte[] unverifiedSignature() {
            return signature.clone();
        }

        @Override
        public String toString() {
            return "UnverifiedDescription[messageBytes=" + message.length
                + ", signatureBytes=" + signature.length + "]";
        }
    }

    /** 一通协商的会话和期限；查询到它时可能带着对端描述。 */
    public static final class Call {
        private final String session;
        private final long expiresAt;
        private final UnverifiedDescription description;

        private Call(String session, long expiresAt, UnverifiedDescription description) {
            this.session = session;
            this.expiresAt = expiresAt;
            this.description = description;
        }

        public String session() {
            return session;
        }

        public long expiresAt() {
            return expiresAt;
        }

        /** 对端描述；还没收到时为 null。拿到后仍须交给 SignedDescription 验签。 */
        public UnverifiedDescription unverifiedDescription() {
            return description;
        }

        @Override
        public String toString() {
            return "Call[expiresAt=" + expiresAt + ", description="
                + (description == null ? "absent" : "unverified") + "]";
        }
    }

    /** 一次操作的结果。 */
    public static final class Outcome {
        private final Kind kind;
        private final Reason reason;
        private final PresenceError presenceError;
        private final long expiresAt;
        private final Call call;

        private Outcome(Kind kind, Reason reason, PresenceError presenceError, long expiresAt, Call call) {
            this.kind = kind;
            this.reason = reason;
            this.presenceError = presenceError;
            this.expiresAt = expiresAt;
            this.call = call;
        }

        public Kind kind() {
            return kind;
        }

        public Reason reason() {
            return reason;
        }

        /** 签名被拒时 Presence 给出的固定种类；其余情况为 null。 */
        public PresenceError presenceError() {
            return presenceError;
        }

        /** Mac 在线租约的到期时间（毫秒）；仅 ONLINE、OFFLINE、PENDING_CALL 有意义。 */
        public long expiresAt() {
            return expiresAt;
        }

        /** 通话：PENDING_CALL 和 DIALED 时非空。 */
        public Call call() {
            return call;
        }

        public boolean isFailed() {
            return kind == Kind.FAILED;
        }

        @Override
        public String toString() {
            StringBuilder text = new StringBuilder("Outcome[").append(kind);
            if (reason != Reason.NONE) text.append(", ").append(reason);
            if (presenceError != null) text.append(", ").append(presenceError);
            return text.append(']').toString();
        }
    }

    /**
     * 无需已分配路由的登记入口。session 和 expiresAt 由调用方从配对通道取得，
     * 每次 agree 或 poll 只发一个请求：{"op":"enroll-agree" 或 "enroll-poll","packet":信封}。
     * 与 {@link RendezvousClient} 共用同一套端点限制、响应上限、超时和错误脱敏。
     */
    public static final class Enrollment {
        /** 登记结果种类。 */
        public enum State {
            /** 本端的同意已被 /v1 接受；是否双方都已同意见 {@link Result#complete()}。 */
            AGREED,
            /** 本端已同意，Mac 还没有；轮询结果。 */
            PENDING,
            /** 登记完成，/v1 分配了路由标识。 */
            ROUTE,
            /** 没有拿到可用结果，原因见 {@link Result#reason()}。 */
            FAILED
        }

        /** 一次登记操作的结果。 */
        public static final class Result {
            private final State state;
            private final boolean complete;
            private final String route;
            private final Reason reason;
            private final PresenceError presenceError;

            private Result(State state, boolean complete, String route, Reason reason,
                           PresenceError presenceError) {
                this.state = state;
                this.complete = complete;
                this.route = route;
                this.reason = reason;
                this.presenceError = presenceError;
            }

            public State state() {
                return state;
            }

            /** 仅 AGREED：Mac 是否也已同意本轮。 */
            public boolean complete() {
                return complete;
            }

            /** 仅 ROUTE：/v1 分配给本机的路由标识，64 位小写十六进制。 */
            public String route() {
                return route;
            }

            public Reason reason() {
                return reason;
            }

            /** 签名被拒时 Presence 给出的固定种类；其余情况为 null。 */
            public PresenceError presenceError() {
                return presenceError;
            }

            public boolean isFailed() {
                return state == State.FAILED;
            }

            @Override
            public String toString() {
                StringBuilder text = new StringBuilder("Enrollment.Result[").append(state);
                if (state == State.AGREED) text.append(", complete=").append(complete);
                if (reason != Reason.NONE) text.append(", ").append(reason);
                if (presenceError != null) text.append(", ").append(presenceError);
                return text.append(']').toString();
            }
        }

        private final Endpoint endpoint;
        private final EnrollmentSigner signer;
        private final Presence.Clock clock;
        private final int connectTimeoutMs;
        private final int readTimeoutMs;

        private Enrollment(Endpoint endpoint, EnrollmentSigner signer, Presence.Clock clock,
                           int connectTimeoutMs, int readTimeoutMs) {
            this.endpoint = endpoint;
            this.signer = signer;
            this.clock = clock;
            this.connectTimeoutMs = connectTimeoutMs;
            this.readTimeoutMs = readTimeoutMs;
        }

        /**
         * 对本轮挑战签 vcdirect-enroll/1/agree 并投递。
         * 结果是 AGREED（带 complete）、或 FAILED。
         */
        public Result agree(String session, long expiresAt) {
            return enroll(Presence.EnrollAction.AGREE, session, expiresAt);
        }

        /**
         * 对本轮挑战签 vcdirect-enroll/1/poll 并投递。
         * 结果是 PENDING、ROUTE（带路由标识）、或 FAILED。
         */
        public Result poll(String session, long expiresAt) {
            return enroll(Presence.EnrollAction.POLL, session, expiresAt);
        }

        private Result enroll(Presence.EnrollAction action, String session, long expiresAt) {
            // 挑战来自配对通道：先核对格式和期限，再去签名。
            if (!RendezvousWire.isId(session)) return failed(Reason.CHALLENGE, null);
            long now = clock.nowMs();
            if (now < 0) return failed(Reason.IDENTITY, PresenceError.CLOCK);
            if (expiresAt <= now) return failed(Reason.EXPIRED, null);
            if (expiresAt - now > Presence.ENROLL_TTL_MS) return failed(Reason.CHALLENGE, null);
            Presence.Envelope envelope;
            try {
                envelope = signer.sign(action, session, expiresAt);
            } catch (PresenceException error) {
                return error.kind() == PresenceError.EXPIRED ? failed(Reason.EXPIRED, null)
                    : failed(Reason.IDENTITY, error.kind());
            }
            if (!isSigned(envelope, action, session, expiresAt)) return failed(Reason.IDENTITY, null);

            String body = RendezvousWire.enrollRequest(
                action == Presence.EnrollAction.AGREE ? OP_ENROLL_AGREE : OP_ENROLL_POLL,
                envelope.protocol(), envelope.role(), envelope.session(), envelope.expiresAt(),
                envelope.signature(), envelope.message());
            Reply reply = post(endpoint, connectTimeoutMs, readTimeoutMs, body);
            if (reply.failure != null) return failed(reply.failure, reply.presenceError);
            if (reply.status == 400) {
                String error = errorCode(reply.body);
                return failed(error == null ? Reason.MALFORMED : refusal(error), null);
            }
            if (reply.status != 200) return failed(Reason.STATUS, null);
            try {
                Map<String, Object> root = RendezvousWire.parseObject(reply.body);
                if (action == Presence.EnrollAction.AGREE) {
                    RendezvousWire.fields(root, "agreed", "complete");
                    if (!RendezvousWire.bool(root, "agreed")) return failed(Reason.MALFORMED, null);
                    return new Result(State.AGREED, RendezvousWire.bool(root, "complete"), null, Reason.NONE,
                        null);
                }
                if (root.containsKey("pending")) {
                    RendezvousWire.fields(root, "pending");
                    if (!RendezvousWire.bool(root, "pending")) return failed(Reason.MALFORMED, null);
                    return new Result(State.PENDING, false, null, Reason.NONE, null);
                }
                RendezvousWire.fields(root, "route");
                String route = RendezvousWire.string(root, "route");
                if (!RendezvousWire.isId(route)) return failed(Reason.MALFORMED, null);
                return new Result(State.ROUTE, false, route, Reason.NONE, null);
            } catch (RendezvousWire.WireException error) {
                return failed(Reason.MALFORMED, null);
            }
        }

        private static Result failed(Reason reason, PresenceError presenceError) {
            return new Result(State.FAILED, false, null, reason, presenceError);
        }

        @Override
        public String toString() {
            return "Enrollment[" + (endpoint.loopbackHttp ? "loopback-http" : "https") + "]";
        }
    }

    /** 已校验的端点。只有 https，或测试显式开启的精确 http://127.0.0.1:端口/v1。 */
    public static final class Endpoint {
        private final URL url;
        private final boolean loopbackHttp;

        private Endpoint(URL url, boolean loopbackHttp) {
            this.url = url;
            this.loopbackHttp = loopbackHttp;
        }

        /** 是否是测试专用的明文回环端点。 */
        public boolean isLoopbackHttp() {
            return loopbackHttp;
        }

        @Override
        public String toString() {
            return "Endpoint[" + (loopbackHttp ? "loopback-http" : "https") + "]";
        }
    }

    /** 一次挑战；申请失败时只带失败结果。 */
    private static final class Challenge {
        final Outcome failure;
        final String session;
        final long expiresAt;

        private Challenge(Outcome failure, String session, long expiresAt) {
            this.failure = failure;
            this.session = session;
            this.expiresAt = expiresAt;
        }

        static Challenge failed(Reason reason, PresenceError presenceError) {
            return new Challenge(RendezvousClient.failed(reason, presenceError), null, 0L);
        }
    }

    /** 一次 HTTP 应答；传输层失败时只带固定原因。 */
    private static final class Reply {
        final Reason failure;
        final PresenceError presenceError;
        final int status;
        final byte[] body;

        Reply(Reason failure, PresenceError presenceError, int status, byte[] body) {
            this.failure = failure;
            this.presenceError = presenceError;
            this.status = status;
            this.body = body;
        }
    }

    private final Endpoint endpoint;
    private final String routeId;
    private final Signer signer;
    private final Presence.Clock clock;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    /**
     * @param endpoint  已校验的端点
     * @param routeId   /v1 为这台手机签发的路由标识，64 位小写十六进制
     * @param signer    绑定到已配对目标的 Presence 签名器
     * @param clock     与签名器共用的时钟
     */
    public RendezvousClient(Endpoint endpoint, String routeId, Signer signer, Presence.Clock clock) {
        this(endpoint, routeId, signer, clock, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS);
    }

    /** 超时可在 [MIN_TIMEOUT_MS, MAX_TIMEOUT_MS] 内调整；其余同默认构造。 */
    public RendezvousClient(Endpoint endpoint, String routeId, Signer signer, Presence.Clock clock,
                             int connectTimeoutMs, int readTimeoutMs) {
        if (endpoint == null || signer == null || clock == null || !RendezvousWire.isId(routeId)) {
            throw invalid("configuration");
        }
        if (connectTimeoutMs < MIN_TIMEOUT_MS || connectTimeoutMs > MAX_TIMEOUT_MS
            || readTimeoutMs < MIN_TIMEOUT_MS || readTimeoutMs > MAX_TIMEOUT_MS) {
            throw invalid("timeout");
        }
        this.endpoint = endpoint;
        this.routeId = routeId;
        this.signer = signer;
        this.clock = clock;
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    /**
     * 校验端点地址。https 用系统信任；http 只在 allowLoopbackHttp 为真时接受，
     * 且主机必须恰好是 127.0.0.1、端口必须显式给出、路径必须恰好是 /v1。
     * 带用户信息、查询串或片段的地址一律拒绝。失败抛 IllegalArgumentException，消息固定。
     */
    public static Endpoint endpoint(String spec, boolean allowLoopbackHttp) {
        if (spec == null) throw invalid("endpoint");
        URL url;
        try {
            url = new URL(spec);
        } catch (MalformedURLException error) {
            throw invalid("endpoint");
        }
        if (url.getUserInfo() != null || url.getQuery() != null || url.getRef() != null
            || !PATH.equals(url.getPath())) {
            throw invalid("endpoint");
        }
        int port = url.getPort();
        if (port != -1 && (port < 1 || port > 65535)) throw invalid("endpoint");
        String protocol = url.getProtocol();
        if ("https".equals(protocol) && url.getHost() != null && !url.getHost().isEmpty()) {
            return new Endpoint(url, false);
        }
        if ("http".equals(protocol) && allowLoopbackHttp && "127.0.0.1".equals(url.getHost()) && port >= 1) {
            return new Endpoint(url, true);
        }
        throw invalid("endpoint");
    }

    /** 把已固定的目标、本机密钥、可信记录和时钟包成签名器。 */
    public static Signer presenceSigner(final DeviceKey localKey, final TrustedPeers peers,
                                        final Presence.Target target, final Presence.Clock clock) {
        if (localKey == null || peers == null || target == null || clock == null) throw invalid("signer");
        return new Signer() {
            @Override
            public Presence.Envelope sign(Presence.Operation operation, String session, long expiresAt)
                throws PresenceException {
                return Presence.sign(localKey, peers, target, operation, session, expiresAt, clock);
            }
        };
    }

    /** 路由登记入口，使用默认超时。 */
    public static Enrollment enrollment(Endpoint endpoint, EnrollmentSigner signer, Presence.Clock clock) {
        return enrollment(endpoint, signer, clock, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS);
    }

    /** 路由登记入口；超时可在 [MIN_TIMEOUT_MS, MAX_TIMEOUT_MS] 内调整。 */
    public static Enrollment enrollment(Endpoint endpoint, EnrollmentSigner signer, Presence.Clock clock,
                                        int connectTimeoutMs, int readTimeoutMs) {
        if (endpoint == null || signer == null || clock == null) throw invalid("configuration");
        if (connectTimeoutMs < MIN_TIMEOUT_MS || connectTimeoutMs > MAX_TIMEOUT_MS
            || readTimeoutMs < MIN_TIMEOUT_MS || readTimeoutMs > MAX_TIMEOUT_MS) {
            throw invalid("timeout");
        }
        return new Enrollment(endpoint, signer, clock, connectTimeoutMs, readTimeoutMs);
    }

    /** 把已固定的目标、本机密钥、可信记录和时钟包成登记签名器。 */
    public static EnrollmentSigner presenceEnrollmentSigner(final DeviceKey localKey, final TrustedPeers peers,
                                                            final Presence.Target target,
                                                            final Presence.Clock clock) {
        if (localKey == null || peers == null || target == null || clock == null) throw invalid("signer");
        return new EnrollmentSigner() {
            @Override
            public Presence.Envelope sign(Presence.EnrollAction action, String session, long expiresAt)
                throws PresenceException {
                return Presence.signEnrollment(localKey, peers, target, action, session, expiresAt, clock);
            }
        };
    }

    // MARK: - 操作

    /**
     * 查询已配对 Mac 的状态：ONLINE、OFFLINE、PENDING_CALL 或 FAILED。
     * PENDING_CALL 的 {@link Outcome#call()} 可能带着对端的未验证描述。
     */
    public Outcome lookup() {
        return presence(Presence.Operation.LOOKUP);
    }

    /** 发起呼叫：DIALED（带会话和期限）、OFFLINE、BUSY 或 FAILED。 */
    public Outcome dial() {
        return presence(Presence.Operation.DIAL);
    }

    /**
     * 提交本端描述：message 和 signature 必须是 SignedDescription.signAnswer 的输出，
     * 会话和期限取自拨号或查询得到的 call。/v1 回答 accepted 为真时返回 ACCEPTED。
     */
    public Outcome submit(Call call, byte[] signedMessage, byte[] signature) {
        if (call == null || !isMessage(signedMessage) || !isSignature(signature)) {
            return failed(Reason.MALFORMED, null);
        }
        String body = RendezvousWire.packetRequest(routeId, ACTION_SIGNAL, PROTOCOL, ROLE, call.session(),
            call.expiresAt(), signature, signedMessage);
        Reply reply = post(endpoint, connectTimeoutMs, readTimeoutMs, body);
        if (reply.failure != null) return failed(reply.failure, reply.presenceError);
        if (reply.status == 400) return refused(reply.body);
        if (reply.status != 200) return failed(Reason.STATUS, null);
        try {
            Map<String, Object> root = RendezvousWire.parseObject(reply.body);
            RendezvousWire.fields(root, "accepted");
            if (!RendezvousWire.bool(root, "accepted")) return failed(Reason.MALFORMED, null);
        } catch (RendezvousWire.WireException error) {
            return failed(Reason.MALFORMED, null);
        }
        return new Outcome(Kind.ACCEPTED, Reason.NONE, null, 0L, null);
    }

    private Outcome presence(Presence.Operation operation) {
        Challenge challenge = challenge(operation);
        if (challenge.failure != null) return challenge.failure;
        Presence.Envelope envelope;
        try {
            envelope = signer.sign(operation, challenge.session, challenge.expiresAt);
        } catch (PresenceException error) {
            return error.kind() == PresenceError.EXPIRED ? failed(Reason.EXPIRED, null)
                : failed(Reason.IDENTITY, error.kind());
        }
        if (!isSigned(envelope, operation, challenge)) return failed(Reason.IDENTITY, null);

        String body = RendezvousWire.packetRequest(routeId, ACTION_PRESENCE, envelope.protocol(),
            envelope.role(), envelope.session(), envelope.expiresAt(), envelope.signature(),
            envelope.message());
        Reply reply = post(endpoint, connectTimeoutMs, readTimeoutMs, body);
        if (reply.failure != null) return failed(reply.failure, reply.presenceError);
        if (reply.status == 400) {
            String error = errorCode(reply.body);
            if (error == null) return failed(Reason.MALFORMED, null);
            if (operation == Presence.Operation.DIAL) {
                if (ERROR_OFFLINE.equals(error)) return new Outcome(Kind.OFFLINE, Reason.NONE, null, 0L, null);
                if (ERROR_BUSY.equals(error)) return new Outcome(Kind.BUSY, Reason.NONE, null, 0L, null);
            }
            return failed(refusal(error), null);
        }
        if (reply.status != 200) return failed(Reason.STATUS, null);
        try {
            Map<String, Object> root = RendezvousWire.parseObject(reply.body);
            return operation == Presence.Operation.LOOKUP ? snapshot(root) : dialed(root);
        } catch (RendezvousWire.WireException error) {
            return failed(Reason.MALFORMED, null);
        }
    }

    // MARK: - 挑战

    private Challenge challenge(Presence.Operation operation) {
        Reply reply = post(endpoint, connectTimeoutMs, readTimeoutMs,
            RendezvousWire.challengeRequest(routeId, operation.wire()));
        if (reply.failure != null) return Challenge.failed(reply.failure, reply.presenceError);
        if (reply.status == 400) {
            String error = errorCode(reply.body);
            return Challenge.failed(error == null ? Reason.MALFORMED : refusal(error), null);
        }
        if (reply.status != 200) return Challenge.failed(Reason.STATUS, null);
        String session;
        String role;
        String action;
        long expiresAt;
        try {
            Map<String, Object> root = RendezvousWire.parseObject(reply.body);
            RendezvousWire.fields(root, "session", "role", "action", "expiresAt");
            session = RendezvousWire.string(root, "session");
            role = RendezvousWire.string(root, "role");
            action = RendezvousWire.string(root, "action");
            expiresAt = RendezvousWire.integer(root, "expiresAt");
        } catch (RendezvousWire.WireException error) {
            return Challenge.failed(Reason.MALFORMED, null);
        }
        if (!RendezvousWire.isId(session)) return Challenge.failed(Reason.MALFORMED, null);
        // 先核对角色和操作，再核对期限；任何一项不符都不去签名。
        if (!ROLE.equals(role) || !operation.wire().equals(action)) {
            return Challenge.failed(Reason.CHALLENGE, null);
        }
        long now = clock.nowMs();
        if (now < 0) return Challenge.failed(Reason.IDENTITY, PresenceError.CLOCK);
        if (expiresAt <= now) return Challenge.failed(Reason.EXPIRED, null);
        if (expiresAt - now > Presence.CHALLENGE_TTL_MS) return Challenge.failed(Reason.CHALLENGE, null);
        return new Challenge(null, session, expiresAt);
    }

    private static boolean isSigned(Presence.Envelope envelope, Presence.Operation operation,
                                    Challenge challenge) {
        return isEnvelope(envelope, challenge.session, challenge.expiresAt,
            Presence.message(operation));
    }

    private static boolean isSigned(Presence.Envelope envelope, Presence.EnrollAction action, String session,
                                    long expiresAt) {
        return isEnvelope(envelope, session, expiresAt, Presence.enrollMessage(action));
    }

    /** 信封必须与本次要投的会话、期限和精确 message 一致，签名尺寸在界内。 */
    private static boolean isEnvelope(Presence.Envelope envelope, String session, long expiresAt,
                                      byte[] message) {
        return envelope != null && PROTOCOL.equals(envelope.protocol()) && ROLE.equals(envelope.role())
            && session.equals(envelope.session()) && expiresAt == envelope.expiresAt()
            && Arrays.equals(envelope.message(), message) && isSignature(envelope.signature());
    }

    // MARK: - 响应

    private Outcome snapshot(Map<String, Object> root) throws RendezvousWire.WireException {
        RendezvousWire.fields(root, "online", "expiresAt", "call");
        boolean online = RendezvousWire.bool(root, "online");
        long lease = RendezvousWire.integer(root, "expiresAt");
        Object value = RendezvousWire.value(root, "call");
        Call call = null;
        if (value != RendezvousWire.NULL) {
            if (!(value instanceof Map)) throw new RendezvousWire.WireException("shape");
            // 对端描述的键可以是 JSON null（还没到）或整个缺席；两种都按"没有描述"处理。
            @SuppressWarnings("unchecked")
            Map<String, Object> item = new LinkedHashMap<String, Object>((Map<String, Object>) value);
            Object packet = item.containsKey("packet") ? item.remove("packet") : null;
            if (packet == RendezvousWire.NULL) packet = null;
            // 先把结构核对完，再看期限：格式不符的响应一律是 MALFORMED。
            RendezvousWire.fields(item, "session", "expiresAt");
            String session = RendezvousWire.string(item, "session");
            long expiresAt = RendezvousWire.integer(item, "expiresAt");
            if (!RendezvousWire.isId(session)) throw new RendezvousWire.WireException("session");
            UnverifiedDescription description = packet == null ? null
                : description(packet, session, expiresAt);
            if (expiresAt <= clock.nowMs()) return failed(Reason.EXPIRED, null);
            call = new Call(session, expiresAt, description);
        }
        if (!online && call != null) throw new RendezvousWire.WireException("shape");
        if (call != null) return new Outcome(Kind.PENDING_CALL, Reason.NONE, null, lease, call);
        return new Outcome(online ? Kind.ONLINE : Kind.OFFLINE, Reason.NONE, null, lease, null);
    }

    /** 核对对端描述的外层字段并保留原始字节；不验签、不解析。 */
    private static UnverifiedDescription description(Object value, String session, long expiresAt)
        throws RendezvousWire.WireException {
        Map<String, Object> packet = RendezvousWire.fields(value, "protocol", "role", "session",
            "expiresAt", "signature", "message");
        if (!PROTOCOL.equals(RendezvousWire.string(packet, "protocol"))
            || !PEER_ROLE.equals(RendezvousWire.string(packet, "role"))
            || !session.equals(RendezvousWire.string(packet, "session"))
            || expiresAt != RendezvousWire.integer(packet, "expiresAt")) {
            throw new RendezvousWire.WireException("packet");
        }
        byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
        byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
        if (!isSignature(signature) || !isMessage(message)) throw new RendezvousWire.WireException("size");
        return new UnverifiedDescription(message, signature);
    }

    private Outcome dialed(Map<String, Object> root) throws RendezvousWire.WireException {
        RendezvousWire.fields(root, "session", "expiresAt");
        String session = RendezvousWire.string(root, "session");
        long expiresAt = RendezvousWire.integer(root, "expiresAt");
        if (!RendezvousWire.isId(session)) throw new RendezvousWire.WireException("session");
        if (expiresAt <= clock.nowMs()) return failed(Reason.EXPIRED, null);
        return new Outcome(Kind.DIALED, Reason.NONE, null, 0L, new Call(session, expiresAt, null));
    }

    /** 400 响应里的固定错误代码；格式不符时返回 null。 */
    private static String errorCode(byte[] body) {
        try {
            Map<String, Object> root = RendezvousWire.parseObject(body);
            RendezvousWire.fields(root, "error");
            return RendezvousWire.string(root, "error");
        } catch (RendezvousWire.WireException error) {
            return null;
        }
    }

    private static Reason refusal(String error) {
        return ERROR_TOO_MANY_CHALLENGES.equals(error) ? Reason.TOO_MANY_CHALLENGES : Reason.REJECTED;
    }

    private static boolean isSignature(byte[] signature) {
        return signature != null && signature.length >= MIN_SIGNATURE_BYTES
            && signature.length <= MAX_SIGNATURE_BYTES;
    }

    private static boolean isMessage(byte[] message) {
        return message != null && message.length >= 1 && message.length <= MAX_MESSAGE_BYTES;
    }

    private static Outcome failed(Reason reason, PresenceError presenceError) {
        return new Outcome(Kind.FAILED, reason, presenceError, 0L, null);
    }

    private Outcome refused(byte[] body) {
        String error = errorCode(body);
        return failed(error == null ? Reason.MALFORMED : refusal(error), null);
    }

    // MARK: - HTTP

    private static Reply post(Endpoint endpoint, int connectTimeoutMs, int readTimeoutMs, String body) {
        HttpURLConnection connection = null;
        try {
            // 明文回环只用于本机测试，固定直连；HTTPS 沿用系统默认的代理与信任。
            connection = (HttpURLConnection) (endpoint.loopbackHttp
                ? endpoint.url.openConnection(Proxy.NO_PROXY) : endpoint.url.openConnection());
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(connectTimeoutMs);
            connection.setReadTimeout(readTimeoutMs);
            connection.setUseCaches(false);
            connection.setDoOutput(true);
            byte[] request = body.getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(request.length);
            connection.setRequestProperty("Content-Type", JSON_MEDIA_TYPE);
            connection.setRequestProperty("Accept", JSON_MEDIA_TYPE);
            OutputStream output = connection.getOutputStream();
            try {
                output.write(request);
            } finally {
                output.close();
            }
            int status = connection.getResponseCode();
            if (status != 200 && status != 400) return new Reply(Reason.STATUS, null, status, null);
            if (!isJson(connection.getHeaderField("Content-Type"))) {
                return new Reply(Reason.MALFORMED, null, status, null);
            }
            byte[] response = readBounded(status >= 400 ? connection.getErrorStream()
                : connection.getInputStream());
            if (response == null) return new Reply(Reason.OVERSIZED, null, status, null);
            return new Reply(null, null, status, response);
        } catch (IOException | RuntimeException error) {
            // 不带出任何异常文本：其中可能含有地址、证书或响应内容。
            return new Reply(Reason.TRANSPORT, null, 0, null);
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static boolean isJson(String contentType) {
        if (contentType == null) return false;
        int end = contentType.indexOf(';');
        String media = (end < 0 ? contentType : contentType.substring(0, end)).trim();
        return JSON_MEDIA_TYPE.equalsIgnoreCase(media);
    }

    /** 读到上限为止；超过上限返回 null。 */
    private static byte[] readBounded(InputStream input) throws IOException {
        if (input == null) return new byte[0];
        try (InputStream stream = input) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int total = 0;
            while (true) {
                int count = stream.read(buffer);
                if (count < 0) return out.toByteArray();
                total += count;
                if (total > MAX_RESPONSE_BYTES) return null;
                out.write(buffer, 0, count);
            }
        }
    }

    private static IllegalArgumentException invalid(String what) {
        return new IllegalArgumentException("rendezvous-client: invalid " + what);
    }

    @Override
    public String toString() {
        return "RendezvousClient[" + (endpoint.loopbackHttp ? "loopback-http" : "https") + "]";
    }
}
