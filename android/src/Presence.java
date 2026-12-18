package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

// N03 已配对设备在线登记和呼叫：手机侧原生签名入口（内存信令试验，不触网、不落盘）。
//
// 在线登记入口只签两种手机操作：lookup 和 dial。调用方先显式固定三样东西：本机公钥、
// 已选对端的指纹与 65 字节公钥、配对时间 pairedAtMs。每次签名都重新读取本机密钥
// 并从可信记录重新核对：四者必须与固定值逐项相等，记录未撤销、写入代数未变；
// 本机密钥只读取、不创建。
// 签名格式沿用 SignalInput（vcdirect-sig/1 + vcdirect/1，角色固定为 phone），
// message 是精确 ASCII 字节 "vcdirect-presence/1/" 加操作名，无换行、无 JSON。
// 挑战 session 是 32 个随机字节的小写十六进制（64 个字符），expiresAt 必须在
// [now, now + 15000ms] 之内；时钟可注入，时钟回退到配对时间之前视为异常。
// 信封只含 vcdirect/1 的六个字段；错误只含固定种类和固定阶段，不含任何输入内容。
//
// 路由登记入口（signEnrollment）只签 agree 和 poll 两种动作，沿用同一个信封、同一套
// 目标、可信记录和写入代数核对；message 是精确 ASCII 字节 "vcdirect-enroll/1/" 加动作名。
// 两个域的消息互不相等：登记签名不能满足在线登记或描述检查，反之亦然。
// 入口不接受任意字节：message 只能由枚举动作生成。
// Java 8 语法，兼容 Android API 26；不依赖 android.*，可在普通 JVM 上测试。

/** 签名入口错误种类。 */
enum PresenceError {
    /** 请求为空、格式不符或字段自相矛盾（指纹与公钥不匹配等）。 */
    INVALID_REQUEST,
    /** 手机不允许签发的操作：register、offline。 */
    FORBIDDEN_OPERATION,
    /** 可信记录里没有这个指纹。 */
    UNKNOWN_PEER,
    /** 记录已撤销。 */
    REVOKED,
    /** 记录的公钥、指纹或 pairedAtMs 与显式固定的值不一致（撤销后重配、换钥）。 */
    PEER_CHANGED,
    /** 记录的写入代数在固定目标之后发生了变化。 */
    GENERATION_CHANGED,
    /** 可信记录读取失败，包括实例落后于磁盘（STALE）；调用方必须按"不可信"处理并重新打开。 */
    STORE_UNAVAILABLE,
    /** 本机密钥不存在或无法读取；从不创建。 */
    LOCAL_KEY_UNAVAILABLE,
    /** 本机密钥已不是固定目标时的那一把（丢失后重建或被替换）。 */
    LOCAL_KEY_CHANGED,
    /** 时钟异常：负数、超出上限或早于配对时间。 */
    CLOCK,
    /** 挑战已过期或期限超出 15000 毫秒。 */
    EXPIRED,
    /** 签名失败，或签名结果无法用本机公钥验证。 */
    SIGNING_FAILED
}

/** 签名入口错误。只含固定种类和固定阶段，不含指纹、公钥、挑战或原始异常文本。 */
final class PresenceException extends Exception {
    private static final long serialVersionUID = 1L;

    private final PresenceError kind;

    PresenceException(PresenceError kind, String stage) {
        super(kind + " at " + stage);
        this.kind = kind;
    }

    static PresenceException of(PresenceError kind, String stage) {
        return new PresenceException(kind, stage);
    }

    public PresenceError kind() {
        return kind;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PresenceException && kind == ((PresenceException) other).kind;
    }

    @Override
    public int hashCode() {
        return kind.hashCode();
    }
}

public final class Presence {
    /** 信封协议，与 direct/signed-session.js 的 PROTOCOL 一致。 */
    public static final String PROTOCOL = "vcdirect/1";
    /** 本机角色：Android 永远签 phone。 */
    public static final String ROLE = "phone";
    /** message 的固定前缀，后接操作名。 */
    public static final String MESSAGE_PREFIX = "vcdirect-presence/1/";
    /** 挑战有效期：签发后 15000 毫秒。 */
    public static final long CHALLENGE_TTL_MS = 15000L;
    /** 路由登记域，与 direct/enrollment.js 的 ENROLL_DOMAIN 一致。 */
    public static final String ENROLL_DOMAIN = "vcdirect-enroll/1";
    /** 登记挑战的最长有效期：15000 毫秒，与 direct/enrollment.js 的 ENROLL_TTL_MS 一致。 */
    public static final long ENROLL_TTL_MS = 15000L;
    /** 挑战字节数：32 个随机字节，小写十六进制后为 64 个字符。 */
    public static final int CHALLENGE_BYTES = 32;
    /** 指纹和挑战的十六进制字符数。 */
    public static final int HEX_LENGTH = 64;
    /** 时钟上限：2100-01-01T00:00:00Z，与配对登记的时间上限一致。 */
    static final long MAX_TIME_MS = 4102444800000L;
    private static final int MIN_SIGNATURE_BYTES = 8;
    private static final int MAX_SIGNATURE_BYTES = 72;

    /** 可注入时钟。 */
    public interface Clock {
        long nowMs();
    }

    /** 系统时钟。 */
    public static final Clock SYSTEM_CLOCK = new Clock() {
        @Override
        public long nowMs() {
            return System.currentTimeMillis();
        }
    };

    /** 角色。手机只签 phone；mac 在此仅用于判定操作归属。 */
    public enum Role {
        MAC("mac"),
        PHONE("phone");

        private final String wire;

        Role(String wire) {
            this.wire = wire;
        }

        public String wire() {
            return wire;
        }
    }

    /** N03 操作及其归属角色。 */
    public enum Operation {
        REGISTER("register", Role.MAC),
        OFFLINE("offline", Role.MAC),
        LOOKUP("lookup", Role.PHONE),
        DIAL("dial", Role.PHONE);

        private final String wire;
        private final Role role;

        Operation(String wire, Role role) {
            this.wire = wire;
            this.role = role;
        }

        public String wire() {
            return wire;
        }

        public Role role() {
            return role;
        }
    }

    /** 路由登记动作。手机只签 agree 和 poll；与 direct/enrollment.js 的 ACTIONS 一致。 */
    public enum EnrollAction {
        AGREE("agree"),
        POLL("poll");

        private final String wire;

        EnrollAction(String wire) {
            this.wire = wire;
        }

        public String wire() {
            return wire;
        }
    }

    /**
     * 调用方显式固定的目标：本机公钥、对端指纹、对端公钥、配对时间和固定时的写入代数。
     * 只由 {@link #target} 生成，字段不可变，字节读取返回副本。
     */
    public static final class Target {
        private final byte[] localX963;
        private final String fingerprintHex;
        private final byte[] x963;
        private final long pairedAtMs;
        private final long generation;

        private Target(byte[] localX963, String fingerprintHex, byte[] x963, long pairedAtMs, long generation) {
            this.localX963 = localX963;
            this.fingerprintHex = fingerprintHex;
            this.x963 = x963;
            this.pairedAtMs = pairedAtMs;
            this.generation = generation;
        }

        /** 固定的本机公钥（65 字节 X9.63）。 */
        public byte[] localPublicKey() {
            return localX963.clone();
        }

        public String fingerprintHex() {
            return fingerprintHex;
        }

        /** 固定的对端公钥（65 字节 X9.63）。 */
        public byte[] publicKey() {
            return x963.clone();
        }

        public long pairedAtMs() {
            return pairedAtMs;
        }

        /** 固定目标时可信记录的写入代数。 */
        public long generation() {
            return generation;
        }

        @Override
        public String toString() {
            // 不输出指纹和公钥。
            return "Target[paired=" + pairedAtMs + ", generation=" + generation + "]";
        }
    }

    /** 一条已签名的 vcdirect/1 信封。字段与 direct/signed-session.js 的信封一一对应。 */
    public static final class Envelope {
        private final String protocol;
        private final String role;
        private final String session;
        private final long expiresAt;
        private final byte[] signature;
        private final byte[] message;

        private Envelope(String protocol, String role, String session, long expiresAt, byte[] signature,
                         byte[] message) {
            this.protocol = protocol;
            this.role = role;
            this.session = session;
            this.expiresAt = expiresAt;
            this.signature = signature;
            this.message = message;
        }

        public String protocol() {
            return protocol;
        }

        public String role() {
            return role;
        }

        /** 挑战：32 个随机字节的小写十六进制。 */
        public String session() {
            return session;
        }

        public long expiresAt() {
            return expiresAt;
        }

        /** ECDSA P256 SHA256 的 DER 签名。每次返回副本。 */
        public byte[] signature() {
            return signature.clone();
        }

        /** 精确 ASCII 字节 vcdirect-presence/1/ 加操作名。每次返回副本。 */
        public byte[] message() {
            return message.clone();
        }

        @Override
        public String toString() {
            // 不输出挑战、签名和消息内容。
            return "Envelope[" + protocol + ", " + role + ", expires=" + expiresAt + "]";
        }
    }

    private Presence() {
    }

    /** 操作名对应的精确 message 字节；未知操作名返回 null。 */
    public static byte[] message(Operation operation) {
        if (operation == null) return null;
        return (MESSAGE_PREFIX + operation.wire()).getBytes(StandardCharsets.US_ASCII);
    }

    /** 登记动作对应的精确 message 字节；动作为空时返回 null。 */
    public static byte[] enrollMessage(EnrollAction action) {
        if (action == null) return null;
        return (ENROLL_DOMAIN + "/" + action.wire()).getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * 显式固定一个目标：期望的本机公钥、已选对端的指纹（64 位小写十六进制）、对端 65 字节 X9.63 公钥
     * 和 pairedAtMs。本机密钥只读取、不创建，读取到的公钥必须等于期望的本机公钥，且不得与对端公钥相同；
     * 对端指纹必须等于对端公钥的 SHA-256；记录必须存在、未撤销，且公钥与 pairedAtMs 与期望一致。
     * 成功时记下当前写入代数，之后任何写入（撤销、重配、换钥、忘记、改名）都会使签名被拒。
     */
    public static Target target(DeviceKey localKey, byte[] localPublicKey, TrustedPeers peers,
                                String fingerprintHex, byte[] publicKey, long pairedAtMs) throws PresenceException {
        if (localKey == null || peers == null) throw PresenceException.of(PresenceError.INVALID_REQUEST, "target");
        requireHex(fingerprintHex, "target-fingerprint");
        requirePublicKey(publicKey, "target-key");
        requirePublicKey(localPublicKey, "target-local-key");
        if (pairedAtMs < 0 || pairedAtMs > MAX_TIME_MS) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-time");
        }
        DeviceKeyPublic key = DeviceKeyPublic.parse(publicKey);
        if (key == null) throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-key");
        if (DeviceKeyPublic.parse(localPublicKey) == null) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-local-key");
        }
        if (!hex(key.fingerprint()).equals(fingerprintHex)) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-fingerprint");
        }
        if (Arrays.equals(localPublicKey, publicKey)) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-key");
        }
        byte[] localX963 = loadLocal(localKey, "target-load");
        if (!Arrays.equals(localX963, localPublicKey)) {
            throw PresenceException.of(PresenceError.LOCAL_KEY_CHANGED, "target-load");
        }
        TrustedPeers.Peer peer = find(peers, key);
        requireMatch(peer, publicKey, pairedAtMs);
        return new Target(localX963, fingerprintHex, publicKey.clone(), pairedAtMs, generation(peers));
    }

    /** 用系统时钟签名。 */
    public static Envelope sign(DeviceKey localKey, TrustedPeers peers, Target target, Operation operation,
                                String session, long expiresAt) throws PresenceException {
        return sign(localKey, peers, target, operation, session, expiresAt, SYSTEM_CLOCK);
    }

    /**
     * 为一次手机操作签发信封。顺序：参数格式 → 允许操作 → 本机已有密钥 → 时钟与时限 →
     * 重新核对可信记录 → 签名 → 用本机公钥自验。任何一步失败都不产生信封，也不改变任何状态。
     *
     * @param localKey  本机身份；只 load 和 sign，缺失即 LOCAL_KEY_UNAVAILABLE，不创建
     * @param peers     可信记录
     * @param target    由 {@link #target} 固定的目标
     * @param operation 只接受 LOOKUP 和 DIAL
     * @param session   服务端签发的挑战，64 位小写十六进制
     * @param expiresAt 挑战期限，必须落在 (now, now + CHALLENGE_TTL_MS]
     * @param clock     可注入时钟
     */
    public static Envelope sign(DeviceKey localKey, TrustedPeers peers, Target target, Operation operation,
                                String session, long expiresAt, Clock clock) throws PresenceException {
        if (localKey == null || peers == null || target == null || clock == null) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "sign");
        }
        if (operation == null) throw PresenceException.of(PresenceError.INVALID_REQUEST, "operation");
        if (operation.role() != Role.PHONE) {
            throw PresenceException.of(PresenceError.FORBIDDEN_OPERATION, "operation");
        }
        return signMessage(localKey, peers, target, message(operation), session, expiresAt, clock,
            CHALLENGE_TTL_MS);
    }

    /** 用系统时钟签一个登记动作。 */
    public static Envelope signEnrollment(DeviceKey localKey, TrustedPeers peers, Target target,
                                          EnrollAction action, String session, long expiresAt)
            throws PresenceException {
        return signEnrollment(localKey, peers, target, action, session, expiresAt, SYSTEM_CLOCK);
    }

    /**
     * 为一次路由登记动作签发信封。核对顺序与在线登记相同：参数格式 → 本机已有密钥 → 时钟与时限 →
     * 重新核对可信记录与写入代数 → 签名 → 用本机公钥自验。message 只能是
     * "vcdirect-enroll/1/" 加动作名，期限不得超过 ENROLL_TTL_MS。任何一步失败都不产生信封。
     */
    public static Envelope signEnrollment(DeviceKey localKey, TrustedPeers peers, Target target,
                                          EnrollAction action, String session, long expiresAt, Clock clock)
            throws PresenceException {
        if (localKey == null || peers == null || target == null || clock == null) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "enroll");
        }
        if (action == null) throw PresenceException.of(PresenceError.INVALID_REQUEST, "enroll-action");
        return signMessage(localKey, peers, target, enrollMessage(action), session, expiresAt, clock,
            ENROLL_TTL_MS);
    }

    /** 两个入口共用的签名流程：message 由调用方从枚举生成，ttlMs 是该域的期限上限。 */
    private static Envelope signMessage(DeviceKey localKey, TrustedPeers peers, Target target, byte[] message,
                                        String session, long expiresAt, Clock clock, long ttlMs)
            throws PresenceException {
        if (localKey == null || peers == null || target == null || clock == null || message == null) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "sign");
        }
        requireHex(session, "session");

        // 只读取本机已有密钥；缺失、歧义或读取失败都拒绝，不创建。
        DeviceKeyPublic phone = loadLocalKey(localKey, "load");
        requireLocal(phone, target.localPublicKey());

        long now = clock.nowMs();
        if (now < 0 || now > MAX_TIME_MS) throw PresenceException.of(PresenceError.CLOCK, "clock");
        if (target.pairedAtMs > now) throw PresenceException.of(PresenceError.CLOCK, "clock");
        if (expiresAt <= now || expiresAt - now > ttlMs) {
            throw PresenceException.of(PresenceError.EXPIRED, "expiry");
        }

        // 重新核对：记录必须仍是固定时的那一条，未撤销，且写入代数未变。
        byte[] expectedKey = target.publicKey();
        DeviceKeyPublic mac = DeviceKeyPublic.parse(expectedKey);
        if (mac == null) throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-key");
        TrustedPeers.Peer peer = find(peers, mac);
        requireMatch(peer, expectedKey, target.pairedAtMs);
        if (generation(peers) != target.generation) {
            throw PresenceException.of(PresenceError.GENERATION_CHANGED, "generation");
        }
        if (mac.equals(phone) || !hex(mac.fingerprint()).equals(target.fingerprintHex())) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "target-key");
        }

        byte[] input;
        try {
            input = SignalInput.encode(mac, phone, session, expiresAt, message);
        } catch (IOException error) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, "encode");
        }
        byte[] signature;
        try {
            signature = localKey.sign(input);
        } catch (DeviceKeyException error) {
            throw PresenceException.of(PresenceError.SIGNING_FAILED, "sign");
        }
        if (signature == null || signature.length < MIN_SIGNATURE_BYTES
                || signature.length > MAX_SIGNATURE_BYTES || !phone.verify(signature, input)) {
            throw PresenceException.of(PresenceError.SIGNING_FAILED, "verify");
        }
        return new Envelope(PROTOCOL, ROLE, session, expiresAt, signature, message);
    }

    // MARK: - 核对

    private static DeviceKeyPublic loadLocalKey(DeviceKey localKey, String stage) throws PresenceException {
        DeviceKeyPublic phone;
        try {
            phone = localKey.load();
        } catch (DeviceKeyException error) {
            throw PresenceException.of(PresenceError.LOCAL_KEY_UNAVAILABLE, stage);
        }
        if (phone == null) throw PresenceException.of(PresenceError.LOCAL_KEY_UNAVAILABLE, stage);
        return phone;
    }

    private static byte[] loadLocal(DeviceKey localKey, String stage) throws PresenceException {
        return loadLocalKey(localKey, stage).x963();
    }

    private static void requireLocal(DeviceKeyPublic phone, byte[] expected) throws PresenceException {
        if (!Arrays.equals(phone.x963(), expected)) {
            throw PresenceException.of(PresenceError.LOCAL_KEY_CHANGED, "load");
        }
    }

    private static TrustedPeers.Peer find(TrustedPeers peers, DeviceKeyPublic key) throws PresenceException {
        try {
            return peers.find(key);
        } catch (TrustedPeersException error) {
            // 含 STALE：实例落后于磁盘时一律按不可信处理。
            throw PresenceException.of(PresenceError.STORE_UNAVAILABLE, "find");
        }
    }

    private static long generation(TrustedPeers peers) throws PresenceException {
        try {
            return peers.generation();
        } catch (TrustedPeersException error) {
            throw PresenceException.of(PresenceError.STORE_UNAVAILABLE, "generation");
        }
    }

    private static void requireMatch(TrustedPeers.Peer peer, byte[] publicKey, long pairedAtMs)
            throws PresenceException {
        if (peer == null) throw PresenceException.of(PresenceError.UNKNOWN_PEER, "peer");
        if (peer.isRevoked()) throw PresenceException.of(PresenceError.REVOKED, "peer");
        if (!Arrays.equals(peer.publicKey().x963(), publicKey) || peer.pairedAtMs() != pairedAtMs) {
            throw PresenceException.of(PresenceError.PEER_CHANGED, "peer");
        }
    }

    private static void requirePublicKey(byte[] publicKey, String stage) throws PresenceException {
        if (publicKey == null || publicKey.length != DeviceKeyPublic.X963_LENGTH || publicKey[0] != 0x04) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, stage);
        }
    }

    /** 严格小写十六进制，固定 64 个字符。 */
    private static void requireHex(String value, String stage) throws PresenceException {
        if (value == null || value.length() != HEX_LENGTH) {
            throw PresenceException.of(PresenceError.INVALID_REQUEST, stage);
        }
        for (int index = 0; index < value.length(); index++) {
            char ch = value.charAt(index);
            boolean digit = ch >= '0' && ch <= '9';
            boolean lower = ch >= 'a' && ch <= 'f';
            if (!digit && !lower) throw PresenceException.of(PresenceError.INVALID_REQUEST, stage);
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }
}
