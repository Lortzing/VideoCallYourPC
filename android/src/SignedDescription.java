package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

// N05 一次直连协商的签名描述：手机端纯逻辑（PAIRING.md「一次直连协商的签名描述」）。
//
// 一个实例只服务一个短期会话，只走一步：先验 Mac 的 offer，再签手机的 answer。
// 每个角色只发一份描述，序号固定为 1，不混入增量候选；重拨或 ICE 重启须新建实例。
//
// 线上只传 message 和 signature 两个 byte[]。协议、双方公钥、角色、会话和期限都在构造时
// 固定到实例，接收端不从来包选择任何一项；验签用收到的原始字节，通过后才解析并核对规范编码，
// 最后才做 ICE 策略检查。未通过验证的输入不改变状态；同一步不重复收发。
//
// 失败一律抛出只含固定代码的 Rejected，或（仅限已通过验证的描述违反 ICE 策略时）
// 原样抛出 DirectICE.Rejected。错误里不含任何输入。
// Java 8 语法，兼容 Android；不依赖 android.*、JSON 库或网络，可在普通 JVM 上测试。

public final class SignedDescription {
    /** 每个角色只有一份描述，序号从 1 开始。 */
    public static final int SEQUENCE = 1;
    /** 会话标识：信令生成的 64 位小写十六进制串。 */
    public static final int SESSION_LENGTH = 64;
    /** 剩余有效期必须大于 0 且不超过这个毫秒数。 */
    public static final long MAX_TTL_MS = 30000L;
    /** 与 SignalInput、direct/signed-session.js 相同的上限。 */
    public static final int MAX_MESSAGE_BYTES = 131072;
    public static final int MIN_SIGNATURE_BYTES = 8;
    public static final int MAX_SIGNATURE_BYTES = 72;

    private static final long MAX_SAFE_INTEGER = 9007199254740991L;

    private static final byte[] SDP_PREFIX = ascii("{\"sdp\":\"");
    private static final byte[] SEQ_KEY = ascii(",\"seq\":");
    private static final byte[] SESSION_KEY = ascii(",\"session\":\"");
    private static final byte[] TYPE_KEY = ascii("\",\"type\":\"");
    private static final byte[] TYPE_DESCRIPTION = ascii("description");
    /** 类型的结束引号和对象的结束括号。 */
    private static final byte[] OBJECT_END = ascii("\"}");

    /** 可注入的时钟：只读本机时间，不做网络或系统设置访问。 */
    public interface Clock {
        long nowMs();
    }

    public static final Clock SYSTEM_CLOCK = new Clock() {
        @Override
        public long nowMs() {
            return System.currentTimeMillis();
        }
    };

    public enum State {
        /** 尚未收到 Mac 的 offer。 */
        NEW,
        /** Mac 的 offer 已通过验证。 */
        OFFER_VERIFIED,
        /** 手机的 answer 已签名发出。 */
        ANSWER_SIGNED,
        /** 到期或检测到时钟回退，永久拒绝。 */
        EXPIRED,
        /** 已通过验证的描述违反 ICE 策略，协商关闭。 */
        FAILED,
        /** 调用方主动关闭。 */
        CLOSED
    }

    /** 签名描述拒绝。消息固定为 "signed-description: " 加代码，不含任何输入。 */
    public static final class Rejected extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String code;

        Rejected(String code) {
            super("signed-description: " + code);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /** 已验证的 Mac offer：可作为远端描述提交给 WebRTC。 */
    public static final class Offer {
        private final String sdp;
        private final int seq;
        private final int candidates;

        private Offer(String sdp, int seq, int candidates) {
            this.sdp = sdp;
            this.seq = seq;
            this.candidates = candidates;
        }

        public String sdp() {
            return sdp;
        }

        public int seq() {
            return seq;
        }

        /** SDP 里的候选组数（候选行数加 remote-candidates 组数）。 */
        public int candidates() {
            return candidates;
        }

        @Override
        public String toString() {
            return "Offer[seq=" + seq + ", candidates=" + candidates + "]";
        }
    }

    /** 手机的 answer：message 与 signature 两个 byte[] 即线上传输的全部数据。 */
    public static final class Envelope {
        private final byte[] message;
        private final byte[] signature;
        private final String sdp;
        private final int seq;
        private final int candidates;

        private Envelope(byte[] message, byte[] signature, String sdp, int seq, int candidates) {
            this.message = message;
            this.signature = signature;
            this.sdp = sdp;
            this.seq = seq;
            this.candidates = candidates;
        }

        public byte[] message() {
            return message.clone();
        }

        public byte[] signature() {
            return signature.clone();
        }

        public String sdp() {
            return sdp;
        }

        public int seq() {
            return seq;
        }

        public int candidates() {
            return candidates;
        }

        @Override
        public String toString() {
            return "Envelope[seq=" + seq + ", candidates=" + candidates + "]";
        }
    }

    private final DeviceKeyPublic mac;
    private final DeviceKeyPublic phone;
    private final String session;
    private final byte[] sessionBytes;
    private final long expiresAt;
    private final Clock clock;

    private State state = State.NEW;
    private String expiryCode = "expired";
    private long lastSeen;
    private Offer offer;

    /**
     * 固定一个会话的可信上下文。公钥来自当前可信记录，会话和期限来自信令。
     * 剩余有效期不在 (0, MAX_TTL_MS] 内时拒绝，实例不建立。
     */
    public SignedDescription(DeviceKeyPublic mac, DeviceKeyPublic phone, String session,
                             long expiresAt, Clock clock) {
        if (mac == null || phone == null || mac.equals(phone) || clock == null || !isSession(session)
            || expiresAt < 0 || expiresAt > MAX_SAFE_INTEGER) {
            throw fail("invalid-config");
        }
        long now = clock.nowMs();
        if (now < 0 || now >= expiresAt || expiresAt - now > MAX_TTL_MS) {
            throw fail("invalid-config");
        }
        this.mac = mac;
        this.phone = phone;
        this.session = session;
        this.sessionBytes = ascii(session);
        this.expiresAt = expiresAt;
        this.clock = clock;
        this.lastSeen = now;
    }

    // MARK: - 对外接口

    public String session() {
        return session;
    }

    public long expiresAt() {
        return expiresAt;
    }

    public byte[] macFingerprint() {
        return mac.fingerprint();
    }

    public byte[] phoneFingerprint() {
        return phone.fingerprint();
    }

    /** 已验证的 offer；尚未收到时为 null。 */
    public synchronized Offer offer() {
        return offer;
    }

    /** 当前状态。顺带做一次时间检查，到期或时钟回退后返回 EXPIRED。 */
    public synchronized State status() {
        tick();
        return state;
    }

    /**
     * 接收并验证 Mac 的 offer。
     * 先用原始字节验签（角色固定为 mac），再解析、核对规范编码和序号，最后检查 ICE 策略。
     * 未通过验证的输入不改变状态；已收到过 offer、已签名 answer 或会话已结束时拒绝。
     * 通过验证但违反 ICE 策略时抛出 DirectICE.Rejected，会话进入 FAILED。
     */
    public synchronized Offer receiveOffer(byte[] message, byte[] signature) {
        live();
        if (state != State.NEW) throw fail("unexpected-step");
        if (signature == null || signature.length < MIN_SIGNATURE_BYTES
            || signature.length > MAX_SIGNATURE_BYTES) {
            throw fail("bad-signature");
        }
        if (message == null || message.length == 0 || message.length > MAX_MESSAGE_BYTES)
            throw fail("invalid-message");
        // Verify and parse the same immutable snapshot, even if the caller reuses its buffers.
        message = message.clone();
        signature = signature.clone();
        byte[] input;
        try {
            input = SignalInput.encode(mac, phone, SignalInput.ROLE_MAC, session, expiresAt, message);
        } catch (IOException error) {
            throw fail("invalid-message");
        }
        if (!mac.verify(signature, input)) {
            // 角色写进签名输入，不在来包里：手机自己角色签出的字节不是 offer。
            throw fail(signedAsPhone(message, signature) ? "wrong-role" : "bad-signature");
        }
        Parsed parsed = parse(message);
        int candidates;
        try {
            candidates = DirectICE.countDirectSDP(parsed.sdp);
        } catch (DirectICE.Rejected error) {
            state = State.FAILED;
            throw error;
        }
        Offer verified = new Offer(parsed.sdp, parsed.seq, candidates);
        live();
        if (state != State.NEW) throw fail("unexpected-step");
        offer = verified;
        state = State.OFFER_VERIFIED;
        return verified;
    }

    /**
     * 签名手机的 answer。先核对本机密钥仍是实例固定的那把公钥，再检查 ICE 策略，
     * 最后签名并用同一把公钥自验；任何一步失败都不产生签名，也不改变状态。
     * 必须在 offer 验证之后调用，且只能成功一次。
     */
    public synchronized Envelope signAnswer(DeviceKey localKey, String sdp) {
        live();
        if (state != State.OFFER_VERIFIED) throw fail("unexpected-step");
        if (localKey == null) throw fail("local-key-unavailable");
        DeviceKeyPublic local;
        try {
            local = localKey.load();
        } catch (DeviceKeyException error) {
            throw fail("local-key-unavailable");
        }
        if (local == null || !local.equals(phone)) throw fail("local-key-mismatch");
        // 违反策略时原样抛出 DirectICE.Rejected，状态不变。
        int candidates = DirectICE.countDirectSDP(sdp);
        byte[] message = message(sdp, SEQUENCE, session);
        byte[] input;
        try {
            input = SignalInput.encode(mac, phone, SignalInput.ROLE_PHONE, session, expiresAt, message);
        } catch (IOException error) {
            throw fail("invalid-message");
        }
        byte[] signature;
        try {
            signature = localKey.sign(input);
        } catch (DeviceKeyException error) {
            throw fail("signing-failed");
        }
        if (signature == null || signature.length < MIN_SIGNATURE_BYTES
            || signature.length > MAX_SIGNATURE_BYTES || !phone.verify(signature, input)) {
            throw fail("signing-failed");
        }
        live();
        if (state != State.OFFER_VERIFIED) throw fail("unexpected-step");
        state = State.ANSWER_SIGNED;
        return new Envelope(message, signature, sdp, SEQUENCE, candidates);
    }

    /** 主动结束。关闭后不再接受任何一步。 */
    public synchronized void close() {
        if (state == State.NEW || state == State.OFFER_VERIFIED || state == State.ANSWER_SIGNED) {
            state = State.CLOSED;
        }
    }

    // MARK: - 状态

    /** 只读本机时钟。检测到回退或到期即永久置为 EXPIRED。 */
    private void tick() {
        if (state == State.EXPIRED || state == State.FAILED || state == State.CLOSED) return;
        long now = clock.nowMs();
        if (now < lastSeen) {
            state = State.EXPIRED;
            expiryCode = "clock-rollback";
        } else if (now >= expiresAt) {
            state = State.EXPIRED;
            expiryCode = "expired";
        } else {
            // 构造时已保证剩余不超过 MAX_TTL_MS，时间不回退就不会变长。
            lastSeen = now;
        }
    }

    private void live() {
        tick();
        if (state == State.EXPIRED) throw fail(expiryCode);
        if (state == State.FAILED) throw fail("session-failed");
        if (state == State.CLOSED) throw fail("session-closed");
    }

    private boolean signedAsPhone(byte[] message, byte[] signature) {
        try {
            return phone.verify(signature,
                SignalInput.encode(mac, phone, SignalInput.ROLE_PHONE, session, expiresAt, message));
        } catch (IOException error) {
            return false;
        }
    }

    // MARK: - 规范编码

    /**
     * 规范消息：字段按 sdp、seq、session、type 的顺序，最短 JSON，不加空格。
     * SDP 只含可打印 ASCII 和 CR、LF；双引号、反斜杠、CR、LF 按 JSON 转义，斜线不转义。
     * 调用前 SDP 已通过 DirectICE 的字符检查，会话已通过格式检查，US_ASCII 编码无损。
     */
    static byte[] message(String sdp, int seq, String session) {
        StringBuilder text = new StringBuilder(sdp.length() + 128);
        text.append("{\"sdp\":\"");
        for (int i = 0; i < sdp.length(); i++) {
            char value = sdp.charAt(i);
            if (value == '"' || value == '\\') {
                text.append('\\').append(value);
            } else if (value == '\r') {
                text.append("\\r");
            } else if (value == '\n') {
                text.append("\\n");
            } else {
                text.append(value);
            }
        }
        text.append("\",\"seq\":").append(seq)
            .append(",\"session\":\"").append(session)
            .append("\",\"type\":\"description\"}");
        return ascii(text.toString());
    }

    // MARK: - 解析

    private static final class Parsed {
        final String sdp;
        final int seq;

        Parsed(String sdp, int seq) {
            this.sdp = sdp;
            this.seq = seq;
        }
    }

    /**
     * 解析收到的原始字节。只接受规范编码：骨架逐字节匹配，每个字符只有一种写法，
     * 序号为不带前导零的十进制，结尾不得有多余字节。
     */
    private Parsed parse(byte[] raw) {
        int index = expect(raw, 0, SDP_PREFIX);
        if (index < 0) throw fail("invalid-message");
        StringBuilder sdp = new StringBuilder();
        boolean closed = false;
        while (index < raw.length) {
            int value = raw[index++] & 0xff;
            if (value == '"') {
                closed = true;
                break;
            }
            if (value == '\\') {
                if (index >= raw.length) throw fail("invalid-message");
                int escape = raw[index++] & 0xff;
                if (escape == '"' || escape == '\\') {
                    sdp.append((char) escape);
                } else if (escape == 'r') {
                    sdp.append('\r');
                } else if (escape == 'n') {
                    sdp.append('\n');
                } else {
                    throw fail("invalid-message");
                }
            } else if (value >= 0x20 && value <= 0x7e) {
                sdp.append((char) value);
            } else {
                throw fail("invalid-message");
            }
        }
        if (!closed) throw fail("invalid-message");

        index = expect(raw, index, SEQ_KEY);
        if (index < 0) throw fail("invalid-message");
        int digits = index;
        long seq = 0;
        while (index < raw.length && isDigit(raw[index])) {
            seq = seq * 10 + (raw[index] - '0');
            index++;
            if (index - digits > 16) throw fail("invalid-sequence");
        }
        if (index == digits || (index - digits > 1 && raw[digits] == '0')) {
            throw fail("invalid-sequence");
        }

        index = expect(raw, index, SESSION_KEY);
        if (index < 0) throw fail("invalid-message");
        int end = index;
        while (end < raw.length && raw[end] != '"') end++;
        if (end >= raw.length) throw fail("invalid-message");
        if (!regionEquals(raw, index, end, sessionBytes)) throw fail("unknown-session");

        index = expect(raw, end, TYPE_KEY);
        if (index < 0) throw fail("invalid-message");
        end = index;
        while (end < raw.length && raw[end] != '"') end++;
        if (end >= raw.length) throw fail("invalid-message");
        if (!regionEquals(raw, index, end, TYPE_DESCRIPTION)) throw fail("unknown-type");

        index = expect(raw, end, OBJECT_END);
        if (index < 0 || index != raw.length) throw fail("invalid-message");
        if (seq != SEQUENCE) throw fail("unexpected-sequence");

        // 解析器已限定规范写法，再整体重编码核对一次。
        if (!Arrays.equals(raw, message(sdp.toString(), (int) seq, session))) {
            throw fail("non-canonical");
        }
        return new Parsed(sdp.toString(), (int) seq);
    }

    // MARK: - 工具

    private static Rejected fail(String code) {
        return new Rejected(code);
    }

    private static boolean isSession(String value) {
        if (value == null || value.length() != SESSION_LENGTH) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static boolean isDigit(byte value) {
        return value >= '0' && value <= '9';
    }

    /** raw[index...] 与 literal 逐字节相同则返回其后的下标，否则返回 -1。 */
    private static int expect(byte[] raw, int index, byte[] literal) {
        if (index < 0 || index + literal.length > raw.length) return -1;
        for (int i = 0; i < literal.length; i++) {
            if (raw[index + i] != literal[i]) return -1;
        }
        return index + literal.length;
    }

    private static boolean regionEquals(byte[] raw, int start, int end, byte[] expected) {
        if (end - start != expected.length) return false;
        for (int i = 0; i < expected.length; i++) {
            if (raw[start + i] != expected[i]) return false;
        }
        return true;
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
