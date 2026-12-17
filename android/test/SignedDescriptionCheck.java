package com.lortzing.videocall;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

// N05 签名描述（手机端）的合成单元测试。
//
// 只用 JVM 内存密钥替身、文档地址的合成 SDP 和注入时钟；不访问真实 Keystore、设备、网络、
// 存储或 UI。输出只有通过与失败计数和固定的检查名，不打印 SDP、会话、签名或密钥。
// 被测的规范消息字面量、签名输入布局和转义都在本文件里独立重写，不调用被测代码的对应实现。

public final class SignedDescriptionCheck {
    private static final String MAC_LABEL = "video-call-your-pc.device.synthetic.mac";
    private static final String PHONE_LABEL = "video-call-your-pc.device.synthetic.phone";
    private static final String OTHER_LABEL = "video-call-your-pc.device.synthetic.other";
    private static final String SESSION = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OTHER_SESSION = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final long NOW = 1_700_000_000_000L;
    private static final long EXPIRES = NOW + SignedDescription.MAX_TTL_MS;
    private static final String CRLF = "\r\n";

    private static int passed;
    private static int failed;
    private static long now;

    private static DeviceKeyCheck.InMemoryBackend backend;
    private static DeviceKey macKey;
    private static DeviceKey phoneKey;
    private static DeviceKey otherKey;
    private static DeviceKeyPublic mac;
    private static DeviceKeyPublic phone;
    private static DeviceKeyPublic other;

    private static final SignedDescription.Clock CLOCK = new SignedDescription.Clock() {
        @Override
        public long nowMs() {
            return now;
        }
    };

    private SignedDescriptionCheck() {
    }

    public static void main(String[] args) throws Exception {
        backend = new DeviceKeyCheck.InMemoryBackend();
        DeviceKeyService store = new DeviceKeyService(backend);
        macKey = new DeviceKey(MAC_LABEL, store);
        phoneKey = new DeviceKey(PHONE_LABEL, store);
        otherKey = new DeviceKey(OTHER_LABEL, store);
        mac = macKey.create();
        phone = phoneKey.create();
        other = otherKey.create();
        try {
            configuration();
            happyPath();
            rawBytes();
            content();
            policy();
            closeAndStates();
            timeLimits();
            signing();
            escaping();
            wire();
        } finally {
            backend.signFault = null;
            backend.loadFault = null;
        }
        System.out.println("SignedDescription checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - 断言与工具

    private interface Body {
        void run() throws Exception;
    }

    private static void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    /** 期望抛出带固定代码的 Rejected，且（给出实例时）状态不变。 */
    private static void rejects(SignedDescription session, String code, String label, Body body) {
        SignedDescription.State before = session == null ? null : session.status();
        try {
            body.run();
            check(false, label + ": nothing thrown");
        } catch (SignedDescription.Rejected error) {
            check(code.equals(error.code()) && ("signed-description: " + code).equals(error.getMessage()),
                label + ": rejected with " + code);
        } catch (DirectICE.Rejected error) {
            check(false, label + ": unexpected policy rejection " + error.code());
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
        if (session != null) check(session.status() == before, label + ": state unchanged");
    }

    /** 期望原样抛出带固定代码的 DirectICE.Rejected。 */
    private static void rejectsPolicy(SignedDescription session, String code, String label, Body body) {
        try {
            body.run();
            check(false, label + ": nothing thrown");
        } catch (DirectICE.Rejected error) {
            check(code.equals(error.code()) && ("ice-policy: " + code).equals(error.getMessage()),
                label + ": policy rejection " + code);
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    private static SignedDescription fresh() {
        now = NOW;
        return new SignedDescription(mac, phone, SESSION, EXPIRES, CLOCK);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String host(int n) {
        return "candidate:" + n + " 1 udp 2122260223 192.0.2.10 " + (50000 + n) + " typ host";
    }

    private static String sdp(String... candidates) {
        StringBuilder text = new StringBuilder("v=0\r\no=- 1 2 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n"
            + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:AbC1\r\n");
        for (String candidate : candidates) {
            text.append("a=").append(candidate).append(CRLF);
        }
        return text.toString();
    }

    private static String[] hosts(int count) {
        String[] candidates = new String[count];
        for (int i = 0; i < count; i++) candidates[i] = host(i + 1);
        return candidates;
    }

    private static String repeat(String unit, int count) {
        StringBuilder text = new StringBuilder(unit.length() * count);
        for (int i = 0; i < count; i++) text.append(unit);
        return text.toString();
    }

    private static String escape(String sdp) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < sdp.length(); i++) {
            char value = sdp.charAt(i);
            switch (value) {
                case '"':
                    text.append("\\\"");
                    break;
                case '\\':
                    text.append("\\\\");
                    break;
                case '\r':
                    text.append("\\r");
                    break;
                case '\n':
                    text.append("\\n");
                    break;
                default:
                    text.append(value);
            }
        }
        return text.toString();
    }

    /** 规范消息字面量：字段顺序 sdp、seq、session、type，最短 JSON。seq 以原样文本写入。 */
    private static byte[] description(String sdp, Object seq, String session, String type) {
        return utf8("{\"sdp\":\"" + escape(sdp) + "\",\"seq\":" + seq + ",\"session\":\"" + session
            + "\",\"type\":\"" + type + "\"}");
    }

    private static byte[] offerBytes(String sdp) {
        return description(sdp, 1, SESSION, "description");
    }

    private static byte[] macSign(byte[] message) throws Exception {
        return macKey.sign(SignalInput.encode(mac, phone, "mac", SESSION, EXPIRES, message));
    }

    /** 把任意字节当作 Mac 发来的 offer 提交：签名覆盖的就是这些字节。 */
    private static SignedDescription.Offer receive(SignedDescription session, byte[] message) throws Exception {
        return session.receiveOffer(message, macSign(message));
    }

    private static byte[] flip(byte[] value, int index) {
        byte[] out = value.clone();
        out[index] ^= 1;
        return out;
    }

    private static byte[] replace(byte[] value, int index, int replacement) {
        byte[] out = value.clone();
        out[index] = (byte) replacement;
        return out;
    }

    private static byte[] append(byte[] value, int extra) {
        byte[] out = Arrays.copyOf(value, value.length + 1);
        out[value.length] = (byte) extra;
        return out;
    }

    private static byte[] prepend(byte[] value, int extra) {
        byte[] out = new byte[value.length + 1];
        out[0] = (byte) extra;
        System.arraycopy(value, 0, out, 1, value.length);
        return out;
    }

    // MARK: - 固定上下文

    private static void configuration() {
        SignedDescription session = fresh();
        check(session.status() == SignedDescription.State.NEW, "new session starts at NEW");
        check(session.offer() == null, "no offer before receiving one");
        check(SESSION.equals(session.session()) && session.expiresAt() == EXPIRES, "session and expiry are fixed");
        check(Arrays.equals(session.macFingerprint(), mac.fingerprint())
            && Arrays.equals(session.phoneFingerprint(), phone.fingerprint()), "both keys are fixed");

        // 剩余正好 30000 毫秒可以建立；再长或已到期都不行。
        long[] remaining = {0, -1, SignedDescription.MAX_TTL_MS + 1};
        for (long left : remaining) {
            now = EXPIRES - left;
            rejects(null, "invalid-config", "remaining validity " + left,
                () -> new SignedDescription(mac, phone, SESSION, EXPIRES, CLOCK));
        }
        now = -1;
        rejects(null, "invalid-config", "negative clock",
            () -> new SignedDescription(mac, phone, SESSION, EXPIRES, CLOCK));
        now = NOW;
        rejects(null, "invalid-config", "same key on both sides",
            () -> new SignedDescription(mac, mac, SESSION, EXPIRES, CLOCK));
        rejects(null, "invalid-config", "null mac key",
            () -> new SignedDescription(null, phone, SESSION, EXPIRES, CLOCK));
        rejects(null, "invalid-config", "null phone key",
            () -> new SignedDescription(mac, null, SESSION, EXPIRES, CLOCK));
        rejects(null, "invalid-config", "null clock",
            () -> new SignedDescription(mac, phone, SESSION, EXPIRES, null));
        rejects(null, "invalid-config", "negative expiry",
            () -> new SignedDescription(mac, phone, SESSION, -1, CLOCK));
        rejects(null, "invalid-config", "expiry past the safe integer range",
            () -> new SignedDescription(mac, phone, SESSION, 9007199254740992L, CLOCK));

        String[] badSessions = {null, "", SESSION.substring(1), SESSION + "0", SESSION.toUpperCase(),
            SESSION.replace('a', 'g'), SESSION.replace('a', ' '), SESSION.substring(0, 63) + "A"};
        for (int i = 0; i < badSessions.length; i++) {
            final String bad = badSessions[i];
            rejects(null, "invalid-config", "session format " + i,
                () -> new SignedDescription(mac, phone, bad, EXPIRES, CLOCK));
        }
    }

    // MARK: - 正常两步

    private static void happyPath() throws Exception {
        SignedDescription session = fresh();
        rejects(session, "unexpected-step", "answer before offer",
            () -> session.signAnswer(phoneKey, sdp()));

        String offerText = sdp(host(1), host(2));
        byte[] offer = offerBytes(offerText);
        byte[] signature = macSign(offer);
        SignedDescription.Offer verified = session.receiveOffer(offer, signature);
        check(offerText.equals(verified.sdp()), "verified offer returns its SDP");
        check(verified.seq() == 1 && verified.candidates() == 2, "verified offer reports seq and candidates");
        check(session.status() == SignedDescription.State.OFFER_VERIFIED && session.offer() == verified,
            "verified offer advances the session");

        // 同一步不重复收。
        rejects(session, "unexpected-step", "duplicate offer",
            () -> session.receiveOffer(offer, signature));

        String answerText = sdp(host(3));
        SignedDescription.Envelope envelope = session.signAnswer(phoneKey, answerText);
        check(Arrays.equals(envelope.message(), description(answerText, 1, SESSION, "description")),
            "answer message is the canonical encoding");
        check(envelope.seq() == 1 && envelope.candidates() == 1 && answerText.equals(envelope.sdp()),
            "answer reports seq, candidates and SDP");
        check(session.status() == SignedDescription.State.ANSWER_SIGNED, "signed answer advances the session");
        byte[] input = SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, envelope.message());
        check(phone.verify(envelope.signature(), input), "answer verifies under the phone role");
        check(!mac.verify(envelope.signature(), input), "answer does not verify under the mac role");
        check(envelope.signature().length >= SignedDescription.MIN_SIGNATURE_BYTES
            && envelope.signature().length <= SignedDescription.MAX_SIGNATURE_BYTES, "answer signature length");

        // 同一步不重复发。
        rejects(session, "unexpected-step", "duplicate answer",
            () -> session.signAnswer(phoneKey, answerText));
        rejects(session, "unexpected-step", "offer after answer",
            () -> session.receiveOffer(offer, signature));

        byte[] message = envelope.message();
        message[0] ^= 1;
        check(Arrays.equals(envelope.message(), description(answerText, 1, SESSION, "description")),
            "envelope message is copied out");
        byte[] answerSignature = envelope.signature();
        answerSignature[0] ^= 1;
        check(phone.verify(envelope.signature(), input), "envelope signature is copied out");
        check(!envelope.toString().contains("v=0") && !verified.toString().contains("v=0"),
            "summaries omit the SDP");
    }

    // MARK: - 原始字节验签

    private static void rawBytes() throws Exception {
        SignedDescription session = fresh();
        String text = sdp(host(1));
        byte[] offer = offerBytes(text);
        byte[] signature = macSign(offer);

        rejects(session, "bad-signature", "tampered message",
            () -> session.receiveOffer(flip(offer, 20), signature));
        rejects(session, "bad-signature", "tampered signature",
            () -> session.receiveOffer(offer, flip(signature, 5)));
        rejects(session, "bad-signature", "trailing byte after the signed message",
            () -> session.receiveOffer(append(offer, ' '), signature));
        rejects(session, "bad-signature", "signed by another key",
            () -> session.receiveOffer(offer, otherKey.sign(SignalInput.encode(mac, phone, "mac", SESSION, EXPIRES, offer))));
        rejects(session, "bad-signature", "signed for another session",
            () -> session.receiveOffer(offer, macKey.sign(SignalInput.encode(mac, phone, "mac", OTHER_SESSION, EXPIRES, offer))));
        rejects(session, "bad-signature", "signed for another expiry",
            () -> session.receiveOffer(offer, macKey.sign(SignalInput.encode(mac, phone, "mac", SESSION, EXPIRES + 1, offer))));
        rejects(session, "bad-signature", "signed with swapped keys",
            () -> session.receiveOffer(offer, macKey.sign(SignalInput.encode(phone, mac, "mac", SESSION, EXPIRES, offer))));
        rejects(session, "bad-signature", "mac key over the phone role",
            () -> session.receiveOffer(offer, macKey.sign(SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, offer))));
        rejects(session, "wrong-role", "phone key over the phone role",
            () -> session.receiveOffer(offer, phoneKey.sign(SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, offer))));
        rejects(session, "bad-signature", "null signature",
            () -> session.receiveOffer(offer, null));
        rejects(session, "bad-signature", "signature shorter than 8 bytes",
            () -> session.receiveOffer(offer, Arrays.copyOf(signature, 7)));
        rejects(session, "bad-signature", "signature longer than 72 bytes",
            () -> session.receiveOffer(offer, new byte[73]));
        rejects(session, "invalid-message", "null message",
            () -> session.receiveOffer(null, signature));
        rejects(session, "invalid-message", "empty message",
            () -> session.receiveOffer(new byte[0], signature));
        rejects(session, "invalid-message", "message over the size limit",
            () -> session.receiveOffer(new byte[SignedDescription.MAX_MESSAGE_BYTES + 1], signature));

        // 被拒绝的输入没有推进握手，真正的 offer 仍可验证。
        SignedDescription.Offer verified = session.receiveOffer(offer, signature);
        check(text.equals(verified.sdp()) && session.status() == SignedDescription.State.OFFER_VERIFIED,
            "authentic offer is still accepted after rejections");
    }

    // MARK: - 消息内容与规范编码

    private static void content() throws Exception {
        SignedDescription session = fresh();
        String text = sdp(host(1));
        byte[] authentic = offerBytes(text);
        String escaped = escape(text);
        String tail = "\",\"seq\":1,\"session\":\"" + SESSION + "\",\"type\":\"description\"}";

        rejects(session, "unknown-session", "another session",
            () -> receive(session, description(text, 1, OTHER_SESSION, "description")));
        rejects(session, "unknown-type", "trickle type",
            () -> receive(session, description(text, 1, SESSION, "trickle")));
        rejects(session, "unknown-type", "hangup type",
            () -> receive(session, description(text, 1, SESSION, "hangup")));
        rejects(session, "unknown-type", "type in another case",
            () -> receive(session, description(text, 1, SESSION, "Description")));

        rejects(session, "unexpected-sequence", "seq 0",
            () -> receive(session, description(text, 0, SESSION, "description")));
        rejects(session, "unexpected-sequence", "seq 2",
            () -> receive(session, description(text, 2, SESSION, "description")));
        rejects(session, "unexpected-sequence", "seq with 16 digits",
            () -> receive(session, description(text, "9999999999999999", SESSION, "description")));
        rejects(session, "invalid-sequence", "seq with 17 digits",
            () -> receive(session, description(text, "12345678901234567", SESSION, "description")));
        rejects(session, "invalid-sequence", "seq with a leading zero",
            () -> receive(session, description(text, "01", SESSION, "description")));
        rejects(session, "invalid-sequence", "negative seq",
            () -> receive(session, description(text, "-1", SESSION, "description")));
        rejects(session, "invalid-sequence", "quoted seq",
            () -> receive(session, description(text, "\"1\"", SESSION, "description")));
        rejects(session, "invalid-sequence", "missing seq",
            () -> receive(session, description(text, "", SESSION, "description")));
        rejects(session, "invalid-message", "fractional seq",
            () -> receive(session, description(text, "1.0", SESSION, "description")));
        rejects(session, "invalid-message", "exponent seq",
            () -> receive(session, description(text, "1e0", SESSION, "description")));

        rejects(session, "invalid-message", "space after a colon",
            () -> receive(session, utf8("{\"sdp\": \"" + escaped + tail)));
        rejects(session, "invalid-message", "fields in another order",
            () -> receive(session, utf8("{\"session\":\"" + SESSION + "\",\"sdp\":\"" + escaped
                + "\",\"seq\":1,\"type\":\"description\"}")));
        rejects(session, "invalid-message", "extra field",
            () -> receive(session, utf8("{\"sdp\":\"" + escaped + "\",\"seq\":1,\"session\":\"" + SESSION
                + "\",\"type\":\"description\",\"extra\":1}")));
        rejects(session, "invalid-message", "trailing newline",
            () -> receive(session, append(authentic, '\n')));
        rejects(session, "invalid-message", "leading byte",
            () -> receive(session, prepend(authentic, ' ')));
        rejects(session, "invalid-message", "truncated message",
            () -> receive(session, Arrays.copyOf(authentic, authentic.length - 1)));
        rejects(session, "invalid-message", "unterminated sdp string",
            () -> receive(session, utf8("{\"sdp\":\"" + escaped)));
        rejects(session, "invalid-message", "empty object",
            () -> receive(session, utf8("{}")));
        rejects(session, "invalid-message", "array",
            () -> receive(session, utf8("[]")));

        rejects(session, "invalid-message", "escaped slash",
            () -> receive(session, utf8("{\"sdp\":\"" + escaped.replace("/", "\\/") + tail)));
        rejects(session, "invalid-message", "unicode escape",
            () -> receive(session, utf8("{\"sdp\":\"" + escaped.replace("v", "\\u0076") + tail)));
        rejects(session, "invalid-message", "tab escape",
            () -> receive(session, utf8("{\"sdp\":\"" + escaped.replace("v=0", "v\\t=0") + tail)));
        rejects(session, "invalid-message", "raw tab",
            () -> receive(session, replace(authentic, 20, '\t')));
        rejects(session, "invalid-message", "raw carriage return",
            () -> receive(session, replace(authentic, 20, '\r')));
        rejects(session, "invalid-message", "delete character",
            () -> receive(session, replace(authentic, 20, 0x7f)));
        rejects(session, "invalid-message", "non-ASCII byte",
            () -> receive(session, replace(authentic, 20, 0xc3)));

        SignedDescription.Offer verified = session.receiveOffer(authentic, macSign(authentic));
        check(text.equals(verified.sdp()), "canonical offer is accepted after content rejections");
    }

    // MARK: - 非法候选

    /** 新建实例，提交一份已签名的 offer，期望策略拒绝并进入 FAILED。 */
    private static void offerPolicy(String code, String label, byte[] offer) {
        final SignedDescription session = fresh();
        rejectsPolicy(session, code, label, () -> session.receiveOffer(offer, macSign(offer)));
        check(session.status() == SignedDescription.State.FAILED, label + ": session failed");
    }

    private static void policy() throws Exception {
        byte[] plain = offerBytes(sdp(host(1)));

        // 已通过验证的 offer 违反策略：协商关闭，之后任何一步都拒绝。
        final SignedDescription failed = fresh();
        byte[] relay = offerBytes(sdp(host(1).replace("typ host", "typ relay")));
        rejectsPolicy(failed, "relay-not-allowed", "offer with a relay candidate",
            () -> failed.receiveOffer(relay, macSign(relay)));
        check(failed.status() == SignedDescription.State.FAILED, "relay offer fails the session");
        rejects(failed, "session-failed", "answer after a failed session",
            () -> failed.signAnswer(phoneKey, sdp()));
        rejects(failed, "session-failed", "offer after a failed session",
            () -> failed.receiveOffer(plain, macSign(plain)));

        offerPolicy("type-not-allowed", "offer with an unknown candidate type",
            offerBytes(sdp(host(1).replace("typ host", "typ foo"))));
        offerPolicy("invalid-field", "offer with a base on a host candidate",
            offerBytes(sdp(host(1) + " raddr 192.0.2.11 rport 50002")));
        offerPolicy("too-many-candidates", "offer with 65 candidates", offerBytes(sdp(hosts(65))));
        offerPolicy("invalid-input", "offer with an empty SDP", offerBytes(""));

        // 策略边界：正好 64 条候选，remote-candidates 计入组数。
        final SignedDescription full = fresh();
        byte[] crowded = offerBytes(sdp(hosts(64)));
        check(full.receiveOffer(crowded, macSign(crowded)).candidates() == 64,
            "offer with 64 candidates is accepted");
        final SignedDescription mixed = fresh();
        String remote = sdp(host(1)) + "a=remote-candidates:1 192.0.2.10 50001 2 203.0.113.7 40000" + CRLF;
        byte[] withRemote = offerBytes(remote);
        check(mixed.receiveOffer(withRemote, macSign(withRemote)).candidates() == 3,
            "remote-candidates groups are counted");

        // answer 的策略检查在签名之前：拒绝时不产生签名，状态不变。
        final SignedDescription session = fresh();
        session.receiveOffer(plain, macSign(plain));
        rejectsPolicy(session, "relay-not-allowed", "answer with a relay candidate",
            () -> session.signAnswer(phoneKey, sdp(host(1).replace("typ host", "typ relay"))));
        rejectsPolicy(session, "invalid-input", "null answer SDP",
            () -> session.signAnswer(phoneKey, null));
        rejectsPolicy(session, "invalid-character", "answer with a tab",
            () -> session.signAnswer(phoneKey, "v=0\t"));
        rejectsPolicy(session, "too-many-candidates", "answer with 65 candidates",
            () -> session.signAnswer(phoneKey, sdp(hosts(65))));
        check(session.status() == SignedDescription.State.OFFER_VERIFIED, "rejected answers leave the session open");
        SignedDescription.Envelope envelope = session.signAnswer(phoneKey, sdp(host(2)));
        check(phone.verify(envelope.signature(),
            SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, envelope.message())),
            "a valid answer still signs after rejected ones");
    }

    // MARK: - 关闭

    private static void closeAndStates() throws Exception {
        byte[] plain = offerBytes(sdp(host(1)));
        SignedDescription session = fresh();
        session.close();
        check(session.status() == SignedDescription.State.CLOSED, "close moves to CLOSED");
        session.close();
        check(session.status() == SignedDescription.State.CLOSED, "close is idempotent");
        rejects(session, "session-closed", "offer after close",
            () -> session.receiveOffer(plain, macSign(plain)));
        rejects(session, "session-closed", "answer after close",
            () -> session.signAnswer(phoneKey, sdp()));
        now = EXPIRES;
        check(session.status() == SignedDescription.State.CLOSED, "expiry does not replace CLOSED");
    }

    // MARK: - 到期与时钟回退

    private static void timeLimits() throws Exception {
        byte[] offer = offerBytes(sdp(host(1)));
        byte[] signature = macSign(offer);

        int[] reads = {0};
        SignedDescription duringOffer = new SignedDescription(mac,phone,SESSION,EXPIRES,
            () -> ++reads[0] < 3 ? NOW : EXPIRES);
        rejects(null, "expired", "expiry during verification", () -> duringOffer.receiveOffer(offer,signature));
        check(duringOffer.status() == SignedDescription.State.EXPIRED, "late offer not committed");
        reads[0] = 0;
        SignedDescription duringAnswer = new SignedDescription(mac,phone,SESSION,EXPIRES,
            () -> ++reads[0] < 5 ? NOW : EXPIRES);
        duringAnswer.receiveOffer(offer,signature);
        rejects(null, "expired", "expiry during signing", () -> duringAnswer.signAnswer(phoneKey,sdp()));
        check(duringAnswer.status() == SignedDescription.State.EXPIRED, "late answer not committed");

        // 有效期的最后一毫秒仍可走完两步。
        SignedDescription last = fresh();
        now = EXPIRES - 1;
        last.receiveOffer(offer, signature);
        last.signAnswer(phoneKey, sdp(host(2)));
        check(last.status() == SignedDescription.State.ANSWER_SIGNED, "both steps complete in the last millisecond");

        // 到期：永久拒绝，即使把时钟拨回也不再恢复。
        final SignedDescription expired = fresh();
        now = EXPIRES;
        rejects(expired, "expired", "offer at the expiry",
            () -> expired.receiveOffer(offer, signature));
        check(expired.status() == SignedDescription.State.EXPIRED, "expiry moves to EXPIRED");
        now = NOW;
        rejects(expired, "expired", "offer after the expiry",
            () -> expired.receiveOffer(offer, signature));
        rejects(expired, "expired", "answer after the expiry",
            () -> expired.signAnswer(phoneKey, sdp()));
        expired.close();
        check(expired.status() == SignedDescription.State.EXPIRED, "close keeps EXPIRED");

        final SignedDescription past = fresh();
        now = EXPIRES + 5000;
        rejects(past, "expired", "offer past the expiry",
            () -> past.receiveOffer(offer, signature));

        // 时钟回退：以最近一次读到的时间为准，被拒绝的输入同样推进这个读数。
        final SignedDescription rollback = fresh();
        now = NOW + 100;
        rejects(rollback, "bad-signature", "rejected input at a later time",
            () -> rollback.receiveOffer(flip(offer, 20), signature));
        now = NOW + 99;
        rejects(rollback, "clock-rollback", "clock rollback",
            () -> rollback.receiveOffer(offer, signature));
        check(rollback.status() == SignedDescription.State.EXPIRED, "rollback moves to EXPIRED");
        now = NOW + 100;
        rejects(rollback, "clock-rollback", "offer after a rollback",
            () -> rollback.receiveOffer(offer, signature));
        rejects(rollback, "clock-rollback", "answer after a rollback",
            () -> rollback.signAnswer(phoneKey, sdp()));

        // status() 自己发现到期和回退，不抛异常。
        SignedDescription seen = fresh();
        now = EXPIRES;
        check(seen.status() == SignedDescription.State.EXPIRED, "status reports the expiry");
        final SignedDescription rolled = fresh();
        now = NOW - 1;
        check(rolled.status() == SignedDescription.State.EXPIRED, "status reports the rollback");
        now = NOW;
        rejects(rolled, "clock-rollback", "rollback found by status is permanent",
            () -> rolled.receiveOffer(offer, signature));
    }

    // MARK: - 本机密钥与签名

    private static void signing() throws Exception {
        SignedDescription session = fresh();
        byte[] offer = offerBytes(sdp(host(1)));
        session.receiveOffer(offer, macSign(offer));
        String answer = sdp(host(2));

        rejects(session, "local-key-unavailable", "null local key",
            () -> session.signAnswer(null, answer));
        rejects(session, "local-key-mismatch", "another local key",
            () -> session.signAnswer(otherKey, answer));
        rejects(session, "local-key-mismatch", "mac key as the local key",
            () -> session.signAnswer(macKey, answer));
        backend.signFault = DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 1, "sign");
        rejects(session, "signing-failed", "signing fault",
            () -> session.signAnswer(phoneKey, answer));
        backend.signFault = null;
        backend.loadFault = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "load");
        rejects(session, "local-key-unavailable", "local key load fault",
            () -> session.signAnswer(phoneKey, answer));
        backend.loadFault = null;
        check(session.status() == SignedDescription.State.OFFER_VERIFIED, "signing failures leave the session open");

        SignedDescription.Envelope envelope = session.signAnswer(phoneKey, answer);
        byte[] message = envelope.message();
        byte[] signature = envelope.signature();
        check(phone.verify(signature, SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, message)),
            "answer verifies with the fixed context");
        check(!phone.verify(signature, SignalInput.encode(mac, phone, "mac", SESSION, EXPIRES, message)),
            "answer is bound to the role");
        check(!phone.verify(signature, SignalInput.encode(mac, phone, "phone", OTHER_SESSION, EXPIRES, message)),
            "answer is bound to the session");
        check(!phone.verify(signature, SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES + 1, message)),
            "answer is bound to the expiry");
        check(!phone.verify(signature, SignalInput.encode(phone, mac, "phone", SESSION, EXPIRES, message)),
            "answer is bound to both keys");
        check(!other.verify(signature, SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, message)),
            "answer does not verify under another key");

        // 错误和摘要不含输入。
        SignedDescription other = fresh();
        try {
            other.receiveOffer(flip(offer, 20), macSign(offer));
            check(false, "tampered offer: nothing thrown");
        } catch (SignedDescription.Rejected error) {
            String shown = error.toString() + Arrays.toString(error.getStackTrace());
            check(!shown.contains("v=0") && !shown.contains("candidate") && !shown.contains(SESSION),
                "rejection omits the input");
        }
    }

    // MARK: - 转义与大小上限

    private static void escaping() throws Exception {
        String text = "v=0\r\na=label:\"quoted\"\\back/slash\r\na=" + host(1) + "\r\n";
        byte[] canonical = description(text, 1, SESSION, "description");
        String shown = new String(canonical, StandardCharsets.UTF_8);
        check(shown.contains("\\\"quoted\\\"\\\\back/slash"), "quote and backslash are escaped, slash is not");
        check(!shown.contains("\\/"), "slash is never escaped");

        final SignedDescription quoted = fresh();
        SignedDescription.Offer verified = quoted.receiveOffer(canonical, macSign(canonical));
        check(text.equals(verified.sdp()), "escaped offer round trips");
        SignedDescription.Envelope envelope = quoted.signAnswer(phoneKey, text);
        check(Arrays.equals(envelope.message(), canonical), "escaped answer uses the same canonical bytes");

        // 只用 LF 换行。
        final SignedDescription lfSession = fresh();
        String lf = sdp(host(1)).replace(CRLF, "\n");
        byte[] lfOffer = offerBytes(lf);
        check(lf.equals(lfSession.receiveOffer(lfOffer, macSign(lfOffer)).sdp()), "LF-only offer round trips");
        check(Arrays.equals(lfSession.signAnswer(phoneKey, lf).message(), lfOffer),
            "LF-only answer uses the canonical bytes");

        // SDP 上限 65536 字节。
        String largest = "a=x:" + repeat("a", 65536 - 4);
        check(largest.length() == 65536, "largest SDP is 65536 bytes");
        final SignedDescription largestSession = fresh();
        byte[] largestOffer = offerBytes(largest);
        check(largest.equals(largestSession.receiveOffer(largestOffer, macSign(largestOffer)).sdp()),
            "largest offer is accepted");
        check(largestSession.signAnswer(phoneKey, largest).message().length <= SignedDescription.MAX_MESSAGE_BYTES,
            "largest answer fits the message limit");

        String over = "a=x:" + repeat("a", 65537 - 4);
        offerPolicy("sdp-too-large", "offer SDP over the limit", offerBytes(over));

        final SignedDescription session = fresh();
        byte[] plain = offerBytes(sdp(host(1)));
        session.receiveOffer(plain, macSign(plain));
        rejectsPolicy(session, "sdp-too-large", "answer SDP over the limit",
            () -> session.signAnswer(phoneKey, over));
        // 转义后超过消息上限：不出签名。
        rejects(session, "invalid-message", "answer escapes past the message limit",
            () -> session.signAnswer(phoneKey, repeat("\"", 65536)));
    }

    // MARK: - 签名输入布局

    private static void wire() throws Exception {
        byte[] message = offerBytes(sdp(host(1)));
        byte[] phoneInput = SignalInput.encode(mac, phone, "phone", SESSION, EXPIRES, message);
        check(Arrays.equals(phoneInput, SignalInput.encode(mac, phone, SESSION, EXPIRES, message)),
            "original interface still signs as phone");

        ByteBuffer in = ByteBuffer.wrap(phoneInput);
        try {
            check(Arrays.equals(field(in), utf8("vcdirect-sig/1")), "label field");
            check(Arrays.equals(field(in), utf8("vcdirect/1")), "protocol field");
            check(Arrays.equals(field(in), utf8("phone")), "role field");
            check(Arrays.equals(field(in), mac.fingerprint()), "mac fingerprint field");
            check(Arrays.equals(field(in), phone.fingerprint()), "phone fingerprint field");
            check(Arrays.equals(field(in), utf8(SESSION)), "session field");
            check(in.getLong() == EXPIRES, "expiry field");
            check(Arrays.equals(field(in), message), "message field");
            check(!in.hasRemaining(), "no trailing bytes");
        } catch (IOException error) {
            check(false, "phone signing input layout: " + error.getClass().getSimpleName());
        }

        byte[] macInput = SignalInput.encode(mac, phone, "mac", SESSION, EXPIRES, message);
        check(macInput.length == phoneInput.length - "phone".length() + "mac".length(),
            "mac input differs only in the role field");
        ByteBuffer macIn = ByteBuffer.wrap(macInput);
        try {
            field(macIn);
            field(macIn);
            check(Arrays.equals(field(macIn), utf8("mac")), "explicit mac role field");
            check(Arrays.equals(macInput, SignalInput.encode(mac, phone, SignalInput.ROLE_MAC, SESSION, EXPIRES, message)),
                "role constants match the wire values");
        } catch (IOException error) {
            check(false, "mac signing input layout: " + error.getClass().getSimpleName());
        }

        String[] badRoles = {null, "", "Mac", "phone ", "mac\n", "phone\u0000"};
        for (int i = 0; i < badRoles.length; i++) {
            final String role = badRoles[i];
            try {
                SignalInput.encode(mac, phone, role, SESSION, EXPIRES, message);
                check(false, "role " + i + ": nothing thrown");
            } catch (IOException error) {
                check(true, "role " + i + " is refused");
            }
        }
    }

    /** 读取一个四字节大端长度前缀的字段。 */
    private static byte[] field(ByteBuffer in) throws IOException {
        if (in.remaining() < 4) throw new IOException();
        int length = in.getInt();
        if (length < 0 || length > in.remaining()) throw new IOException();
        byte[] value = new byte[length];
        in.get(value);
        return value;
    }
}
