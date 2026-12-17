package com.lortzing.videocall;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

// P04 原生配对 v2（vcdirect-pairing/2）的手机侧握手状态机（Android）。
// 行为与 direct/pairing.js 的 role "phone" 一致：只接受一条已验签的完整 invite 初始化，
// 之后依次发出 offer、接收 answer、发出 reveal，由本机用户核对六位码后发出 accept，
// 两端都确认且未过期、未被拒绝时才一次性取出"待保存的对端公钥"。
// 本类不保存任何东西、不回答来电、不碰 UI、不写日志、不访问网络：消息进出都是完整原生 byte[]，
// 外层长度由调用方处理；take() 只把对端公钥和指纹交回调用方，由调用方决定是否保存。
//
// 消息顺序（手机视角）
//   0. invite  mac -> phone，带外（二维码或粘贴）。绑定 pairing id、mac 公钥、mac 挑战承诺。
//   1. offer   phone -> mac，手机公钥和手机挑战承诺。
//   2. answer  mac -> phone，揭示 mac 挑战。
//   3. reveal  phone -> mac，揭示手机挑战。
//   4. accept  两端互发，各自签在 reveal 之后的同一个链头上；两条 accept 可以交叉到达。
//      reject  任一方向，在身份被取出之前的任何时刻；验签通过的拒绝一律算数。
//
// 规则
// - 严格先验签再改变状态：每条收到的消息先用它自己给出的 key 验证签名，然后才判断
//   版本（protocol）、角色、步骤、会话（pairing id）、公钥绑定、承诺、nonce 开合与前序哈希。
// - 链头只由 invite、offer、answer、reveal 推进，且只覆盖签名输入，不含随机签名字节。
// - 错误只是固定错误码，不含输入内容；除"核对码输错"、收到有效拒绝、过期、时钟倒退外，
//   错误不终止握手，状态保持不变。
// - 过期、时钟倒退、时钟抛错、被拒绝、已取出都是终态，不能恢复。
// - 核对码只用于两端人工比对，不是凭证：它不进任何消息，不写日志，不落盘。
// - 签名器、时间源由调用方注入；挑战 nonce 由系统安全随机数产生。
// - 签名失败（包括签名器与 ownPublicKey 不配套）不改变任何状态，调用方可以重试同一步。
//   这是与参考实现的唯一有意差别：参考实现的签名不会失败。
// - 所有公开方法在实例锁内执行，实例可以跨线程使用；注入的签名器在锁内被调用。
// Java 8 语法，不依赖 android.*，可在普通 JVM 上测试。
final class PairingHandshake {
    static final long DEFAULT_TTL_MS = 120000L;

    private static final byte[] ZERO_HEAD = new byte[PairingWire.NONCE_BYTES];
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String pairing;
    private final byte[] ownKey;
    private final String ownFingerprint;
    private final byte[] peerKey;
    private final String peerFingerprint;
    private final byte[] peerCommitment;
    private final byte[] commitment;
    private final Signer signer;
    private final Clock clock;
    final long startedAtMs;
    private final long expiresAt;

    private final List<byte[]> heads = new ArrayList<byte[]>();
    private byte[] ownNonce;
    private byte[] peerNonce;
    private byte[] head;
    private byte[] confirmHead;
    private byte[] ackHead;
    private String code;
    private boolean confirmed;
    private boolean accepted;
    private State state;
    private long lastSeen;

    private PairingHandshake(PairingWire.Message invite, byte[] ownPublicKey, DeviceKeyPublic own, Signer signer,
                             Clock clock, long created, long expiresAt) throws PairingException {
        this.pairing = invite.pairing();
        this.ownKey = ownPublicKey.clone();
        this.ownFingerprint = hex(own.fingerprint());
        this.peerKey = invite.key();
        this.peerFingerprint = hex(DeviceKeyPublic.sha256(peerKey));
        this.peerCommitment = invite.commitment();
        this.signer = signer;
        this.clock = clock;
        this.expiresAt = expiresAt;
        this.startedAtMs = created;
        this.lastSeen = created;
        this.state = State.NEW;
        this.ownNonce = new byte[PairingWire.NONCE_BYTES];
        RANDOM.nextBytes(this.ownNonce);
        try {
            this.commitment = PairingWire.commitment(PairingWire.PROTOCOL, pairing, PairingWire.Role.PHONE,
                this.ownKey, this.ownNonce);
            this.head = PairingWire.transcript(ZERO_HEAD, PairingWire.signingInput(invite));
        } catch (PairingWire.PairingWireException error) {
            // invite 已由字节层解码并验签，标识和 key 均合法，这里不会失败。
            throw new IllegalStateException("pairing invariant");
        }
        this.heads.add(this.head);
        this.ackHead = this.head;
    }

    // MARK: - 注入点

    /** 签名器：对签名输入做 ECDSA P256 SHA256 签名，返回 DER。失败时抛 SigningException，不带任何内容。 */
    interface Signer {
        byte[] sign(byte[] data) throws SigningException;
    }

    /** 签名失败。固定文本，不含密钥、别名或原始异常文本。 */
    static final class SigningException extends Exception {
        private static final long serialVersionUID = 1L;

        SigningException() {
            super("signing failed");
        }
    }

    /** 时间源：毫秒时间。倒退或抛错都会结束本次握手。 */
    interface Clock {
        long now();
    }

    /** 把 DeviceKey 门面接成签名器。只调用 key.sign(data)，不创建、不读取任何存储。 */
    static Signer signerFor(final DeviceKey key) {
        if (key == null) throw new IllegalArgumentException("signer");
        return new Signer() {
            @Override
            public byte[] sign(byte[] data) throws SigningException {
                try {
                    return key.sign(data);
                } catch (DeviceKeyException error) {
                    throw new SigningException();
                }
            }
        };
    }

    // MARK: - 状态与错误

    /** 握手状态。CONSUMED、REJECTED、EXPIRED 是终态。 */
    enum State {
        NEW("new"),
        AWAITING_ANSWER("awaiting-answer"),
        CONFIRMING("confirming"),
        AWAITING_ACCEPT("awaiting-accept"),
        VERIFIED("verified"),
        CONSUMED("consumed"),
        REJECTED("rejected"),
        EXPIRED("expired");

        private final String id;

        State(String id) {
            this.id = id;
        }

        /** 与参考实现一致的状态名。 */
        String id() {
            return id;
        }

        boolean isTerminal() {
            return this == CONSUMED || this == REJECTED || this == EXPIRED;
        }

        Code code() {
            return Code.valueOf("PAIRING_" + name());
        }
    }

    /** 固定错误码，与参考实现的 code 一一对应；SIGNING_FAILED 是注入式签名器专有。 */
    enum Code {
        INVALID_CONFIG("invalid-config"),
        INVALID_MESSAGE("invalid-message"),
        BAD_SIGNATURE("bad-signature"),
        UNSUPPORTED_PROTOCOL("unsupported-protocol"),
        UNEXPECTED_STEP("unexpected-step"),
        UNEXPECTED_ROLE("unexpected-role"),
        UNKNOWN_PAIRING("unknown-pairing"),
        KEY_MISMATCH("key-mismatch"),
        COMMITMENT_MISMATCH("commitment-mismatch"),
        TRANSCRIPT_MISMATCH("transcript-mismatch"),
        INVALID_CODE("invalid-code"),
        CODE_MISMATCH("code-mismatch"),
        SIGNING_FAILED("signing-failed"),
        PAIRING_NEW("pairing-new"),
        PAIRING_AWAITING_ANSWER("pairing-awaiting-answer"),
        PAIRING_CONFIRMING("pairing-confirming"),
        PAIRING_AWAITING_ACCEPT("pairing-awaiting-accept"),
        PAIRING_VERIFIED("pairing-verified"),
        PAIRING_CONSUMED("pairing-consumed"),
        PAIRING_REJECTED("pairing-rejected"),
        PAIRING_EXPIRED("pairing-expired");

        private final String text;

        Code(String text) {
            this.text = text;
        }

        /** 与参考实现一致的错误码文本。 */
        String text() {
            return text;
        }
    }

    /** 握手错误。只含固定错误码，文本不含输入内容。 */
    static final class PairingException extends Exception {
        private static final long serialVersionUID = 1L;

        private final Code code;

        private PairingException(Code code) {
            super("pairing: " + code.text());
            this.code = code;
        }

        Code code() {
            return code;
        }
    }

    /** 待保存的对端身份。取出后是否保存、何时保存由调用方决定。 */
    static final class Identity {
        private final String protocol;
        private final String role;
        private final String pairing;
        private final byte[] peerKey;
        private final String peerFingerprint;
        private final String macFingerprint;
        private final String phoneFingerprint;
        private final long verifiedAt;

        private Identity(String protocol, String role, String pairing, byte[] peerKey, String peerFingerprint,
                         String macFingerprint, String phoneFingerprint, long verifiedAt) {
            this.protocol = protocol;
            this.role = role;
            this.pairing = pairing;
            this.peerKey = peerKey.clone();
            this.peerFingerprint = peerFingerprint;
            this.macFingerprint = macFingerprint;
            this.phoneFingerprint = phoneFingerprint;
            this.verifiedAt = verifiedAt;
        }

        public String protocol() {
            return protocol;
        }

        public String role() {
            return role;
        }

        /** 本轮 pairing id。 */
        public String pairing() {
            return pairing;
        }

        /** 对端（mac）的 P256 X9.63 公钥，65 字节。 */
        public byte[] peerKey() {
            return peerKey.clone();
        }

        /** 对端公钥指纹：SHA256 的小写十六进制。 */
        public String peerFingerprint() {
            return peerFingerprint;
        }

        public String macFingerprint() {
            return macFingerprint;
        }

        public String phoneFingerprint() {
            return phoneFingerprint;
        }

        /** 取出身份时的时间源读数，毫秒。 */
        public long verifiedAt() {
            return verifiedAt;
        }

        @Override
        public String toString() {
            // 不输出 pairing、公钥或指纹。
            return "PairingHandshake.Identity[" + role + ", verifiedAt=" + verifiedAt + "]";
        }
    }

    /** 状态快照。pairing 是本轮会话 id，调用方不得写入日志或报告。 */
    static final class Status {
        private final State state;
        private final String role;
        private final String pairing;
        private final long expiresAt;

        private Status(State state, String pairing, long expiresAt) {
            this.state = state;
            this.role = "phone";
            this.pairing = pairing;
            this.expiresAt = expiresAt;
        }

        public State state() {
            return state;
        }

        public String role() {
            return role;
        }

        public String pairing() {
            return pairing;
        }

        public long expiresAt() {
            return expiresAt;
        }

        @Override
        public String toString() {
            // 不输出 pairing。
            return "PairingHandshake.Status[" + role + ", " + state.id + "]";
        }
    }

    // MARK: - 初始化

    /**
     * 从一条完整的 invite 初始化手机侧握手。任何不满足都抛 PairingException，不产生实例。
     * 先验签，再依次判断步骤、版本、角色、前序哈希、公钥。
     *
     * @param ownPublicKey  本机 P256 X9.63 公钥，65 字节
     * @param signer        对本机私钥的签名入口
     * @param clock         时间源
     * @param ttlMs         有效期，毫秒，必须为正
     * @param pinnedPeerKey 可选；非 null 时 invite 里的 mac 公钥必须与它相同
     */
    static PairingHandshake fromInvite(byte[] invite, byte[] ownPublicKey, Signer signer, Clock clock, long ttlMs,
                                       byte[] pinnedPeerKey) throws PairingException {
        if (signer == null || clock == null || ttlMs <= 0) throw fail(Code.INVALID_CONFIG);
        long created;
        try {
            created = clock.now();
        } catch (RuntimeException error) {
            throw fail(Code.INVALID_CONFIG);
        }
        long expiresAt;
        try {
            expiresAt = Math.addExact(created, ttlMs);
        } catch (ArithmeticException error) {
            throw fail(Code.INVALID_CONFIG);
        }
        DeviceKeyPublic own = DeviceKeyPublic.parse(ownPublicKey);
        if (own == null) throw fail(Code.INVALID_CONFIG);
        DeviceKeyPublic pinned = null;
        if (pinnedPeerKey != null) {
            pinned = DeviceKeyPublic.parse(pinnedPeerKey);
            if (pinned == null || pinned.equals(own)) throw fail(Code.INVALID_CONFIG);
        }
        PairingWire.Message parts;
        try {
            parts = PairingWire.decode(invite);
        } catch (PairingWire.PairingWireException error) {
            // 签名不是合法 DER 属于签名错误，与参考实现一致；其余格式问题属于配置错误。
            throw fail(error.kind() == PairingWire.Kind.INVALID_SIGNATURE ? Code.BAD_SIGNATURE : Code.INVALID_CONFIG);
        }
        if (!PairingWire.verify(parts)) throw fail(Code.BAD_SIGNATURE);
        if (parts.step() != PairingWire.Step.INVITE) throw fail(Code.UNEXPECTED_STEP);
        if (!parts.protocol().equals(PairingWire.PROTOCOL)) throw fail(Code.UNSUPPORTED_PROTOCOL);
        if (parts.role() != PairingWire.Role.MAC) throw fail(Code.UNEXPECTED_ROLE);
        if (!PairingWire.sameBytes(parts.previous(), ZERO_HEAD)) throw fail(Code.TRANSCRIPT_MISMATCH);
        if (PairingWire.sameBytes(parts.key(), own.x963())) throw fail(Code.INVALID_CONFIG);
        if (pinned != null && !PairingWire.sameBytes(pinned.x963(), parts.key())) throw fail(Code.INVALID_CONFIG);
        return new PairingHandshake(parts, ownPublicKey, own, signer, clock, created, expiresAt);
    }

    /** 默认有效期、不固定对端公钥。 */
    static PairingHandshake fromInvite(byte[] invite, byte[] ownPublicKey, Signer signer, Clock clock)
            throws PairingException {
        return fromInvite(invite, ownPublicKey, signer, clock, DEFAULT_TTL_MS, null);
    }

    // MARK: - 步骤

    /** 发出 offer。只有 NEW 状态可用；成功后在等待 answer。 */
    synchronized byte[] offer() throws PairingException {
        State current = live();
        if (current != State.NEW) throw fail(current.code());
        Signed sent = sign(PairingWire.Step.OFFER, head, null);
        chain(sent.input);
        state = State.AWAITING_ANSWER;
        return sent.message;
    }

    /**
     * 接收对端的一条完整消息。
     * 返回要发回对端的消息（answer 之后返回 reveal）；accept 和 reject 没有回复，返回 null。
     */
    synchronized byte[] receive(byte[] message) throws PairingException {
        State current = live();
        if (current.isTerminal()) throw fail(current.code());
        PairingWire.Message parts;
        try {
            parts = PairingWire.decode(message);
        } catch (PairingWire.PairingWireException error) {
            // 签名不是合法 DER 属于签名错误，与参考实现一致；其余格式问题属于消息错误。
            throw fail(error.kind() == PairingWire.Kind.INVALID_SIGNATURE ? Code.BAD_SIGNATURE : Code.INVALID_MESSAGE);
        }
        // 每条消息先在自己的 key 和签名输入上验签，之后才判断任何内容。
        if (!PairingWire.verify(parts)) throw fail(Code.BAD_SIGNATURE);
        PairingWire.Step step = parts.step();
        // 两端都已确认后，只还听一条拒绝。
        if (current == State.VERIFIED && step != PairingWire.Step.REJECT) throw fail(Code.PAIRING_VERIFIED);
        if (!parts.protocol().equals(PairingWire.PROTOCOL)) throw fail(Code.UNSUPPORTED_PROTOCOL);
        if (!parts.pairing().equals(pairing)) throw fail(Code.UNKNOWN_PAIRING);
        if (parts.role() != PairingWire.Role.MAC) throw fail(Code.UNEXPECTED_ROLE);
        if (step != PairingWire.Step.REJECT && step != expectedStep(current)) throw fail(Code.UNEXPECTED_STEP);
        byte[] key = parts.key();
        byte[] previous = parts.previous();
        if (PairingWire.sameBytes(key, ownKey) || !PairingWire.sameBytes(key, peerKey)) {
            throw fail(Code.KEY_MISMATCH);
        }
        if (step == PairingWire.Step.ACCEPT) {
            if (accepted) throw fail(Code.UNEXPECTED_STEP);
            if (!PairingWire.sameBytes(confirmHead, previous)) throw fail(Code.TRANSCRIPT_MISMATCH);
        } else if (step == PairingWire.Step.REJECT) {
            // 拒绝签在本端持有过的任一链头上都算数：对端自己的上一条消息可能还在路上。
            if (!held(previous)) throw fail(Code.TRANSCRIPT_MISMATCH);
        } else if (!PairingWire.sameBytes(head, previous)) {
            throw fail(Code.TRANSCRIPT_MISMATCH);
        }
        if (!PairingWire.sameBytes(peerCommitment, parts.commitment())) throw fail(Code.COMMITMENT_MISMATCH);
        byte[] nonce = parts.nonce();
        if (nonce != null) {
            // 揭示的挑战必须打开对端在看到本端挑战之前给出的承诺。
            byte[] opened;
            try {
                opened = PairingWire.commitment(parts.protocol(), parts.pairing(), parts.role(), key, nonce);
            } catch (PairingWire.PairingWireException error) {
                throw fail(Code.COMMITMENT_MISMATCH);
            }
            if (!PairingWire.sameBytes(opened, peerCommitment)) throw fail(Code.COMMITMENT_MISMATCH);
        }

        // 到这里消息有效，之后才改变状态。
        if (step == PairingWire.Step.REJECT) {
            finish(State.REJECTED);
            return null;
        }
        if (step == PairingWire.Step.ACCEPT) {
            // accept 签在 reveal 之后的链头上，不再推进链头，所以对端的 accept 何时发出都一样。
            accepted = true;
            if (confirmed) state = State.VERIFIED;
            return null;
        }
        byte[] input;
        byte[] nextHead;
        try {
            input = PairingWire.signingInput(parts);
            nextHead = PairingWire.transcript(head, input);
        } catch (PairingWire.PairingWireException error) {
            throw fail(Code.INVALID_MESSAGE);
        }
        // 先把 reveal 签好、核对码算好再提交：任何一步失败，链头和状态都不变，可以重试同一条 answer。
        // 链头依次覆盖 answer 和本端自己的 reveal；reveal 之后的链头才是两条 accept 签的那个值。
        Signed reveal = sign(PairingWire.Step.REVEAL, nextHead, ownNonce);
        byte[] revealHead;
        String nextCode;
        try {
            revealHead = PairingWire.transcript(nextHead, reveal.input);
            nextCode = PairingWire.checkCode(PairingWire.PROTOCOL, pairing, peerKey, ownKey, peerCommitment,
                commitment, nonce, ownNonce, revealHead);
        } catch (PairingWire.PairingWireException error) {
            throw new IllegalStateException("pairing invariant");
        }
        heads.add(nextHead);
        ackHead = nextHead;
        head = revealHead;
        heads.add(revealHead);
        peerNonce = nonce;
        confirmHead = revealHead;
        code = nextCode;
        state = State.CONFIRMING;
        return reveal.message;
    }

    /** 本机用户核对用的六位码。只在 confirming、awaiting-accept、verified 可取。 */
    synchronized String checkCode() throws PairingException {
        State current = live();
        if (current != State.CONFIRMING && current != State.AWAITING_ACCEPT && current != State.VERIFIED) {
            throw fail(current.code());
        }
        return code;
    }

    /**
     * 本机用户输入六位码后的明确确认，返回要发给对端的 accept。
     * 输入格式不对只报错；码不对则本次握手立即结束，不允许重试。
     */
    synchronized byte[] confirm(String entered) throws PairingException {
        State current = live();
        if (current != State.CONFIRMING) throw fail(current.code());
        if (!isSixDigits(entered)) throw fail(Code.INVALID_CODE);
        if (!PairingWire.sameBytes(entered.getBytes(StandardCharsets.US_ASCII),
            code.getBytes(StandardCharsets.US_ASCII))) {
            finish(State.REJECTED);
            throw fail(Code.CODE_MISMATCH);
        }
        byte[] accept = sign(PairingWire.Step.ACCEPT, confirmHead, null).message;
        confirmed = true;
        state = accepted ? State.VERIFIED : State.AWAITING_ACCEPT;
        return accept;
    }

    /** 本机用户拒绝。签在最近一条收到的消息之后的链头上；verified 之后不能再用本方法。 */
    synchronized byte[] reject() throws PairingException {
        State current = live();
        if (current.isTerminal() || current == State.VERIFIED) throw fail(current.code());
        byte[] message = sign(PairingWire.Step.REJECT, ackHead, null).message;
        finish(State.REJECTED);
        return message;
    }

    /** 两端都确认后一次性取出待保存的对端身份。取出后握手结束，不能再取。 */
    synchronized Identity take() throws PairingException {
        State current = live();
        if (current != State.VERIFIED) throw fail(current.code());
        Identity identity = new Identity(PairingWire.PROTOCOL, "phone", pairing, peerKey, peerFingerprint,
            peerFingerprint, ownFingerprint, lastSeen);
        finish(State.CONSUMED);
        return identity;
    }

    /** 状态快照。读取时同样会因过期或时钟倒退而结束握手。 */
    synchronized Status status() {
        return new Status(live(), pairing, expiresAt);
    }

    // MARK: - 内部

    private static PairingException fail(Code code) {
        return new PairingException(code);
    }

    /** 终态保持终态；时钟倒退、抛错或到期都结束本次握手，不再恢复。 */
    private State live() {
        if (state.isTerminal()) return state;
        long at;
        try {
            at = clock.now();
        } catch (RuntimeException error) {
            finish(State.EXPIRED);
            return state;
        }
        if (at < lastSeen || at >= expiresAt) finish(State.EXPIRED);
        else lastSeen = at;
        return state;
    }

    private void finish(State next) {
        state = next;
        ownNonce = null;
        peerNonce = null;
        code = null;
        confirmed = false;
        accepted = false;
    }

    /**
     * 推进链头：本端发出或收到一条链上的消息之后调用。
     * ackHead 不在这里更新：它只跟随收到的消息，本端拒绝时签在最近一条收到的消息（或 invite）之后的链头上。
     */
    private void chain(byte[] input) throws PairingException {
        try {
            head = PairingWire.transcript(head, input);
        } catch (PairingWire.PairingWireException error) {
            throw new IllegalStateException("pairing invariant");
        }
        heads.add(head);
    }

    private boolean held(byte[] previous) {
        for (byte[] value : heads) {
            if (PairingWire.sameBytes(value, previous)) return true;
        }
        return false;
    }

    private static PairingWire.Step expectedStep(State state) {
        switch (state) {
            case AWAITING_ANSWER:
                return PairingWire.Step.ANSWER;
            case CONFIRMING:
            case AWAITING_ACCEPT:
                return PairingWire.Step.ACCEPT;
            default:
                // NEW、VERIFIED 只听一条拒绝。
                return PairingWire.Step.REJECT;
        }
    }

    /** 签一条本端消息，并用本端公钥复核；任何失败都抛 SIGNING_FAILED，不改变状态。 */
    private Signed sign(PairingWire.Step step, byte[] previous, byte[] nonce) throws PairingException {
        PairingWire.Message message;
        byte[] input;
        byte[] encoded;
        try {
            PairingWire.Message unsigned = new PairingWire.Message(PairingWire.PROTOCOL, pairing,
                PairingWire.Role.PHONE, step, ownKey, commitment, nonce, previous, null);
            input = PairingWire.signingInput(unsigned);
            byte[] signature = signer.sign(input);
            if (signature == null) throw new SigningException();
            message = unsigned.withSignature(signature);
            encoded = PairingWire.encode(message);
        } catch (PairingWire.PairingWireException error) {
            throw fail(Code.SIGNING_FAILED);
        } catch (SigningException error) {
            throw fail(Code.SIGNING_FAILED);
        }
        // 签名器必须持有与 ownPublicKey 配套的私钥，否则对端无法验证这条消息。
        if (!PairingWire.verify(message)) throw fail(Code.SIGNING_FAILED);
        Signed signed = new Signed();
        signed.input = input;
        signed.message = encoded;
        return signed;
    }

    private static final class Signed {
        byte[] input;
        byte[] message;
    }

    private static boolean isSixDigits(String value) {
        if (value == null || value.length() != 6) return false;
        for (int index = 0; index < 6; index++) {
            char digit = value.charAt(index);
            if (digit < '0' || digit > '9') return false;
        }
        return true;
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    @Override
    public String toString() {
        // 不输出 pairing、公钥、指纹或核对码。
        return "PairingHandshake[phone, " + state.id + "]";
    }
}
