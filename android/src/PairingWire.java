package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

// P04 原生配对 v2（vcdirect-pairing/2）的字节层，Android 侧。
// 只做：字段编码、消息解码与重编码、签名输入、验签、挑战承诺、链头、核对码。
// 不做状态机：轮次、角色与步骤是否相配、key 绑定、承诺开合、有效期、确认与拒绝、是否保存身份，
// 都由下一步的握手状态机负责，状态机在验签之后才改变状态。
// 字节契约与 direct/pairing.js、PAIRING.md 一致：
//   field(x)    = uint32be(byteLength(x)) || x
//   完整消息    = signingInput || field(signature)，总长上限 1024 字节
//   signingInput = field("vcdirect-pair/2") || field(protocol) || field(pairing) || field(role) || field(step)
//                  || field(key) || field(commitment) || [field(nonce)] || field(previous)
//                 nonce 只出现在 answer、reveal 中
//   commitment  = sha256(field("vcdirect-pair-commit/2") || field(protocol) || field(pairing) || field(role)
//                       || field(key) || field(nonce))
//   head(n+1)   = sha256(field(head(n)) || field(signingInput))    链头不包含随机签名字节
//   checkCode   = sha256(field("vcdirect-pair-check/2") || field(protocol) || field(pairing) || field("mac")
//                       || field(macKey) || field("phone") || field(phoneKey) || field(macCommitment)
//                       || field(phoneCommitment) || field(macNonce) || field(phoneNonce)
//                       || field(reveal 之后的链头))
//                 前四字节按 uint32be 取模 1000000，补零成六位十进制
// 字节层不判断 protocol 是否为 vcdirect-pairing/2，也不判断角色与步骤是否相配：
// 这两项由状态机在验签之后判断。任何输入里的公钥都只是"这条消息声称的签名者"，不是已信任身份。
// 所有错误都是固定种类，错误文本不含输入内容；核对码、邀请内容、密钥字节都不进日志。
// Java 8 语法，不依赖 android.*，可在普通 JVM 上测试。
final class PairingWire {
    static final String PROTOCOL = "vcdirect-pairing/2";
    static final int MAX_MESSAGE_BYTES = 1024;
    static final int MAX_ID_BYTES = 128;
    static final int MAX_PROTOCOL_BYTES = 64;
    static final int NONCE_BYTES = 32;
    static final int MIN_SIGNATURE_BYTES = 8;
    static final int MAX_SIGNATURE_BYTES = 72;
    static final int MAX_TRANSCRIPT_INPUT_BYTES = 1 << 20;

    private static final String SIGN_LABEL = "vcdirect-pair/2";
    private static final String COMMIT_LABEL = "vcdirect-pair-commit/2";
    private static final String CHECK_LABEL = "vcdirect-pair-check/2";
    private static final byte[] SIGN_LABEL_BYTES = ascii(SIGN_LABEL);
    private static final byte[] COMMIT_LABEL_BYTES = ascii(COMMIT_LABEL);
    private static final byte[] CHECK_LABEL_BYTES = ascii(CHECK_LABEL);
    private static final byte[] MAC_BYTES = ascii("mac");
    private static final byte[] PHONE_BYTES = ascii("phone");
    private static final int KEY_BYTES = DeviceKeyPublic.X963_LENGTH;

    private PairingWire() {
    }

    /** 签名者角色。 */
    enum Role {
        MAC("mac"),
        PHONE("phone");

        private final String id;
        private final byte[] bytes;

        Role(String id) {
            this.id = id;
            this.bytes = ascii(id);
        }

        String id() {
            return id;
        }

        byte[] bytes() {
            return bytes.clone();
        }
    }

    /** 消息步骤。只有 ANSWER、REVEAL 带 nonce。 */
    enum Step {
        INVITE("invite", false),
        OFFER("offer", false),
        ANSWER("answer", true),
        REVEAL("reveal", true),
        ACCEPT("accept", false),
        REJECT("reject", false);

        private final String id;
        private final byte[] bytes;
        private final boolean hasNonce;

        Step(String id, boolean hasNonce) {
            this.id = id;
            this.bytes = ascii(id);
            this.hasNonce = hasNonce;
        }

        String id() {
            return id;
        }

        byte[] bytes() {
            return bytes.clone();
        }

        boolean hasNonce() {
            return hasNonce;
        }
    }

    /** 错误种类。固定，不含输入。 */
    enum Kind {
        /** 长度、剩余字节数、尾随、截断、UTF-8、字段大小、未知角色或步骤、nonce 组合不合法。 */
        MALFORMED,
        /** 完整消息超过 1024 字节上限。 */
        TOO_LARGE,
        /** 签名标签不是 vcdirect-pair/2，不允许版本回退。 */
        UNSUPPORTED_VERSION,
        /** key 不是合法的 P256 未压缩 X9.63 公钥。 */
        INVALID_KEY,
        /** signature 不是严格的 DER ECDSA 签名。 */
        INVALID_SIGNATURE,
        /** 承诺、链头、核对码的入参不合法。 */
        INVALID_INPUT
    }

    /** 字节层错误。只含固定种类。 */
    static final class PairingWireException extends Exception {
        private static final long serialVersionUID = 1L;

        private final Kind kind;

        private PairingWireException(Kind kind) {
            super(kind.name());
            this.kind = kind;
        }

        Kind kind() {
            return kind;
        }
    }

    /**
     * 一条配对消息。构造时复制全部字节并做结构校验，之后不可变。
     * signature 为 null 表示尚未签名：signingInput 可用，encode 拒绝。
     */
    static final class Message {
        private final String protocol;
        private final String pairing;
        private final Role role;
        private final Step step;
        private final byte[] key;
        private final byte[] commitment;
        private final byte[] nonce;
        private final byte[] previous;
        private final byte[] signature;

        /**
         * @param nonce     仅 ANSWER、REVEAL 允许非 null，其他步骤必须为 null
         * @param signature 可为 null（待签名），否则必须是 8–72 字节的严格 DER 签名
         */
        public Message(String protocol, String pairing, Role role, Step step, byte[] key, byte[] commitment,
                       byte[] nonce, byte[] previous, byte[] signature) throws PairingWireException {
            if (!isProtocol(protocol) || !isId(pairing) || role == null || step == null) throw malformed();
            if (key == null || key.length != KEY_BYTES) throw malformed();
            if (key[0] != 0x04 || DeviceKeyPublic.parse(key) == null) {
                throw new PairingWireException(Kind.INVALID_KEY);
            }
            if (!isFixed(commitment) || !isFixed(previous)) throw malformed();
            if (step.hasNonce() != (nonce != null) || (nonce != null && !isFixed(nonce))) throw malformed();
            checkSignature(signature, false);
            this.protocol = protocol;
            this.pairing = pairing;
            this.role = role;
            this.step = step;
            this.key = key.clone();
            this.commitment = commitment.clone();
            this.nonce = nonce == null ? null : nonce.clone();
            this.previous = previous.clone();
            this.signature = signature == null ? null : signature.clone();
        }

        private Message(String protocol, String pairing, Role role, Step step, byte[] key, byte[] commitment,
                        byte[] nonce, byte[] previous, byte[] signature, boolean trusted) throws PairingWireException {
            checkSignature(signature, true);
            this.protocol = protocol;
            this.pairing = pairing;
            this.role = role;
            this.step = step;
            this.key = key.clone();
            this.commitment = commitment.clone();
            this.nonce = nonce == null ? null : nonce.clone();
            this.previous = previous.clone();
            this.signature = signature == null ? null : signature.clone();
        }

        public String protocol() {
            return protocol;
        }

        public String pairing() {
            return pairing;
        }

        public Role role() {
            return role;
        }

        public Step step() {
            return step;
        }

        /** 签名者的 P256 X9.63 公钥，65 字节。 */
        public byte[] key() {
            return key.clone();
        }

        public byte[] commitment() {
            return commitment.clone();
        }

        /** 仅 ANSWER、REVEAL 非 null。 */
        public byte[] nonce() {
            return nonce == null ? null : nonce.clone();
        }

        public byte[] previous() {
            return previous.clone();
        }

        /** 未签名时为 null。 */
        public byte[] signature() {
            return signature == null ? null : signature.clone();
        }

        /** 附上签名，返回新消息；原消息不变。 */
        public Message withSignature(byte[] signature) throws PairingWireException {
            return new Message(protocol, pairing, role, step, key, commitment, nonce, previous, signature, true);
        }

        @Override
        public String toString() {
            // 不输出 pairing、密钥、签名或任何字节内容。
            return "PairingWire.Message[" + role.id + " " + step.id + ", " + (signature == null ? "unsigned" : "signed") + "]";
        }
    }

    // MARK: - 字段

    /** field(x)：四字节无符号大端字节数后跟原始字节。 */
    static byte[] field(byte[] value) {
        if (value == null || value.length > MAX_TRANSCRIPT_INPUT_BYTES) {
            throw new IllegalArgumentException("field");
        }
        byte[] out = new byte[4 + value.length];
        out[0] = (byte) (value.length >>> 24);
        out[1] = (byte) (value.length >>> 16);
        out[2] = (byte) (value.length >>> 8);
        out[3] = (byte) value.length;
        System.arraycopy(value, 0, out, 4, value.length);
        return out;
    }

    /** 初始链头：32 个零字节。 */
    static byte[] zeroHead() {
        return new byte[NONCE_BYTES];
    }

    /** 定长字节比较。 */
    static boolean sameBytes(byte[] left, byte[] right) {
        return left != null && right != null && MessageDigest.isEqual(left, right);
    }

    // MARK: - 消息

    /** 消息的规范字节，不含签名。null 消息抛 MALFORMED。 */
    static byte[] signingInput(Message message) throws PairingWireException {
        if (message == null) throw malformed();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeField(out, SIGN_LABEL_BYTES);
        writeField(out, message.protocol.getBytes(StandardCharsets.UTF_8));
        writeField(out, message.pairing.getBytes(StandardCharsets.UTF_8));
        writeField(out, message.role.bytes);
        writeField(out, message.step.bytes);
        writeField(out, message.key);
        writeField(out, message.commitment);
        if (message.nonce != null) writeField(out, message.nonce);
        writeField(out, message.previous);
        return out.toByteArray();
    }

    /** 完整原生消息：signingInput 后接 field(signature)，总长不超过 1024 字节。 */
    static byte[] encode(Message message) throws PairingWireException {
        if (message == null || message.signature == null) throw malformed();
        byte[] out = cat(signingInput(message), field(message.signature));
        if (out.length > MAX_MESSAGE_BYTES) throw new PairingWireException(Kind.TOO_LARGE);
        return out;
    }

    /**
     * 解码完整原生消息。先检查总长与每个字段的剩余字节数，拒绝尾随、截断和不合法组合。
     * 不验签：调用方先自行验签，再由状态机判断 protocol、角色、轮次、承诺与前序哈希。
     */
    static Message decode(byte[] message) throws PairingWireException {
        if (message == null) throw malformed();
        if (message.length > MAX_MESSAGE_BYTES) throw new PairingWireException(Kind.TOO_LARGE);
        Reader reader = new Reader(message);
        if (!Arrays.equals(reader.field(), SIGN_LABEL_BYTES)) {
            throw new PairingWireException(Kind.UNSUPPORTED_VERSION);
        }
        String protocol = text(reader.field(), MAX_PROTOCOL_BYTES);
        String pairing = text(reader.field(), MAX_ID_BYTES);
        Role role = role(reader.field());
        Step step = step(reader.field());
        byte[] key = reader.field();
        byte[] commitment = reader.field();
        byte[] nonce = step.hasNonce() ? reader.field() : null;
        byte[] previous = reader.field();
        byte[] signature = reader.field();
        if (reader.remaining() != 0) throw malformed();
        return new Message(protocol, pairing, role, step, key, commitment, nonce, previous, signature);
    }

    /** 用消息里给出的 key 验证消息自己的签名。任何失败都返回 false，不抛异常。 */
    static boolean verify(Message message) {
        if (message == null || message.signature == null) return false;
        byte[] input;
        try {
            input = signingInput(message);
        } catch (PairingWireException error) {
            return false;
        }
        return verify(message.key, message.signature, input);
    }

    /** 用 key 验证 data 的 ECDSA P256 SHA256 签名（DER）。key 必须是合法 P256 点。 */
    static boolean verify(byte[] key, byte[] signature, byte[] data) {
        if (key == null || signature == null || data == null) return false;
        DeviceKeyPublic parsed = DeviceKeyPublic.parse(key);
        return parsed != null && parsed.verify(signature, data);
    }

    // MARK: - 承诺、链头、核对码

    /** 一方的挑战承诺，绑定到本次握手。 */
    static byte[] commitment(String protocol, String pairing, Role role, byte[] key, byte[] nonce)
            throws PairingWireException {
        if (!isProtocol(protocol) || !isId(pairing) || role == null || !isFixed(nonce)) throw invalidInput();
        byte[] keyBytes = checkedKey(key);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeField(out, COMMIT_LABEL_BYTES);
        writeField(out, protocol.getBytes(StandardCharsets.UTF_8));
        writeField(out, pairing.getBytes(StandardCharsets.UTF_8));
        writeField(out, role.bytes);
        writeField(out, keyBytes);
        writeField(out, nonce);
        return DeviceKeyPublic.sha256(out.toByteArray());
    }

    /** 一条消息之后的链头：sha256(field(旧头) || field(signingInput))，不含签名字节。 */
    static byte[] transcript(byte[] previous, byte[] input) throws PairingWireException {
        if (!isFixed(previous) || input == null || input.length < 1
                || input.length > MAX_TRANSCRIPT_INPUT_BYTES) throw invalidInput();
        return DeviceKeyPublic.sha256(cat(field(previous), field(input)));
    }

    /**
     * 六位核对码。纯派生，只用于两端人工比对，不是密钥。
     * transcript 是 reveal 之后的链头；macKey 与 phoneKey 不得相同。
     */
    static String checkCode(String protocol, String pairing, byte[] macKey, byte[] phoneKey, byte[] macCommitment,
                            byte[] phoneCommitment, byte[] macNonce, byte[] phoneNonce, byte[] transcript)
            throws PairingWireException {
        if (!isProtocol(protocol) || !isId(pairing) || !isFixed(macCommitment) || !isFixed(phoneCommitment)
                || !isFixed(macNonce) || !isFixed(phoneNonce) || !isFixed(transcript)) throw invalidInput();
        byte[] macKeyBytes = checkedKey(macKey);
        byte[] phoneKeyBytes = checkedKey(phoneKey);
        if (sameBytes(macKeyBytes, phoneKeyBytes)) throw invalidInput();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeField(out, CHECK_LABEL_BYTES);
        writeField(out, protocol.getBytes(StandardCharsets.UTF_8));
        writeField(out, pairing.getBytes(StandardCharsets.UTF_8));
        writeField(out, MAC_BYTES);
        writeField(out, macKeyBytes);
        writeField(out, PHONE_BYTES);
        writeField(out, phoneKeyBytes);
        writeField(out, macCommitment);
        writeField(out, phoneCommitment);
        writeField(out, macNonce);
        writeField(out, phoneNonce);
        writeField(out, transcript);
        byte[] digest = DeviceKeyPublic.sha256(out.toByteArray());
        long value = ((long) (digest[0] & 0xff) << 24) | ((long) (digest[1] & 0xff) << 16)
            | ((long) (digest[2] & 0xff) << 8) | (digest[3] & 0xff);
        return String.format(java.util.Locale.ROOT, "%06d", value % 1000000L);
    }

    // MARK: - 校验

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] cat(byte[] left, byte[] right) {
        byte[] out = new byte[left.length + right.length];
        System.arraycopy(left, 0, out, 0, left.length);
        System.arraycopy(right, 0, out, left.length, right.length);
        return out;
    }

    private static void writeField(ByteArrayOutputStream out, byte[] value) {
        out.write(field(value), 0, 4 + value.length);
    }

    private static PairingWireException malformed() {
        return new PairingWireException(Kind.MALFORMED);
    }

    private static PairingWireException invalidInput() {
        return new PairingWireException(Kind.INVALID_INPUT);
    }

    private static boolean isFixed(byte[] value) {
        return value != null && value.length == NONCE_BYTES;
    }

    private static byte[] checkedKey(byte[] key) throws PairingWireException {
        if (key == null || key.length != KEY_BYTES || key[0] != 0x04) throw invalidInput();
        if (DeviceKeyPublic.parse(key) == null) throw invalidInput();
        return key;
    }

    /** 非空、良构、UTF-8 不超过 MAX_ID_BYTES 字节。 */
    private static boolean isId(String value) {
        if (value == null || value.isEmpty()) return false;
        byte[] bytes = utf8(value);
        return bytes != null && bytes.length <= MAX_ID_BYTES;
    }

    private static boolean isProtocol(String value) {
        if (!isId(value)) return false;
        return utf8(value).length <= MAX_PROTOCOL_BYTES;
    }

    /** 良构字符串的 UTF-8 字节；含孤立代理项时返回 null，保证编码一一对应。 */
    private static byte[] utf8(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        return value.equals(decodeUtf8(bytes)) ? bytes : null;
    }

    /** 严格 UTF-8 解码；非法序列返回 null。 */
    private static String decodeUtf8(byte[] bytes) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException error) {
            return null;
        }
    }

    /** 从字节读出标识：严格 UTF-8、非空、不超过上限。 */
    private static String text(byte[] bytes, int maxBytes) throws PairingWireException {
        String value = decodeUtf8(bytes);
        if (value == null || value.isEmpty() || bytes.length > maxBytes
                || !Arrays.equals(value.getBytes(StandardCharsets.UTF_8), bytes)) throw malformed();
        return value;
    }

    private static Role role(byte[] bytes) throws PairingWireException {
        for (Role role : Role.values()) {
            if (Arrays.equals(bytes, role.bytes)) return role;
        }
        throw malformed();
    }

    private static Step step(byte[] bytes) throws PairingWireException {
        for (Step step : Step.values()) {
            if (Arrays.equals(bytes, step.bytes)) return step;
        }
        throw malformed();
    }

    private static void checkSignature(byte[] signature, boolean required) throws PairingWireException {
        if (signature == null) {
            if (required) throw malformed();
            return;
        }
        if (signature.length < MIN_SIGNATURE_BYTES || signature.length > MAX_SIGNATURE_BYTES) throw malformed();
        if (!isDerSignature(signature)) throw new PairingWireException(Kind.INVALID_SIGNATURE);
    }

    /**
     * 严格的 DER：SEQUENCE { INTEGER r, INTEGER s }，短格式长度，
     * 整数为正、最小长度编码、非零，每个整数不超过 33 字节（32 字节数值加一个前导零）。
     */
    private static boolean isDerSignature(byte[] signature) {
        int size = signature.length;
        if (size < MIN_SIGNATURE_BYTES || size > MAX_SIGNATURE_BYTES) return false;
        if (signature[0] != 0x30 || (signature[1] & 0xff) != size - 2) return false;
        int offset = 2;
        for (int index = 0; index < 2; index++) {
            if (size - offset < 2 || signature[offset] != 0x02) return false;
            int length = signature[offset + 1] & 0xff;
            offset += 2;
            if (length < 1 || length > 33 || size - offset < length) return false;
            if ((signature[offset] & 0x80) != 0) return false;
            if (length > 1 && signature[offset] == 0 && (signature[offset + 1] & 0x80) == 0) return false;
            boolean zero = true;
            for (int position = offset; position < offset + length; position++) {
                if (signature[position] != 0) zero = false;
            }
            if (zero) return false;
            offset += length;
        }
        return offset == size;
    }

    /** 按字段读取：每一步都先检查剩余字节数，长度按无符号四字节比较。 */
    private static final class Reader {
        private final byte[] data;
        private int offset;

        Reader(byte[] data) {
            this.data = data;
        }

        int remaining() {
            return data.length - offset;
        }

        byte[] field() throws PairingWireException {
            if (remaining() < 4) throw malformed();
            long length = ((long) (data[offset] & 0xff) << 24) | ((long) (data[offset + 1] & 0xff) << 16)
                | ((long) (data[offset + 2] & 0xff) << 8) | (data[offset + 3] & 0xff);
            offset += 4;
            if (length > remaining()) throw malformed();
            byte[] out = Arrays.copyOfRange(data, offset, offset + (int) length);
            offset += (int) length;
            return out;
        }
    }
}
