package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Locale;

// 合成互通与单元测试：向量只从标准输入管道读取，不落盘、不打印。
// 只用 JVM 临时软件密钥和假数据，不访问真实 Keystore、真实设备、网络或 UI。
// 字段编码、UTF-8、承诺、链头、核对码在本文件里各有一份独立实现，用来和 PairingWire 逐字节对照。

public final class PairingWireCheck {
    private static final String SIGN_LABEL = "vcdirect-pair/2";
    private static final String COMMIT_LABEL = "vcdirect-pair-commit/2";
    private static final String CHECK_LABEL = "vcdirect-pair-check/2";
    private static final String PROTOCOL = PairingWire.PROTOCOL;
    private static final PairingWire.Role MAC = PairingWire.Role.MAC;
    private static final PairingWire.Role PHONE = PairingWire.Role.PHONE;
    private static final PairingWire.Role[] EXPECTED_ROLE = {MAC, PHONE, MAC, PHONE, MAC, PHONE};
    private static final PairingWire.Step[] EXPECTED_STEP = {
        PairingWire.Step.INVITE, PairingWire.Step.OFFER, PairingWire.Step.ANSWER,
        PairingWire.Step.REVEAL, PairingWire.Step.ACCEPT, PairingWire.Step.ACCEPT
    };
    private static final PairingWire.Kind MALFORMED = PairingWire.Kind.MALFORMED;
    private static final PairingWire.Kind TOO_LARGE = PairingWire.Kind.TOO_LARGE;
    private static final PairingWire.Kind UNSUPPORTED_VERSION = PairingWire.Kind.UNSUPPORTED_VERSION;
    private static final PairingWire.Kind INVALID_KEY = PairingWire.Kind.INVALID_KEY;
    private static final PairingWire.Kind INVALID_SIGNATURE = PairingWire.Kind.INVALID_SIGNATURE;
    private static final PairingWire.Kind INVALID_INPUT = PairingWire.Kind.INVALID_INPUT;

    private static int passed;
    private static int failed;

    // 合成握手（步骤二），供畸形、篡改、错角色、边界测试复用。
    private static KeyPair macPair;
    private static KeyPair phonePair;
    private static byte[] macKey;
    private static byte[] phoneKey;
    private static byte[] macNonce;
    private static byte[] phoneNonce;
    private static byte[] macCommitment;
    private static byte[] phoneCommitment;
    private static byte[] confirmHead;
    private static byte[][] synthetic;
    private static final String PAIRING_ID = "synthetic-java-配对";

    // 第一组向量的六条消息和三个 pairing id，只在内存里。
    private static byte[][] sample;
    private static byte[][] sampleIds;

    private PairingWireCheck() {
    }

    public static void main(String[] args) throws Exception {
        if (System.console() != null) {
            System.out.println("FAIL: vectors must arrive through a pipe");
            System.exit(1);
        }
        byte[] stream = readAll(System.in);
        if (stream.length == 0) check(false, "vector stream present");

        vectors(stream);
        synthetic();
        tampered();
        roles();
        malformed();
        boundaries();

        System.out.println("PairingWire checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - 断言

    private static void check(boolean condition, String label) {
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

    private static void expectKind(PairingWire.Kind kind, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (PairingWire.PairingWireException error) {
            check(error.kind() == kind, label + ": expected " + kind + ", got " + error.kind());
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    /** 解码失败，或解码后验签不通过。 */
    private static boolean refused(byte[] message) {
        try {
            return !PairingWire.verify(PairingWire.decode(message));
        } catch (PairingWire.PairingWireException error) {
            return true;
        }
    }

    private static boolean accepts(byte[] message) {
        try {
            return PairingWire.verify(PairingWire.decode(message));
        } catch (PairingWire.PairingWireException error) {
            return false;
        }
    }

    // MARK: - 独立的基础实现

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = in.read(buffer)) > 0) out.write(buffer, 0, count);
        return out.toByteArray();
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] field(byte[] value) {
        byte[] out = new byte[4 + value.length];
        out[0] = (byte) (value.length >>> 24);
        out[1] = (byte) (value.length >>> 16);
        out[2] = (byte) (value.length >>> 8);
        out[3] = (byte) value.length;
        System.arraycopy(value, 0, out, 4, value.length);
        return out;
    }

    private static byte[] cat(byte[]... parts) {
        int size = 0;
        for (byte[] part : parts) size += part.length;
        byte[] out = new byte[size];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static String strictUtf8(byte[] bytes) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException error) {
            return null;
        }
    }

    /** 独立取一个 field：长度或剩余字节不够时返回 null。 */
    private static byte[] takeField(byte[] data, int[] offset) {
        if (data == null || data.length - offset[0] < 4) return null;
        long size = ((long) (data[offset[0]] & 0xff) << 24) | ((long) (data[offset[0] + 1] & 0xff) << 16)
            | ((long) (data[offset[0] + 2] & 0xff) << 8) | (data[offset[0] + 3] & 0xff);
        offset[0] += 4;
        if (size > data.length - offset[0]) return null;
        byte[] out = Arrays.copyOfRange(data, offset[0], offset[0] + (int) size);
        offset[0] += (int) size;
        return out;
    }

    /** 独立解析出的消息各部分。 */
    private static final class Raw {
        byte[] label = ascii(SIGN_LABEL);
        byte[] protocol;
        byte[] pairing;
        byte[] role;
        byte[] step;
        byte[] key;
        byte[] commitment;
        byte[] nonce;
        byte[] previous;
        byte[] signature;
        boolean nonceField;

        byte[] signingInput() {
            if (nonceField) {
                return cat(field(label), field(protocol), field(pairing), field(role), field(step), field(key),
                    field(commitment), field(nonce), field(previous));
            }
            return cat(field(label), field(protocol), field(pairing), field(role), field(step), field(key),
                field(commitment), field(previous));
        }

        byte[] message() {
            return cat(signingInput(), field(signature));
        }
    }

    private static Raw copy(Raw source) {
        Raw raw = new Raw();
        raw.label = source.label;
        raw.protocol = source.protocol;
        raw.pairing = source.pairing;
        raw.role = source.role;
        raw.step = source.step;
        raw.key = source.key;
        raw.commitment = source.commitment;
        raw.nonce = source.nonce;
        raw.previous = source.previous;
        raw.signature = source.signature;
        raw.nonceField = source.nonceField;
        return raw;
    }

    /** 独立解析完整消息：任何字段缺失或尾随字节都返回 null。 */
    private static Raw parseRaw(byte[] message) {
        int[] offset = {0};
        Raw raw = new Raw();
        raw.label = takeField(message, offset);
        raw.protocol = takeField(message, offset);
        raw.pairing = takeField(message, offset);
        raw.role = takeField(message, offset);
        raw.step = takeField(message, offset);
        raw.key = takeField(message, offset);
        raw.commitment = takeField(message, offset);
        if (raw.step != null
                && (Arrays.equals(raw.step, ascii("answer")) || Arrays.equals(raw.step, ascii("reveal")))) {
            raw.nonceField = true;
            raw.nonce = takeField(message, offset);
        }
        raw.previous = takeField(message, offset);
        raw.signature = takeField(message, offset);
        if (raw.label == null || raw.protocol == null || raw.pairing == null || raw.role == null
                || raw.step == null || raw.key == null || raw.commitment == null || raw.previous == null
                || raw.signature == null || (raw.nonceField && raw.nonce == null)
                || offset[0] != message.length) return null;
        return raw;
    }

    private static byte[] independentHead(byte[] previous, byte[] input) throws Exception {
        return sha256(cat(field(previous), field(input)));
    }

    private static byte[] independentCommitment(byte[] protocol, byte[] pairing, byte[] role, byte[] key,
                                                byte[] nonce) throws Exception {
        return sha256(cat(field(ascii(COMMIT_LABEL)), field(protocol), field(pairing), field(role), field(key),
            field(nonce)));
    }

    private static String independentCode(byte[] protocol, byte[] pairing, byte[] macKey, byte[] phoneKey,
                                          byte[] macCommitment, byte[] phoneCommitment, byte[] macNonce,
                                          byte[] phoneNonce, byte[] transcript) throws Exception {
        byte[] digest = sha256(cat(field(ascii(CHECK_LABEL)), field(protocol), field(pairing), field(ascii("mac")),
            field(macKey), field(ascii("phone")), field(phoneKey), field(macCommitment), field(phoneCommitment),
            field(macNonce), field(phoneNonce), field(transcript)));
        long value = ((long) (digest[0] & 0xff) << 24) | ((long) (digest[1] & 0xff) << 16)
            | ((long) (digest[2] & 0xff) << 8) | (digest[3] & 0xff);
        return String.format(Locale.ROOT, "%06d", value % 1000000L);
    }

    private static boolean allAscii(byte[] bytes) {
        for (byte value : bytes) {
            if (value < 0) return false;
        }
        return true;
    }

    private static boolean hasNonAscii(byte[] bytes) {
        for (byte value : bytes) {
            if (value < 0) return true;
        }
        return false;
    }

    // MARK: - 向量

    private static void vectors(byte[] stream) throws Exception {
        int[] offset = {0};
        byte[][] fields = new byte[24][];
        for (int index = 0; index < fields.length; index++) fields[index] = takeField(stream, offset);
        check(offset[0] == stream.length, "vector stream is exactly three groups of eight fields");
        sampleIds = new byte[3][];
        for (int group = 0; group < 3; group++) {
            group(Arrays.copyOfRange(fields, group * 8, group * 8 + 8), group);
        }
        if (sampleIds[0] != null && sampleIds[1] != null && sampleIds[2] != null) {
            check(!Arrays.equals(sampleIds[0], sampleIds[1]) && !Arrays.equals(sampleIds[0], sampleIds[2])
                    && !Arrays.equals(sampleIds[1], sampleIds[2]),
                "the three groups use different pairing ids");
        }
    }

    private static void group(byte[][] fields, int index) throws Exception {
        String tag = "vector " + index + " ";
        boolean complete = true;
        for (byte[] value : fields) {
            if (value == null) complete = false;
        }
        check(complete, tag + "has eight fields");
        if (!complete) return;

        Raw[] raws = new Raw[6];
        PairingWire.Message[] messages = new PairingWire.Message[6];
        for (int i = 0; i < 6; i++) {
            String at = tag + "message " + i + " ";
            raws[i] = parseRaw(fields[i]);
            check(raws[i] != null, at + "has independent framing");
            if (raws[i] == null) return;
            check(Arrays.equals(raws[i].label, ascii(SIGN_LABEL)), at + "carries the version 2 signing label");
            try {
                messages[i] = PairingWire.decode(fields[i]);
            } catch (PairingWire.PairingWireException error) {
                check(false, at + "decodes (" + error.kind() + ")");
                return;
            }
            check(fields[i].length <= PairingWire.MAX_MESSAGE_BYTES, at + "is within 1024 bytes");
            check(Arrays.equals(PairingWire.encode(messages[i]), fields[i]), at + "re-encodes byte for byte");

            byte[] input = raws[i].signingInput();
            byte[] prefix = Arrays.copyOfRange(fields[i], 0, fields[i].length - 4 - raws[i].signature.length);
            check(Arrays.equals(prefix, input), at + "is signing input followed by the signature field");
            check(Arrays.equals(PairingWire.signingInput(messages[i]), input),
                at + "signing input matches the independent encoding");

            DeviceKeyPublic key = DeviceKeyPublic.parse(raws[i].key);
            check(key != null, at + "names a valid P256 key");
            check(key != null && key.verify(raws[i].signature, input), at + "signature verifies independently");
            check(PairingWire.verify(messages[i]), at + "signature verifies through PairingWire");

            check(messages[i].protocol().equals(PROTOCOL), at + "uses the pairing protocol");
            check(raws[i].protocol.length <= PairingWire.MAX_PROTOCOL_BYTES, at + "protocol is within 64 bytes");
            check(messages[i].role() == EXPECTED_ROLE[i] && raws[i].role.length == messages[i].role().bytes().length
                    && Arrays.equals(raws[i].role, messages[i].role().bytes()), at + "has the expected role");
            check(messages[i].step() == EXPECTED_STEP[i]
                    && Arrays.equals(raws[i].step, messages[i].step().bytes()), at + "has the expected step");
            boolean hasNonce = i == 2 || i == 3;
            check(raws[i].nonceField == hasNonce, at + "carries a nonce only in answer and reveal");
            check((messages[i].nonce() != null) == hasNonce, at + "decoded nonce presence");
            check(Arrays.equals(messages[i].key(), raws[i].key), at + "decoded key");
            check(Arrays.equals(messages[i].commitment(), raws[i].commitment), at + "decoded commitment");
            check(Arrays.equals(messages[i].previous(), raws[i].previous), at + "decoded previous");
            check(Arrays.equals(messages[i].signature(), raws[i].signature), at + "decoded signature");
            if (hasNonce) check(Arrays.equals(messages[i].nonce(), raws[i].nonce), at + "decoded nonce");
        }
        if (index == 0) sample = Arrays.copyOfRange(fields, 0, 6);

        // pairing id：六条消息相同，三组分别是 ASCII、非 ASCII、128 字节。
        byte[] id = raws[0].pairing;
        String idText = strictUtf8(id);
        sampleIds[index] = id;
        check(idText != null && !idText.isEmpty() && id.length <= PairingWire.MAX_ID_BYTES,
            tag + "pairing id is well formed and within 128 bytes");
        for (int i = 0; i < 6; i++) {
            check(Arrays.equals(raws[i].pairing, id), tag + "message " + i + " shares the pairing id");
            check(messages[i].pairing().equals(idText), tag + "message " + i + " decodes the pairing id");
        }
        if (index == 0) check(allAscii(id), tag + "pairing id is ASCII");
        if (index == 1) check(hasNonAscii(id), tag + "pairing id is not ASCII");
        if (index == 2) check(id.length == PairingWire.MAX_ID_BYTES, tag + "pairing id is 128 bytes");

        // 两把钥各自固定，且互不相同。
        check(!Arrays.equals(raws[0].key, raws[1].key), tag + "mac and phone keys differ");
        check(Arrays.equals(raws[2].key, raws[0].key) && Arrays.equals(raws[4].key, raws[0].key),
            tag + "mac key is the same in invite, answer and mac accept");
        check(Arrays.equals(raws[3].key, raws[1].key) && Arrays.equals(raws[5].key, raws[1].key),
            tag + "phone key is the same in offer, reveal and phone accept");

        // 链头：invite、offer、answer、reveal 依次推进；两条 accept 都签在 reveal 之后的链头上，不再推进。
        byte[] head = new byte[PairingWire.NONCE_BYTES];
        for (int i = 0; i < 6; i++) {
            String at = tag + "message " + i + " ";
            check(Arrays.equals(raws[i].previous, head), at + "chains to the running head");
            check(Arrays.equals(messages[i].previous(), head), at + "decoded previous is the running head");
            if (i < 4) {
                byte[] input = raws[i].signingInput();
                byte[] next = independentHead(head, input);
                check(Arrays.equals(PairingWire.transcript(head, input), next), at + "head matches the reference");
                head = next;
            }
        }
        check(Arrays.equals(head, fields[6]), tag + "final head matches the stream");
        check(Arrays.equals(PairingWire.transcript(head, raws[4].signingInput()),
            independentHead(head, raws[4].signingInput())), tag + "accept head is not chained further");

        // 承诺：各自在第一条消息里给出，由之后揭示的 nonce 打开，之后的消息保持不变。
        byte[] protocol = raws[0].protocol;
        byte[] macRevealed = independentCommitment(protocol, id, ascii("mac"), raws[0].key, raws[2].nonce);
        byte[] phoneRevealed = independentCommitment(protocol, id, ascii("phone"), raws[1].key, raws[3].nonce);
        check(Arrays.equals(raws[0].commitment, macRevealed), tag + "mac nonce opens the mac commitment");
        check(Arrays.equals(raws[1].commitment, phoneRevealed), tag + "phone nonce opens the phone commitment");
        check(Arrays.equals(raws[2].commitment, raws[0].commitment) && Arrays.equals(raws[4].commitment, raws[0].commitment),
            tag + "mac commitment is stable");
        check(Arrays.equals(raws[3].commitment, raws[1].commitment) && Arrays.equals(raws[5].commitment, raws[1].commitment),
            tag + "phone commitment is stable");
        check(Arrays.equals(PairingWire.commitment(PROTOCOL, idText, MAC, raws[0].key, raws[2].nonce), macRevealed),
            tag + "PairingWire commitment matches the reference");

        // 核对码：独立重算，与流里的六位 ASCII 码一致。
        String code = independentCode(protocol, id, raws[0].key, raws[1].key, raws[0].commitment,
            raws[1].commitment, raws[2].nonce, raws[3].nonce, head);
        check(code.matches("[0-9]{6}"), tag + "check code is six digits");
        check(fields[7].length == 6 && allAscii(fields[7]) && code.equals(new String(fields[7], StandardCharsets.US_ASCII)),
            tag + "check code matches the stream");
        check(code.equals(PairingWire.checkCode(PROTOCOL, idText, raws[0].key, raws[1].key, raws[0].commitment,
            raws[1].commitment, raws[2].nonce, raws[3].nonce, head)), tag + "PairingWire check code matches the reference");
    }

    // MARK: - 合成握手

    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static byte[] x963(ECPublicKey key) {
        byte[] out = new byte[DeviceKeyPublic.X963_LENGTH];
        out[0] = 0x04;
        System.arraycopy(fixed32(key.getW().getAffineX()), 0, out, 1, 32);
        System.arraycopy(fixed32(key.getW().getAffineY()), 0, out, 33, 32);
        return out;
    }

    private static byte[] pattern(int size, int seed) {
        byte[] out = new byte[size];
        for (int index = 0; index < size; index++) out[index] = (byte) (seed + index);
        return out;
    }

    private static byte[] signed(String protocol, String pairing, PairingWire.Role role, PairingWire.Step step,
                                 byte[] key, byte[] commitment, byte[] nonce, byte[] previous, PrivateKey signer)
            throws Exception {
        PairingWire.Message unsigned = new PairingWire.Message(protocol, pairing, role, step, key, commitment,
            nonce, previous, null);
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(signer);
        signature.update(PairingWire.signingInput(unsigned));
        return PairingWire.encode(unsigned.withSignature(signature.sign()));
    }

    private static byte[] inputOf(byte[] message) throws Exception {
        return PairingWire.signingInput(PairingWire.decode(message));
    }

    private static void synthetic() throws Exception {
        macPair = softwareKey();
        phonePair = softwareKey();
        macKey = x963((ECPublicKey) macPair.getPublic());
        phoneKey = x963((ECPublicKey) phonePair.getPublic());
        macNonce = pattern(32, 0x10);
        phoneNonce = pattern(32, 0x70);
        macCommitment = PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, macKey, macNonce);
        phoneCommitment = PairingWire.commitment(PROTOCOL, PAIRING_ID, PHONE, phoneKey, phoneNonce);
        check(Arrays.equals(macCommitment, independentCommitment(ascii(PROTOCOL), utf8(PAIRING_ID), ascii("mac"),
            macKey, macNonce)), "commitment matches the independent computation");
        check(Arrays.equals(phoneCommitment, independentCommitment(ascii(PROTOCOL), utf8(PAIRING_ID), ascii("phone"),
            phoneKey, phoneNonce)), "phone commitment matches the independent computation");

        byte[] head = new byte[32];
        synthetic = new byte[6][];
        synthetic[0] = signed(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.INVITE, macKey, macCommitment, null, head, macPair.getPrivate());
        head = PairingWire.transcript(head, inputOf(synthetic[0]));
        synthetic[1] = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.OFFER, phoneKey, phoneCommitment, null, head, phonePair.getPrivate());
        head = PairingWire.transcript(head, inputOf(synthetic[1]));
        synthetic[2] = signed(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.ANSWER, macKey, macCommitment, macNonce, head, macPair.getPrivate());
        head = PairingWire.transcript(head, inputOf(synthetic[2]));
        synthetic[3] = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.REVEAL, phoneKey, phoneCommitment, phoneNonce, head, phonePair.getPrivate());
        head = PairingWire.transcript(head, inputOf(synthetic[3]));
        confirmHead = head;
        synthetic[4] = signed(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.ACCEPT, macKey, macCommitment, null, confirmHead, macPair.getPrivate());
        synthetic[5] = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.ACCEPT, phoneKey, phoneCommitment, null, confirmHead, phonePair.getPrivate());

        byte[] running = new byte[32];
        for (int i = 0; i < 6; i++) {
            String at = "synthetic message " + i + " ";
            Raw raw = parseRaw(synthetic[i]);
            check(raw != null, at + "has independent framing");
            if (raw == null) return;
            PairingWire.Message message = PairingWire.decode(synthetic[i]);
            check(Arrays.equals(PairingWire.encode(message), synthetic[i]), at + "re-encodes byte for byte");
            check(Arrays.equals(raw.signingInput(), inputOf(synthetic[i])), at + "signing input matches");
            check(PairingWire.verify(message), at + "verifies");
            check(DeviceKeyPublic.parse(raw.key).verify(raw.signature, raw.signingInput()), at + "verifies independently");
            check(message.role() == EXPECTED_ROLE[i] && message.step() == EXPECTED_STEP[i], at + "role and step");
            check(Arrays.equals(raw.previous, running), at + "chains to the running head");
            check(Arrays.equals(PairingWire.transcript(running, raw.signingInput()),
                independentHead(running, raw.signingInput())), at + "head matches the independent computation");
            if (i < 4) running = independentHead(running, raw.signingInput());
        }
        check(Arrays.equals(running, confirmHead), "synthetic head after reveal is the confirm head");

        // 签名字节不进链头：同一条消息再签一次，签名不同，签名输入和链头相同。
        byte[] again = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.OFFER, phoneKey, phoneCommitment, null,
            parseRaw(synthetic[1]).previous, phonePair.getPrivate());
        check(accepts(again), "a second signature of the same message verifies");
        check(Arrays.equals(inputOf(again), inputOf(synthetic[1])), "a second signature has the same signing input");
        check(Arrays.equals(PairingWire.transcript(confirmHead, inputOf(again)),
            PairingWire.transcript(confirmHead, inputOf(synthetic[1]))), "the head does not depend on signature bytes");

        // 消息不可变：构造时复制，取出时也复制。
        byte[] mutableKey = macKey.clone();
        byte[] mutableCommitment = macCommitment.clone();
        byte[] mutablePrevious = confirmHead.clone();
        PairingWire.Message unsigned = new PairingWire.Message(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.INVITE,
            mutableKey, mutableCommitment, null, mutablePrevious, null);
        Arrays.fill(mutableKey, (byte) 0);
        Arrays.fill(mutableCommitment, (byte) 0);
        Arrays.fill(mutablePrevious, (byte) 0);
        check(Arrays.equals(unsigned.key(), macKey), "message copies its key");
        check(Arrays.equals(unsigned.commitment(), macCommitment), "message copies its commitment");
        check(Arrays.equals(unsigned.previous(), confirmHead), "message copies its previous");
        byte[] taken = unsigned.key();
        Arrays.fill(taken, (byte) 0);
        check(Arrays.equals(unsigned.key(), macKey), "key getter returns a copy");
        check(unsigned.nonce() == null && unsigned.signature() == null, "unsigned message has no nonce or signature");
        check(!unsigned.toString().contains(PAIRING_ID) && !unsigned.toString().contains("synthetic"),
            "message text carries no pairing id");
        expectKind(MALFORMED, "message without signature is not encoded", () -> PairingWire.encode(unsigned));
        expectKind(MALFORMED, "null signature is refused", () -> unsigned.withSignature(null));
        expectKind(MALFORMED, "null message is not encoded", () -> PairingWire.encode(null));
        expectKind(MALFORMED, "null message has no signing input", () -> PairingWire.signingInput(null));
        check(!PairingWire.verify(unsigned), "unsigned message does not verify");
        check(!PairingWire.verify((PairingWire.Message) null), "null message does not verify");
        check(!PairingWire.verify(macKey, null, inputOf(synthetic[0])), "null signature does not verify");
        check(!PairingWire.verify(macKey, parseRaw(synthetic[0]).signature, null), "null data does not verify");
        check(!PairingWire.verify(new byte[65], parseRaw(synthetic[0]).signature, inputOf(synthetic[0])),
            "invalid key does not verify");
        check(PairingWire.sameBytes(macKey, macKey.clone()) && !PairingWire.sameBytes(macKey, phoneKey)
                && !PairingWire.sameBytes(macKey, null) && !PairingWire.sameBytes(null, null), "sameBytes compares bytes");
        check(Arrays.equals(PairingWire.zeroHead(), new byte[32]), "zero head is 32 zero bytes");
        check(Arrays.equals(PairingWire.field(utf8("x")), field(utf8("x")))
                && Arrays.equals(PairingWire.field(pattern(300, 1)), field(pattern(300, 1))),
            "field matches the independent encoding");
    }

    // MARK: - 篡改

    private static void tampered() throws Exception {
        if (sample == null) return;
        for (int i = 0; i < sample.length; i++) {
            String at = "tampered message " + i + " ";
            byte[] message = sample[i];
            // 逐字节翻转：任何一字节变化都必须被拒绝（解码失败或验签失败）。
            for (int position = 0; position < message.length; position++) {
                byte[] changed = message.clone();
                changed[position] ^= 0x01;
                check(refused(changed), at + "byte " + position + " flipped is refused");
            }
            check(refused(Arrays.copyOf(message, message.length - 1)), at + "truncated by one byte is refused");
            check(refused(cat(message, new byte[1])), at + "one trailing byte is refused");

            Raw raw = parseRaw(message);
            for (int j = 0; j < sample.length; j++) {
                if (j == i) continue;
                Raw spliced = copy(raw);
                spliced.signature = parseRaw(sample[j]).signature;
                check(refused(spliced.message()), at + "with the signature of message " + j + " is refused");
            }
        }

        // 合成消息：换 key、换承诺、换前序哈希、换 pairing、换 protocol 都不再通过验签。
        Raw offer = parseRaw(synthetic[1]);
        Raw rekeyed = copy(offer);
        rekeyed.key = macKey;
        check(refused(rekeyed.message()), "message with another key is refused");
        Raw recommitted = copy(offer);
        recommitted.commitment = pattern(32, 0x33);
        check(refused(recommitted.message()), "message with another commitment is refused");
        Raw reprevious = copy(offer);
        reprevious.previous = pattern(32, 0x44);
        check(refused(reprevious.message()), "message with another previous head is refused");
        Raw repaired = copy(offer);
        repaired.pairing = utf8(PAIRING_ID + "x");
        check(refused(repaired.message()), "message with another pairing id is refused");
        Raw reprotocol = copy(offer);
        reprotocol.protocol = ascii("vcdirect-pairing/3");
        check(refused(reprotocol.message()), "message with another protocol is refused");
        Raw renonce = copy(parseRaw(synthetic[2]));
        renonce.nonce = pattern(32, 0x55);
        check(refused(renonce.message()), "message with another nonce is refused");
    }

    // MARK: - 角色与步骤

    private static void roles() throws Exception {
        for (int i = 0; i < synthetic.length; i++) {
            Raw raw = parseRaw(synthetic[i]);
            // 改角色或步骤而不重签：签名覆盖了这两个字段，必须失败。
            Raw relabelled = copy(raw);
            relabelled.role = ascii(raw.role[0] == 'm' ? "phone" : "mac");
            check(refused(relabelled.message()), "message " + i + " with a relabelled role is refused");
            Raw restepped = copy(raw);
            restepped.step = ascii("reject");
            check(refused(restepped.message()), "message " + i + " with a relabelled step is refused");
        }
        // 角色与步骤是否相配属于状态机：字节层只确认签名有效。
        byte[] wrongRole = signed(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.OFFER, macKey, macCommitment, null,
            confirmHead, macPair.getPrivate());
        check(accepts(wrongRole), "a validly signed offer from the mac role is left to the state machine");
        byte[] wrongStep = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.INVITE, phoneKey, phoneCommitment,
            null, confirmHead, phonePair.getPrivate());
        check(accepts(wrongStep), "a validly signed invite from the phone role is left to the state machine");
        // 另一方的签名不能通过：key 字段与签名者一致，但角色字段不改变这一点。
        byte[] macSignedAsPhone = signed(PROTOCOL, PAIRING_ID, PHONE, PairingWire.Step.ACCEPT, macKey,
            macCommitment, null, confirmHead, macPair.getPrivate());
        check(accepts(macSignedAsPhone), "a mac key signing the phone role is a valid signature over that input");
        Raw swapped = copy(parseRaw(macSignedAsPhone));
        swapped.key = phoneKey;
        check(refused(swapped.message()), "a mac signature under the phone key is refused");

        // 未知或写错的角色、步骤在解码时拒绝。
        String[] badRoles = {"Mac", "MAC", "mac ", "phon", "phonee", "mac\u0000", "mac\n", "phone\t", " mac"};
        for (int i = 0; i < badRoles.length; i++) {
            Raw raw = copy(parseRaw(synthetic[1]));
            raw.role = utf8(badRoles[i]);
            expectKind(MALFORMED, "role variant " + i + " is refused", () -> PairingWire.decode(raw.message()));
        }
        String[] badSteps = {"invites", "INVITE", "Invite", "confir", "invite ", "invite\u0000", "offer\n", " accept"};
        for (int i = 0; i < badSteps.length; i++) {
            Raw raw = copy(parseRaw(synthetic[1]));
            raw.step = utf8(badSteps[i]);
            expectKind(MALFORMED, "step variant " + i + " is refused", () -> PairingWire.decode(raw.message()));
        }
    }

    // MARK: - 畸形

    private static byte[] padded(byte[] message, int size) {
        byte[] out = Arrays.copyOf(message, size);
        Arrays.fill(out, message.length, size, (byte) 0);
        return out;
    }

    private static void malformed() throws Exception {
        byte[] invite = synthetic[0];
        byte[] answer = synthetic[2];
        Raw inviteRaw = parseRaw(invite);
        Raw answerRaw = parseRaw(answer);

        // 截断：合法消息的每一个真前缀都必须拒绝。
        for (int length = 0; length < answer.length; length++) {
            final int size = length;
            expectKind(MALFORMED, "truncated message of length " + size + " is refused",
                () -> PairingWire.decode(Arrays.copyOf(answer, size)));
        }
        // 尾随。
        expectKind(MALFORMED, "one trailing byte is refused", () -> PairingWire.decode(cat(answer, new byte[1])));
        expectKind(MALFORMED, "trailing empty field is refused", () -> PairingWire.decode(cat(answer, new byte[4])));
        expectKind(MALFORMED, "trailing field is refused", () -> PairingWire.decode(cat(answer, field(new byte[32]))));
        expectKind(MALFORMED, "a second message is refused", () -> PairingWire.decode(cat(answer, invite)));
        expectKind(MALFORMED, "message padded to 1024 bytes is refused", () -> PairingWire.decode(padded(answer, 1024)));
        expectKind(TOO_LARGE, "message padded to 1025 bytes is refused", () -> PairingWire.decode(padded(answer, 1025)));
        expectKind(MALFORMED, "null message is refused", () -> PairingWire.decode(null));
        expectKind(MALFORMED, "empty message is refused", () -> PairingWire.decode(new byte[0]));

        // 声明长度越界：按无符号比较，不发生溢出。
        int[] offset = {0};
        takeField(invite, offset);
        takeField(invite, offset);
        takeField(invite, offset);
        takeField(invite, offset);
        takeField(invite, offset);
        int keyLengthAt = offset[0];
        int signatureLengthAt = invite.length - 4 - inviteRaw.signature.length;
        int signatureLength = inviteRaw.signature.length;
        byte[][] overruns = {
            setLength(invite, 0, new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}),
            setLength(invite, 0, new byte[] {(byte) 0x80, 0x00, 0x00, 0x00}),
            setLength(invite, 0, new byte[] {0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff}),
            setLength(invite, keyLengthAt, new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}),
            setLength(invite, keyLengthAt, new byte[] {(byte) 0x80, 0x00, 0x00, 0x00}),
            setLength(invite, signatureLengthAt, new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}),
            setLength(invite, signatureLengthAt, length(signatureLength + 1)),
            setLength(invite, signatureLengthAt, length(signatureLength - 1)),
        };
        for (int i = 0; i < overruns.length; i++) {
            final byte[] overrun = overruns[i];
            expectKind(MALFORMED, "declared length variant " + i + " is refused",
                () -> PairingWire.decode(overrun));
        }
        // 声明长度在消息范围内但与内容不符：标签或后续字段错位，一律拒绝。
        int labelLength = ascii(SIGN_LABEL).length;
        byte[][] misaligned = {
            setLength(invite, 0, length(labelLength + 1)),
            setLength(invite, 0, length(labelLength - 1)),
            setLength(invite, 0, length(256)),
            setLength(invite, keyLengthAt, length(64)),
            setLength(invite, keyLengthAt, length(66)),
            setLength(invite, keyLengthAt, length(0)),
        };
        for (int i = 0; i < misaligned.length; i++) {
            check(refused(misaligned[i]), "misaligned length variant " + i + " is refused");
        }

        // 签名标签：不允许回退到其他版本。
        String[] labels = {"vcdirect-pair/1", "vcdirect-pair/3", "vcdirect-pair/2 ", "vcdirect-pair/2\u0000", "vcdirect-pairing/2", ""};
        for (int i = 0; i < labels.length; i++) {
            Raw raw = copy(inviteRaw);
            raw.label = utf8(labels[i]);
            expectKind(UNSUPPORTED_VERSION, "signing label variant " + i + " is refused",
                () -> PairingWire.decode(raw.message()));
        }

        // 严格 UTF-8：过长编码、代理项、超范围、孤立续字节、截断序列都拒绝。
        byte[][] badUtf8 = {
            {(byte) 0xC0, (byte) 0x80}, {(byte) 0xC1, (byte) 0xBF}, {(byte) 0xE0, (byte) 0x80, (byte) 0x80},
            {(byte) 0xED, (byte) 0xA0, (byte) 0x80}, {(byte) 0xED, (byte) 0xBF, (byte) 0xBF},
            {(byte) 0xF4, (byte) 0x90, (byte) 0x80, (byte) 0x80}, {(byte) 0xF5, (byte) 0x80, (byte) 0x80, (byte) 0x80},
            {(byte) 0xFF}, {(byte) 0xFE}, {(byte) 0x80}, {(byte) 0xBF}, {(byte) 0xC2},
            {(byte) 0xE4, (byte) 0xB8, (byte) 0x41}, {(byte) 0xF0, (byte) 0x9F, (byte) 0x98},
        };
        for (int i = 0; i < badUtf8.length; i++) {
            Raw pairing = copy(inviteRaw);
            pairing.pairing = badUtf8[i];
            expectKind(MALFORMED, "invalid UTF-8 pairing variant " + i + " is refused",
                () -> PairingWire.decode(pairing.message()));
            Raw protocol = copy(inviteRaw);
            protocol.protocol = badUtf8[i];
            expectKind(MALFORMED, "invalid UTF-8 protocol variant " + i + " is refused",
                () -> PairingWire.decode(protocol.message()));
        }
        String wideId = "跨端-🔑";
        byte[] validWide = signed(PROTOCOL, wideId, MAC, PairingWire.Step.INVITE, macKey, macCommitment, null,
            new byte[32], macPair.getPrivate());
        check(accepts(validWide) && PairingWire.decode(validWide).pairing().equals(wideId),
            "well formed non-ASCII pairing id with a surrogate pair is accepted");

        // 空字段。
        Raw emptyPairing = copy(inviteRaw);
        emptyPairing.pairing = new byte[0];
        expectKind(MALFORMED, "empty pairing id is refused", () -> PairingWire.decode(emptyPairing.message()));
        Raw emptyProtocol = copy(inviteRaw);
        emptyProtocol.protocol = new byte[0];
        expectKind(MALFORMED, "empty protocol is refused", () -> PairingWire.decode(emptyProtocol.message()));
        Raw emptyRole = copy(inviteRaw);
        emptyRole.role = new byte[0];
        expectKind(MALFORMED, "empty role is refused", () -> PairingWire.decode(emptyRole.message()));
        Raw emptyStep = copy(inviteRaw);
        emptyStep.step = new byte[0];
        expectKind(MALFORMED, "empty step is refused", () -> PairingWire.decode(emptyStep.message()));

        // nonce 组合：只有 answer、reveal 带 nonce，且必须带。
        Raw inviteNonce = copy(inviteRaw);
        inviteNonce.nonce = phoneNonce;
        inviteNonce.nonceField = true;
        expectKind(MALFORMED, "invite with a nonce is refused", () -> PairingWire.decode(inviteNonce.message()));
        Raw offerNonce = copy(parseRaw(synthetic[1]));
        offerNonce.nonce = macNonce;
        offerNonce.nonceField = true;
        expectKind(MALFORMED, "offer with a nonce is refused", () -> PairingWire.decode(offerNonce.message()));
        Raw acceptNonce = copy(parseRaw(synthetic[4]));
        acceptNonce.nonce = macNonce;
        acceptNonce.nonceField = true;
        expectKind(MALFORMED, "accept with a nonce is refused", () -> PairingWire.decode(acceptNonce.message()));
        Raw answerNoNonce = copy(answerRaw);
        answerNoNonce.nonceField = false;
        expectKind(MALFORMED, "answer without a nonce is refused", () -> PairingWire.decode(answerNoNonce.message()));
        Raw revealNoNonce = copy(parseRaw(synthetic[3]));
        revealNoNonce.nonceField = false;
        expectKind(MALFORMED, "reveal without a nonce is refused", () -> PairingWire.decode(revealNoNonce.message()));
        expectKind(MALFORMED, "answer constructor without a nonce is refused",
            () -> new PairingWire.Message(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.ANSWER, macKey, macCommitment,
                null, confirmHead, null));
        expectKind(MALFORMED, "invite constructor with a nonce is refused",
            () -> new PairingWire.Message(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.INVITE, macKey, macCommitment,
                macNonce, confirmHead, null));

        // key：长度、前缀、曲线。
        Raw shortKey = copy(inviteRaw);
        shortKey.key = Arrays.copyOf(macKey, 64);
        expectKind(MALFORMED, "64 byte key is refused", () -> PairingWire.decode(shortKey.message()));
        Raw longKey = copy(inviteRaw);
        longKey.key = Arrays.copyOf(macKey, 66);
        expectKind(MALFORMED, "66 byte key is refused", () -> PairingWire.decode(longKey.message()));
        byte[] compressed = macKey.clone();
        compressed[0] = 0x02;
        Raw compressedKey = copy(inviteRaw);
        compressedKey.key = compressed;
        expectKind(INVALID_KEY, "compressed key is refused", () -> PairingWire.decode(compressedKey.message()));
        byte[] zeroPrefix = macKey.clone();
        zeroPrefix[0] = 0x00;
        Raw zeroPrefixKey = copy(inviteRaw);
        zeroPrefixKey.key = zeroPrefix;
        expectKind(INVALID_KEY, "key without the uncompressed prefix is refused",
            () -> PairingWire.decode(zeroPrefixKey.message()));
        Raw zeroKey = copy(inviteRaw);
        zeroKey.key = new byte[65];
        expectKind(INVALID_KEY, "all-zero key is refused", () -> PairingWire.decode(zeroKey.message()));
        byte[] offCurve = macKey.clone();
        offCurve[64] ^= 0x01;
        Raw offCurveKey = copy(inviteRaw);
        offCurveKey.key = offCurve;
        expectKind(INVALID_KEY, "off-curve key is refused", () -> PairingWire.decode(offCurveKey.message()));
        byte[] outOfRange = macKey.clone();
        Arrays.fill(outOfRange, 1, 33, (byte) 0xff);
        Raw outOfRangeKey = copy(inviteRaw);
        outOfRangeKey.key = outOfRange;
        expectKind(INVALID_KEY, "out-of-range key coordinate is refused",
            () -> PairingWire.decode(outOfRangeKey.message()));
        expectKind(MALFORMED, "null key is refused",
            () -> new PairingWire.Message(PROTOCOL, PAIRING_ID, MAC, PairingWire.Step.INVITE, null, macCommitment,
                null, confirmHead, null));

        // 定长字段：31、33 字节都拒绝。
        int[][] fixedFields = {{0}, {1}, {2}};
        for (int[] which : fixedFields) {
            for (int size : new int[] {0, 31, 33}) {
                Raw raw = copy(answerRaw);
                if (which[0] == 0) raw.commitment = new byte[size];
                if (which[0] == 1) raw.previous = new byte[size];
                if (which[0] == 2) raw.nonce = new byte[size];
                expectKind(MALFORMED, "fixed field " + which[0] + " of " + size + " bytes is refused",
                    () -> PairingWire.decode(raw.message()));
            }
        }

        // 签名长度与 DER 结构。
        Raw shortSignature = copy(inviteRaw);
        shortSignature.signature = Arrays.copyOf(inviteRaw.signature, 7);
        expectKind(MALFORMED, "7 byte signature is refused", () -> PairingWire.decode(shortSignature.message()));
        Raw longSignature = copy(inviteRaw);
        longSignature.signature = Arrays.copyOf(inviteRaw.signature, 73);
        expectKind(MALFORMED, "73 byte signature is refused", () -> PairingWire.decode(longSignature.message()));
        Raw emptySignature = copy(inviteRaw);
        emptySignature.signature = new byte[0];
        expectKind(MALFORMED, "empty signature is refused", () -> PairingWire.decode(emptySignature.message()));

        byte[] minimal = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
        Raw minimalSignature = copy(inviteRaw);
        minimalSignature.signature = minimal;
        check(!accepts(minimalSignature.message()), "8 byte DER signature decodes but does not verify");
        byte[] largest = new byte[72];
        largest[0] = 0x30;
        largest[1] = 0x46;
        largest[2] = 0x02;
        largest[3] = 0x21;
        largest[36] = 0x02;
        largest[37] = 0x21;
        Arrays.fill(largest, 5, 36, (byte) 0xff);
        Arrays.fill(largest, 39, 72, (byte) 0xff);
        Raw largestSignature = copy(inviteRaw);
        largestSignature.signature = largest;
        check(!accepts(largestSignature.message()), "72 byte DER signature decodes but does not verify");

        byte[][] badDer = {
            {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00},
            {0x30, (byte) 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
            {0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
            {0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01},
            {0x30, 0x06, 0x02, 0x01, (byte) 0x80, 0x02, 0x01, 0x01},
            {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01},
            {0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01},
            {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
            {0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01},
            {0x30, 0x04, 0x02, 0x00, 0x02, 0x00},
            {0x02, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
        };
        for (int i = 0; i < badDer.length; i++) {
            Raw raw = copy(inviteRaw);
            raw.signature = badDer[i];
            expectKind(badDer[i].length < PairingWire.MIN_SIGNATURE_BYTES
                    || badDer[i].length > PairingWire.MAX_SIGNATURE_BYTES ? MALFORMED : INVALID_SIGNATURE,
                "DER variant " + i + " is refused", () -> PairingWire.decode(raw.message()));
        }
        byte[] wideInteger = new byte[41];
        wideInteger[0] = 0x30;
        wideInteger[1] = 0x27;
        wideInteger[2] = 0x02;
        wideInteger[3] = 0x22;
        wideInteger[36] = 0x02;
        wideInteger[37] = 0x01;
        wideInteger[38] = 0x01;
        Raw wideSignature = copy(inviteRaw);
        wideSignature.signature = wideInteger;
        expectKind(INVALID_SIGNATURE, "34 byte integer is refused", () -> PairingWire.decode(wideSignature.message()));
        Raw trailingDer = copy(inviteRaw);
        trailingDer.signature = cat(minimal, new byte[] {0x00});
        expectKind(INVALID_SIGNATURE, "signature field with trailing bytes is refused",
            () -> PairingWire.decode(trailingDer.message()));
    }

    private static byte[] setLength(byte[] message, int at, byte[] length) {
        byte[] out = message.clone();
        System.arraycopy(length, 0, out, at, 4);
        return out;
    }

    private static byte[] length(int value) {
        return new byte[] {(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value};
    }

    // MARK: - 边界

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    private static void boundaries() throws Exception {
        byte[] zero = new byte[32];
        byte[] id128 = new byte[128];
        for (int index = 0; index < id128.length; index++) id128[index] = (byte) ('a' + index % 26);
        String id128Text = new String(id128, StandardCharsets.US_ASCII);
        String id128WideText = repeat("跨", 42) + "é";
        String id129Text = repeat("跨", 43);
        byte[] zeroHead = new byte[32];

        // pairing id：128 字节接受，129 字节拒绝。
        check(utf8(id128WideText).length == 128, "wide pairing id sample is 128 bytes");
        for (String id : new String[] {id128Text, id128WideText}) {
            byte[] message = signed(PROTOCOL, id, MAC, PairingWire.Step.INVITE, macKey, macCommitment, null, zeroHead, macPair.getPrivate());
            check(accepts(message), "128 byte pairing id is accepted");
            check(PairingWire.decode(message).pairing().equals(id), "128 byte pairing id round-trips");
        }
        for (int i = 0; i < 2; i++) {
            Raw raw = copy(parseRaw(synthetic[0]));
            raw.pairing = i == 0 ? utf8(id129Text) : Arrays.copyOf(id128, 129);
            expectKind(MALFORMED, "129 byte pairing id variant " + i + " is refused",
                () -> PairingWire.decode(raw.message()));
        }
        expectKind(MALFORMED, "128 character pairing id over 128 bytes is refused",
            () -> new PairingWire.Message(PROTOCOL, repeat("跨", 128), MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "pairing id with a lone surrogate is refused",
            () -> new PairingWire.Message(PROTOCOL, "a\uD800b", MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "pairing id with a lone low surrogate is refused",
            () -> new PairingWire.Message(PROTOCOL, "a\uDC00b", MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "null pairing id is refused",
            () -> new PairingWire.Message(PROTOCOL, null, MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "empty pairing id is refused",
            () -> new PairingWire.Message(PROTOCOL, "", MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "null role is refused",
            () -> new PairingWire.Message(PROTOCOL, PAIRING_ID, null, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "null step is refused",
            () -> new PairingWire.Message(PROTOCOL, PAIRING_ID, MAC, null, macKey,
                macCommitment, null, zeroHead, null));
        expectKind(MALFORMED, "null protocol is refused",
            () -> new PairingWire.Message(null, PAIRING_ID, MAC, PairingWire.Step.INVITE, macKey,
                macCommitment, null, zeroHead, null));

        // protocol：64 字节接受，65 字节和空值拒绝。字节层不判断协议版本。
        String protocol64 = repeat("p", 64);
        byte[] otherProtocol = signed("vcdirect-pairing/3", PAIRING_ID, MAC, PairingWire.Step.INVITE, macKey,
            macCommitment, null, zeroHead, macPair.getPrivate());
        check(accepts(otherProtocol) && PairingWire.decode(otherProtocol).protocol().equals("vcdirect-pairing/3"),
            "another protocol is a valid message and is left to the state machine");
        byte[] protocol64Message = signed(protocol64, PAIRING_ID, MAC, PairingWire.Step.INVITE, macKey,
            macCommitment, null, zeroHead, macPair.getPrivate());
        check(accepts(protocol64Message), "64 byte protocol is accepted");
        Raw protocol65 = copy(parseRaw(synthetic[0]));
        protocol65.protocol = ascii(repeat("p", 65));
        expectKind(MALFORMED, "65 byte protocol is refused", () -> PairingWire.decode(protocol65.message()));

        // 消息上限：最长的合法消息（128 字节 id、phone、reveal、72 字节签名）为 446 字节。
        byte[] longest = signed(PROTOCOL, id128Text, PHONE, PairingWire.Step.REVEAL, phoneKey, phoneCommitment,
            phoneNonce, zeroHead, phonePair.getPrivate());
        check(longest.length <= 446 && longest.length <= PairingWire.MAX_MESSAGE_BYTES,
            "longest well formed message is within the 1024 byte cap");
        check(accepts(longest), "longest well formed message is accepted");
        expectKind(MALFORMED, "longest message padded to 1024 bytes is refused",
            () -> PairingWire.decode(padded(longest, 1024)));
        expectKind(TOO_LARGE, "longest message padded to 1025 bytes is refused",
            () -> PairingWire.decode(padded(longest, 1025)));

        // 链头入参边界。
        byte[] one = {0x01};
        check(Arrays.equals(PairingWire.transcript(zero, one), independentHead(zero, one)),
            "transcript of one byte matches the independent computation");
        byte[] largestInput = new byte[PairingWire.MAX_TRANSCRIPT_INPUT_BYTES];
        check(Arrays.equals(PairingWire.transcript(zero, largestInput), independentHead(zero, largestInput)),
            "transcript of the largest input matches the independent computation");
        expectKind(INVALID_INPUT, "transcript refuses empty input", () -> PairingWire.transcript(zero, new byte[0]));
        expectKind(INVALID_INPUT, "transcript refuses oversized input",
            () -> PairingWire.transcript(zero, new byte[PairingWire.MAX_TRANSCRIPT_INPUT_BYTES + 1]));
        expectKind(INVALID_INPUT, "transcript refuses null input", () -> PairingWire.transcript(zero, null));
        expectKind(INVALID_INPUT, "transcript refuses null head", () -> PairingWire.transcript(null, one));
        expectKind(INVALID_INPUT, "transcript refuses 31 byte head", () -> PairingWire.transcript(new byte[31], one));
        expectKind(INVALID_INPUT, "transcript refuses 33 byte head", () -> PairingWire.transcript(new byte[33], one));

        // 承诺入参边界。
        expectKind(INVALID_INPUT, "commitment refuses 31 byte nonce",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, macKey, new byte[31]));
        expectKind(INVALID_INPUT, "commitment refuses 33 byte nonce",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, macKey, new byte[33]));
        expectKind(INVALID_INPUT, "commitment refuses null nonce",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, macKey, null));
        expectKind(INVALID_INPUT, "commitment refuses null key",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, null, macNonce));
        expectKind(INVALID_INPUT, "commitment refuses 64 byte key",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, new byte[64], macNonce));
        expectKind(INVALID_INPUT, "commitment refuses off-curve key",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, MAC, offCurve(macKey), macNonce));
        expectKind(INVALID_INPUT, "commitment refuses null role",
            () -> PairingWire.commitment(PROTOCOL, PAIRING_ID, null, macKey, macNonce));
        expectKind(INVALID_INPUT, "commitment refuses 65 byte protocol",
            () -> PairingWire.commitment(repeat("p", 65), PAIRING_ID, MAC, macKey, macNonce));
        expectKind(INVALID_INPUT, "commitment refuses empty pairing id",
            () -> PairingWire.commitment(PROTOCOL, "", MAC, macKey, macNonce));
        expectKind(INVALID_INPUT, "commitment refuses null pairing id",
            () -> PairingWire.commitment(PROTOCOL, null, MAC, macKey, macNonce));
        expectKind(INVALID_INPUT, "commitment refuses ill-formed pairing id",
            () -> PairingWire.commitment(PROTOCOL, "a\uD800", MAC, macKey, macNonce));

        // 核对码：与独立实现一致；两把钥相同、长度不对都拒绝；不足六位时补零。
        String code = PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, phoneKey, macCommitment, phoneCommitment,
            macNonce, phoneNonce, confirmHead);
        check(code.equals(independentCode(ascii(PROTOCOL), utf8(PAIRING_ID), macKey, phoneKey, macCommitment,
            phoneCommitment, macNonce, phoneNonce, confirmHead)), "check code matches the independent computation");
        expectKind(INVALID_INPUT, "check code refuses equal keys",
            () -> PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, macKey, macCommitment, phoneCommitment,
                macNonce, phoneNonce, confirmHead));
        expectKind(INVALID_INPUT, "check code refuses equal keys given as copies",
            () -> PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, macKey.clone(), macCommitment, phoneCommitment,
                macNonce, phoneNonce, confirmHead));
        byte[][] values = {macCommitment, phoneCommitment, macNonce, phoneNonce, confirmHead};
        for (int which = 0; which < values.length; which++) {
            for (int size : new int[] {31, 33}) {
                byte[][] copy = new byte[values.length][];
                for (int index = 0; index < values.length; index++) copy[index] = values[index];
                copy[which] = new byte[size];
                expectKind(INVALID_INPUT, "check code refuses value " + which + " of " + size + " bytes",
                    () -> PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, phoneKey, copy[0], copy[1], copy[2],
                        copy[3], copy[4]));
            }
        }
        expectKind(INVALID_INPUT, "check code refuses null mac key",
            () -> PairingWire.checkCode(PROTOCOL, PAIRING_ID, null, phoneKey, macCommitment, phoneCommitment,
                macNonce, phoneNonce, confirmHead));
        expectKind(INVALID_INPUT, "check code refuses null transcript",
            () -> PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, phoneKey, macCommitment, phoneCommitment,
                macNonce, phoneNonce, null));
        expectKind(INVALID_INPUT, "check code refuses 129 byte pairing id",
            () -> PairingWire.checkCode(PROTOCOL, id129Text, macKey, phoneKey, macCommitment, phoneCommitment,
                macNonce, phoneNonce, confirmHead));

        int paddedCodes = 0;
        boolean sixDigits = true;
        boolean consistent = true;
        for (int seed = 0; seed < 4096; seed++) {
            byte[] transcript = pattern(32, seed);
            String value = PairingWire.checkCode(PROTOCOL, PAIRING_ID, macKey, phoneKey, macCommitment,
                phoneCommitment, macNonce, phoneNonce, transcript);
            if (!value.matches("[0-9]{6}")) sixDigits = false;
            if (!value.equals(independentCode(ascii(PROTOCOL), utf8(PAIRING_ID), macKey, phoneKey, macCommitment,
                phoneCommitment, macNonce, phoneNonce, transcript))) consistent = false;
            if (value.charAt(0) == '0') paddedCodes++;
        }
        check(sixDigits, "check codes are always six digits");
        check(consistent, "4096 check codes match the independent computation");
        check(paddedCodes > 0, "check codes below 100000 are zero padded");
    }

    private static byte[] offCurve(byte[] key) {
        byte[] out = key.clone();
        out[64] ^= 0x01;
        return out;
    }
}
