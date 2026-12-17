package com.lortzing.videocall;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

// 手机侧握手状态机的合成测试。全部用 JVM 临时软件密钥和假数据，
// 不访问真实 Keystore、真实设备、网络或 UI，不读标准输入，不写任何文件。
// mac 一侧是测试内的临时签名助手，只负责按字段造消息并独立维护自己的链头。
// 字段编码、链头、核对码在本文件里各有一份独立实现，用来和状态机的结果对照。

public final class PairingHandshakeCheck {
    private static final String PROTOCOL = PairingWire.PROTOCOL;
    private static final long TTL = PairingHandshake.DEFAULT_TTL_MS;
    private static final PairingWire.Role MAC = PairingWire.Role.MAC;
    private static final PairingWire.Role PHONE = PairingWire.Role.PHONE;
    private static final PairingWire.Step INVITE = PairingWire.Step.INVITE;
    private static final PairingWire.Step OFFER = PairingWire.Step.OFFER;
    private static final PairingWire.Step ANSWER = PairingWire.Step.ANSWER;
    private static final PairingWire.Step REVEAL = PairingWire.Step.REVEAL;
    private static final PairingWire.Step ACCEPT = PairingWire.Step.ACCEPT;
    private static final PairingWire.Step REJECT = PairingWire.Step.REJECT;
    private static final PairingHandshake.State NEW = PairingHandshake.State.NEW;
    private static final PairingHandshake.State AWAITING_ANSWER = PairingHandshake.State.AWAITING_ANSWER;
    private static final PairingHandshake.State CONFIRMING = PairingHandshake.State.CONFIRMING;
    private static final PairingHandshake.State AWAITING_ACCEPT = PairingHandshake.State.AWAITING_ACCEPT;
    private static final PairingHandshake.State VERIFIED = PairingHandshake.State.VERIFIED;
    private static final PairingHandshake.State CONSUMED = PairingHandshake.State.CONSUMED;
    private static final PairingHandshake.State REJECTED = PairingHandshake.State.REJECTED;
    private static final PairingHandshake.State EXPIRED = PairingHandshake.State.EXPIRED;
    private static final PairingHandshake.Code INVALID_CONFIG = PairingHandshake.Code.INVALID_CONFIG;
    private static final PairingHandshake.Code INVALID_MESSAGE = PairingHandshake.Code.INVALID_MESSAGE;
    private static final PairingHandshake.Code BAD_SIGNATURE = PairingHandshake.Code.BAD_SIGNATURE;
    private static final PairingHandshake.Code UNSUPPORTED_PROTOCOL = PairingHandshake.Code.UNSUPPORTED_PROTOCOL;
    private static final PairingHandshake.Code UNEXPECTED_STEP = PairingHandshake.Code.UNEXPECTED_STEP;
    private static final PairingHandshake.Code UNEXPECTED_ROLE = PairingHandshake.Code.UNEXPECTED_ROLE;
    private static final PairingHandshake.Code UNKNOWN_PAIRING = PairingHandshake.Code.UNKNOWN_PAIRING;
    private static final PairingHandshake.Code KEY_MISMATCH = PairingHandshake.Code.KEY_MISMATCH;
    private static final PairingHandshake.Code COMMITMENT_MISMATCH = PairingHandshake.Code.COMMITMENT_MISMATCH;
    private static final PairingHandshake.Code TRANSCRIPT_MISMATCH = PairingHandshake.Code.TRANSCRIPT_MISMATCH;
    private static final PairingHandshake.Code INVALID_CODE = PairingHandshake.Code.INVALID_CODE;
    private static final PairingHandshake.Code CODE_MISMATCH = PairingHandshake.Code.CODE_MISMATCH;
    private static final PairingHandshake.Code SIGNING_FAILED = PairingHandshake.Code.SIGNING_FAILED;
    private static final PairingHandshake.Code PAIRING_NEW = PairingHandshake.Code.PAIRING_NEW;
    private static final PairingHandshake.Code PAIRING_AWAITING_ANSWER = PairingHandshake.Code.PAIRING_AWAITING_ANSWER;
    private static final PairingHandshake.Code PAIRING_CONFIRMING = PairingHandshake.Code.PAIRING_CONFIRMING;
    private static final PairingHandshake.Code PAIRING_AWAITING_ACCEPT = PairingHandshake.Code.PAIRING_AWAITING_ACCEPT;
    private static final PairingHandshake.Code PAIRING_VERIFIED = PairingHandshake.Code.PAIRING_VERIFIED;
    private static final PairingHandshake.Code PAIRING_CONSUMED = PairingHandshake.Code.PAIRING_CONSUMED;
    private static final PairingHandshake.Code PAIRING_REJECTED = PairingHandshake.Code.PAIRING_REJECTED;
    private static final PairingHandshake.Code PAIRING_EXPIRED = PairingHandshake.Code.PAIRING_EXPIRED;

    private static int passed;
    private static int failed;

    private PairingHandshakeCheck() {
    }

    public static void main(String[] args) throws Exception {
        happyPath();
        crossedAccepts();
        initialization();
        receiveFailures();
        accepts();
        rejects();
        confirmation();
        expiry();
        signingFailures();
        deviceKeySigner();
        hygiene();

        System.out.println("PairingHandshake checks: " + passed + " passed, " + failed + " failed");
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

    private static void expectCode(PairingHandshake.Code code, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + code + ", nothing thrown");
        } catch (PairingHandshake.PairingException error) {
            check(error.code() == code, label + ": expected " + code + ", got " + error.code());
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    private static void expectCodeOneOf(PairingHandshake.Code first, PairingHandshake.Code second, String label,
                                        Call body) {
        try {
            body.run();
            check(false, label + ": expected " + first + " or " + second + ", nothing thrown");
        } catch (PairingHandshake.PairingException error) {
            check(error.code() == first || error.code() == second,
                label + ": expected " + first + " or " + second + ", got " + error.code());
        } catch (Exception error) {
            check(false, label + ": unexpected " + error.getClass().getSimpleName());
        }
    }

    // MARK: - 独立的基础实现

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

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    private static byte[] pattern(int size, int seed) {
        byte[] out = new byte[size];
        for (int index = 0; index < size; index++) out[index] = (byte) (seed + index);
        return out;
    }

    private static byte[] flipped(byte[] message, int position) {
        byte[] out = message.clone();
        out[position] ^= 0x01;
        return out;
    }

    private static byte[] padded(byte[] message, int size) {
        byte[] out = Arrays.copyOf(message, size);
        Arrays.fill(out, message.length, size, (byte) 0);
        return out;
    }

    private static byte[] independentHead(byte[] previous, byte[] input) throws Exception {
        return sha256(cat(field(previous), field(input)));
    }

    private static String independentCode(byte[] protocol, byte[] pairing, byte[] macKey, byte[] phoneKey,
                                          byte[] macCommitment, byte[] phoneCommitment, byte[] macNonce,
                                          byte[] phoneNonce, byte[] transcript) throws Exception {
        byte[] digest = sha256(cat(field(ascii("vcdirect-pair-check/2")), field(protocol), field(pairing),
            field(ascii("mac")), field(macKey), field(ascii("phone")), field(phoneKey), field(macCommitment),
            field(phoneCommitment), field(macNonce), field(phoneNonce), field(transcript)));
        long value = ((long) (digest[0] & 0xff) << 24) | ((long) (digest[1] & 0xff) << 16)
            | ((long) (digest[2] & 0xff) << 8) | (digest[3] & 0xff);
        return String.format(Locale.ROOT, "%06d", value % 1000000L);
    }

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

    /** 独立解析出的消息各部分，用来逐字段改写后重新编码。 */
    private static final class Raw {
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
                return cat(field(ascii("vcdirect-pair/2")), field(protocol), field(pairing), field(role), field(step),
                    field(key), field(commitment), field(nonce), field(previous));
            }
            return cat(field(ascii("vcdirect-pair/2")), field(protocol), field(pairing), field(role), field(step),
                field(key), field(commitment), field(previous));
        }

        byte[] message() {
            return cat(signingInput(), field(signature));
        }
    }

    private static Raw parseRaw(byte[] message) {
        int[] offset = {0};
        Raw raw = new Raw();
        if (takeField(message, offset) == null) return null;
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
        if (raw.protocol == null || raw.pairing == null || raw.role == null || raw.step == null || raw.key == null
                || raw.commitment == null || raw.previous == null || raw.signature == null
                || (raw.nonceField && raw.nonce == null) || offset[0] != message.length) return null;
        return raw;
    }

    private static byte[] inputOf(byte[] message) throws Exception {
        return PairingWire.signingInput(PairingWire.decode(message));
    }

    private static boolean sameInput(byte[] left, byte[] right) throws Exception {
        return Arrays.equals(inputOf(left), inputOf(right));
    }

    // MARK: - 合成双方

    private static final class Key {
        final KeyPair pair;
        final byte[] x963;
        final String fingerprint;

        Key(KeyPair pair) {
            this.pair = pair;
            this.x963 = x963((ECPublicKey) pair.getPublic());
            this.fingerprint = hex(DeviceKeyPublic.sha256(x963));
        }
    }

    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static Key newKey() throws Exception {
        return new Key(softwareKey());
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

    /** 按字段造一条已签名的完整消息；key 字段可以和签名者不是同一把钥。 */
    private static byte[] message(Key signer, String protocol, String pairing, PairingWire.Role role,
                                  PairingWire.Step step, byte[] key, byte[] commitment, byte[] nonce, byte[] previous)
            throws Exception {
        PairingWire.Message unsigned = new PairingWire.Message(protocol, pairing, role, step, key, commitment, nonce,
            previous, null);
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(signer.pair.getPrivate());
        signature.update(PairingWire.signingInput(unsigned));
        return PairingWire.encode(unsigned.withSignature(signature.sign()));
    }

    private static final class TestClock implements PairingHandshake.Clock {
        long value = 1000;
        boolean broken;

        @Override
        public long now() {
            if (broken) throw new IllegalStateException("clock");
            return value;
        }
    }

    private static final class TestSigner implements PairingHandshake.Signer {
        private final Key key;
        private Key other;
        int failNext;
        /** 0 正常；1 返回 null；2 过短；3 非 DER；4 对别的数据签名；5 用另一把钥签名。 */
        int garbage;
        int calls;
        byte[] lastData;

        TestSigner(Key key) {
            this.key = key;
        }

        @Override
        public byte[] sign(byte[] data) throws PairingHandshake.SigningException {
            calls++;
            lastData = data.clone();
            if (failNext > 0) {
                failNext--;
                throw new PairingHandshake.SigningException();
            }
            try {
                if (garbage == 1) return null;
                if (garbage == 2) return new byte[] {0x30, 0x06};
                if (garbage == 3) return new byte[] {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
                byte[] signed = garbage == 4 ? cat(data, new byte[] {0x00}) : data;
                Key signer = garbage == 5 ? other : key;
                Signature signature = Signature.getInstance("SHA256withECDSA");
                signature.initSign(signer.pair.getPrivate());
                signature.update(signed);
                return signature.sign();
            } catch (Exception error) {
                throw new PairingHandshake.SigningException();
            }
        }
    }

    /** 测试内的 mac：按字段造消息，并独立维护自己的链头。 */
    private static final class Mac {
        final Key key = newKey();
        final String pairing;
        final byte[] nonce = pattern(32, 0x21);
        final byte[] commitment;
        final List<byte[]> heads = new ArrayList<byte[]>();
        byte[] head = new byte[32];
        byte[] confirmHead;
        final byte[] invite;

        Mac(String pairing) throws Exception {
            this.pairing = pairing;
            this.commitment = PairingWire.commitment(PROTOCOL, pairing, MAC, key.x963, nonce);
            this.invite = message(key, PROTOCOL, pairing, MAC, INVITE, key.x963, commitment, null, head);
            advance(invite);
        }

        private void advance(byte[] message) throws Exception {
            head = PairingWire.transcript(head, inputOf(message));
            heads.add(head);
        }

        /** 接收一条手机发来的链上消息：验签、核对角色和前序哈希，然后推进链头。 */
        void receive(byte[] message) throws Exception {
            PairingWire.Message parts = PairingWire.decode(message);
            check(PairingWire.verify(parts), "mac verifies the phone message");
            check(parts.role() == PHONE, "phone message carries the phone role");
            check(Arrays.equals(parts.previous(), head), "phone message chains to the mac head");
            advance(message);
        }

        byte[] sign(String protocol, String pairing, PairingWire.Role role, PairingWire.Step step, byte[] key,
                    byte[] commitment, byte[] nonce, byte[] previous) throws Exception {
            return message(this.key, protocol, pairing, role, step, key, commitment, nonce, previous);
        }

        /** answer 自己也推进 mac 的链头。 */
        /** 签在指定链头上的 answer，不推进链头。 */
        byte[] answerAt(byte[] previous) throws Exception {
            return sign(PROTOCOL, pairing, MAC, ANSWER, key.x963, commitment, nonce, previous);
        }

        /** answer 自己也推进 mac 的链头。 */
        byte[] answer() throws Exception {
            byte[] message = answerAt(head);
            advance(message);
            return message;
        }

        byte[] accept() throws Exception {
            return sign(PROTOCOL, pairing, MAC, ACCEPT, key.x963, commitment, null, confirmHead);
        }

        byte[] reject(byte[] previous) throws Exception {
            return sign(PROTOCOL, pairing, MAC, REJECT, key.x963, commitment, null, previous);
        }
    }

    /** 一次合成握手：mac 助手 + 手机状态机。 */
    private static final class Flow {
        final Mac mac;
        final Key phone = newKey();
        final TestClock clock = new TestClock();
        final TestSigner signer;
        final PairingHandshake handshake;
        byte[] offer;
        byte[] answer;
        byte[] reveal;
        byte[] macAccept;
        byte[] phoneAccept;

        Flow() throws Exception {
            this("pairing-state-0001");
        }

        Flow(String pairing) throws Exception {
            this(new Mac(pairing), null);
        }

        Flow(Mac mac, byte[] pinned) throws Exception {
            this.mac = mac;
            this.signer = new TestSigner(phone);
            this.handshake = PairingHandshake.fromInvite(mac.invite, phone.x963, signer, clock, TTL, pinned);
        }

        Flow offer() throws Exception {
            offer = handshake.offer();
            mac.receive(offer);
            return this;
        }

        Flow confirming() throws Exception {
            offer();
            answer = mac.answer();
            reveal = handshake.receive(answer);
            mac.receive(reveal);
            mac.confirmHead = mac.head;
            return this;
        }

        Flow awaitingAccept() throws Exception {
            confirming();
            phoneAccept = handshake.confirm(handshake.checkCode());
            return this;
        }

        Flow verified() throws Exception {
            awaitingAccept();
            macAccept = mac.accept();
            handshake.receive(macAccept);
            return this;
        }

        /** 手机收到 answer 之后的链头：mac 助手没有把它记进 heads，需要单独算。 */
        byte[] headAfterAnswer() throws Exception {
            return PairingWire.transcript(mac.heads.get(1), inputOf(answer));
        }

        /** mac 一侧独立算出的核对码。 */
        String macCode() throws Exception {
            PairingWire.Message offerParts = PairingWire.decode(offer);
            PairingWire.Message revealParts = PairingWire.decode(reveal);
            return independentCode(ascii(PROTOCOL), utf8(mac.pairing), mac.key.x963, offerParts.key(), mac.commitment,
                offerParts.commitment(), mac.nonce, revealParts.nonce(), mac.confirmHead);
        }
    }

    // MARK: - 正常流程

    private static void happyPath() throws Exception {
        Flow flow = new Flow();
        PairingHandshake h = flow.handshake;
        check(h.status().state() == NEW, "starts new");
        check(h.status().role().equals("phone"), "status role is phone");
        check(h.status().pairing().equals(flow.mac.pairing), "status carries the pairing id");
        check(h.status().expiresAt() == flow.clock.value + TTL, "status carries the expiry");
        expectCode(PAIRING_NEW, "check code in new", () -> h.checkCode());
        expectCode(PAIRING_NEW, "confirm in new", () -> h.confirm("000000"));
        expectCode(PAIRING_NEW, "take in new", () -> h.take());
        Flow early = new Flow();
        expectCode(UNEXPECTED_STEP, "answer in new", () -> early.handshake.receive(early.mac.answer()));
        check(early.handshake.status().state() == NEW, "early answer leaves the handshake new");

        flow.offer();
        check(h.status().state() == AWAITING_ANSWER, "offer moves to awaiting answer");
        check(flow.signer.calls == 1, "offer signs once");
        PairingWire.Message offerParts = PairingWire.decode(flow.offer);
        check(offerParts.role() == PHONE && offerParts.step() == OFFER, "offer role and step");
        check(Arrays.equals(offerParts.key(), flow.phone.x963), "offer carries the phone key");
        check(Arrays.equals(offerParts.previous(), flow.mac.heads.get(0)), "offer chains to the invite head");
        check(flow.offer.length <= PairingWire.MAX_MESSAGE_BYTES, "offer is within 1024 bytes");
        expectCode(PAIRING_AWAITING_ANSWER, "second offer", () -> h.offer());
        expectCode(PAIRING_AWAITING_ANSWER, "check code while awaiting answer", () -> h.checkCode());
        expectCode(PAIRING_AWAITING_ANSWER, "confirm while awaiting answer", () -> h.confirm("000000"));
        expectCode(PAIRING_AWAITING_ANSWER, "take while awaiting answer", () -> h.take());

        flow.answer = flow.mac.answer();
        flow.reveal = h.receive(flow.answer);
        check(flow.reveal != null, "answer is answered with a reveal");
        flow.mac.receive(flow.reveal);
        flow.mac.confirmHead = flow.mac.head;
        check(h.status().state() == CONFIRMING, "reveal moves to confirming");
        check(flow.signer.calls == 2, "reveal signs once");
        PairingWire.Message revealParts = PairingWire.decode(flow.reveal);
        check(revealParts.step() == REVEAL && revealParts.nonce() != null, "reveal carries a nonce");
        check(Arrays.equals(revealParts.commitment(), offerParts.commitment()), "reveal keeps the offer commitment");
        check(Arrays.equals(PairingWire.commitment(PROTOCOL, flow.mac.pairing, PHONE, flow.phone.x963,
            revealParts.nonce()), offerParts.commitment()), "reveal nonce opens the offer commitment");
        check(Arrays.equals(revealParts.previous(), flow.headAfterAnswer()), "reveal chains to the answer head");

        String code = h.checkCode();
        check(code.matches("[0-9]{6}"), "check code is six digits");
        check(code.equals(flow.macCode()), "check code matches the mac side");
        expectCode(PAIRING_CONFIRMING, "take while confirming", () -> h.take());
        expectCode(UNEXPECTED_STEP, "second answer", () -> h.receive(flow.answer));
        expectCode(UNEXPECTED_ROLE, "own reveal replayed", () -> h.receive(flow.reveal));

        flow.phoneAccept = h.confirm(code);
        check(h.status().state() == AWAITING_ACCEPT, "confirm moves to awaiting accept");
        check(flow.signer.calls == 3, "accept signs once");
        PairingWire.Message acceptParts = PairingWire.decode(flow.phoneAccept);
        check(PairingWire.verify(acceptParts), "phone accept verifies");
        check(acceptParts.role() == PHONE && acceptParts.step() == ACCEPT && acceptParts.nonce() == null,
            "accept role, step and no nonce");
        check(Arrays.equals(acceptParts.previous(), flow.mac.confirmHead), "accept is signed over the confirm head");
        check(Arrays.equals(flow.signer.lastData, PairingWire.signingInput(acceptParts)),
            "signer receives exactly the signing input");
        check(h.checkCode().equals(code), "code stays available while awaiting accept");
        expectCode(PAIRING_AWAITING_ACCEPT, "second confirm", () -> h.confirm(code));
        expectCode(PAIRING_AWAITING_ACCEPT, "take while awaiting accept", () -> h.take());

        flow.macAccept = flow.mac.accept();
        check(h.receive(flow.macAccept) == null, "mac accept needs no reply");
        check(h.status().state() == VERIFIED, "both accepts verify");
        check(flow.signer.calls == 3, "receiving an accept signs nothing");
        check(h.checkCode().equals(code), "code stays available while verified");
        check(Arrays.equals(PairingWire.decode(flow.macAccept).previous(), acceptParts.previous()),
            "both accepts share the confirm head");
        expectCode(PAIRING_VERIFIED, "confirm after verification", () -> h.confirm(code));
        expectCode(PAIRING_VERIFIED, "reject after verification", () -> h.reject());
        expectCode(PAIRING_VERIFIED, "second mac accept after verification", () -> h.receive(flow.macAccept));

        flow.clock.value += 5;
        PairingHandshake.Identity identity = h.take();
        check(h.status().state() == CONSUMED, "take consumes the handshake");
        check(identity.protocol().equals(PROTOCOL), "identity protocol");
        check(identity.role().equals("phone"), "identity role");
        check(identity.pairing().equals(flow.mac.pairing), "identity pairing");
        check(Arrays.equals(identity.peerKey(), flow.mac.key.x963), "identity carries the mac key");
        check(identity.peerFingerprint().equals(flow.mac.key.fingerprint), "identity peer fingerprint");
        check(identity.macFingerprint().equals(flow.mac.key.fingerprint), "identity mac fingerprint");
        check(identity.phoneFingerprint().equals(flow.phone.fingerprint), "identity phone fingerprint");
        check(identity.verifiedAt() == flow.clock.value, "identity verified time");
        expectCode(PAIRING_CONSUMED, "second take", () -> h.take());
        expectCode(PAIRING_CONSUMED, "check code after take", () -> h.checkCode());
        expectCode(PAIRING_CONSUMED, "offer after take", () -> h.offer());
        expectCode(PAIRING_CONSUMED, "receive after take", () -> h.receive(flow.macAccept));
        expectCode(PAIRING_CONSUMED, "reject after take", () -> h.reject());
        expectCode(PAIRING_CONSUMED, "confirm after take", () -> h.confirm(code));
        check(h.status().state() == CONSUMED, "consumed is terminal");
    }

    private static void crossedAccepts() throws Exception {
        Flow flow = new Flow().confirming();
        PairingHandshake h = flow.handshake;
        String code = h.checkCode();
        byte[] macAccept = flow.mac.accept();
        check(h.receive(macAccept) == null, "mac accept alone needs no reply");
        check(h.status().state() == CONFIRMING, "mac accept alone does not verify");
        check(h.checkCode().equals(code), "code stays available after the mac accept");
        expectCode(UNEXPECTED_STEP, "second mac accept before confirming", () -> h.receive(macAccept));
        expectCode(PAIRING_CONFIRMING, "take after the mac accept alone", () -> h.take());
        byte[] accept = h.confirm(code);
        check(h.status().state() == VERIFIED, "crossed accepts verify");
        check(Arrays.equals(PairingWire.decode(accept).previous(), PairingWire.decode(macAccept).previous()),
            "crossed accepts share one head");
        check(Arrays.equals(h.take().peerKey(), flow.mac.key.x963), "crossed accepts yield the mac key");

        // 对端的 accept 到达时本端还没发出 reveal：步骤不对。
        Flow early = new Flow().offer();
        expectCode(UNEXPECTED_STEP, "mac accept before the reveal",
            () -> early.handshake.receive(early.mac.sign(PROTOCOL, early.mac.pairing, MAC, ACCEPT, early.mac.key.x963,
                early.mac.commitment, null, early.mac.head)));
        check(early.handshake.status().state() == AWAITING_ANSWER, "early accept leaves the handshake waiting");

        // 本端确认后签名失败，对端 accept 先到：仍然可以重试确认。
        Flow retry = new Flow().confirming();
        retry.signer.failNext = 1;
        expectCode(SIGNING_FAILED, "confirm fails once", () -> retry.handshake.confirm(retry.handshake.checkCode()));
        check(retry.handshake.receive(retry.mac.accept()) == null, "mac accept arrives after the failed confirm");
        check(retry.handshake.status().state() == CONFIRMING, "failed confirm leaves the handshake confirming");
        retry.handshake.confirm(retry.handshake.checkCode());
        check(retry.handshake.status().state() == VERIFIED, "retried confirm verifies with the earlier mac accept");
    }

    // MARK: - 初始化

    private static void initialization() throws Exception {
        Mac mac = new Mac("pairing-init-0001");
        Key phone = newKey();
        Key third = newKey();
        TestClock clock = new TestClock();
        TestSigner signer = new TestSigner(phone);
        byte[] zero = new byte[32];
        byte[] good = mac.invite;

        expectCode(INVALID_CONFIG, "null invite",
            () -> PairingHandshake.fromInvite(null, phone.x963, signer, clock));
        expectCode(INVALID_CONFIG, "empty invite",
            () -> PairingHandshake.fromInvite(new byte[0], phone.x963, signer, clock));
        for (int length : new int[] {1, 4, 19, 42, good.length - 1}) {
            final byte[] cut = Arrays.copyOf(good, length);
            expectCode(INVALID_CONFIG, "invite cut to " + length + " bytes",
                () -> PairingHandshake.fromInvite(cut, phone.x963, signer, clock));
        }
        expectCode(INVALID_CONFIG, "invite with a trailing byte",
            () -> PairingHandshake.fromInvite(cat(good, new byte[1]), phone.x963, signer, clock));
        expectCode(INVALID_CONFIG, "invite padded to 1025 bytes",
            () -> PairingHandshake.fromInvite(padded(good, 1025), phone.x963, signer, clock));
        expectCode(BAD_SIGNATURE, "invite with a flipped signature",
            () -> PairingHandshake.fromInvite(flipped(good, good.length - 1), phone.x963, signer, clock));
        Raw raw = parseRaw(good);
        raw.commitment[31] ^= 0x01;
        expectCode(BAD_SIGNATURE, "invite with a flipped commitment",
            () -> PairingHandshake.fromInvite(raw.message(), phone.x963, signer, clock));
        Raw notDer = parseRaw(good);
        notDer.signature = new byte[] {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
        expectCode(BAD_SIGNATURE, "invite with a signature that is not DER",
            () -> PairingHandshake.fromInvite(notDer.message(), phone.x963, signer, clock));
        Raw offCurveInvite = parseRaw(good);
        offCurveInvite.key[64] ^= 0x01;
        expectCode(INVALID_CONFIG, "invite with an off-curve key",
            () -> PairingHandshake.fromInvite(offCurveInvite.message(), phone.x963, signer, clock));

        expectCode(UNEXPECTED_STEP, "offer as invite",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, MAC, OFFER, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(UNEXPECTED_STEP, "reject as invite",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, MAC, REJECT, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(UNSUPPORTED_PROTOCOL, "invite of another protocol",
            () -> PairingHandshake.fromInvite(mac.sign("vcdirect-pairing/1", mac.pairing, MAC, INVITE, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(UNEXPECTED_ROLE, "invite with the phone role",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, PHONE, INVITE, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(TRANSCRIPT_MISMATCH, "invite over a non-zero head",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, MAC, INVITE, mac.key.x963, mac.commitment, null, pattern(32, 9)), phone.x963, signer, clock));
        expectCode(INVALID_CONFIG, "invite naming the phone key",
            () -> PairingHandshake.fromInvite(message(phone, PROTOCOL, mac.pairing, MAC, INVITE, phone.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(BAD_SIGNATURE, "invite naming a third key",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, MAC, INVITE, third.x963, mac.commitment, null, zero), phone.x963, signer, clock));

        // 先验签，再判断步骤、版本、角色。
        byte[] wrongStep = mac.sign(PROTOCOL, mac.pairing, MAC, OFFER, mac.key.x963, mac.commitment, null, zero);
        expectCode(BAD_SIGNATURE, "bad signature before step",
            () -> PairingHandshake.fromInvite(flipped(wrongStep, wrongStep.length - 1), phone.x963, signer, clock));
        byte[] wrongRole = mac.sign(PROTOCOL, mac.pairing, PHONE, INVITE, mac.key.x963, mac.commitment, null, zero);
        expectCode(UNEXPECTED_STEP, "step before role",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, PHONE, OFFER, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(UNSUPPORTED_PROTOCOL, "protocol before role",
            () -> PairingHandshake.fromInvite(mac.sign("vcdirect-pairing/3", mac.pairing, PHONE, INVITE, mac.key.x963, mac.commitment, null, zero), phone.x963, signer, clock));
        expectCode(UNEXPECTED_ROLE, "role before previous",
            () -> PairingHandshake.fromInvite(mac.sign(PROTOCOL, mac.pairing, PHONE, INVITE, mac.key.x963, mac.commitment, null, pattern(32, 9)), phone.x963, signer, clock));
        expectCode(BAD_SIGNATURE, "bad signature before role",
            () -> PairingHandshake.fromInvite(flipped(wrongRole, wrongRole.length - 1), phone.x963, signer, clock));

        // 本机公钥、签名器、时间源、有效期。
        expectCode(INVALID_CONFIG, "null own key",
            () -> PairingHandshake.fromInvite(good, null, signer, clock));
        expectCode(INVALID_CONFIG, "64 byte own key",
            () -> PairingHandshake.fromInvite(good, Arrays.copyOf(phone.x963, 64), signer, clock));
        byte[] offCurve = phone.x963.clone();
        offCurve[64] ^= 0x01;
        expectCode(INVALID_CONFIG, "off-curve own key",
            () -> PairingHandshake.fromInvite(good, offCurve, signer, clock));
        expectCode(INVALID_CONFIG, "null signer",
            () -> PairingHandshake.fromInvite(good, phone.x963, null, clock));
        expectCode(INVALID_CONFIG, "null clock",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, null));
        expectCode(INVALID_CONFIG, "zero ttl",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, clock, 0, null));
        expectCode(INVALID_CONFIG, "negative ttl",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, clock, -1, null));
        expectCode(INVALID_CONFIG, "overflowing ttl",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, clock, Long.MAX_VALUE, null));
        TestClock broken = new TestClock();
        broken.broken = true;
        expectCode(INVALID_CONFIG, "clock that throws",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, broken));
        check(signer.calls == 0, "a refused invite signs nothing");

        // 固定对端公钥。
        Flow pinned = new Flow(mac, mac.key.x963);
        check(pinned.handshake.status().state() == NEW, "pinned mac key is accepted");
        Mac other = new Mac(mac.pairing);
        expectCode(INVALID_CONFIG, "pinned key of another mac",
            () -> PairingHandshake.fromInvite(other.invite, phone.x963, signer, clock, TTL, mac.key.x963));
        expectCode(INVALID_CONFIG, "pinned key equal to the phone key",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, clock, TTL, phone.x963));
        expectCode(INVALID_CONFIG, "pinned key of 64 bytes",
            () -> PairingHandshake.fromInvite(good, phone.x963, signer, clock, TTL, Arrays.copyOf(mac.key.x963, 64)));

        // 自定义有效期。
        PairingHandshake shortLived = PairingHandshake.fromInvite(good, phone.x963, signer, clock, 1, null);
        check(shortLived.status().expiresAt() == clock.value + 1, "custom ttl sets the expiry");
        check(shortLived.offer() != null, "custom ttl is live before the expiry");
        clock.value += 1;
        check(shortLived.status().state() == EXPIRED, "custom ttl expires at the expiry");
    }

    // MARK: - 接收失败

    private interface Built {
        byte[] build(Flow flow) throws Exception;
    }

    /** 同一条合法 answer，但不推进 mac 的链头。 */
    private static byte[] goodAnswer(Flow flow) throws Exception {
        return flow.mac.answerAt(flow.mac.head);
    }

    /** 合法 answer 的某个字段翻转一字节后重新编码。 */
    private static byte[] changedAnswer(Flow flow, int field, int position) throws Exception {
        Raw raw = parseRaw(goodAnswer(flow));
        byte[] target = field == 0 ? raw.commitment : field == 1 ? raw.previous : field == 2 ? raw.nonce
            : field == 3 ? raw.key : raw.pairing;
        target[position] ^= 0x01;
        return raw.message();
    }

    /** 在等待 answer 的状态喂一条坏消息：错误码要对，状态不变，之后合法的 answer 仍能走完。 */
    private static void badAnswer(String label, PairingHandshake.Code code, Built message) throws Exception {
        Flow flow = new Flow().offer();
        expectCode(code, label, () -> flow.handshake.receive(message.build(flow)));
        check(flow.handshake.status().state() == AWAITING_ANSWER, label + ": state unchanged");
        byte[] reveal = flow.handshake.receive(flow.mac.answer());
        check(reveal != null && flow.handshake.status().state() == CONFIRMING, label + ": valid answer still completes");
    }

    private static void badAnswerOneOf(String label, PairingHandshake.Code first, PairingHandshake.Code second,
                                       Built message) throws Exception {
        Flow flow = new Flow().offer();
        expectCodeOneOf(first, second, label, () -> flow.handshake.receive(message.build(flow)));
        check(flow.handshake.status().state() == AWAITING_ANSWER, label + ": state unchanged");
        byte[] reveal = flow.handshake.receive(flow.mac.answer());
        check(reveal != null && flow.handshake.status().state() == CONFIRMING, label + ": valid answer still completes");
    }

    private static void receiveFailures() throws Exception {
        Key third = newKey();
        byte[] otherCommitment = pattern(32, 0x40);
        byte[] otherNonce = pattern(32, 0x50);

        badAnswer("null message", INVALID_MESSAGE, flow -> null);
        badAnswer("empty message", INVALID_MESSAGE, flow -> new byte[0]);
        // 每条消息只造一次：签名是随机的，两次造出的长度可能差一字节。
        badAnswer("truncated answer", INVALID_MESSAGE, flow -> {
            byte[] good = goodAnswer(flow);
            return Arrays.copyOf(good, good.length - 1);
        });
        badAnswer("answer with a trailing byte", INVALID_MESSAGE, flow -> cat(goodAnswer(flow), new byte[1]));
        badAnswer("answer padded to 1025 bytes", INVALID_MESSAGE, flow -> padded(goodAnswer(flow), 1025));
        badAnswer("answer with a flipped signature", BAD_SIGNATURE, flow -> {
            byte[] good = goodAnswer(flow);
            return flipped(good, good.length - 1);
        });
        badAnswer("answer with a flipped commitment", BAD_SIGNATURE, flow -> changedAnswer(flow, 0, 31));
        badAnswer("answer with a flipped previous", BAD_SIGNATURE, flow -> changedAnswer(flow, 1, 31));
        badAnswer("answer with a flipped nonce", BAD_SIGNATURE, flow -> changedAnswer(flow, 2, 31));
        badAnswer("answer with a flipped key", INVALID_MESSAGE, flow -> changedAnswer(flow, 3, 64));
        badAnswer("answer with a signature that is not DER", BAD_SIGNATURE, flow -> {
            Raw bad = parseRaw(goodAnswer(flow));
            bad.signature = new byte[] {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
            return bad.message();
        });
        badAnswer("answer with a flipped pairing id", BAD_SIGNATURE, flow -> changedAnswer(flow, 4, 0));

        badAnswer("answer of another protocol", UNSUPPORTED_PROTOCOL,
            flow -> flow.mac.sign("vcdirect-pairing/3", flow.mac.pairing, MAC, ANSWER, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("answer of another pairing", UNKNOWN_PAIRING,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing + "x", MAC, ANSWER, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("answer with the phone role", UNEXPECTED_ROLE,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, PHONE, ANSWER, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("offer step while awaiting answer", UNEXPECTED_STEP,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, OFFER, flow.mac.key.x963,
                flow.mac.commitment, null, flow.mac.head));
        badAnswer("invite step while awaiting answer", UNEXPECTED_STEP,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, INVITE, flow.mac.key.x963,
                flow.mac.commitment, null, flow.mac.head));
        badAnswer("reveal step while awaiting answer", UNEXPECTED_STEP,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, REVEAL, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("accept step while awaiting answer", UNEXPECTED_STEP,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ACCEPT, flow.mac.key.x963,
                flow.mac.commitment, null, flow.mac.head));
        badAnswer("answer from a third key", KEY_MISMATCH,
            flow -> message(third, PROTOCOL, flow.mac.pairing, MAC, ANSWER, third.x963, flow.mac.commitment,
                flow.mac.nonce, flow.mac.head));
        badAnswer("answer naming the phone key", KEY_MISMATCH,
            flow -> message(flow.phone, PROTOCOL, flow.mac.pairing, MAC, ANSWER, flow.phone.x963, flow.mac.commitment,
                flow.mac.nonce, flow.mac.head));
        badAnswer("mac signature under a third key", BAD_SIGNATURE,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ANSWER, third.x963, flow.mac.commitment,
                flow.mac.nonce, flow.mac.head));
        badAnswer("answer with another commitment", COMMITMENT_MISMATCH,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ANSWER, flow.mac.key.x963, otherCommitment,
                flow.mac.nonce, flow.mac.head));
        badAnswer("answer whose nonce does not open the commitment", COMMITMENT_MISMATCH,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ANSWER, flow.mac.key.x963, flow.mac.commitment,
                otherNonce, flow.mac.head));
        badAnswer("answer over the invite head", TRANSCRIPT_MISMATCH,
            flow -> flow.mac.answerAt(flow.mac.heads.get(0)));
        badAnswer("answer over the zero head", TRANSCRIPT_MISMATCH,
            flow -> flow.mac.answerAt(new byte[32]));
        badAnswer("answer over an unknown head", TRANSCRIPT_MISMATCH,
            flow -> flow.mac.answerAt(pattern(32, 77)));

        // 判断顺序：签名 → 版本 → 会话 → 角色 → 步骤 → 公钥 → 前序哈希 → 承诺 → nonce。
        badAnswer("bad signature before step", BAD_SIGNATURE, flow -> {
            byte[] offer = flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, OFFER, flow.mac.key.x963,
                flow.mac.commitment, null, flow.mac.head);
            return flipped(offer, offer.length - 1);
        });
        badAnswer("protocol before pairing", UNSUPPORTED_PROTOCOL,
            flow -> flow.mac.sign("vcdirect-pairing/3", flow.mac.pairing + "x", MAC, ANSWER, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("pairing before role", UNKNOWN_PAIRING,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing + "x", PHONE, ANSWER, flow.mac.key.x963,
                flow.mac.commitment, flow.mac.nonce, flow.mac.head));
        badAnswer("role before step", UNEXPECTED_ROLE,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, PHONE, OFFER, flow.mac.key.x963,
                flow.mac.commitment, null, flow.mac.head));
        badAnswer("step before key", UNEXPECTED_STEP,
            flow -> message(third, PROTOCOL, flow.mac.pairing, MAC, OFFER, third.x963, flow.mac.commitment,
                null, flow.mac.head));
        badAnswer("key before previous", KEY_MISMATCH,
            flow -> message(third, PROTOCOL, flow.mac.pairing, MAC, ANSWER, third.x963, flow.mac.commitment,
                flow.mac.nonce, flow.mac.heads.get(0)));
        badAnswer("previous before commitment", TRANSCRIPT_MISMATCH,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ANSWER, flow.mac.key.x963, otherCommitment,
                flow.mac.nonce, flow.mac.heads.get(0)));
        badAnswer("commitment before nonce", COMMITMENT_MISMATCH,
            flow -> flow.mac.sign(PROTOCOL, flow.mac.pairing, MAC, ANSWER, flow.mac.key.x963, otherCommitment,
                otherNonce, flow.mac.head));

        // 状态相关。
        Flow fresh = new Flow();
        expectCode(UNEXPECTED_STEP, "answer before the offer", () -> fresh.handshake.receive(fresh.mac.answer()));
        check(fresh.handshake.status().state() == NEW, "early answer leaves the handshake new");
        byte[] ownOffer = fresh.handshake.offer();
        expectCode(UNEXPECTED_ROLE, "own offer replayed", () -> fresh.handshake.receive(ownOffer));
        check(fresh.handshake.status().state() == AWAITING_ANSWER, "replayed offer leaves the handshake waiting");

        Flow confirming = new Flow().confirming();
        expectCode(UNEXPECTED_STEP, "answer while confirming", () -> confirming.handshake.receive(confirming.answer));
        expectCode(UNEXPECTED_ROLE, "own reveal replayed", () -> confirming.handshake.receive(confirming.reveal));
        expectCode(UNEXPECTED_ROLE, "own offer replayed while confirming", () -> confirming.handshake.receive(confirming.offer));
        check(confirming.handshake.status().state() == CONFIRMING, "replays leave the handshake confirming");
    }

    // MARK: - 对端确认

    private static void accepts() throws Exception {
        Flow flow = new Flow().confirming();
        PairingHandshake h = flow.handshake;
        Mac mac = flow.mac;
        Key third = newKey();
        byte[] head0 = mac.heads.get(0);
        byte[] head1 = mac.heads.get(1);
        byte[] good = mac.accept();

        expectCode(TRANSCRIPT_MISMATCH, "accept over the invite head",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, ACCEPT, mac.key.x963, mac.commitment, null, head0)));
        expectCode(TRANSCRIPT_MISMATCH, "accept over the offer head",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, ACCEPT, mac.key.x963, mac.commitment, null, head1)));
        expectCode(TRANSCRIPT_MISMATCH, "accept over the zero head",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, ACCEPT, mac.key.x963, mac.commitment, null, new byte[32])));
        expectCode(TRANSCRIPT_MISMATCH, "accept over an unknown head",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, ACCEPT, mac.key.x963, mac.commitment, null, pattern(32, 60))));
        expectCode(KEY_MISMATCH, "accept from a third key",
            () -> h.receive(message(third, PROTOCOL, mac.pairing, MAC, ACCEPT, third.x963, mac.commitment, null, mac.confirmHead)));
        expectCode(COMMITMENT_MISMATCH, "accept with another commitment",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, ACCEPT, mac.key.x963, pattern(32, 0x40), null, mac.confirmHead)));
        expectCode(BAD_SIGNATURE, "accept with a flipped signature", () -> h.receive(flipped(good, good.length - 1)));
        expectCode(UNEXPECTED_ROLE, "accept with the phone role",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, PHONE, ACCEPT, mac.key.x963, mac.commitment, null, mac.confirmHead)));
        check(h.status().state() == CONFIRMING, "refused accepts leave the handshake confirming");
        check(h.checkCode() != null, "code survives refused accepts");

        check(h.receive(good) == null, "mac accept needs no reply");
        check(h.status().state() == CONFIRMING, "mac accept alone does not verify");
        expectCode(UNEXPECTED_STEP, "second mac accept", () -> h.receive(good));
        h.confirm(h.checkCode());
        check(h.status().state() == VERIFIED, "confirm after the mac accept verifies");
        expectCode(PAIRING_VERIFIED, "mac accept after verification", () -> h.receive(good));

        Flow waiting = new Flow().offer();
        expectCode(UNEXPECTED_STEP, "accept while awaiting answer",
            () -> waiting.handshake.receive(waiting.mac.sign(PROTOCOL, waiting.mac.pairing, MAC, ACCEPT,
                waiting.mac.key.x963, waiting.mac.commitment, null, waiting.mac.head)));
        Flow fresh = new Flow();
        expectCode(UNEXPECTED_STEP, "accept in new",
            () -> fresh.handshake.receive(fresh.mac.sign(PROTOCOL, fresh.mac.pairing, MAC, ACCEPT, fresh.mac.key.x963,
                fresh.mac.commitment, null, fresh.mac.head)));
    }

    // MARK: - 拒绝

    /** 对端的一条有效拒绝：立即结束，之后任何操作都是 pairing-rejected。 */
    private static void expectRejected(String label, Flow flow, byte[] previous) throws Exception {
        PairingHandshake h = flow.handshake;
        check(h.receive(flow.mac.reject(previous)) == null, label + ": reject needs no reply");
        check(h.status().state() == REJECTED, label + ": reject ends the handshake");
        expectCode(PAIRING_REJECTED, label + ": offer after reject", () -> h.offer());
        expectCode(PAIRING_REJECTED, label + ": receive after reject", () -> h.receive(flow.mac.invite));
        expectCode(PAIRING_REJECTED, label + ": check code after reject", () -> h.checkCode());
        expectCode(PAIRING_REJECTED, label + ": confirm after reject", () -> h.confirm("000000"));
        expectCode(PAIRING_REJECTED, label + ": reject after reject", () -> h.reject());
        expectCode(PAIRING_REJECTED, label + ": take after reject", () -> h.take());
        check(h.status().state() == REJECTED, label + ": rejected is terminal");
    }

    private static void rejects() throws Exception {
        Mac shared = new Mac("pairing-reject-0001");
        expectRejected("reject in new", new Flow(shared, null), shared.heads.get(0));
        Flow waiting = new Flow().offer();
        expectRejected("reject over the invite head while awaiting answer", waiting, waiting.mac.heads.get(0));
        Flow waiting2 = new Flow().offer();
        expectRejected("reject over the offer head while awaiting answer", waiting2, waiting2.mac.heads.get(1));
        Flow confirming = new Flow().confirming();
        expectRejected("reject over the invite head while confirming", confirming, confirming.mac.heads.get(0));
        Flow confirming2 = new Flow().confirming();
        expectRejected("reject over the offer head while confirming", confirming2, confirming2.mac.heads.get(1));
        Flow confirming3 = new Flow().confirming();
        expectRejected("reject over the answer head while confirming", confirming3, confirming3.headAfterAnswer());
        Flow confirming4 = new Flow().confirming();
        expectRejected("reject over the reveal head while confirming", confirming4, confirming4.mac.heads.get(3));
        Flow awaiting = new Flow().awaitingAccept();
        expectRejected("reject while awaiting accept", awaiting, awaiting.headAfterAnswer());
        Flow verified = new Flow().verified();
        expectRejected("reject while verified", verified, verified.mac.confirmHead);

        // 无效的拒绝不改变状态。
        Flow flow = new Flow().confirming();
        PairingHandshake h = flow.handshake;
        Mac mac = flow.mac;
        Key third = newKey();
        byte[] unknown = PairingWire.transcript(mac.confirmHead, inputOf(mac.accept()));
        expectCode(TRANSCRIPT_MISMATCH, "reject over a head the phone never held", () -> h.receive(mac.reject(unknown)));
        expectCode(TRANSCRIPT_MISMATCH, "reject over an unknown head", () -> h.receive(mac.reject(pattern(32, 5))));
        expectCode(KEY_MISMATCH, "reject from a third key",
            () -> h.receive(message(third, PROTOCOL, mac.pairing, MAC, REJECT, third.x963, mac.commitment, null, mac.heads.get(0))));
        expectCode(COMMITMENT_MISMATCH, "reject with another commitment",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, MAC, REJECT, mac.key.x963, pattern(32, 0x40), null, mac.heads.get(0))));
        byte[] goodReject = mac.reject(mac.heads.get(0));
        expectCode(BAD_SIGNATURE, "reject with a flipped signature", () -> h.receive(flipped(goodReject, goodReject.length - 1)));
        expectCode(UNEXPECTED_ROLE, "reject with the phone role",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing, PHONE, REJECT, mac.key.x963, mac.commitment, null, mac.heads.get(0))));
        expectCode(UNKNOWN_PAIRING, "reject of another pairing",
            () -> h.receive(mac.sign(PROTOCOL, mac.pairing + "x", MAC, REJECT, mac.key.x963, mac.commitment, null, mac.heads.get(0))));
        check(h.status().state() == CONFIRMING, "refused rejects leave the handshake confirming");
        check(h.receive(goodReject) == null && h.status().state() == REJECTED, "a valid reject still ends it");

        // 本机拒绝：签在最近一条收到的消息之后的链头上。
        expectLocalReject("local reject in new", new Flow(), 0);
        // offer 是本端自己发的，拒绝仍签在最近一条收到的消息（invite）之后的链头上。
        expectLocalReject("local reject while awaiting answer", new Flow().offer(), 0);
        Flow local = new Flow().confirming();
        expectLocalReject("local reject while confirming", local, -1);
        Flow localAccept = new Flow().awaitingAccept();
        expectLocalReject("local reject while awaiting accept", localAccept, -1);
        Flow localVerified = new Flow().verified();
        expectCode(PAIRING_VERIFIED, "local reject while verified", () -> localVerified.handshake.reject());
        check(localVerified.handshake.status().state() == VERIFIED, "refused local reject leaves the handshake verified");
        check(Arrays.equals(localVerified.handshake.take().peerKey(), localVerified.mac.key.x963),
            "verified handshake is still consumable after a refused local reject");
        Flow again = new Flow();
        again.handshake.reject();
        expectCode(PAIRING_REJECTED, "second local reject", () -> again.handshake.reject());
    }

    /** 本机拒绝：消息由手机钥签在指定的 mac 链头上，mac 能验证，状态变为 rejected。 */
    private static void expectLocalReject(String label, Flow flow, int headIndex) throws Exception {
        PairingHandshake h = flow.handshake;
        byte[] reject = h.reject();
        check(reject != null, label + ": returns a message");
        PairingWire.Message parts = PairingWire.decode(reject);
        check(PairingWire.verify(parts), label + ": verifies");
        check(parts.role() == PHONE && parts.step() == REJECT && parts.nonce() == null, label + ": role, step, no nonce");
        check(Arrays.equals(parts.key(), flow.phone.x963), label + ": carries the phone key");
        byte[] expected = headIndex >= 0 ? flow.mac.heads.get(headIndex) : flow.headAfterAnswer();
        check(Arrays.equals(parts.previous(), expected), label + ": chains to the last received message");
        check(h.status().state() == REJECTED, label + ": ends the handshake");
        expectCode(PAIRING_REJECTED, label + ": take after reject", () -> h.take());
    }

    // MARK: - 核对码与本机确认

    private static void confirmation() throws Exception {
        Flow flow = new Flow().confirming();
        PairingHandshake h = flow.handshake;
        String code = h.checkCode();
        int calls = flow.signer.calls;

        String[] invalid = {null, "", "12345", "1234567", "12345a", "abcdef", "12345 ", " 123456", "123456\n",
            "１２３４５６", "١٢٣٤٥٦", "+12345", "-12345", "1.2345", "0x1234", "12345\u0000"};
        for (int index = 0; index < invalid.length; index++) {
            final String entered = invalid[index];
            expectCode(INVALID_CODE, "invalid code form " + index, () -> h.confirm(entered));
        }
        check(h.status().state() == CONFIRMING, "invalid code forms do not end the handshake");
        check(flow.signer.calls == calls, "invalid code forms sign nothing");

        String wrong = code.equals("000000") ? "000001" : "000000";
        expectCode(CODE_MISMATCH, "wrong code", () -> h.confirm(wrong));
        check(h.status().state() == REJECTED, "a wrong code ends the handshake");
        expectCode(PAIRING_REJECTED, "correct code after a wrong one", () -> h.confirm(code));
        expectCode(PAIRING_REJECTED, "check code after a wrong one", () -> h.checkCode());
        expectCode(PAIRING_REJECTED, "take after a wrong one", () -> h.take());
        expectCode(PAIRING_REJECTED, "mac accept after a wrong one", () -> h.receive(flow.mac.accept()));

        // 每一位差一都算错，且不可重试。
        for (int position = 0; position < 6; position++) {
            Flow near = new Flow().confirming();
            String nearCode = near.handshake.checkCode();
            String entered = nearCode.substring(0, position)
                + (char) ('0' + (nearCode.charAt(position) - '0' + 1) % 10) + nearCode.substring(position + 1);
            expectCode(CODE_MISMATCH, "near miss at digit " + position, () -> near.handshake.confirm(entered));
            check(near.handshake.status().state() == REJECTED, "near miss at digit " + position + " ends the handshake");
        }

        // 不同状态下的 confirm。
        Flow fresh = new Flow();
        expectCode(PAIRING_NEW, "confirm in new", () -> fresh.handshake.confirm("000000"));
        Flow waiting = new Flow().offer();
        expectCode(PAIRING_AWAITING_ANSWER, "confirm while awaiting answer", () -> waiting.handshake.confirm("000000"));
        Flow awaiting = new Flow().awaitingAccept();
        expectCode(PAIRING_AWAITING_ACCEPT, "confirm while awaiting accept", () -> awaiting.handshake.confirm("000000"));
        Flow verified = new Flow().verified();
        expectCode(PAIRING_VERIFIED, "confirm while verified", () -> verified.handshake.confirm("000000"));

        // 同一把手机钥、同一份 invite 的两次握手，挑战不同。
        Mac mac = new Mac("pairing-code-0001");
        Flow first = new Flow(mac, null);
        Flow second = new Flow(mac, null);
        check(!Arrays.equals(PairingWire.decode(first.handshake.offer()).commitment(),
            PairingWire.decode(second.handshake.offer()).commitment()), "two handshakes use different challenges");
    }

    // MARK: - 过期与时钟

    private static void expectExpiredEverywhere(String label, PairingHandshake h) throws Exception {
        check(h.status().state() == EXPIRED, label + ": status is expired");
        expectCode(PAIRING_EXPIRED, label + ": offer", () -> h.offer());
        expectCode(PAIRING_EXPIRED, label + ": receive", () -> h.receive(new byte[0]));
        expectCode(PAIRING_EXPIRED, label + ": check code", () -> h.checkCode());
        expectCode(PAIRING_EXPIRED, label + ": confirm", () -> h.confirm("000000"));
        expectCode(PAIRING_EXPIRED, label + ": reject", () -> h.reject());
        expectCode(PAIRING_EXPIRED, label + ": take", () -> h.take());
    }

    private static void expiry() throws Exception {
        Flow flow = new Flow();
        long expiresAt = flow.clock.value + TTL;
        check(flow.handshake.status().expiresAt() == expiresAt, "expiry is creation plus ttl");
        check(flow.handshake.status().state() == NEW, "same clock reading is not a rollback");
        flow.clock.value = expiresAt - 1;
        flow.offer();
        check(flow.handshake.status().state() == AWAITING_ANSWER, "one millisecond before the expiry is live");
        flow.clock.value = expiresAt;
        expectCode(PAIRING_EXPIRED, "offer at the expiry", () -> flow.handshake.offer());
        expectExpiredEverywhere("at the expiry", flow.handshake);
        flow.clock.value = 1000;
        check(flow.handshake.status().state() == EXPIRED, "expired stays expired when the clock returns");

        Flow byStatus = new Flow();
        byStatus.clock.value = expiresAt;
        check(byStatus.handshake.status().state() == EXPIRED, "status alone expires the handshake");
        expectCode(PAIRING_EXPIRED, "offer after status expired it", () -> byStatus.handshake.offer());

        Flow backwards = new Flow();
        backwards.clock.value = 999;
        check(backwards.handshake.status().state() == EXPIRED, "a clock that goes backwards expires the handshake");
        Flow broken = new Flow();
        broken.clock.broken = true;
        check(broken.handshake.status().state() == EXPIRED, "a clock that throws expires the handshake");

        Flow confirming = new Flow().confirming();
        confirming.clock.value = expiresAt;
        expectCode(PAIRING_EXPIRED, "check code at the expiry", () -> confirming.handshake.checkCode());
        expectExpiredEverywhere("confirming at the expiry", confirming.handshake);

        Flow awaiting = new Flow().awaitingAccept();
        awaiting.clock.value = expiresAt + 1000;
        expectCode(PAIRING_EXPIRED, "confirm after the expiry", () -> awaiting.handshake.confirm("000000"));
        expectExpiredEverywhere("awaiting accept after the expiry", awaiting.handshake);

        Flow verified = new Flow().verified();
        verified.clock.value = expiresAt;
        expectCode(PAIRING_EXPIRED, "take at the expiry", () -> verified.handshake.take());
        expectExpiredEverywhere("verified at the expiry", verified.handshake);

        // 终态不受时间影响。
        Flow consumed = new Flow().verified();
        consumed.handshake.take();
        consumed.clock.value = expiresAt + 5000;
        check(consumed.handshake.status().state() == CONSUMED, "consumed stays consumed after the expiry");
        Flow rejected = new Flow();
        rejected.handshake.reject();
        rejected.clock.value = expiresAt + 5000;
        check(rejected.handshake.status().state() == REJECTED, "rejected stays rejected after the expiry");
        expectCode(PAIRING_REJECTED, "valid mac reject after a local reject",
            () -> rejected.handshake.receive(rejected.mac.reject(rejected.mac.heads.get(0))));
    }

    // MARK: - 签名失败

    private static void signingFailures() throws Exception {
        Flow flow = new Flow();
        flow.signer.failNext = 1;
        expectCode(SIGNING_FAILED, "offer with a failing signer", () -> flow.handshake.offer());
        check(flow.handshake.status().state() == NEW, "failed offer leaves the handshake new");
        flow.offer();
        check(flow.handshake.status().state() == AWAITING_ANSWER, "retried offer succeeds");

        flow.answer = flow.mac.answer();
        flow.signer.failNext = 1;
        expectCode(SIGNING_FAILED, "reveal with a failing signer", () -> flow.handshake.receive(flow.answer));
        check(flow.handshake.status().state() == AWAITING_ANSWER, "failed reveal leaves the handshake waiting");
        flow.reveal = flow.handshake.receive(flow.answer);
        check(flow.reveal != null && flow.handshake.status().state() == CONFIRMING, "retried answer succeeds");
        flow.mac.receive(flow.reveal);
        flow.mac.confirmHead = flow.mac.head;

        String code = flow.handshake.checkCode();
        flow.signer.failNext = 1;
        expectCode(SIGNING_FAILED, "confirm with a failing signer", () -> flow.handshake.confirm(code));
        check(flow.handshake.status().state() == CONFIRMING, "failed confirm leaves the handshake confirming");
        flow.phoneAccept = flow.handshake.confirm(code);
        check(flow.handshake.status().state() == AWAITING_ACCEPT, "retried confirm succeeds");

        Flow rejecting = new Flow().confirming();
        rejecting.signer.failNext = 1;
        expectCode(SIGNING_FAILED, "reject with a failing signer", () -> rejecting.handshake.reject());
        check(rejecting.handshake.status().state() == CONFIRMING, "failed reject leaves the handshake confirming");
        check(rejecting.handshake.reject() != null, "retried reject succeeds");
        check(rejecting.handshake.status().state() == REJECTED, "retried reject ends the handshake");

        // 签名器返回的不是本端公钥下可通过的 DER 签名。
        Key other = newKey();
        for (int mode = 1; mode <= 5; mode++) {
            Flow offer = new Flow();
            offer.signer.garbage = mode;
            offer.signer.other = other;
            expectCode(SIGNING_FAILED, "offer with garbage mode " + mode, () -> offer.handshake.offer());
            check(offer.handshake.status().state() == NEW, "garbage offer mode " + mode + " leaves the handshake new");

            Flow reveal = new Flow().offer();
            reveal.signer.garbage = mode;
            reveal.signer.other = other;
            expectCode(SIGNING_FAILED, "reveal with garbage mode " + mode,
                () -> reveal.handshake.receive(reveal.mac.answer()));
            check(reveal.handshake.status().state() == AWAITING_ANSWER,
                "garbage reveal mode " + mode + " leaves the handshake waiting");

            Flow confirm = new Flow().confirming();
            confirm.signer.garbage = mode;
            confirm.signer.other = other;
            expectCode(SIGNING_FAILED, "confirm with garbage mode " + mode,
                () -> confirm.handshake.confirm(confirm.handshake.checkCode()));
            check(confirm.handshake.status().state() == CONFIRMING,
                "garbage confirm mode " + mode + " leaves the handshake confirming");

            Flow reject = new Flow();
            reject.signer.garbage = mode;
            reject.signer.other = other;
            expectCode(SIGNING_FAILED, "reject with garbage mode " + mode, () -> reject.handshake.reject());
            check(reject.handshake.status().state() == NEW, "garbage reject mode " + mode + " leaves the handshake new");
        }

        // 每次签名器只被调用一次，且拿到的正是签名输入。
        Flow counted = new Flow().verified();
        check(counted.signer.calls == 3, "a full handshake signs offer, reveal and accept only");
    }

    // MARK: - DeviceKey 适配

    /** JVM 内存里的临时软件密钥，只实现 DeviceKeyStore 的三个方法。 */
    private static final class MemoryStore implements DeviceKeyStore {
        private final Map<String, KeyPair> keys = new HashMap<String, KeyPair>();
        boolean failSign;

        @Override
        public DeviceKeyPublic create(String label) throws DeviceKeyException {
            if (keys.containsKey(label)) throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "create");
            try {
                KeyPair pair = softwareKey();
                keys.put(label, pair);
                return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
            } catch (Exception error) {
                throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, "generate");
            }
        }

        @Override
        public DeviceKeyPublic load(String label) throws DeviceKeyException {
            KeyPair pair = keys.get(label);
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "load");
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public byte[] sign(String label, byte[] data) throws DeviceKeyException {
            if (failSign) throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 7, "sign");
            KeyPair pair = keys.get(label);
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "sign");
            try {
                Signature signature = Signature.getInstance("SHA256withECDSA");
                signature.initSign(pair.getPrivate());
                signature.update(data);
                return signature.sign();
            } catch (Exception error) {
                throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, "sign");
            }
        }
    }

    private static void deviceKeySigner() throws Exception {
        MemoryStore store = new MemoryStore();
        DeviceKey created = new DeviceKey("video-call-your-pc.device.synthetic", store);
        DeviceKeyPublic own = created.create();
        DeviceKey reloaded = new DeviceKey("video-call-your-pc.device.synthetic", store);
        check(own.equals(reloaded.load()), "reloaded device key is the created key");

        Mac mac = new Mac("pairing-device-key-0001");
        TestClock clock = new TestClock();
        PairingHandshake h = PairingHandshake.fromInvite(mac.invite, own.x963(),
            PairingHandshake.signerFor(reloaded), clock);
        byte[] offer = h.offer();
        mac.receive(offer);
        byte[] reveal = h.receive(mac.answer());
        mac.receive(reveal);
        mac.confirmHead = mac.head;
        String code = h.checkCode();
        check(code.equals(independentCode(ascii(PROTOCOL), utf8(mac.pairing), mac.key.x963, own.x963(), mac.commitment,
            PairingWire.decode(offer).commitment(), mac.nonce, PairingWire.decode(reveal).nonce(), mac.confirmHead)),
            "device key handshake matches the mac side code");
        h.confirm(code);
        check(h.receive(mac.accept()) == null, "device key handshake accepts the mac accept");
        PairingHandshake.Identity identity = h.take();
        check(Arrays.equals(identity.peerKey(), mac.key.x963), "device key handshake yields the mac key");
        check(identity.phoneFingerprint().equals(hex(own.fingerprint())), "device key fingerprint");

        store.failSign = true;
        Flow failing = new Flow();
        PairingHandshake refused = PairingHandshake.fromInvite(failing.mac.invite, own.x963(),
            PairingHandshake.signerFor(reloaded), failing.clock);
        expectCode(SIGNING_FAILED, "device key signing failure", () -> refused.offer());
        check(refused.status().state() == NEW, "device key signing failure leaves the handshake new");

        boolean threw = false;
        try {
            PairingHandshake.signerFor(null);
        } catch (IllegalArgumentException error) {
            threw = true;
        }
        check(threw, "signer for null device key is refused");
    }

    // MARK: - 文本与副本

    private static void hygiene() throws Exception {
        String id = "hygiene-配对-7f3a";
        Flow flow = new Flow(id).confirming();
        PairingHandshake h = flow.handshake;
        String code = h.checkCode();
        try {
            h.receive(flow.mac.reject(pattern(32, 3)));
            check(false, "reject over an unknown head is refused");
        } catch (PairingHandshake.PairingException error) {
            String text = error.getMessage();
            check(text.equals("pairing: transcript-mismatch"), "error text is the fixed code");
            check(!text.contains(id) && !text.contains(code) && !text.contains(flow.mac.key.fingerprint)
                    && !text.contains(flow.phone.fingerprint) && !text.contains(id.substring(0, 8)),
                "error text carries no pairing id, code or fingerprint");
            check(error.code() == TRANSCRIPT_MISMATCH, "error code");
        }
        check(!h.toString().contains(id) && !h.toString().contains(code), "handshake text carries no pairing id or code");
        check(!h.status().toString().contains(id), "status text carries no pairing id");
        check(!PairingWire.decode(flow.reveal).toString().contains(id), "message text carries no pairing id");

        Flow taken = new Flow(id).verified();
        PairingHandshake.Identity identity = taken.handshake.take();
        check(!identity.toString().contains(id) && !identity.toString().contains(identity.peerFingerprint()),
            "identity text carries no pairing id or fingerprint");
        byte[] copy = identity.peerKey();
        Arrays.fill(copy, (byte) 0);
        check(Arrays.equals(identity.peerKey(), taken.mac.key.x963), "identity key is copied out");

        // 返回的消息是独立的数组：改坏它不影响握手。
        Flow returned = new Flow();
        byte[] offer = returned.handshake.offer();
        returned.mac.receive(offer);
        Arrays.fill(offer, (byte) 0);
        byte[] reveal = returned.handshake.receive(returned.mac.answer());
        check(reveal != null && returned.handshake.status().state() == CONFIRMING,
            "a returned message can be modified without affecting the handshake");

        // 错误码和状态名与参考实现一致。
        boolean codesMatch = true;
        for (PairingHandshake.Code value : PairingHandshake.Code.values()) {
            if (!value.text().equals(value.name().toLowerCase(Locale.ROOT).replace('_', '-'))) codesMatch = false;
        }
        check(codesMatch, "error code texts match the reference");
        boolean statesMatch = true;
        for (PairingHandshake.State value : PairingHandshake.State.values()) {
            if (!value.id().equals(value.name().toLowerCase(Locale.ROOT).replace('_', '-'))
                    || value.code().text().equals("pairing-" + value.id()) == false) statesMatch = false;
        }
        check(statesMatch, "state names match the reference");
        check(NEW.isTerminal() == false && VERIFIED.isTerminal() == false && CONSUMED.isTerminal()
                && REJECTED.isTerminal() && EXPIRED.isTerminal(), "terminal states");
        check(PairingHandshake.DEFAULT_TTL_MS == 120000L, "default ttl is 120000 ms");
    }
}
