package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

// 合成单元测试：只用 JVM 内存密钥替身、临时软件密钥、临时目录和注入时钟，
// 不访问真实 Keystore、真实设备、网络或 UI，不触发任何系统自动化。
// 真实适配层 AndroidKeyStoreBackend 不在这里加载。

public final class PresenceCheck {
    private static final String LABEL = "video-call-your-pc.device.synthetic";
    private static final long PAIRED_AT = 1_700_000_000_000L;
    private static final long NOW = PAIRED_AT + 60_000L;
    private static int passed;
    private static int failed;
    private static Path root;
    private static int directoryCounter;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PresenceCheck() {
    }

    public static void main(String[] args) throws Exception {
        root = Files.createTempDirectory("presence-java-check");
        try {
            envelopes();
            operations();
            enrollment();
            requestFormat();
            targetPinning();
            revocationAndKeyChange();
            lostKey();
            timeLimits();
            storeFailures();
            signingFaults();
        } finally {
            deleteTree(root.toFile());
        }
        System.out.println("Presence checks: " + passed + " passed, " + failed + " failed");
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

    private interface Call {
        void run() throws PresenceException;
    }

    private static void expectError(PresenceError kind, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (PresenceException error) {
            check(error.kind() == kind, label + ": expected " + kind + ", got " + error.kind());
        }
    }

    /** 注入时钟。 */
    private static final class FakeClock implements Presence.Clock {
        long now = NOW;

        @Override
        public long nowMs() {
            return now;
        }
    }

    /** JVM 内存密钥替身：临时软件密钥，不接触真实 Keystore。 */
    private static class InMemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<>();
        DeviceKeyException loadFault;
        DeviceKeyException signFault;
        int signCalls;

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
            KeyPair pair = softwareKey();
            keys.put(alias, pair);
            return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            signCalls++;
            if (signFault != null) throw signFault;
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

        /** 模拟丢钥后重建或被替换：换一把新的软件密钥。 */
        void replace() {
            keys.put(DeviceKeyLabel.aliasFor(LABEL.getBytes(StandardCharsets.UTF_8)), softwareKey());
        }

        void lose() {
            keys.clear();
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
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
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

    /** 一套独立的测试环境：内存密钥、本机身份、临时目录里的可信记录和注入时钟。 */
    private static final class Fixture {
        final InMemoryBackend backend = new InMemoryBackend();
        final DeviceKey local;
        final DeviceKeyPublic localKey;
        final File directory;
        final TrustedPeers peers;
        final FakeClock clock = new FakeClock();
        final DeviceKeyPublic mac;
        final String macId;

        Fixture() throws Exception {
            local = new DeviceKey(LABEL, new DeviceKeyService(backend));
            localKey = local.create();
            directory = freshDirectory();
            peers = new TrustedPeers(directory);
            mac = DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
            macId = hex(mac.fingerprint());
            peers.pair(mac, "Mac", PAIRED_AT);
        }

        Presence.Target target() throws PresenceException {
            return target(PAIRED_AT);
        }

        Presence.Target target(long pairedAtMs) throws PresenceException {
            return Presence.target(local, localKey.x963(), peers, macId, mac.x963(), pairedAtMs);
        }

        String challenge() {
            byte[] bytes = new byte[Presence.CHALLENGE_BYTES];
            RANDOM.nextBytes(bytes);
            return hex(bytes);
        }

        Presence.Envelope sign(Presence.Operation operation) throws PresenceException {
            return Presence.sign(local, peers, target(), operation, challenge(), NOW + 5_000L, clock);
        }
    }

    /** 独立于被测代码的 vcdirect-sig/1 编码，按 direct/signed-session.js 的字段顺序重写一遍。 */
    private static byte[] signingInput(byte[] macFingerprint, byte[] phoneFingerprint, String session,
                                       long expiresAt, byte[] message) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        field(out, utf8("vcdirect-sig/1"));
        field(out, utf8("vcdirect/1"));
        field(out, utf8("phone"));
        field(out, macFingerprint);
        field(out, phoneFingerprint);
        field(out, utf8(session));
        out.writeLong(expiresAt);
        field(out, message);
        return bytes.toByteArray();
    }

    private static void field(DataOutputStream out, byte[] value) throws IOException {
        out.writeInt(value.length);
        out.write(value);
    }

    // MARK: - 信封

    private static void envelopes() throws Exception {
        Fixture fixture = new Fixture();
        Presence.Target target = fixture.target();
        check(target.fingerprintHex().equals(fixture.macId), "target keeps the peer fingerprint");
        check(Arrays.equals(target.publicKey(), fixture.mac.x963()), "target keeps the peer public key");
        check(Arrays.equals(target.localPublicKey(), fixture.localKey.x963()), "target keeps the local public key");
        check(target.pairedAtMs() == PAIRED_AT, "target keeps the pairing time");
        check(target.generation() == fixture.peers.generation(), "target keeps the store generation");
        check(!target.toString().contains(fixture.macId), "target text hides the fingerprint");
        check(!target.toString().contains(hex(fixture.localKey.x963())), "target text hides the public key");

        for (Presence.Operation operation : new Presence.Operation[] {Presence.Operation.LOOKUP,
            Presence.Operation.DIAL}) {
            String session = fixture.challenge();
            long expiresAt = NOW + 5_000L;
            Presence.Envelope envelope = Presence.sign(fixture.local, fixture.peers, target, operation, session,
                expiresAt, fixture.clock);
            check(envelope.protocol().equals("vcdirect/1"), operation + " protocol");
            check(envelope.role().equals("phone"), operation + " role is phone");
            check(envelope.session().equals(session), operation + " session is the challenge");
            check(envelope.expiresAt() == expiresAt, operation + " expiry");
            byte[] expectedMessage = utf8("vcdirect-presence/1/" + operation.wire());
            check(Arrays.equals(envelope.message(), expectedMessage), operation + " message is exact ASCII");
            byte[] signature = envelope.signature();
            check(signature.length >= 8 && signature.length <= 72, operation + " signature is DER sized");
            byte[] input = signingInput(fixture.mac.fingerprint(), fixture.localKey.fingerprint(), session,
                expiresAt, expectedMessage);
            check(fixture.localKey.verify(signature, input), operation + " signature verifies over the envelope");
            check(!fixture.mac.verify(signature, input), operation + " peer key does not verify it");
            check(!fixture.localKey.verify(signature, signingInput(fixture.localKey.fingerprint(),
                fixture.mac.fingerprint(), session, expiresAt, expectedMessage)),
                operation + " swapped roles do not verify");
            check(!fixture.localKey.verify(signature, signingInput(fixture.mac.fingerprint(),
                fixture.localKey.fingerprint(), session, expiresAt + 1, expectedMessage)),
                operation + " changed expiry does not verify");
            check(!fixture.localKey.verify(signature, signingInput(fixture.mac.fingerprint(),
                fixture.localKey.fingerprint(), repeat("0", 64), expiresAt, expectedMessage)),
                operation + " changed challenge does not verify");
            check(envelope.signature() != envelope.signature(), operation + " signature bytes are copied out");
            check(envelope.message() != envelope.message(), operation + " message bytes are copied out");
            String text = envelope.toString();
            check(!text.contains(session) && !text.contains(hex(signature)) && !text.contains(hex(expectedMessage)),
                operation + " envelope text hides challenge, signature and message");
        }

        // 同一操作两次签名：挑战不同，签名也不同。
        Presence.Envelope first = fixture.sign(Presence.Operation.LOOKUP);
        Presence.Envelope second = fixture.sign(Presence.Operation.LOOKUP);
        check(!first.session().equals(second.session()), "each call uses its own challenge");
        check(!Arrays.equals(first.signature(), second.signature()), "signatures are not replayed");

        check(Arrays.equals(Presence.message(Presence.Operation.REGISTER), utf8("vcdirect-presence/1/register")),
            "register message text");
        check(Presence.message(null) == null, "null operation has no message");
    }

    // MARK: - 允许操作

    private static void operations() throws Exception {
        Fixture fixture = new Fixture();
        final Presence.Target target = fixture.target();
        final String session = fixture.challenge();
        check(Presence.Operation.REGISTER.role() == Presence.Role.MAC, "register belongs to mac");
        check(Presence.Operation.OFFLINE.role() == Presence.Role.MAC, "offline belongs to mac");
        check(Presence.Operation.LOOKUP.role() == Presence.Role.PHONE, "lookup belongs to phone");
        check(Presence.Operation.DIAL.role() == Presence.Role.PHONE, "dial belongs to phone");
        expectError(PresenceError.FORBIDDEN_OPERATION, "phone cannot sign register",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.REGISTER, session,
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.FORBIDDEN_OPERATION, "phone cannot sign offline",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.OFFLINE, session,
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null operation",
            () -> Presence.sign(fixture.local, fixture.peers, target, null, session, NOW + 1_000L, fixture.clock));
        // 被拒的操作不产生任何签名。
        check(fixture.backend.signCalls == 0, "refused operations never reach the key");
        // 操作被拒时连本机密钥都不读。
        InMemoryBackend counting = new InMemoryBackend();
        DeviceKey other = new DeviceKey(LABEL, new DeviceKeyService(counting));
        other.create();
        Presence.Target counted = Presence.target(other, other.load().x963(), fixture.peers, fixture.macId,
            fixture.mac.x963(), PAIRED_AT);
        expectError(PresenceError.FORBIDDEN_OPERATION, "register with another key",
            () -> Presence.sign(other, fixture.peers, counted, Presence.Operation.REGISTER, session, NOW + 1_000L,
                fixture.clock));
        check(counting.signCalls == 0, "forbidden operation does not sign");
    }

    // MARK: - 路由登记

    private static void enrollment() throws Exception {
        check(Arrays.equals(Presence.enrollMessage(Presence.EnrollAction.AGREE),
            utf8("vcdirect-enroll/1/agree")), "agree message text");
        check(Arrays.equals(Presence.enrollMessage(Presence.EnrollAction.POLL),
            utf8("vcdirect-enroll/1/poll")), "poll message text");
        check(Presence.enrollMessage(null) == null, "null action has no message");
        check("vcdirect-enroll/1".equals(Presence.ENROLL_DOMAIN) && Presence.ENROLL_TTL_MS == 15000L,
            "enrollment domain and window");
        // 两个域的消息互不相等：登记签名不能当作在线登记，登记请求也满足不了在线登记。
        boolean disjoint = true;
        for (Presence.EnrollAction action : Presence.EnrollAction.values()) {
            byte[] enrolled = Presence.enrollMessage(action);
            disjoint &= !new String(enrolled, StandardCharsets.US_ASCII).startsWith(Presence.MESSAGE_PREFIX);
            for (Presence.Operation operation : Presence.Operation.values()) {
                disjoint &= !Arrays.equals(enrolled, Presence.message(operation));
            }
        }
        check(disjoint, "enrollment and presence messages are disjoint");

        Fixture fixture = new Fixture();
        Presence.Target target = fixture.target();
        for (Presence.EnrollAction action : new Presence.EnrollAction[] {Presence.EnrollAction.AGREE,
            Presence.EnrollAction.POLL}) {
            String session = fixture.challenge();
            long expiresAt = NOW + 5_000L;
            Presence.Envelope envelope = Presence.signEnrollment(fixture.local, fixture.peers, target, action,
                session, expiresAt, fixture.clock);
            check(envelope.protocol().equals("vcdirect/1"), action + " protocol");
            check(envelope.role().equals("phone"), action + " role is phone");
            check(envelope.session().equals(session) && envelope.expiresAt() == expiresAt,
                action + " challenge and expiry");
            byte[] expected = utf8("vcdirect-enroll/1/" + action.wire());
            check(Arrays.equals(envelope.message(), expected), action + " message is exact ASCII");
            byte[] signature = envelope.signature();
            check(signature.length >= 8 && signature.length <= 72, action + " signature is DER sized");
            byte[] input = signingInput(fixture.mac.fingerprint(), fixture.localKey.fingerprint(), session,
                expiresAt, expected);
            check(fixture.localKey.verify(signature, input), action + " signature verifies over the envelope");
            check(!fixture.mac.verify(signature, input), action + " peer key does not verify it");
            check(!fixture.localKey.verify(signature, signingInput(fixture.localKey.fingerprint(),
                fixture.mac.fingerprint(), session, expiresAt, expected)),
                action + " swapped roles do not verify");
            check(!fixture.localKey.verify(signature, signingInput(fixture.mac.fingerprint(),
                fixture.localKey.fingerprint(), session, expiresAt + 1, expected)),
                action + " changed expiry does not verify");
            check(!fixture.localKey.verify(signature, signingInput(fixture.mac.fingerprint(),
                fixture.localKey.fingerprint(), repeat("0", 64), expiresAt, expected)),
                action + " changed challenge does not verify");
            // 同一轮的在线登记签名不是登记签名，反之亦然。
            Presence.Envelope presence = Presence.sign(fixture.local, fixture.peers, target,
                Presence.Operation.LOOKUP, session, expiresAt, fixture.clock);
            check(!fixture.localKey.verify(presence.signature(), input)
                && !fixture.localKey.verify(signature, signingInput(fixture.mac.fingerprint(),
                fixture.localKey.fingerprint(), session, expiresAt, presence.message())),
                action + " presence and enrollment signatures do not cross");
            String text = envelope.toString();
            check(!text.contains(session) && !text.contains(hex(signature)) && !text.contains(hex(expected)),
                action + " envelope text hides challenge, signature and message");
        }

        // 系统时钟重载走同一套核对。
        Presence.Envelope system = Presence.signEnrollment(fixture.local, fixture.peers, target,
            Presence.EnrollAction.POLL, fixture.challenge(), System.currentTimeMillis() + 5_000L);
        check(system.role().equals("phone")
            && Arrays.equals(system.message(), utf8("vcdirect-enroll/1/poll")), "system clock overload");

        // 参数格式。
        int signed = fixture.backend.signCalls;
        String session = fixture.challenge();
        expectError(PresenceError.INVALID_REQUEST, "null action",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, null, session, NOW + 1_000L,
                fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null local key",
            () -> Presence.signEnrollment(null, fixture.peers, target, Presence.EnrollAction.AGREE, session,
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null store",
            () -> Presence.signEnrollment(fixture.local, null, target, Presence.EnrollAction.AGREE, session,
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null target",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, null, Presence.EnrollAction.AGREE,
                session, NOW + 1_000L, fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null clock",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE,
                session, NOW + 1_000L, null));
        for (final String value : new String[] {null, "", session.toUpperCase(), session.substring(1),
            session + "0", repeat("z", 64), repeat("0", 63) + "/"}) {
            expectError(PresenceError.INVALID_REQUEST, "challenge format",
                () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.POLL,
                    value, NOW + 1_000L, fixture.clock));
        }

        // 时限：与在线登记相同，最长 15000 毫秒。
        expectError(PresenceError.EXPIRED, "expiry exactly at now",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE,
                session, NOW, fixture.clock));
        expectError(PresenceError.EXPIRED, "expired challenge",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE,
                session, NOW - 1, fixture.clock));
        expectError(PresenceError.EXPIRED, "negative expiry",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE,
                session, -1L, fixture.clock));
        expectError(PresenceError.EXPIRED, "window beyond 15000 ms",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE,
                session, NOW + Presence.ENROLL_TTL_MS + 1, fixture.clock));
        check(Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.AGREE, session,
            NOW + Presence.ENROLL_TTL_MS, fixture.clock).expiresAt() == NOW + Presence.ENROLL_TTL_MS,
            "expiry at the full 15000 ms window is accepted");
        fixture.clock.now = PAIRED_AT - 1;
        expectError(PresenceError.CLOCK, "clock before pairing time",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.POLL,
                session, PAIRED_AT, fixture.clock));
        fixture.clock.now = -1;
        expectError(PresenceError.CLOCK, "negative clock",
            () -> Presence.signEnrollment(fixture.local, fixture.peers, target, Presence.EnrollAction.POLL,
                session, 0L, fixture.clock));
        fixture.clock.now = NOW;
        check(fixture.backend.signCalls == signed + 1, "refused enrollment requests never reach the key");

        // 每次签名都重新核对可信记录、写入代数和本机密钥。
        Fixture revoked = new Fixture();
        Presence.Target held = revoked.target();
        revoked.peers.revoke(revoked.mac, NOW - 1_000L);
        expectError(PresenceError.REVOKED, "revoked peer at enroll",
            () -> Presence.signEnrollment(revoked.local, revoked.peers, held, Presence.EnrollAction.AGREE,
                revoked.challenge(), NOW + 1_000L, revoked.clock));
        check(revoked.backend.signCalls == 0, "revoked peer never reaches the key at enroll");

        Fixture generation = new Fixture();
        Presence.Target pinned = generation.target();
        generation.peers.pair(DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic())), "Second",
            PAIRED_AT);
        expectError(PresenceError.GENERATION_CHANGED, "generation changed at enroll",
            () -> Presence.signEnrollment(generation.local, generation.peers, pinned,
                Presence.EnrollAction.POLL, generation.challenge(), NOW + 1_000L, generation.clock));

        Fixture replaced = new Fixture();
        Presence.Target stale = replaced.target();
        replaced.backend.replace();
        expectError(PresenceError.LOCAL_KEY_CHANGED, "replaced key at enroll",
            () -> Presence.signEnrollment(replaced.local, replaced.peers, stale, Presence.EnrollAction.AGREE,
                replaced.challenge(), NOW + 1_000L, replaced.clock));
        check(replaced.backend.signCalls == 0, "replaced key never signs at enroll");

        Fixture staleStore = new Fixture();
        Presence.Target staleTarget = staleStore.target();
        new TrustedPeers(staleStore.directory).rename(staleStore.mac, "Renamed");
        expectError(PresenceError.STORE_UNAVAILABLE, "stale store at enroll",
            () -> Presence.signEnrollment(staleStore.local, staleStore.peers, staleTarget,
                Presence.EnrollAction.POLL, staleStore.challenge(), NOW + 1_000L, staleStore.clock));

        Fixture faulty = new Fixture();
        faulty.backend.signFault = DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 7, "sign");
        expectError(PresenceError.SIGNING_FAILED, "signing failure at enroll",
            () -> Presence.signEnrollment(faulty.local, faulty.peers, faulty.target(),
                Presence.EnrollAction.AGREE, faulty.challenge(), NOW + 1_000L, faulty.clock));
    }

    // MARK: - 格式

    private static void requestFormat() throws Exception {
        Fixture fixture = new Fixture();
        final Presence.Target target = fixture.target();
        final byte[] key = fixture.mac.x963();
        String[] badFingerprints = {null, "", fixture.macId.toUpperCase(), fixture.macId.substring(1),
            fixture.macId + "0", repeat("g", 64), " " + fixture.macId.substring(1)};
        for (final String value : badFingerprints) {
            expectError(PresenceError.INVALID_REQUEST, "fingerprint format",
                () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, value, key, PAIRED_AT));
        }
        byte[][] badKeys = {null, new byte[0], Arrays.copyOf(key, 64), Arrays.copyOf(key, 66),
            key.clone(), key.clone(), fixture.localKey.x963()};
        badKeys[4][0] = 0x03;
        badKeys[5][64] ^= 0x01;
        for (final byte[] value : badKeys) {
            expectError(PresenceError.INVALID_REQUEST, "public key format",
                () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, value, PAIRED_AT));
        }
        expectError(PresenceError.INVALID_REQUEST, "fingerprint of another key",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, hex(fixture.localKey.fingerprint()), key, PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "local key as peer",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, hex(fixture.localKey.fingerprint()),
                fixture.localKey.x963(), PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "negative pairing time",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, key, -1L));
        expectError(PresenceError.INVALID_REQUEST, "pairing time beyond the clock limit",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, key, 4102444800001L));
        expectError(PresenceError.INVALID_REQUEST, "null store",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), null, fixture.macId, key, PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "null local key",
            () -> Presence.target(null, fixture.localKey.x963(), fixture.peers, fixture.macId, key, PAIRED_AT));

        String challenge = fixture.challenge();
        String[] badSessions = {null, "", challenge.toUpperCase(), challenge.substring(1), challenge + "0",
            repeat("z", 64), repeat("0", 63) + "/"};
        for (final String value : badSessions) {
            expectError(PresenceError.INVALID_REQUEST, "challenge format",
                () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, value,
                    NOW + 1_000L, fixture.clock));
        }
        expectError(PresenceError.INVALID_REQUEST, "null target",
            () -> Presence.sign(fixture.local, fixture.peers, null, Presence.Operation.LOOKUP, challenge,
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.INVALID_REQUEST, "null clock",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, challenge,
                NOW + 1_000L, null));
        expectError(PresenceError.INVALID_REQUEST, "null local key at sign",
            () -> Presence.sign(null, fixture.peers, target, Presence.Operation.LOOKUP, challenge,
                NOW + 1_000L, fixture.clock));
        check(fixture.backend.signCalls == 0, "malformed requests never reach the key");
    }

    // MARK: - 目标固定

    private static void targetPinning() throws Exception {
        Fixture fixture = new Fixture();
        // 配对时间必须与记录一致。
        expectError(PresenceError.PEER_CHANGED, "pairing time mismatch",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, fixture.mac.x963(), PAIRED_AT + 1));
        expectError(PresenceError.PEER_CHANGED, "pairing time of an earlier pairing",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, fixture.mac.x963(), 0L));
        // 未知指纹：从未配对过的另一把钥匙。
        DeviceKeyPublic stranger = DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
        expectError(PresenceError.UNKNOWN_PEER, "unknown peer",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, hex(stranger.fingerprint()), stranger.x963(),
                PAIRED_AT));
        // 记录存在但调用方拿的是另一把钥匙的指纹。
        expectError(PresenceError.INVALID_REQUEST, "fingerprint does not belong to the key",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, hex(stranger.fingerprint()), fixture.mac.x963(),
                PAIRED_AT));
        // 任何写入都推进代次：改名后旧目标也要重新固定；名称本身不参与身份。
        Presence.Target before = fixture.target();
        fixture.peers.rename(fixture.mac, "Renamed");
        expectError(PresenceError.GENERATION_CHANGED, "rename advances the generation",
            () -> Presence.sign(fixture.local, fixture.peers, before, Presence.Operation.LOOKUP, fixture.challenge(),
                NOW + 1_000L, fixture.clock));
        Presence.Envelope renamed = Presence.sign(fixture.local, fixture.peers, fixture.target(),
            Presence.Operation.LOOKUP, fixture.challenge(), NOW + 1_000L, fixture.clock);
        check(renamed.role().equals("phone"), "re-pinned target signs after rename");
    }

    // MARK: - 撤销、换钥、代次

    private static void revocationAndKeyChange() throws Exception {
        // 撤销：旧目标立即失效；记录保持冻结。
        Fixture revoked = new Fixture();
        Presence.Target held = revoked.target();
        revoked.peers.revoke(revoked.mac, NOW - 1_000L);
        expectError(PresenceError.REVOKED, "revoked peer at target",
            () -> Presence.target(revoked.local, revoked.localKey.x963(), revoked.peers, revoked.macId, revoked.mac.x963(), PAIRED_AT));
        expectError(PresenceError.REVOKED, "revoked peer at sign",
            () -> Presence.sign(revoked.local, revoked.peers, held, Presence.Operation.DIAL, revoked.challenge(),
                NOW + 1_000L, revoked.clock));
        check(revoked.backend.signCalls == 0, "revoked peer never reaches the key");

        // 同一把钥匙显式重配：pairedAtMs 改变，旧目标失效，新目标有效。
        Fixture repaired = new Fixture();
        Presence.Target old = repaired.target();
        repaired.peers.revoke(repaired.mac, NOW - 2_000L);
        repaired.peers.repair(repaired.mac, "Mac", NOW - 1_000L);
        expectError(PresenceError.PEER_CHANGED, "repaired pairing time at target",
            () -> Presence.target(repaired.local, repaired.localKey.x963(), repaired.peers, repaired.macId, repaired.mac.x963(), PAIRED_AT));
        expectError(PresenceError.PEER_CHANGED, "repaired pairing time at sign",
            () -> Presence.sign(repaired.local, repaired.peers, old, Presence.Operation.LOOKUP, repaired.challenge(),
                NOW + 1_000L, repaired.clock));
        Presence.Envelope afterRepair = Presence.sign(repaired.local, repaired.peers, repaired.target(NOW - 1_000L),
            Presence.Operation.LOOKUP, repaired.challenge(), NOW + 1_000L, repaired.clock);
        check(afterRepair.session().length() == 64, "repaired peer can sign with a fresh target");

        // 撤销后换一把新钥匙重新配对：旧目标、旧指纹都失效。
        Fixture replaced = new Fixture();
        Presence.Target stale = replaced.target();
        replaced.peers.revoke(replaced.mac, NOW - 2_000L);
        DeviceKeyPublic replacement = DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
        replaced.peers.pair(replacement, "New Mac", NOW - 1_000L);
        expectError(PresenceError.REVOKED, "old key after key change",
            () -> Presence.sign(replaced.local, replaced.peers, stale, Presence.Operation.DIAL, replaced.challenge(),
                NOW + 1_000L, replaced.clock));
        expectError(PresenceError.REVOKED, "old fingerprint stays revoked after key change",
            () -> Presence.target(replaced.local, replaced.localKey.x963(), replaced.peers, replaced.macId, replaced.mac.x963(), PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "old fingerprint with the new key",
            () -> Presence.target(replaced.local, replaced.localKey.x963(), replaced.peers, replaced.macId, replacement.x963(),
                NOW - 1_000L));
        Presence.Envelope onReplacement = Presence.sign(replaced.local, replaced.peers,
            Presence.target(replaced.local, replaced.localKey.x963(), replaced.peers, hex(replacement.fingerprint()), replacement.x963(),
                NOW - 1_000L),
            Presence.Operation.DIAL, replaced.challenge(), NOW + 1_000L, replaced.clock);
        check(onReplacement.protocol().equals("vcdirect/1"), "new key signs with its own target");

        // 忘记：目标失效。
        Fixture forgotten = new Fixture();
        Presence.Target gone = forgotten.target();
        forgotten.peers.forget(forgotten.mac);
        expectError(PresenceError.UNKNOWN_PEER, "forgotten peer at sign",
            () -> Presence.sign(forgotten.local, forgotten.peers, gone, Presence.Operation.LOOKUP,
                forgotten.challenge(), NOW + 1_000L, forgotten.clock));

        // 代次变化：别的记录写入后，旧目标不再签发，新目标需要重新固定。
        Fixture generation = new Fixture();
        Presence.Target pinned = generation.target();
        DeviceKeyPublic other = DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
        generation.peers.pair(other, "Second", PAIRED_AT);
        expectError(PresenceError.GENERATION_CHANGED, "generation changed at sign",
            () -> Presence.sign(generation.local, generation.peers, pinned, Presence.Operation.LOOKUP,
                generation.challenge(), NOW + 1_000L, generation.clock));
        Presence.Envelope refixed = Presence.sign(generation.local, generation.peers, generation.target(),
            Presence.Operation.LOOKUP, generation.challenge(), NOW + 1_000L, generation.clock);
        check(refixed.expiresAt() == NOW + 1_000L, "re-pinned target signs again");

        // 另一份记录里固定的目标不能借这份记录签发：每份记录各自核对。
        Presence.Target second = Presence.target(generation.local, generation.localKey.x963(), generation.peers, hex(other.fingerprint()),
            other.x963(), PAIRED_AT);
        Fixture otherStore = new Fixture();
        expectError(PresenceError.UNKNOWN_PEER, "target of a record this store does not hold",
            () -> Presence.sign(generation.local, otherStore.peers, second, Presence.Operation.DIAL,
                otherStore.challenge(), NOW + 1_000L, otherStore.clock));
        // 换成本机密钥不同的身份签发同一目标：固定的本机公钥不匹配。
        expectError(PresenceError.LOCAL_KEY_CHANGED, "another local identity cannot use the target",
            () -> Presence.sign(otherStore.local, generation.peers, second, Presence.Operation.DIAL,
                otherStore.challenge(), NOW + 1_000L, otherStore.clock));
    }

    // MARK: - 丢钥

    private static void lostKey() throws Exception {
        Fixture fixture = new Fixture();
        Presence.Target target = fixture.target();

        // 本机密钥丢失：签名被拒，且从不创建新钥。
        fixture.backend.lose();
        expectError(PresenceError.LOCAL_KEY_UNAVAILABLE, "lost key at sign",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, fixture.challenge(),
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.LOCAL_KEY_UNAVAILABLE, "lost key at target",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, fixture.mac.x963(), PAIRED_AT));
        check(fixture.backend.lookup(utf8(LABEL)) == DeviceKeyMatch.MISSING, "lost key is not recreated");

        // 重建出另一把钥匙：固定的本机公钥不再匹配。
        fixture.backend.replace();
        expectError(PresenceError.LOCAL_KEY_CHANGED, "replaced key at sign",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, fixture.challenge(),
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.LOCAL_KEY_CHANGED, "replaced key at target",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId,
                fixture.mac.x963(), PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "expected local key is another key",
            () -> Presence.target(fixture.local, fixture.mac.x963(), fixture.peers, fixture.macId, fixture.mac.x963(),
                PAIRED_AT));
        expectError(PresenceError.INVALID_REQUEST, "expected local key format",
            () -> Presence.target(fixture.local, Arrays.copyOf(fixture.localKey.x963(), 64), fixture.peers,
                fixture.macId, fixture.mac.x963(), PAIRED_AT));
        check(fixture.backend.signCalls == 0, "replaced key never signs under the old pin");

        // 读取失败（权限、歧义、存储错误）同样拒绝。
        Fixture denied = new Fixture();
        Presence.Target deniedTarget = denied.target();
        denied.backend.loadFault = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "publicKey");
        expectError(PresenceError.LOCAL_KEY_UNAVAILABLE, "key lookup failure",
            () -> Presence.sign(denied.local, denied.peers, deniedTarget, Presence.Operation.DIAL, denied.challenge(),
                NOW + 1_000L, denied.clock));
        denied.backend.loadFault = null;
        denied.backend.signFault = DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 7, "sign");
        expectError(PresenceError.SIGNING_FAILED, "signing failure",
            () -> Presence.sign(denied.local, denied.peers, deniedTarget, Presence.Operation.DIAL, denied.challenge(),
                NOW + 1_000L, denied.clock));
    }

    // MARK: - 时限与时钟

    private static void timeLimits() throws Exception {
        Fixture fixture = new Fixture();
        final Presence.Target target = fixture.target();
        final String session = fixture.challenge();

        expectError(PresenceError.EXPIRED, "expiry exactly at now",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, NOW,
                fixture.clock));
        check(Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session,
            NOW + Presence.CHALLENGE_TTL_MS, fixture.clock).expiresAt() == NOW + Presence.CHALLENGE_TTL_MS,
            "expiry at the full 15000 ms window is accepted");
        expectError(PresenceError.EXPIRED, "expired challenge",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, NOW - 1,
                fixture.clock));
        expectError(PresenceError.EXPIRED, "window beyond 15000 ms",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session,
                NOW + Presence.CHALLENGE_TTL_MS + 1, fixture.clock));
        expectError(PresenceError.EXPIRED, "negative expiry",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, -1L,
                fixture.clock));

        // 时钟回退到配对时间之前。
        fixture.clock.now = PAIRED_AT - 1;
        expectError(PresenceError.CLOCK, "clock before pairing time",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, PAIRED_AT,
                fixture.clock));
        // 时钟恰好等于配对时间：有效。
        fixture.clock.now = PAIRED_AT;
        check(Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, PAIRED_AT + 1,
            fixture.clock).expiresAt() == PAIRED_AT + 1, "clock at pairing time is accepted");
        // 负数和越界时钟。
        fixture.clock.now = -1;
        expectError(PresenceError.CLOCK, "negative clock",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session, 0L,
                fixture.clock));
        fixture.clock.now = 4102444800001L;
        expectError(PresenceError.CLOCK, "clock beyond the limit",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, session,
                4102444800001L, fixture.clock));
        // 重复签名仍属于同一挑战，由服务端保证只消费一次。
        fixture.clock.now = NOW;
        Presence.Envelope first = Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.DIAL, session,
            NOW + 1_000L, fixture.clock);
        Presence.Envelope second = Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.DIAL, session,
            NOW + 1_000L, fixture.clock);
        check(first.session().equals(second.session()) && first.expiresAt() == second.expiresAt(),
            "same challenge and expiry stay the same request");
    }

    // MARK: - 记录层失败

    private static void storeFailures() throws Exception {
        // 实例落后于磁盘：另一个实例写入后，旧实例一律按不可信处理。
        Fixture fixture = new Fixture();
        Presence.Target target = fixture.target();
        TrustedPeers other = new TrustedPeers(fixture.directory);
        other.revoke(fixture.mac, NOW - 1_000L);
        expectError(PresenceError.STORE_UNAVAILABLE, "stale store at sign",
            () -> Presence.sign(fixture.local, fixture.peers, target, Presence.Operation.LOOKUP, fixture.challenge(),
                NOW + 1_000L, fixture.clock));
        expectError(PresenceError.STORE_UNAVAILABLE, "stale store at target",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), fixture.peers, fixture.macId, fixture.mac.x963(), PAIRED_AT));
        // 重新打开后看到的是撤销状态，而不是旧内存里的"仍可信"。
        TrustedPeers reopened = new TrustedPeers(fixture.directory);
        expectError(PresenceError.REVOKED, "revocation seen after reopening",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), reopened, fixture.macId,
                fixture.mac.x963(), PAIRED_AT));
        // 重配之后重新打开的实例可以签发；它写入后，别的旧实例同样失效。
        reopened.repair(fixture.mac, "Mac", NOW - 500L);
        Presence.Envelope afterRepair = Presence.sign(fixture.local, reopened,
            Presence.target(fixture.local, fixture.localKey.x963(), reopened, fixture.macId, fixture.mac.x963(),
                NOW - 500L),
            Presence.Operation.LOOKUP, fixture.challenge(), NOW + 1_000L, fixture.clock);
        check(afterRepair.role().equals("phone"), "reopened store signs after repair");
        TrustedPeers third = new TrustedPeers(fixture.directory);
        reopened.rename(fixture.mac, "Renamed");
        expectError(PresenceError.STORE_UNAVAILABLE, "second stale instance",
            () -> Presence.target(fixture.local, fixture.localKey.x963(), third, fixture.macId, fixture.mac.x963(),
                NOW - 500L));
    }

    // MARK: - 签名故障

    private static void signingFaults() throws Exception {
        Fixture fixture = new Fixture();
        Presence.Target target = fixture.target();
        InMemoryBackend backend = new InMemoryBackend() {
            @Override
            public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
                // 返回与本机公钥不匹配的签名：自验必须拦下。
                byte[] signature = super.sign(tag, data);
                signature[signature.length - 1] ^= 0x01;
                return signature;
            }
        };
        DeviceKey other = new DeviceKey(LABEL, new DeviceKeyService(backend));
        other.create();
        TrustedPeers peers = new TrustedPeers(freshDirectory());
        peers.pair(fixture.mac, "Mac", PAIRED_AT);
        Presence.Target otherTarget = Presence.target(other, other.load().x963(), peers, fixture.macId,
            fixture.mac.x963(), PAIRED_AT);
        expectError(PresenceError.SIGNING_FAILED, "signature that does not verify",
            () -> Presence.sign(other, peers, otherTarget, Presence.Operation.DIAL, fixture.challenge(), NOW + 1_000L,
                fixture.clock));

        InMemoryBackend shortBackend = new InMemoryBackend() {
            @Override
            public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
                return new byte[] {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
            }
        };
        DeviceKey shortKey = new DeviceKey(LABEL, new DeviceKeyService(shortBackend));
        shortKey.create();
        Presence.Target shortTarget = Presence.target(shortKey, shortKey.load().x963(), peers, fixture.macId,
            fixture.mac.x963(), PAIRED_AT);
        expectError(PresenceError.SIGNING_FAILED, "signature outside the DER size range",
            () -> Presence.sign(shortKey, peers, shortTarget, Presence.Operation.DIAL, fixture.challenge(),
                NOW + 1_000L, fixture.clock));
        check(target != null, "target built");
    }
}
