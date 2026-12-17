package com.lortzing.videocall;

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

// 合成单元测试：只用 JVM 临时软件密钥（真实 P256 点）和临时目录，不访问真实 Keystore、真实设备、网络或 UI。
// 只写入 .local/trust-java 下的测试产物和系统临时目录；不触发任何系统自动化。

public final class TrustedPeersCheck {
    private static final String MAGIC = "videocall-trusted-peers\t2\n";
    private static final String OLD_MAGIC = "videocall-trusted-peers\t1\n";
    private static int passed;
    private static int failed;
    private static Path root;
    private static int directoryCounter;

    private TrustedPeersCheck() {
    }

    public static void main(String[] args) throws Exception {
        root = Files.createTempDirectory("trust-java-check");
        try {
            validation();
            pairingAndRestart();
            publicKeys();
            names();
            successTimes();
            revocation();
            repairBoundaries();
            forgetting();
            keyChange();
            reproduction();
            readsVerify();
            staleWriters();
            strictParsing();
            oldFormat();
            atomicity();
            capacity();
        } finally {
            deleteTree(root.toFile());
        }
        System.out.println("TrustedPeers checks: " + passed + " passed, " + failed + " failed");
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
        void run() throws TrustedPeersException;
    }

    private static void expectError(TrustedPeersError kind, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (TrustedPeersException error) {
            check(error.kind() == kind, label + ": expected " + kind + ", got " + error.kind());
        }
    }

    /** 临时软件密钥：真实 P256 点；secretHex 只用来确认私钥标量没有被写进文件。 */
    private static final class Synthetic {
        final DeviceKeyPublic key;
        final KeyPair pair;
        final String secretHex;

        Synthetic(DeviceKeyPublic key, KeyPair pair, String secretHex) {
            this.key = key;
            this.pair = pair;
            this.secretHex = secretHex;
        }

        String id() {
            return hex(key.fingerprint());
        }

        String publicHex() {
            return hex(key.x963());
        }

        byte[] sign(byte[] data) throws Exception {
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(pair.getPrivate());
            signer.update(data);
            return signer.sign();
        }
    }

    private static Synthetic synthetic() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        ECPublicKey publicKey = (ECPublicKey) pair.getPublic();
        byte[] x963 = new byte[DeviceKeyPublic.X963_LENGTH];
        x963[0] = 0x04;
        System.arraycopy(fixed32(publicKey.getW().getAffineX()), 0, x963, 1, 32);
        System.arraycopy(fixed32(publicKey.getW().getAffineY()), 0, x963, 33, 32);
        DeviceKeyPublic parsed = DeviceKeyPublic.parse(x963);
        if (parsed == null) throw new IllegalStateException("synthetic key rejected");
        return new Synthetic(parsed, pair, hex(fixed32(((ECPrivateKey) pair.getPrivate()).getS())));
    }

    /** 另一把从未配对过的临时钥匙；密钥生成失败是测试自身的问题，按运行时错误抛出。 */
    private static DeviceKeyPublic unknownKey() {
        try {
            return synthetic().key;
        } catch (Exception error) {
            throw new IllegalStateException("cannot generate a synthetic key", error);
        }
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

    private static byte[] unhex(String text) {
        byte[] bytes = new byte[text.length() / 2];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) ((Character.digit(text.charAt(index * 2), 16) << 4)
                | Character.digit(text.charAt(index * 2 + 1), 16));
        }
        return bytes;
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    private static File freshDirectory(String name) {
        File directory = new File(root.toFile(), name + "-" + (directoryCounter++));
        if (!directory.mkdir()) throw new IllegalStateException("cannot create test directory");
        return directory;
    }

    private static File storeFile(File directory) {
        return new File(directory, TrustedPeers.FILE_NAME);
    }

    private static byte[] readStore(File directory) throws Exception {
        return Files.readAllBytes(storeFile(directory).toPath());
    }

    private static void writeStore(File directory, byte[] content) throws Exception {
        Files.write(storeFile(directory).toPath(), content);
    }

    private static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static List<String> names(File directory) {
        String[] entries = directory.list();
        List<String> sorted = new ArrayList<>(Arrays.asList(entries == null ? new String[0] : entries));
        Collections.sort(sorted);
        return sorted;
    }

    private static List<String> onlyStore() {
        return Collections.singletonList(TrustedPeers.FILE_NAME);
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (file.exists() && !file.delete()) file.deleteOnExit();
    }

    private static List<String> ids(List<TrustedPeers.Peer> peers) {
        List<String> ids = new ArrayList<>();
        for (TrustedPeers.Peer peer : peers) ids.add(peer.fingerprintHex());
        return ids;
    }

    private static String peerLine(String id, String publicKeyHex, long paired, long last, long revoked,
                                   String name) {
        return "peer\t" + id + "\t" + publicKeyHex + "\t" + paired + "\t" + last + "\t" + revoked + "\t"
            + name + "\n";
    }

    /** 对被测记录层独立算一遍指纹：SHA256(X9.63)。 */
    private static String independentFingerprint(DeviceKeyPublic key) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(key.x963()));
    }

    /** 一个长度正确但不在曲线上的 65 字节值的十六进制；用于确认加载时校验曲线。 */
    private static String offCurveHex(Synthetic synthetic) {
        byte[] candidate = synthetic.key.x963();
        for (int bit = 0; bit < 8; bit++) {
            byte[] flipped = candidate.clone();
            flipped[flipped.length - 1] ^= (byte) (1 << bit);
            if (DeviceKeyPublic.parse(flipped) == null) return hex(flipped);
        }
        throw new IllegalStateException("cannot build an off-curve value");
    }

    // MARK: - 入参校验

    private static void validation() throws Exception {
        File directory = freshDirectory("validation");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic synthetic = synthetic();

        expectError(TrustedPeersError.INVALID_DIRECTORY, "null directory",
            () -> new TrustedPeers(null));
        File plainFile = new File(directory, "plain");
        Files.write(plainFile.toPath(), new byte[] {1});
        expectError(TrustedPeersError.INVALID_DIRECTORY, "file as directory",
            () -> new TrustedPeers(plainFile));
        expectError(TrustedPeersError.INVALID_DIRECTORY, "missing directory",
            () -> new TrustedPeers(new File(directory, "missing")));

        expectError(TrustedPeersError.INVALID_KEY, "pair null key", () -> peers.pair(null, "Mac", 1));
        expectError(TrustedPeersError.INVALID_KEY, "repair null key", () -> peers.repair(null, "Mac", 1));
        expectError(TrustedPeersError.INVALID_KEY, "rename null key", () -> peers.rename(null, "Mac"));
        expectError(TrustedPeersError.INVALID_KEY, "success null key", () -> peers.recordSuccess(null, 1));
        expectError(TrustedPeersError.INVALID_KEY, "revoke null key", () -> peers.revoke(null, 1));
        expectError(TrustedPeersError.INVALID_KEY, "forget null key", () -> peers.forget(null));
        check(peers.find(null) == null, "find null key is unknown");
        check(!peers.isTrusted(null), "null key is not trusted");
        check(peers.findByName(null).isEmpty(), "null name matches nothing");

        String[] invalidNames = {"", null, repeat("n", 129), "a\tb", "a\nb", "a\u0000b", "a\u0007b",
            "a\u0085b", "a​b", "a‮b", "a﻿b"};
        for (String name : invalidNames) {
            String shown = name == null ? "null" : "length " + name.length();
            expectError(TrustedPeersError.INVALID_NAME, "pair invalid name " + shown,
                () -> peers.pair(synthetic.key, name, 1));
            expectError(TrustedPeersError.INVALID_NAME, "repair invalid name " + shown,
                () -> peers.repair(synthetic.key, name, 1));
            expectError(TrustedPeersError.INVALID_NAME, "rename invalid name " + shown,
                () -> peers.rename(synthetic.key, name));
        }

        expectError(TrustedPeersError.INVALID_TIME, "pair negative time",
            () -> peers.pair(synthetic.key, "Mac", -1));
        expectError(TrustedPeersError.INVALID_TIME, "repair negative time",
            () -> peers.repair(synthetic.key, "Mac", -1));
        expectError(TrustedPeersError.INVALID_TIME, "revoke negative time", () -> peers.revoke(synthetic.key, -1));
        expectError(TrustedPeersError.INVALID_TIME, "revoke all negative time", () -> peers.revokeAll(-1));
        expectError(TrustedPeersError.NOT_FOUND, "repair unknown key",
            () -> peers.repair(synthetic.key, "Mac", 1));

        check(peers.list().isEmpty(), "rejected calls leave no record");
        check(peers.generation() == 0, "rejected calls do not advance generation");
        check(!storeFile(directory).exists(), "rejected calls write no store file");

        // 名称边界：128 个标量、含空格和非 ASCII 都接受，并原样保存。
        peers.pair(synthetic.key, repeat("名", 128), 1);
        check(new TrustedPeers(directory).find(synthetic.key).name().equals(repeat("名", 128)),
            "128 scalar name round-trips");
    }

    // MARK: - 配对、重启与落盘内容

    private static void pairingAndRestart() throws Exception {
        File directory = freshDirectory("pairing");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic mac = synthetic();
        Synthetic other = synthetic();

        check(peers.list().isEmpty(), "new store is empty");
        check(peers.generation() == 0, "new store generation is 0");
        check(names(directory).isEmpty(), "opening an empty store writes nothing");
        check(peers.find(mac.key) == null, "unknown key is not found");
        check(!peers.isTrusted(mac.key), "unknown key is not trusted");

        long pairedAt = 1_700_000_000_000L;
        TrustedPeers.Peer first = peers.pair(mac.key, "Mac Studio", pairedAt);
        check(first.name().equals("Mac Studio"), "paired name kept");
        check(first.pairedAtMs() == pairedAt, "paired time kept");
        check(first.lastSuccessAtMs() == 0, "pairing does not count as a success");
        check(!first.isRevoked() && first.revokedAtMs() == 0, "new record is not revoked");
        check(first.fingerprintHex().equals(independentFingerprint(mac.key)),
            "record is indexed by SHA256 of the presented public key");
        check(Arrays.equals(first.fingerprint(), mac.key.fingerprint()), "fingerprint bytes match the key");
        check(first.fingerprint() != first.fingerprint(), "fingerprint bytes are copied out");

        byte[] exposed = first.fingerprint();
        exposed[0] ^= 0x01;
        check(Arrays.equals(first.fingerprint(), mac.key.fingerprint()), "record fingerprint is immutable");

        check(peers.isTrusted(mac.key), "paired key is trusted");
        check(peers.find(mac.key).equals(first), "find returns the paired record");
        check(!peers.isTrusted(other.key), "another key is not trusted");
        check(peers.list().size() == 1, "one record stored");
        check(peers.generation() == 1, "first write is generation 1");

        String expected = MAGIC + "generation\t1\npeers\t1\n"
            + peerLine(mac.id(), mac.publicHex(), pairedAt, 0, 0, "Mac Studio") + "end\n";
        String text = utf8(readStore(directory));
        check(text.equals(expected), "file content is exactly the documented format: " + text);
        check(names(directory).equals(onlyStore()), "only the store file exists after pairing");
        check(text.contains(mac.publicHex()), "confirmed public key is persisted");
        check(!text.toLowerCase().contains(mac.secretHex), "private key scalar is not persisted");
        check(!text.contains("private") && !text.contains("secret") && !text.contains("x963"),
            "no private key or credential fields in the file");
        check(!text.contains("127.0.0.1") && !text.contains("::1") && !text.contains("token"),
            "no address or credential values in the file");

        TrustedPeers reopened = new TrustedPeers(directory);
        check(reopened.list().equals(peers.list()), "records survive restart");
        check(reopened.find(mac.key).name().equals("Mac Studio"), "name survives restart");
        check(reopened.generation() == 1, "restart does not rewrite the file");
        check(Arrays.equals(readStore(directory), bytes(expected)), "restart leaves the file byte-identical");

        byte[] before = readStore(directory);
        long generation = peers.generation();
        expectError(TrustedPeersError.ALREADY_PAIRED, "pair an active key again",
            () -> peers.pair(mac.key, "Other", 5));
        expectError(TrustedPeersError.ALREADY_PAIRED, "repair an active key",
            () -> peers.repair(mac.key, "Other", 5));
        check(peers.list().equals(reopened.list()), "refused pairing leaves records unchanged");
        check(peers.generation() == generation, "refused pairing does not advance generation");
        check(Arrays.equals(readStore(directory), before), "refused pairing does not rewrite the file");
    }

    // MARK: - 已确认公钥的持久化与读取

    private static void publicKeys() throws Exception {
        File directory = freshDirectory("public-keys");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        TrustedPeers.Peer first = peers.pair(a.key, "A", 100);
        TrustedPeers.Peer second = peers.pair(b.key, "B", 200);
        check(first.publicKey().equals(a.key), "record exposes the confirmed public key");
        check(Arrays.equals(first.publicKey().x963(), a.key.x963()), "public key bytes are the X9.63 encoding");
        check(first.publicKey().x963().length == DeviceKeyPublic.X963_LENGTH, "public key is 65 bytes");
        check(first.publicKey().x963()[0] == 0x04, "public key is uncompressed");
        check(second.publicKey().equals(b.key) && !second.publicKey().equals(a.key),
            "each record keeps its own public key");

        byte[] exposed = first.publicKey().x963();
        exposed[0] = 0x03;
        check(Arrays.equals(first.publicKey().x963(), a.key.x963()), "public key bytes are copied out");
        check(first.publicKey() == first.publicKey(), "public key object is stable");

        // 改名、记成功、撤销、重配都不换公钥。
        peers.recordSuccess(a.key, 150);
        peers.rename(a.key, "A2");
        peers.revoke(a.key, 300);
        peers.repair(a.key, "A3", 301);
        check(peers.find(a.key).publicKey().equals(a.key), "mutations keep the confirmed public key");

        // 重启后离线验签：不依赖对端再次提供公钥。
        TrustedPeers reopened = new TrustedPeers(directory);
        TrustedPeers.Peer stored = reopened.find(a.key);
        check(stored.publicKey().equals(a.key), "public key survives restart");
        check(Arrays.equals(stored.publicKey().fingerprint(), a.key.fingerprint()), "stored key fingerprint matches");
        check(stored.fingerprintHex().equals(independentFingerprint(a.key)),
            "stored fingerprint is the digest of the stored public key");

        byte[] challenge = bytes("offline-challenge-1");
        byte[] signature = a.sign(challenge);
        check(stored.publicKey().verify(signature, challenge), "stored public key verifies a real signature");
        check(!stored.publicKey().verify(signature, bytes("offline-challenge-2")),
            "stored public key rejects a signature over other data");
        check(!stored.publicKey().verify(a.sign(bytes("other")), challenge),
            "stored public key rejects another signature");
        check(!stored.publicKey().verify(new byte[] {0x30, 0x06}, challenge),
            "stored public key rejects a malformed signature");
        check(!reopened.find(b.key).publicKey().verify(signature, challenge),
            "another record's public key does not verify this signature");

        String text = utf8(readStore(directory));
        check(text.contains(a.publicHex()) && text.contains(b.publicHex()), "both public keys are on disk");
        check(!text.toLowerCase().contains(a.secretHex) && !text.toLowerCase().contains(b.secretHex),
            "no private key scalar is on disk");
        check(!text.contains(a.id().toUpperCase()) && text.contains(a.id()), "hex fields are lowercase");

        // 忘记后重新配对：公钥以新确认的那把为准。
        Synthetic replacement = synthetic();
        peers.forget(a.key);
        peers.pair(replacement.key, "A", 400);
        check(peers.find(replacement.key).publicKey().equals(replacement.key), "re-paired record keeps the new key");
        check(new TrustedPeers(directory).find(replacement.key).publicKey().equals(replacement.key),
            "re-paired public key survives restart");
    }

    // MARK: - 名称

    private static void names() throws Exception {
        File directory = freshDirectory("names");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();
        Synthetic c = synthetic();

        peers.pair(a.key, "Mac", 10);
        peers.pair(b.key, "Mac", 20);
        peers.pair(c.key, "Mac mini", 30);
        check(peers.list().size() == 3, "duplicate names are separate records");

        List<TrustedPeers.Peer> sameName = peers.findByName("Mac");
        check(sameName.size() == 2, "duplicate name returns two records");
        check(sameName.get(0).name().equals("Mac") && sameName.get(1).name().equals("Mac"),
            "both duplicates carry the name");
        check(!sameName.get(0).fingerprintHex().equals(sameName.get(1).fingerprintHex()),
            "duplicate names have different fingerprints");
        List<String> expectedIds = new ArrayList<>(Arrays.asList(a.id(), b.id()));
        Collections.sort(expectedIds);
        check(ids(sameName).equals(expectedIds), "name lookup is ordered by fingerprint");
        List<String> sorted = ids(peers.list());
        List<String> expectedOrder = new ArrayList<>(sorted);
        Collections.sort(expectedOrder);
        check(sorted.equals(expectedOrder), "list is ordered by fingerprint");
        check(peers.findByName("Mac mini").size() == 1, "unique name returns one record");
        check(peers.findByName("nothing").isEmpty(), "unknown name returns nothing");
        check(peers.find(a.key).pairedAtMs() == 10 && peers.find(b.key).pairedAtMs() == 20,
            "same name does not merge pairing times");

        long generation = peers.generation();
        byte[] before = readStore(directory);
        TrustedPeers.Peer unchanged = peers.rename(a.key, "Mac");
        check(unchanged.name().equals("Mac"), "rename to the same name returns the record");
        check(peers.generation() == generation, "same-name rename does not write");
        check(Arrays.equals(readStore(directory), before), "same-name rename leaves the file alone");

        TrustedPeers.Peer renamed = peers.rename(a.key, "Mac mini");
        check(renamed.name().equals("Mac mini"), "rename applied");
        check(renamed.pairedAtMs() == 10 && renamed.lastSuccessAtMs() == 0 && !renamed.isRevoked(),
            "rename keeps times and state");
        check(peers.findByName("Mac mini").size() == 2, "rename may duplicate another name");
        check(peers.findByName("Mac").size() == 1, "old name no longer matches");
        check(peers.find(b.key).name().equals("Mac"), "the other record keeps its name");

        expectError(TrustedPeersError.NOT_FOUND, "rename unknown key", () -> peers.rename(unknownKey(), "X"));
        expectError(TrustedPeersError.INVALID_NAME, "rename to empty", () -> peers.rename(b.key, ""));
        expectError(TrustedPeersError.INVALID_NAME, "rename to control", () -> peers.rename(b.key, "a\nb"));

        String spaced = "  书房 Mac mini  ";
        peers.rename(c.key, spaced);
        TrustedPeers reopened = new TrustedPeers(directory);
        check(reopened.find(c.key).name().equals(spaced), "spaces and non-ASCII survive restart");
        check(reopened.list().equals(peers.list()), "rename survives restart");
    }

    // MARK: - 最近成功时间

    private static void successTimes() throws Exception {
        File directory = freshDirectory("success");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic mac = synthetic();

        peers.pair(mac.key, "Mac", 1000);
        check(peers.recordSuccess(mac.key, 1500).lastSuccessAtMs() == 1500, "success time recorded");

        long generation = peers.generation();
        byte[] before = readStore(directory);
        check(peers.recordSuccess(mac.key, 1400).lastSuccessAtMs() == 1500, "earlier time does not go backwards");
        check(peers.recordSuccess(mac.key, 1500).lastSuccessAtMs() == 1500, "same time is a no-op");
        check(peers.generation() == generation, "no-op success does not write");
        check(Arrays.equals(readStore(directory), before), "no-op success leaves the file alone");

        check(peers.recordSuccess(mac.key, 2000).lastSuccessAtMs() == 2000, "later time advances");
        check(peers.recordSuccess(mac.key, 2000).pairedAtMs() == 1000, "success keeps pairing time");
        expectError(TrustedPeersError.INVALID_TIME, "success before pairing", () -> peers.recordSuccess(mac.key, 999));
        expectError(TrustedPeersError.INVALID_TIME, "negative success time", () -> peers.recordSuccess(mac.key, -1));
        expectError(TrustedPeersError.NOT_FOUND, "success for unknown key",
            () -> peers.recordSuccess(unknownKey(), 3000));
        check(peers.find(mac.key).lastSuccessAtMs() == 2000, "rejected calls keep the success time");

        check(new TrustedPeers(directory).find(mac.key).lastSuccessAtMs() == 2000, "success time survives restart");

        peers.recordSuccess(mac.key, Long.MAX_VALUE);
        check(new TrustedPeers(directory).find(mac.key).lastSuccessAtMs() == Long.MAX_VALUE,
            "large success time survives restart");
        check(peers.recordSuccess(mac.key, 1000).lastSuccessAtMs() == Long.MAX_VALUE, "large time stays monotonic");
    }

    // MARK: - 撤销与重配

    private static void revocation() throws Exception {
        File directory = freshDirectory("revocation");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        peers.pair(a.key, "A", 100);
        peers.pair(b.key, "B", 200);
        peers.recordSuccess(a.key, 150);

        TrustedPeers.Peer revoked = peers.revoke(a.key, 300);
        check(revoked.isRevoked() && revoked.revokedAtMs() == 300, "revoke marks the record");
        check(revoked.name().equals("A") && revoked.pairedAtMs() == 100 && revoked.lastSuccessAtMs() == 150,
            "revoke keeps name and times");
        check(!peers.isTrusted(a.key), "revoked key is not trusted");
        check(peers.isTrusted(b.key), "other key stays trusted");
        check(peers.list().size() == 2, "revoke keeps the record");

        long generation = peers.generation();
        byte[] before = readStore(directory);
        check(peers.revoke(a.key, 400).revokedAtMs() == 300, "second revoke is idempotent");
        check(peers.generation() == generation, "second revoke does not write");
        check(Arrays.equals(readStore(directory), before), "second revoke leaves the file alone");

        expectError(TrustedPeersError.REVOKED, "success on revoked", () -> peers.recordSuccess(a.key, 500));
        expectError(TrustedPeersError.REVOKED, "rename revoked", () -> peers.rename(a.key, "A2"));
        // 普通配对不能复活已撤销的记录，不论时间。
        expectError(TrustedPeersError.REVOKED, "pair revoked earlier", () -> peers.pair(a.key, "A", 150));
        expectError(TrustedPeersError.REVOKED, "pair revoked equal", () -> peers.pair(a.key, "A", 300));
        expectError(TrustedPeersError.REVOKED, "pair revoked later", () -> peers.pair(a.key, "A", 900));
        expectError(TrustedPeersError.REVOKED, "pair revoked renamed", () -> peers.pair(a.key, "A2", 900));
        expectError(TrustedPeersError.NOT_FOUND, "revoke unknown", () -> peers.revoke(unknownKey(), 1));
        expectError(TrustedPeersError.INVALID_TIME, "zero is the active sentinel", () -> peers.revoke(b.key, 0));
        expectError(TrustedPeersError.INVALID_TIME, "zero cannot revoke all", () -> peers.revokeAll(0));
        check(peers.isTrusted(b.key), "invalid revocation did not modify active peer");
        expectError(TrustedPeersError.INVALID_TIME, "revoke negative", () -> peers.revoke(b.key, -1));
        check(peers.find(a.key).lastSuccessAtMs() == 150 && peers.find(a.key).name().equals("A")
                && peers.find(a.key).revokedAtMs() == 300,
            "refused calls leave the revoked record alone");
        check(peers.generation() == generation, "refused calls do not advance generation");
        check(Arrays.equals(readStore(directory), before), "refused calls do not rewrite the file");
        check(peers.isTrusted(b.key), "refused calls leave the other record alone");

        TrustedPeers restarted = new TrustedPeers(directory);
        check(restarted.find(a.key).isRevoked() && restarted.find(a.key).revokedAtMs() == 300,
            "revocation survives restart");
        check(!restarted.isTrusted(a.key), "revoked key is not trusted after restart");
        expectError(TrustedPeersError.REVOKED, "success on revoked after restart",
            () -> restarted.recordSuccess(a.key, 600));
        expectError(TrustedPeersError.REVOKED, "pair on revoked after restart",
            () -> restarted.pair(a.key, "A", 600));

        // 显式重配：确认时间严格晚于撤销时间。
        expectError(TrustedPeersError.INVALID_TIME, "repair before revocation", () -> peers.repair(a.key, "A", 299));
        expectError(TrustedPeersError.INVALID_TIME, "repair at revocation", () -> peers.repair(a.key, "A", 300));
        check(peers.find(a.key).isRevoked(), "refused repair leaves the record revoked");
        TrustedPeers.Peer repaired = peers.repair(a.key, "A", 301);
        check(!repaired.isRevoked() && repaired.revokedAtMs() == 0, "explicit repair clears revocation");
        check(repaired.pairedAtMs() == 301 && repaired.lastSuccessAtMs() == 0, "repair resets times");
        check(repaired.publicKey().equals(a.key), "repair keeps the confirmed public key");
        check(peers.isTrusted(a.key), "repaired key is trusted");
        check(new TrustedPeers(directory).find(a.key).pairedAtMs() == 301, "repair survives restart");
        expectError(TrustedPeersError.ALREADY_PAIRED, "repair an active record",
            () -> peers.repair(a.key, "A", 400));
        expectError(TrustedPeersError.ALREADY_PAIRED, "pair an active record",
            () -> peers.pair(a.key, "A", 400));

        check(peers.revokeAll(800) == 2, "revoke all counts the active records");
        check(peers.find(a.key).revokedAtMs() == 800 && peers.find(b.key).revokedAtMs() == 800,
            "revoke all marks every record");
        check(!peers.isTrusted(a.key) && !peers.isTrusted(b.key), "nothing is trusted after revoke all");
        generation = peers.generation();
        check(peers.revokeAll(900) == 0, "revoke all again counts zero");
        check(peers.generation() == generation, "revoke all with nothing to do does not write");
        expectError(TrustedPeersError.INVALID_TIME, "revoke all negative", () -> peers.revokeAll(-1));

        TrustedPeers afterAll = new TrustedPeers(directory);
        check(afterAll.find(a.key).isRevoked() && afterAll.find(b.key).isRevoked(),
            "revoke all survives restart");
        expectError(TrustedPeersError.REVOKED, "success after revoke all and restart",
            () -> afterAll.recordSuccess(a.key, 1000));
        expectError(TrustedPeersError.REVOKED, "rename after revoke all and restart",
            () -> afterAll.rename(b.key, "B2"));
        expectError(TrustedPeersError.REVOKED, "pair after revoke all and restart",
            () -> afterAll.pair(a.key, "A", 1000));
        check(afterAll.list().size() == 2, "revoke all keeps both records");
    }

    // MARK: - 重配边界

    private static void repairBoundaries() throws Exception {
        File directory = freshDirectory("repair");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        expectError(TrustedPeersError.NOT_FOUND, "repair unknown key", () -> peers.repair(a.key, "A", 1));
        peers.pair(a.key, "A", 10);
        peers.pair(b.key, "B", 10);
        expectError(TrustedPeersError.ALREADY_PAIRED, "repair active key", () -> peers.repair(a.key, "A", 20));
        check(peers.generation() == 2, "refused repairs do not write");

        peers.recordSuccess(a.key, 30);
        peers.revoke(a.key, 50);
        byte[] before = readStore(directory);
        long generation = peers.generation();

        for (long start : new long[]{49,50,61}) {
            expectError(TrustedPeersError.INVALID_TIME, "repair with invalid start",
                () -> peers.repair(a.key,"A",60,start));
            check(Arrays.equals(readStore(directory),before),"invalid start cannot change record");
        }
        long[] notLater = {0, 1, 10, 49, 50};
        for (long nowMs : notLater) {
            expectError(TrustedPeersError.INVALID_TIME, "repair at " + nowMs,
                () -> peers.repair(a.key, "A", nowMs));
            check(peers.find(a.key).isRevoked() && peers.find(a.key).revokedAtMs() == 50,
                "repair at " + nowMs + " leaves the record revoked");
            check(peers.generation() == generation, "repair at " + nowMs + " does not advance generation");
            check(Arrays.equals(readStore(directory), before), "repair at " + nowMs + " does not rewrite the file");
        }
        expectError(TrustedPeersError.INVALID_TIME, "repair negative", () -> peers.repair(a.key, "A", -1));

        TrustedPeers.Peer repaired = peers.repair(a.key, "A renamed", 51);
        check(repaired.name().equals("A renamed"), "repair may rename");
        check(repaired.pairedAtMs() == 51 && repaired.lastSuccessAtMs() == 0, "repair resets pairing and success times");
        check(!repaired.isRevoked() && repaired.revokedAtMs() == 0, "repair clears revocation");
        check(repaired.fingerprintHex().equals(a.id()) && repaired.publicKey().equals(a.key),
            "repair keeps fingerprint and public key");
        check(peers.findByName("A").isEmpty() && peers.findByName("A renamed").size() == 1,
            "old name no longer matches after repair");
        check(peers.find(b.key).pairedAtMs() == 10 && !peers.find(b.key).isRevoked(),
            "repair does not touch the other record");

        // 再撤销一次：必须晚于新的撤销时间，旧的确认时间不算。
        peers.revoke(a.key, 100);
        expectError(TrustedPeersError.INVALID_TIME, "repair at an older confirmation", () -> peers.repair(a.key, "A", 60));
        expectError(TrustedPeersError.INVALID_TIME, "repair at the new revocation", () -> peers.repair(a.key, "A", 100));
        check(peers.repair(a.key, "A", 101).pairedAtMs() == 101, "repair after the new revocation");
        peers.revoke(a.key, Long.MAX_VALUE - 1);
        expectError(TrustedPeersError.INVALID_TIME, "repair one millisecond before the largest time",
            () -> peers.repair(a.key, "A", Long.MAX_VALUE - 1));
        check(peers.repair(a.key, "A", Long.MAX_VALUE).pairedAtMs() == Long.MAX_VALUE,
            "repair at the largest time");

        // 名字不是身份：另一把同名钥匙的重配落在未知指纹上。
        Synthetic sameName = synthetic();
        peers.revoke(a.key, 200);
        expectError(TrustedPeersError.NOT_FOUND, "repair a different key with the same name",
            () -> peers.repair(sameName.key, "A", 300));
        check(peers.find(a.key).isRevoked(), "the revoked record is unchanged");
        check(peers.find(sameName.key) == null, "no record is created by a refused repair");

        // 全部撤销后逐台重配，各自都要晚于撤销时间。
        peers.repair(a.key, "A", 201);
        peers.rename(b.key, "B2");
        check(peers.revokeAll(400) == 2, "revoke all for repair");
        expectError(TrustedPeersError.INVALID_TIME, "repair at revoke-all time", () -> peers.repair(a.key, "A", 400));
        expectError(TrustedPeersError.INVALID_TIME, "repair at revoke-all time for the other",
            () -> peers.repair(b.key, "B", 400));
        peers.repair(a.key, "A", 401);
        peers.repair(b.key, "B", 401);
        check(peers.isTrusted(a.key) && peers.isTrusted(b.key), "both records repaired");

        TrustedPeers reopened = new TrustedPeers(directory);
        check(reopened.find(a.key).pairedAtMs() == 401 && reopened.find(b.key).pairedAtMs() == 401,
            "repairs survive restart");
        byte[] challenge = bytes("after-repair");
        check(reopened.find(a.key).publicKey().verify(a.sign(challenge), challenge),
            "repaired record still verifies signatures after restart");

        // 忘记之后不再需要 repair：普通配对就是新记录。
        check(peers.forget(a.key), "forget the revoked-then-repaired record");
        check(peers.pair(a.key, "A", 1).pairedAtMs() == 1, "pair after forget is a fresh record");
    }

    // MARK: - 忘记

    private static void forgetting() throws Exception {
        File directory = freshDirectory("forgetting");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();
        Synthetic c = synthetic();

        peers.pair(a.key, "A", 100);
        peers.pair(b.key, "B", 200);
        peers.pair(c.key, "C", 300);
        peers.recordSuccess(a.key, 150);
        peers.revoke(c.key, 350);
        byte[] oldContent = readStore(directory);

        check(peers.forget(a.key), "forget removes an active record");
        check(peers.find(a.key) == null && !peers.isTrusted(a.key), "forgotten key is unknown");
        check(peers.list().size() == 2, "forget removes exactly one record");

        long generation = peers.generation();
        byte[] before = readStore(directory);
        check(!peers.forget(a.key), "forgetting twice returns false");
        check(peers.generation() == generation, "forgetting an unknown key does not write");
        check(Arrays.equals(readStore(directory), before), "forgetting an unknown key leaves the file alone");

        TrustedPeers restarted = new TrustedPeers(directory);
        check(restarted.find(a.key) == null, "forgotten record does not come back after restart");
        check(restarted.list().size() == 2, "remaining records survive restart");

        check(peers.forget(c.key), "forget removes a revoked record");
        check(peers.list().size() == 1 && peers.find(b.key) != null, "only the remaining record is left");

        check(peers.forgetAll() == 1, "forget all removes the last record");
        check(peers.list().isEmpty(), "forget all empties the store");
        check(utf8(readStore(directory)).contains("peers\t0\n"), "forget all persists an empty list");
        check(peers.generation() == generation + 2, "each removal advanced the generation");

        TrustedPeers emptied = new TrustedPeers(directory);
        check(emptied.list().isEmpty(), "empty store survives restart");
        check(emptied.find(a.key) == null && emptied.find(b.key) == null && emptied.find(c.key) == null,
            "no forgotten key is known after restart");
        check(!emptied.isTrusted(a.key) && !emptied.isTrusted(b.key) && !emptied.isTrusted(c.key),
            "no forgotten key is trusted after restart");

        generation = emptied.generation();
        check(emptied.forgetAll() == 0, "forget all on an empty store counts zero");
        check(emptied.generation() == generation, "forget all on an empty store does not write");
        check(!emptied.forget(a.key), "forget on an empty store returns false");

        // 忘记后再配对是全新的记录，不带旧历史。
        TrustedPeers.Peer fresh = emptied.pair(a.key, "A", 1000);
        check(fresh.pairedAtMs() == 1000 && fresh.lastSuccessAtMs() == 0 && !fresh.isRevoked(),
            "re-pairing a forgotten key starts from a fresh record");

        // 崩溃残留的临时文件带着旧内容：从不读取，也不会让旧记录复活。
        Files.write(new File(directory, TrustedPeers.TEMP_NAME).toPath(), oldContent);
        TrustedPeers afterLeftover = new TrustedPeers(directory);
        check(afterLeftover.list().size() == 1 && afterLeftover.find(a.key).pairedAtMs() == 1000,
            "leftover temp file with old records is ignored");
        check(afterLeftover.find(b.key) == null && afterLeftover.find(c.key) == null,
            "old records in a leftover temp file are not resurrected");
        check(!new File(directory, TrustedPeers.TEMP_NAME).exists(), "leftover temp file is removed on open");

        // 只有残留临时文件、没有记录文件：按空记录打开，旧内容不复活。
        File tempOnlyDirectory = freshDirectory("temp-only");
        Files.write(new File(tempOnlyDirectory, TrustedPeers.TEMP_NAME).toPath(), oldContent);
        TrustedPeers tempOnly = new TrustedPeers(tempOnlyDirectory);
        check(tempOnly.list().isEmpty() && tempOnly.generation() == 0,
            "a leftover temp file without a store file is not a store");
        check(!tempOnly.isTrusted(a.key) && !tempOnly.isTrusted(b.key) && !tempOnly.isTrusted(c.key),
            "old records in a lone temp file are not trusted");
        check(names(tempOnlyDirectory).isEmpty(), "lone leftover temp file is removed on open");

        // 其他名字的旧副本同样不是记录来源。
        Files.write(new File(directory, TrustedPeers.FILE_NAME + ".bak").toPath(), oldContent);
        TrustedPeers afterCopy = new TrustedPeers(directory);
        check(afterCopy.list().size() == 1 && afterCopy.find(b.key) == null,
            "a backup copy of the old file is not read");
        check(names(directory).equals(Arrays.asList(TrustedPeers.FILE_NAME, TrustedPeers.FILE_NAME + ".bak")),
            "opening does not touch unrelated files");
    }

    // MARK: - 换钥

    private static void keyChange() throws Exception {
        File directory = freshDirectory("key-change");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic oldKey = synthetic();
        Synthetic newKey = synthetic();

        peers.pair(oldKey.key, "Mac", 100);
        peers.recordSuccess(oldKey.key, 150);
        byte[] before = readStore(directory);
        long generation = peers.generation();

        // 同一台电脑换了钥匙：对端用新钥匙来的一切操作都落在未知指纹上，旧记录不动。
        check(peers.find(newKey.key) == null, "changed key is unknown");
        check(!peers.isTrusted(newKey.key), "changed key is not trusted");
        check(peers.findByName("Mac").size() == 1, "name alone does not identify the changed key");
        expectError(TrustedPeersError.NOT_FOUND, "success with changed key",
            () -> peers.recordSuccess(newKey.key, 200));
        expectError(TrustedPeersError.NOT_FOUND, "rename with changed key",
            () -> peers.rename(newKey.key, "Mac"));
        expectError(TrustedPeersError.NOT_FOUND, "revoke with changed key",
            () -> peers.revoke(newKey.key, 200));
        expectError(TrustedPeersError.NOT_FOUND, "repair with changed key",
            () -> peers.repair(newKey.key, "Mac", 200));
        check(!peers.forget(newKey.key), "forget with changed key returns false");
        check(peers.generation() == generation, "changed key does not advance generation");
        check(Arrays.equals(readStore(directory), before), "changed key does not rewrite the file");
        TrustedPeers.Peer kept = peers.find(oldKey.key);
        check(kept.name().equals("Mac") && kept.pairedAtMs() == 100 && kept.lastSuccessAtMs() == 150
                && !kept.isRevoked(),
            "old record is untouched by the changed key");

        // 没有任何接口能在已有记录上替换指纹或公钥；新钥匙只能经显式配对成为另一条记录。
        TrustedPeers.Peer second = peers.pair(newKey.key, "Mac", 300);
        check(second.fingerprintHex().equals(newKey.id()), "new key gets its own record");
        check(second.publicKey().equals(newKey.key), "new record stores the new public key");
        check(peers.list().size() == 2, "new key does not replace the old record");
        check(peers.findByName("Mac").size() == 2, "both keys share the name without merging");
        check(peers.find(oldKey.key).pairedAtMs() == 100 && peers.find(oldKey.key).lastSuccessAtMs() == 150,
            "old record keeps its history after the new key pairs");
        check(peers.find(oldKey.key).publicKey().equals(oldKey.key), "old record keeps its public key");

        peers.revoke(newKey.key, 400);
        check(!peers.isTrusted(newKey.key) && peers.isTrusted(oldKey.key),
            "revoking the new key does not revoke the old one");
        expectError(TrustedPeersError.REVOKED, "changed key cannot pair its way back",
            () -> peers.pair(newKey.key, "Mac", 500));
        check(peers.repair(newKey.key, "Mac", 401).pairedAtMs() == 401, "changed key repairs explicitly");
        check(peers.find(oldKey.key).lastSuccessAtMs() == 150 && peers.isTrusted(oldKey.key),
            "old record is still untouched");
        check(peers.forget(newKey.key), "forget the new key");
        check(peers.list().size() == 1 && peers.isTrusted(oldKey.key), "old record is intact after forgetting the new key");
        check(new TrustedPeers(directory).list().equals(peers.list()), "key-change state survives restart");

        // 记录里的指纹就是配对时那把公钥的摘要。
        TrustedPeers.Peer stored = new TrustedPeers(directory).find(oldKey.key);
        check(stored.fingerprintHex().equals(independentFingerprint(oldKey.key)),
            "stored fingerprint is the digest of the confirmed key");
        check(stored.publicKey().equals(oldKey.key), "stored public key is the confirmed key");
        check(!stored.fingerprintHex().equals(independentFingerprint(newKey.key)),
            "stored fingerprint does not match the changed key");
    }

    // MARK: - 复现：旧实例读取与撤销后配对

    private static void reproduction() throws Exception {
        File directory = freshDirectory("reproduction");
        TrustedPeers a = new TrustedPeers(directory);
        Synthetic mac = synthetic();

        a.pair(mac.key, "Mac", 100);
        TrustedPeers b = new TrustedPeers(directory);
        b.revoke(mac.key, 200);

        // A 一次都没有再写过：读信任必须先核对持久快照并拒绝，而不是返回内存里的旧状态。
        expectError(TrustedPeersError.STALE, "A.isTrusted after B revoked", () -> a.isTrusted(mac.key));
        expectError(TrustedPeersError.STALE, "A.find after B revoked", () -> a.find(mac.key));
        expectError(TrustedPeersError.STALE, "A.list after B revoked", () -> a.list());
        expectError(TrustedPeersError.STALE, "A.findByName after B revoked", () -> a.findByName("Mac"));
        expectError(TrustedPeersError.STALE, "A.generation after B revoked", () -> a.generation());
        expectError(TrustedPeersError.STALE, "A.recordSuccess after B revoked", () -> a.recordSuccess(mac.key, 300));
        expectError(TrustedPeersError.STALE, "A.repair after B revoked", () -> a.repair(mac.key, "Mac", 300));

        // B 的普通 pair 不能复活已撤销的记录。
        byte[] before = readStore(directory);
        long generation = b.generation();
        expectError(TrustedPeersError.REVOKED, "B.pair at 150 after revoke", () -> b.pair(mac.key, "Mac", 150));
        expectError(TrustedPeersError.REVOKED, "B.pair at 200 after revoke", () -> b.pair(mac.key, "Mac", 200));
        expectError(TrustedPeersError.REVOKED, "B.pair at 201 after revoke", () -> b.pair(mac.key, "Mac", 201));
        expectError(TrustedPeersError.REVOKED, "B.pair at max after revoke",
            () -> b.pair(mac.key, "Mac", Long.MAX_VALUE));
        check(!b.isTrusted(mac.key), "B does not trust the key after the refused pair");
        TrustedPeers.Peer revoked = b.find(mac.key);
        check(revoked.isRevoked() && revoked.revokedAtMs() == 200, "record is still revoked at 200");
        check(revoked.name().equals("Mac") && revoked.pairedAtMs() == 100, "record keeps name and pairing time");
        check(b.list().size() == 1, "no second record was created");
        check(b.generation() == generation, "refused pair does not advance generation");
        check(Arrays.equals(readStore(directory), before), "refused pair does not rewrite the file");

        TrustedPeers c = new TrustedPeers(directory);
        check(!c.isTrusted(mac.key) && c.find(mac.key).isRevoked(), "reopened store sees the revocation");
        expectError(TrustedPeersError.INVALID_TIME, "repair at the revocation time", () -> c.repair(mac.key, "Mac", 200));
        expectError(TrustedPeersError.INVALID_TIME, "repair before the revocation time",
            () -> c.repair(mac.key, "Mac", 199));
        check(c.repair(mac.key, "Mac", 201).pairedAtMs() == 201, "explicit repair strictly later succeeds");
        check(c.isTrusted(mac.key), "repaired key is trusted");

        // A 仍然是旧实例：即使磁盘回到了"未撤销"，它也不恢复服务。
        expectError(TrustedPeersError.STALE, "A.isTrusted after repair", () -> a.isTrusted(mac.key));
        check(new TrustedPeers(directory).isTrusted(mac.key), "a reopened instance sees the repair");

        // 变体：旧实例在别人第一次写入之前就已打开，同样不能读。
        File secondDirectory = freshDirectory("reproduction-early");
        TrustedPeers early = new TrustedPeers(secondDirectory);
        TrustedPeers writer = new TrustedPeers(secondDirectory);
        writer.pair(mac.key, "Mac", 100);
        expectError(TrustedPeersError.STALE, "instance opened before the first write reads",
            () -> early.isTrusted(mac.key));
        expectError(TrustedPeersError.STALE, "instance opened before the first write lists", () -> early.list());
        check(writer.isTrusted(mac.key), "the writer still reads its own state");
    }

    // MARK: - 读取时核对持久快照

    private static void readsVerify() throws Exception {
        File directory = freshDirectory("reads");
        final TrustedPeers reader = new TrustedPeers(directory);
        final Synthetic mac = synthetic();
        reader.pair(mac.key, "Mac", 100);
        final TrustedPeers writer = new TrustedPeers(directory);
        check(reader.isTrusted(mac.key), "reader trusts the key before revocation");

        final AtomicInteger revoked = new AtomicInteger(0);
        final AtomicInteger iterations = new AtomicInteger(0);
        final AtomicInteger wrong = new AtomicInteger(0);
        Thread loop = new Thread(new Runnable() {
            @Override
            public void run() {
                while (revoked.get() == 0) {
                    int before = revoked.get();
                    iterations.incrementAndGet();
                    try {
                        boolean trusted = reader.isTrusted(mac.key);
                        if (before > 0 && trusted) wrong.incrementAndGet();
                    } catch (TrustedPeersException error) {
                        if (error.kind() != TrustedPeersError.STALE) wrong.incrementAndGet();
                    }
                }
            }
        });
        loop.start();
        Thread.sleep(50);
        writer.revoke(mac.key, 200);
        revoked.set(1);
        loop.join(10000);
        check(!loop.isAlive(), "reader loop finished");
        check(iterations.get() > 0, "reader loop ran");
        check(wrong.get() == 0, "no read returned trusted once the revocation had completed");
        expectError(TrustedPeersError.STALE, "reader after revocation", () -> reader.isTrusted(mac.key));
        check(writer.isTrusted(mac.key) == false, "writer sees the revocation");

        // 读取方随后做的一切都不再生效，磁盘保持写入方的状态。
        byte[] before = readStore(directory);
        expectError(TrustedPeersError.STALE, "reader renames", () -> reader.rename(mac.key, "Mac2"));
        expectError(TrustedPeersError.STALE, "reader forgets", () -> reader.forget(mac.key));
        check(Arrays.equals(readStore(directory), before), "reader did not change the file");

        // 同一实例：自己的每次写入后读取都能核对通过。
        TrustedPeers alone = new TrustedPeers(directory);
        alone.repair(mac.key, "Mac2", 201);
        check(alone.isTrusted(mac.key) && alone.list().size() == 1, "own write is readable");
        alone.revoke(mac.key, 300);
        check(!alone.isTrusted(mac.key), "own revocation is readable");
        check(alone.find(mac.key).revokedAtMs() == 300, "own revocation time is readable");
        check(alone.findByName("Mac2").size() == 1, "own rename is readable");
        check(alone.generation() == beforeGeneration(before) + 2, "generation advanced by the two writes");
    }

    private static long beforeGeneration(byte[] content) throws Exception {
        return Long.parseLong(utf8(content).split("\n")[1].split("\t")[1]);
    }

    // MARK: - 旧实例不得写回

    private static void staleWriters() throws Exception {
        File directory = freshDirectory("stale");
        TrustedPeers first = new TrustedPeers(directory);
        TrustedPeers second = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        first.pair(a.key, "A", 100);
        byte[] afterFirst = readStore(directory);
        // second 在 first 写入前就打开了：没写过的旧实例同样被拒绝。
        expectError(TrustedPeersError.STALE, "older instance pairs", () -> second.pair(b.key, "B", 200));
        expectError(TrustedPeersError.STALE, "older instance reads", () -> second.isTrusted(a.key));
        expectError(TrustedPeersError.STALE, "older instance lists", () -> second.list());
        check(Arrays.equals(readStore(directory), afterFirst), "stale instance does not rewrite the file");

        TrustedPeers third = new TrustedPeers(directory);
        third.revoke(a.key, 200);
        byte[] afterRevoke = readStore(directory);
        check(!Arrays.equals(afterRevoke, afterFirst), "revocation changed the file");

        // 旧实例手里的快照里 A 仍是未撤销：它既读不到旧状态，也写不回旧状态。
        expectError(TrustedPeersError.STALE, "older instance records success",
            () -> first.recordSuccess(a.key, 300));
        expectError(TrustedPeersError.STALE, "older instance revokes", () -> first.revoke(a.key, 300));
        expectError(TrustedPeersError.STALE, "older instance revokes all", () -> first.revokeAll(300));
        expectError(TrustedPeersError.STALE, "older instance renames", () -> first.rename(a.key, "A2"));
        expectError(TrustedPeersError.STALE, "older instance forgets", () -> first.forget(a.key));
        expectError(TrustedPeersError.STALE, "older instance forgets all", () -> first.forgetAll());
        expectError(TrustedPeersError.STALE, "older instance pairs", () -> first.pair(b.key, "B", 300));
        expectError(TrustedPeersError.STALE, "older instance repairs", () -> first.repair(a.key, "A", 300));
        expectError(TrustedPeersError.STALE, "older instance lists", () -> first.list());
        expectError(TrustedPeersError.STALE, "older instance finds", () -> first.find(a.key));
        expectError(TrustedPeersError.STALE, "older instance trusts", () -> first.isTrusted(a.key));
        expectError(TrustedPeersError.STALE, "older instance finds by name", () -> first.findByName("A"));
        expectError(TrustedPeersError.STALE, "older instance generation", () -> first.generation());
        check(Arrays.equals(readStore(directory), afterRevoke), "stale instance never changed the file");
        check(new TrustedPeers(directory).find(a.key).isRevoked(), "revocation is still on disk");
        check(new TrustedPeers(directory).find(b.key) == null, "stale pairing never reached the disk");

        // 新实例不受影响。
        third.pair(b.key, "B", 400);
        check(third.list().size() == 2, "fresh instance keeps working");
        expectError(TrustedPeersError.REVOKED, "fresh instance still refuses the revoked key",
            () -> third.recordSuccess(a.key, 500));
        expectError(TrustedPeersError.REVOKED, "fresh instance refuses to pair the revoked key",
            () -> third.pair(a.key, "A", 500));

        // 不写盘的调用在旧实例上同样被拒绝。
        File noopDirectory = freshDirectory("stale-noop");
        TrustedPeers emptyFirst = new TrustedPeers(noopDirectory);
        TrustedPeers emptySecond = new TrustedPeers(noopDirectory);
        emptySecond.pair(a.key, "A", 100);
        expectError(TrustedPeersError.STALE, "stale empty forget all", () -> emptyFirst.forgetAll());
        expectError(TrustedPeersError.STALE, "stale empty revoke all", () -> emptyFirst.revokeAll(1));
        expectError(TrustedPeersError.STALE, "stale empty forget unknown", () -> emptyFirst.forget(a.key));

        TrustedPeers revokedView = new TrustedPeers(noopDirectory);
        revokedView.revoke(a.key, 200);
        TrustedPeers newer = new TrustedPeers(noopDirectory);
        newer.repair(a.key, "A", 201);
        expectError(TrustedPeersError.STALE, "stale same-name rename", () -> revokedView.rename(a.key, "A"));
        expectError(TrustedPeersError.STALE, "stale repeat revoke", () -> revokedView.revoke(a.key, 300));
        expectError(TrustedPeersError.STALE, "stale no-op success", () -> revokedView.recordSuccess(a.key, 300));
        check(newer.isTrusted(a.key), "newer instance is unaffected");

        // 文件被外部删除：旧实例不能读，也不能把记录写回去。
        File deletedDirectory = freshDirectory("stale-deleted");
        TrustedPeers deleted = new TrustedPeers(deletedDirectory);
        deleted.pair(a.key, "A", 100);
        Files.delete(storeFile(deletedDirectory).toPath());
        expectError(TrustedPeersError.STALE, "read after external delete", () -> deleted.isTrusted(a.key));
        expectError(TrustedPeersError.STALE, "write after external delete", () -> deleted.pair(b.key, "B", 200));
        expectError(TrustedPeersError.STALE, "list after external delete", () -> deleted.list());
        check(!storeFile(deletedDirectory).exists(), "deleted store is not recreated by a stale instance");

        // 文件被换成旧副本：旧实例不覆盖它，新实例读到的就是磁盘上的内容。
        File rollbackDirectory = freshDirectory("stale-rollback");
        TrustedPeers rolled = new TrustedPeers(rollbackDirectory);
        rolled.pair(a.key, "A", 100);
        byte[] oldCopy = readStore(rollbackDirectory);
        rolled.pair(b.key, "B", 200);
        writeStore(rollbackDirectory, oldCopy);
        expectError(TrustedPeersError.STALE, "read after rollback", () -> rolled.isTrusted(b.key));
        expectError(TrustedPeersError.STALE, "write after rollback", () -> rolled.pair(unknownKey(), "C", 300));
        check(Arrays.equals(readStore(rollbackDirectory), oldCopy), "rolled-back file is not overwritten");
        check(new TrustedPeers(rollbackDirectory).list().size() == 1, "reopened store reads what is on disk");

        // 文件被别的实例改过（同一 generation 也算）：旧实例同样拒绝。
        File newerDirectory = freshDirectory("stale-newer");
        TrustedPeers behind = new TrustedPeers(newerDirectory);
        behind.pair(a.key, "A", 100);
        TrustedPeers ahead = new TrustedPeers(newerDirectory);
        ahead.revoke(a.key, 5);
        expectError(TrustedPeersError.STALE, "write behind a newer generation", () -> behind.revoke(a.key, 6));
        expectError(TrustedPeersError.STALE, "read behind a newer generation", () -> behind.isTrusted(a.key));
        check(new TrustedPeers(newerDirectory).find(a.key).revokedAtMs() == 5, "newer state is kept");

        // 磁盘上的文件已损坏：读取即报损坏，不覆盖，实例停用。
        File corruptDirectory = freshDirectory("stale-corrupt");
        TrustedPeers guarded = new TrustedPeers(corruptDirectory);
        guarded.pair(a.key, "A", 100);
        byte[] garbage = bytes("not a store\n");
        writeStore(corruptDirectory, garbage);
        expectError(TrustedPeersError.CORRUPT, "read over a corrupted file", () -> guarded.isTrusted(a.key));
        expectError(TrustedPeersError.STALE, "instance is unusable after detecting corruption",
            () -> guarded.list());
        expectError(TrustedPeersError.STALE, "instance cannot write after detecting corruption",
            () -> guarded.pair(b.key, "B", 200));
        check(Arrays.equals(readStore(corruptDirectory), garbage), "corrupted file is left as is");

        // 磁盘上的文件被换成旧格式：明确拒绝，不覆盖。
        File replacedDirectory = freshDirectory("stale-old-format");
        TrustedPeers replaced = new TrustedPeers(replacedDirectory);
        replaced.pair(a.key, "A", 100);
        byte[] oldFormat = bytes(OLD_MAGIC + "generation\t1\npeers\t1\npeer\t" + a.id() + "\t100\t0\t0\tA\nend\n");
        writeStore(replacedDirectory, oldFormat);
        expectError(TrustedPeersError.UNSUPPORTED_VERSION, "read over an old-format file",
            () -> replaced.isTrusted(a.key));
        expectError(TrustedPeersError.STALE, "instance is unusable after detecting an old format",
            () -> replaced.list());
        check(Arrays.equals(readStore(replacedDirectory), oldFormat), "old-format file is left as is");
    }

    // MARK: - 严格解析

    private static void strictParsing() throws Exception {
        File directory = freshDirectory("strict");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        peers.pair(a.key, "Mac", 1000);
        peers.recordSuccess(a.key, 2000);
        peers.pair(b.key, "书房 Mac", 3000);
        peers.revoke(b.key, 3500);
        String valid = utf8(readStore(directory));
        String peerA = peerLine(a.id(), a.publicHex(), 1000, 2000, 0, "Mac");
        String peerB = peerLine(b.id(), b.publicHex(), 3000, 0, 3500, "书房 Mac");
        String first = a.id().compareTo(b.id()) < 0 ? peerA : peerB;
        String second = first.equals(peerA) ? peerB : peerA;
        String header = MAGIC + "generation\t4\npeers\t2\n";
        check(valid.equals(header + first + second + "end\n"), "baseline file is the canonical encoding: " + valid);
        String nameA = first.equals(peerA) ? "\tMac\n" : "\t书房 Mac\n";
        String nameB = first.equals(peerA) ? "\t书房 Mac\n" : "\tMac\n";
        String timesA = first.equals(peerA) ? "\t1000\t2000\t0\t" : "\t3000\t0\t3500\t";
        String timesB = first.equals(peerA) ? "\t3000\t0\t3500\t" : "\t1000\t2000\t0\t";
        String keyA = a.publicHex();
        String keyB = b.publicHex();
        String idA = a.id();
        String idB = b.id();

        // 合法但不同的写法：成功时间等于配对时间、generation 取最大值。
        String edge = MAGIC + "generation\t9223372036854775807\npeers\t1\n"
            + peerLine(idA, keyA, 7, 7, 0, "Mac") + "end\n";
        File edgeDirectory = freshDirectory("strict-edge");
        writeStore(edgeDirectory, bytes(edge));
        TrustedPeers edgePeers = new TrustedPeers(edgeDirectory);
        check(edgePeers.list().size() == 1 && edgePeers.find(a.key).lastSuccessAtMs() == 7,
            "success time equal to pairing time is accepted");
        check(edgePeers.find(a.key).publicKey().equals(a.key), "public key is loaded in the edge file");
        expectError(TrustedPeersError.STALE, "generation is exhausted", () -> edgePeers.pair(b.key, "B", 1));

        List<Object[]> cases = new ArrayList<>();
        cases.add(new Object[] {"empty file", new byte[0], TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"only end", bytes("end\n"), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"no final newline", bytes(valid.substring(0, valid.length() - 1)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"extra blank line", bytes(valid + "\n"), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"extra line after end", bytes(valid + "x\n"), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"missing end", bytes(valid.replace("end\n", "")), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"CRLF", bytes(valid.replace("\n", "\r\n")), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"leading blank line", bytes("\n" + valid), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"UTF-8 BOM", bytes("﻿" + valid), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"wrong magic", bytes(valid.replace("videocall-trusted-peers", "videocall-trusted-peer")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"magic with space", bytes(valid.replace("\npeers\t2", "\n peers\t2")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"version 1 header", bytes(valid.replace(MAGIC, OLD_MAGIC)),
            TrustedPeersError.UNSUPPORTED_VERSION});
        cases.add(new Object[] {"version 3", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\t3")),
            TrustedPeersError.UNSUPPORTED_VERSION});
        cases.add(new Object[] {"version 0", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\t0")),
            TrustedPeersError.UNSUPPORTED_VERSION});
        cases.add(new Object[] {"version 02", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\t02")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"version empty", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"version negative", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\t-1")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"version text", bytes(valid.replace("videocall-trusted-peers\t2", "videocall-trusted-peers\ttwo")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation 0", bytes(valid.replace("generation\t4", "generation\t0")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation 04", bytes(valid.replace("generation\t4", "generation\t04")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation empty", bytes(valid.replace("generation\t4", "generation\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation overflow", bytes(valid.replace("generation\t4", "generation\t9223372036854775808")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation decimal", bytes(valid.replace("generation\t4", "generation\t4.0")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation plus", bytes(valid.replace("generation\t4", "generation\t+4")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"generation line missing", bytes(valid.replace("generation\t4\n", "")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"count too high", bytes(valid.replace("\npeers\t2", "\npeers\t3")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"count too low", bytes(valid.replace("\npeers\t2", "\npeers\t1")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"count zero", bytes(valid.replace("\npeers\t2", "\npeers\t0")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"count over limit", bytes(valid.replace("\npeers\t2", "\npeers\t65")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"peer line without public key",
            bytes(valid.replace(timesA, "\t")), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"peer line with tab in name", bytes(valid.replace(nameA, "\tMac\tPro\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"peer keyword wrong", bytes(valid.replace("peer\t" + idA, "device\t" + idA)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint uppercase", bytes(valid.replace(idA, idA.toUpperCase())),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint short", bytes(valid.replace(idA, idA.substring(1))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint long", bytes(valid.replace(idA, idA + "0")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint non-hex", bytes(valid.replace(idA, "g" + idA.substring(1))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint empty", bytes(valid.replace(idA, "")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key uppercase", bytes(valid.replace(keyA, keyA.toUpperCase())),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key short", bytes(valid.replace(keyA, keyA.substring(2))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key long", bytes(valid.replace(keyA, keyA + "00")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key non-hex", bytes(valid.replace(keyA, "g" + keyA.substring(1))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key empty", bytes(valid.replace(keyA, "")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key compressed",
            bytes(valid.replace(keyA, "03" + keyA.substring(2))), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key all zero", bytes(valid.replace(keyA, repeat("0", 130))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key off the curve", bytes(valid.replace(keyA, offCurveHex(a))),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key of another record", bytes(valid.replace(keyB, keyA)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"public key does not match fingerprint",
            bytes(valid.replace(idA + "\t" + keyA, idA + "\t" + keyB)), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"fingerprint does not match public key",
            bytes(valid.replace(idA + "\t" + keyA, idB + "\t" + keyA)), TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"paired negative", bytes(valid.replace(timesA, "\t-1000\t2000\t0\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"paired plus", bytes(valid.replace(timesA, "\t+1000\t2000\t0\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"paired space", bytes(valid.replace(timesA, "\t 1000\t2000\t0\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"paired overflow", bytes(valid.replace(timesA, "\t9223372036854775808\t2000\t0\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"success before pairing", bytes(valid.replace(timesA, "\t1000\t999\t0\t")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"empty name", bytes(valid.replace(nameA, "\t\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"control character in name", bytes(valid.replace(nameA, "\tMac\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"format character in name", bytes(valid.replace(nameA, "\tMa‮c\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"name too long", bytes(valid.replace(nameA, "\t" + repeat("n", 129) + "\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"duplicate fingerprint", bytes(valid.replace(idB, idA).replace(keyB, keyA)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"out of order", bytes(valid.replace(first + second, second + first)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"unknown line", bytes(valid.replace("end\n", "extra\t1\nend\n")),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"truncated tail", bytes(valid.substring(0, valid.length() - 8)),
            TrustedPeersError.CORRUPT});
        cases.add(new Object[] {"success before pairing on the other record",
            bytes(valid.replace(timesB, "\t3000\t1\t3500\t")), TrustedPeersError.CORRUPT});

        byte[] withInvalidUtf8 = bytes(valid.replace(nameB, "\tM"));
        byte[] invalidUtf8 = Arrays.copyOf(withInvalidUtf8, withInvalidUtf8.length + 2);
        invalidUtf8[withInvalidUtf8.length] = (byte) 0xff;
        invalidUtf8[withInvalidUtf8.length + 1] = '\n';
        cases.add(new Object[] {"invalid UTF-8", invalidUtf8, TrustedPeersError.CORRUPT});

        byte[] withNul = bytes(valid.replace(nameB, "\tMa\0c\n"));
        cases.add(new Object[] {"NUL in name", withNul, TrustedPeersError.CORRUPT});

        StringBuilder oversized = new StringBuilder(valid);
        while (oversized.length() <= TrustedPeers.MAX_FILE_BYTES) oversized.append("x\n");
        cases.add(new Object[] {"oversized file", bytes(oversized.toString()), TrustedPeersError.CORRUPT});

        int index = 0;
        for (Object[] item : cases) {
            String label = (String) item[0];
            byte[] content = (byte[]) item[1];
            TrustedPeersError kind = (TrustedPeersError) item[2];
            File caseDirectory = freshDirectory("strict-case-" + (index++));
            writeStore(caseDirectory, content);
            expectError(kind, "parse: " + label, () -> new TrustedPeers(caseDirectory));
            check(Arrays.equals(readStore(caseDirectory), content), "parse: " + label + " leaves the file untouched");
        }

        // 损坏的文件被移除后可以重新开始；不会被"修复"成部分记录。
        File recoverDirectory = freshDirectory("strict-recover");
        writeStore(recoverDirectory, bytes(valid.replace("end\n", "")));
        expectError(TrustedPeersError.CORRUPT, "truncated store", () -> new TrustedPeers(recoverDirectory));
        Files.delete(storeFile(recoverDirectory).toPath());
        TrustedPeers recovered = new TrustedPeers(recoverDirectory);
        check(recovered.list().isEmpty() && recovered.generation() == 0,
            "a removed corrupt store reopens empty, not partially");

        // 65 条格式正确的记录超过上限。
        StringBuilder tooMany = new StringBuilder(MAGIC + "generation\t1\npeers\t65\n");
        for (int number = 1; number <= 65; number++) {
            tooMany.append(peerLine(String.format("%064x", number), keyA, 1, 0, 0, "Mac"));
        }
        tooMany.append("end\n");
        File tooManyDirectory = freshDirectory("strict-limit");
        writeStore(tooManyDirectory, bytes(tooMany.toString()));
        expectError(TrustedPeersError.CORRUPT, "more peers than the limit",
            () -> new TrustedPeers(tooManyDirectory));
    }

    // MARK: - 旧格式明确拒绝

    private static void oldFormat() throws Exception {
        File directory = freshDirectory("old-format");
        Synthetic mac = synthetic();
        Synthetic other = synthetic();

        // 版本 1 的实验文件：没有公钥字段。必须明确拒绝，且不被改写。
        String version1 = OLD_MAGIC + "generation\t3\npeers\t1\npeer\t" + mac.id() + "\t100\t150\t0\tMac\nend\n";
        byte[] content = bytes(version1);
        writeStore(directory, content);
        expectError(TrustedPeersError.UNSUPPORTED_VERSION, "version 1 file", () -> new TrustedPeers(directory));
        expectError(TrustedPeersError.UNSUPPORTED_VERSION, "version 1 file again", () -> new TrustedPeers(directory));
        check(Arrays.equals(readStore(directory), content), "version 1 file is left untouched");
        check(names(directory).equals(onlyStore()), "opening a version 1 file creates nothing");

        // 版本 1 的文件即使被截断或带有多余字段，也只按版本拒绝，不当作当前格式的部分内容。
        writeStore(directory, bytes(version1.replace("end\n", "")));
        expectError(TrustedPeersError.UNSUPPORTED_VERSION, "truncated version 1 file",
            () -> new TrustedPeers(directory));

        // 版本 2 的头加版本 1 的行：版本对得上，但缺少公钥，整份损坏。
        writeStore(directory, bytes(version1.replace(OLD_MAGIC, MAGIC)));
        expectError(TrustedPeersError.CORRUPT, "version 2 header with version 1 lines",
            () -> new TrustedPeers(directory));

        // 重新配对：调用方在用户确认后删除旧文件，再打开得到空记录。
        writeStore(directory, content);
        Files.delete(storeFile(directory).toPath());
        TrustedPeers fresh = new TrustedPeers(directory);
        check(fresh.list().isEmpty() && fresh.generation() == 0, "store is empty after the old file is removed");
        check(!fresh.isTrusted(mac.key) && !fresh.isTrusted(other.key), "nothing is trusted before re-pairing");
        fresh.pair(mac.key, "Mac", 100);
        check(fresh.isTrusted(mac.key), "re-pairing works after the old file is removed");
        String text = utf8(readStore(directory));
        check(text.startsWith(MAGIC) && text.contains(mac.publicHex()), "the new file is version 2 with the public key");
        TrustedPeers reopened = new TrustedPeers(directory);
        check(reopened.isTrusted(mac.key) && reopened.find(mac.key).publicKey().equals(mac.key),
            "re-paired record survives restart");

        // 复制当前文件再改回版本号，同样明确拒绝。
        File copyDirectory = freshDirectory("old-format-numbered");
        writeStore(copyDirectory, bytes(text.replace(MAGIC, OLD_MAGIC)));
        expectError(TrustedPeersError.UNSUPPORTED_VERSION, "current layout with a version 1 header",
            () -> new TrustedPeers(copyDirectory));
    }

    // MARK: - 原子写入

    private static void atomicity() throws Exception {
        File directory = freshDirectory("atomic");
        TrustedPeers peers = new TrustedPeers(directory);
        Synthetic a = synthetic();
        Synthetic b = synthetic();

        peers.pair(a.key, "A", 1);
        check(names(directory).equals(onlyStore()), "no temp file after pairing");

        // 让临时文件写不出来：同名位置放一个非空目录。
        File obstacle = new File(directory, TrustedPeers.TEMP_NAME);
        if (!obstacle.mkdir()) throw new IllegalStateException("cannot create obstacle");
        Files.write(new File(obstacle, "keep").toPath(), new byte[] {1});

        byte[] before = readStore(directory);
        long generation = peers.generation();
        List<TrustedPeers.Peer> snapshot = peers.list();
        expectError(TrustedPeersError.IO, "pair with failing write", () -> peers.pair(b.key, "B", 2));
        expectError(TrustedPeersError.IO, "success with failing write", () -> peers.recordSuccess(a.key, 5));
        expectError(TrustedPeersError.IO, "revoke with failing write", () -> peers.revoke(a.key, 5));
        expectError(TrustedPeersError.IO, "revoke all with failing write", () -> peers.revokeAll(5));
        expectError(TrustedPeersError.IO, "rename with failing write", () -> peers.rename(a.key, "A2"));
        expectError(TrustedPeersError.IO, "forget with failing write", () -> peers.forget(a.key));
        expectError(TrustedPeersError.IO, "forget all with failing write", () -> peers.forgetAll());
        check(peers.list().equals(snapshot), "failed writes leave memory state unchanged");
        check(peers.generation() == generation, "failed writes do not advance generation");
        check(Arrays.equals(readStore(directory), before), "failed writes leave the store file unchanged");
        check(peers.isTrusted(a.key), "reads still verify after failed writes");
        check(obstacle.isDirectory(), "obstacle is still in place");

        deleteTree(obstacle);
        check(new TrustedPeers(directory).list().equals(snapshot), "failed writes leave the store readable");
        peers.pair(b.key, "B", 2);
        check(peers.generation() == generation + 1, "write succeeds once the obstacle is gone");
        check(names(directory).equals(onlyStore()), "no temp file after a recovered write");

        peers.recordSuccess(a.key, 5);
        peers.rename(a.key, "A2");
        peers.revoke(b.key, 6);
        peers.revokeAll(7);
        peers.repair(a.key, "A3", 8);
        peers.forget(b.key);
        peers.forgetAll();
        check(names(directory).equals(onlyStore()), "no temp file after any successful mutation");
        check(utf8(readStore(directory)).endsWith("peers\t0\nend\n"), "last mutation persisted an empty list");
        check(new TrustedPeers(directory).list().isEmpty(), "every intermediate file parsed strictly");

        // 写入前落盘的是一个完整的临时文件：写一半的临时文件从不被当成记录来源。
        File crashDirectory = freshDirectory("atomic-crash");
        TrustedPeers crashPeers = new TrustedPeers(crashDirectory);
        crashPeers.pair(a.key, "A", 1);
        String full = utf8(readStore(crashDirectory));
        Files.write(new File(crashDirectory, TrustedPeers.TEMP_NAME).toPath(),
            bytes(full.substring(0, full.length() / 2)));
        TrustedPeers afterCrash = new TrustedPeers(crashDirectory);
        check(afterCrash.list().size() == 1 && afterCrash.find(a.key).name().equals("A"),
            "half-written temp file does not replace the store");
        check(afterCrash.pair(b.key, "B", 2) != null, "store is writable after a simulated crash");
        check(names(crashDirectory).equals(onlyStore()), "crash leftover is cleaned up");
    }

    // MARK: - 条数上限

    private static void capacity() throws Exception {
        File directory = freshDirectory("capacity");
        TrustedPeers peers = new TrustedPeers(directory);
        List<Synthetic> keys = new ArrayList<>();
        for (int index = 0; index < TrustedPeers.MAX_PEERS; index++) {
            Synthetic synthetic = synthetic();
            keys.add(synthetic);
            peers.pair(synthetic.key, "Mac " + index, index + 1);
        }
        check(peers.list().size() == TrustedPeers.MAX_PEERS, "store holds the limit");

        Synthetic extra = synthetic();
        byte[] before = readStore(directory);
        long generation = peers.generation();
        expectError(TrustedPeersError.CAPACITY, "pair beyond the limit", () -> peers.pair(extra.key, "Extra", 1));
        check(peers.list().size() == TrustedPeers.MAX_PEERS, "refused pairing adds nothing");
        check(peers.generation() == generation, "refused pairing does not advance generation");
        check(Arrays.equals(readStore(directory), before), "refused pairing leaves the file alone");

        peers.revoke(keys.get(0).key, 10);
        expectError(TrustedPeersError.CAPACITY, "revoked records still count", () -> peers.pair(extra.key, "Extra", 1));
        check(peers.forget(keys.get(0).key), "forget frees one slot");
        check(peers.pair(extra.key, "Extra", 11).name().equals("Extra"), "pair succeeds after forgetting one");
        check(new TrustedPeers(directory).list().size() == TrustedPeers.MAX_PEERS, "full store survives restart");
        for (Synthetic synthetic : keys) {
            if (peers.find(synthetic.key) != null) {
                check(peers.find(synthetic.key).publicKey().equals(synthetic.key),
                    "every record in a full store keeps its public key");
            }
        }
    }
}
