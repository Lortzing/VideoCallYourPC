package com.lortzing.videocall;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

// 合成单元测试：只用 JVM 内存密钥替身和临时目录，不访问真实 Keystore、真实设备、网络或 UI。
// 端点用保留域名，从不连接。输出只有通过与失败计数和固定的检查名，不打印路由、端点、指纹、
// 公钥或文件内容。

public final class PairedRouteStoreCheck {
    private static final String LABEL = "video-call-your-pc.paired-route.synthetic";
    private static final long PAIRED_AT = 1_700_000_000_000L;
    private static final String ENDPOINT = "https://example.test/v1";
    private static final String OTHER_ENDPOINT = "https://other.test/v1";
    private static final String ROUTE = repeat("a", 64);
    private static final String OTHER_ROUTE = repeat("c", 64);
    private static int passed;
    private static int failed;
    private static Path root;
    private static int directoryCounter;

    private PairedRouteStoreCheck() {
    }

    public static void main(String[] args) throws Exception {
        root = Files.createTempDirectory("paired-route-store-check");
        try {
            roundTrip();
            fileContents();
            localIdentity();
            trustChanges();
            endpointAndRoute();
            clearing();
            corruption();
            staleInstances();
            atomicAndPrivate();
            capacity();
            concurrency();
            endpointCanonical();
            integrity();
            secrecy();
        } finally {
            deleteTree(root.toFile());
        }
        System.out.println("Paired route store checks: " + passed + " passed, " + failed + " failed");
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
        void run() throws PairedRouteStore.Failure;
    }

    private static void expectFailure(PairedRouteStore.Error kind, String label, Call body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (PairedRouteStore.Failure error) {
            check(error.kind() == kind, label + ": expected " + kind + ", got " + error.kind());
        }
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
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
            System.arraycopy(raw, raw.length - 32, out, 0, out.length);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static DeviceKeyPublic syntheticKey() {
        return DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
    }

    /** JVM 内存密钥替身：临时软件密钥，不接触真实 Keystore。 */
    private static final class InMemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<>();
        DeviceKeyException loadFault;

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

        void lose() {
            keys.clear();
        }

        void replace() {
            keys.put(DeviceKeyLabel.aliasFor(LABEL.getBytes(StandardCharsets.UTF_8)), softwareKey());
        }
    }

    /** 一套独立的测试环境：内存密钥、临时目录里的可信记录和路由记录（同一个目录，两个文件）。 */
    private static final class Fixture {
        final InMemoryBackend backend = new InMemoryBackend();
        final DeviceKey local;
        final DeviceKeyPublic localKey;
        final String localId;
        final File directory;
        final TrustedPeers peers;
        final DeviceKeyPublic mac = syntheticKey();
        final String macId = hex(mac.fingerprint());

        Fixture() throws Exception {
            local = new DeviceKey(LABEL, new DeviceKeyService(backend));
            localKey = local.create();
            localId = hex(localKey.fingerprint());
            directory = freshDirectory();
            peers = new TrustedPeers(directory);
            peers.pair(mac, "Mac", PAIRED_AT);
        }

        Presence.Target target() throws PresenceException {
            return target(mac, PAIRED_AT);
        }

        Presence.Target target(DeviceKeyPublic peer, long pairedAtMs) throws PresenceException {
            return Presence.target(local, localKey.x963(), peers, hex(peer.fingerprint()), peer.x963(),
                pairedAtMs);
        }

        PairedRouteStore store() throws PairedRouteStore.Failure {
            return new PairedRouteStore(directory, local, localKey.x963(), peers);
        }

        File file() {
            return new File(directory, PairedRouteStore.FILE_NAME);
        }

        byte[] fileBytes() throws IOException {
            return Files.readAllBytes(file().toPath());
        }

        void close() {
            deleteTree(directory);
        }
    }

    /** 第 index 条测试路由：64 位小写十六进制。 */
    private static String indexRoute(int index) {
        String suffix = Integer.toHexString(index);
        return repeat("0", 64 - suffix.length()) + suffix;
    }

    private static String routeLine(String localId, String peerId, String pairedAt, String endpoint,
                                    String route) {
        return "route\t" + localId + "\t" + peerId + "\t" + pairedAt + "\t" + endpoint + "\t" + route;
    }

    /** 记录正文，不含校验和行。 */
    private static String bodyText(String generation, String count, String... routeLines) {
        StringBuilder text = new StringBuilder("videocall-paired-routes\t1\ngeneration\t").append(generation)
            .append("\nroutes\t").append(count).append('\n');
        for (String line : routeLines) text.append(line).append('\n');
        return text.append("end\n").toString();
    }

    private static String sha256Hex(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    /** 正文加整体 SHA-256 校验和行：与记录层写出的文件逐字节相同。 */
    private static String signed(String body) {
        return body + "sha256\t" + sha256Hex(utf8(body)) + "\n";
    }

    private static byte[] signedBytes(byte[] body) {
        byte[] digest = utf8("sha256\t" + sha256Hex(body) + "\n");
        byte[] content = Arrays.copyOf(body, body.length + digest.length);
        System.arraycopy(digest, 0, content, body.length, digest.length);
        return content;
    }

    // MARK: - 保存与读取

    private static void roundTrip() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            check(store.load(f.target(), ENDPOINT) == null, "round trip: empty store has no route");
            store.save(f.target(), ENDPOINT, ROUTE);
            check(ROUTE.equals(store.load(f.target(), ENDPOINT)), "round trip: saved route loads");
            check(ROUTE.equals(f.store().load(f.target(), ENDPOINT)), "round trip: route survives reopening");

            // 同一对端再次登记：覆盖，不产生第二条。
            store.save(f.target(), ENDPOINT, OTHER_ROUTE);
            check(OTHER_ROUTE.equals(store.load(f.target(), ENDPOINT)), "round trip: new route replaces the old");
            check("PairedRouteStore[1 routes]".equals(store.toString()), "round trip: one record per peer");

            // 第二个对端互不影响。
            DeviceKeyPublic second = syntheticKey();
            f.peers.pair(second, "Second", PAIRED_AT + 1);
            Presence.Target secondTarget = f.target(second, PAIRED_AT + 1);
            store.save(secondTarget, OTHER_ENDPOINT, ROUTE);
            check(OTHER_ROUTE.equals(store.load(f.target(), ENDPOINT))
                && ROUTE.equals(store.load(secondTarget, OTHER_ENDPOINT)), "round trip: peers are independent");
            check("PairedRouteStore[2 routes]".equals(f.store().toString()), "round trip: two records");
        } finally {
            f.close();
        }
    }

    private static void fileContents() throws Exception {
        Fixture f = new Fixture();
        try {
            byte[] trustedBefore = Files.readAllBytes(new File(f.directory, TrustedPeers.FILE_NAME).toPath());
            PairedRouteStore store = f.store();
            check(!f.file().exists(), "file: nothing is written before the first save");
            store.save(f.target(), ENDPOINT, ROUTE);
            String text = new String(f.fileBytes(), StandardCharsets.UTF_8);
            check(text.equals(signed(bodyText("1", "1",
                routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, ROUTE)))),
                "file: exact index format with its checksum");
            byte[] trustedAfter = Files.readAllBytes(new File(f.directory, TrustedPeers.FILE_NAME).toPath());
            check(Arrays.equals(trustedBefore, trustedAfter), "file: the trusted peers file is untouched");
            check(f.directory.list().length == 2, "file: only the two record files exist");

            // 内容与现有记录完全相同：不写盘。
            byte[] before = f.fileBytes();
            store.save(f.target(), ENDPOINT, ROUTE);
            check(Arrays.equals(before, f.fileBytes()), "file: an identical save does not write");

            // 只存路由索引：没有公钥、挑战、会话、签名、描述或候选。
            String lower = text.toLowerCase(java.util.Locale.US);
            boolean indexOnly = !text.contains(hex(f.localKey.x963())) && !text.contains(hex(f.mac.x963()))
                && !lower.contains("session") && !lower.contains("challenge") && !lower.contains("signature")
                && !lower.contains("vcdirect") && !lower.contains("sdp") && !lower.contains("candidate")
                && !lower.contains("private");
            check(indexOnly, "file: only the route index is stored");
        } finally {
            f.close();
        }
    }

    // MARK: - 本机身份

    private static void localIdentity() throws Exception {
        Fixture lost = new Fixture();
        try {
            PairedRouteStore store = lost.store();
            Presence.Target target = lost.target();
            store.save(target, ENDPOINT, ROUTE);
            byte[] before = lost.fileBytes();
            lost.backend.lose();
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_UNAVAILABLE, "identity: load with a lost key",
                () -> store.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_UNAVAILABLE, "identity: save with a lost key",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
            check(lost.backend.lookup(LABEL.getBytes(StandardCharsets.UTF_8)) == DeviceKeyMatch.MISSING,
                "identity: a lost key is never recreated");
            check(Arrays.equals(before, lost.fileBytes()), "identity: a refused save does not write");
        } finally {
            lost.close();
        }

        Fixture replaced = new Fixture();
        try {
            PairedRouteStore store = replaced.store();
            Presence.Target target = replaced.target();
            store.save(target, ENDPOINT, ROUTE);
            byte[] before = replaced.fileBytes();
            replaced.backend.replace();
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_CHANGED, "identity: load with a replaced key",
                () -> store.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_CHANGED, "identity: save with a replaced key",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
            check(Arrays.equals(before, replaced.fileBytes()), "identity: replaced key does not write");

            // 换钥后用新公钥重新固定：旧记录绑定的本机指纹不同，不返回。
            DeviceKeyPublic current = replaced.local.load();
            Presence.Target renewed = Presence.target(replaced.local, current.x963(), replaced.peers,
                replaced.macId, replaced.mac.x963(), PAIRED_AT);
            PairedRouteStore renewedStore = new PairedRouteStore(replaced.directory, replaced.local,
                current.x963(), replaced.peers);
            check(renewedStore.load(renewed, ENDPOINT) == null, "identity: old route is not returned to a new key");
            renewedStore.save(renewed, ENDPOINT, OTHER_ROUTE);
            check(OTHER_ROUTE.equals(renewedStore.load(renewed, ENDPOINT)), "identity: new key keeps its own route");
        } finally {
            replaced.close();
        }

        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, ENDPOINT, ROUTE);
            byte[] before = f.fileBytes();

            // 目标是用另一把本机公钥固定的。
            DeviceKey other = new DeviceKey(LABEL, new DeviceKeyService(new InMemoryBackend()));
            DeviceKeyPublic otherKey = other.create();
            Presence.Target foreign = Presence.target(other, otherKey.x963(), f.peers, f.macId, f.mac.x963(),
                PAIRED_AT);
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_CHANGED, "identity: target of another local key",
                () -> store.load(foreign, ENDPOINT));
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_CHANGED, "identity: save for another local key",
                () -> store.save(foreign, ENDPOINT, OTHER_ROUTE));

            // 固定的公钥与实际加载到的身份不是同一把。
            PairedRouteStore mismatched = new PairedRouteStore(f.directory, f.local, otherKey.x963(), f.peers);
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_CHANGED, "identity: pinned key is not the loaded key",
                () -> mismatched.load(target, ENDPOINT));

            // 读取失败一律按不可用处理。
            f.backend.loadFault = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "publicKey");
            expectFailure(PairedRouteStore.Error.LOCAL_KEY_UNAVAILABLE, "identity: key lookup failure",
                () -> store.load(target, ENDPOINT));
            f.backend.loadFault = null;

            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: null target",
                () -> store.load(null, ENDPOINT));
            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: null target on save",
                () -> store.save(null, ENDPOINT, ROUTE));
            check(Arrays.equals(before, f.fileBytes()), "identity: refused operations leave the file alone");

            // 构造参数。
            expectFailure(PairedRouteStore.Error.INVALID_DIRECTORY, "identity: null directory",
                () -> new PairedRouteStore(null, f.local, f.localKey.x963(), f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_DIRECTORY, "identity: missing directory",
                () -> new PairedRouteStore(new File(f.directory, "missing"), f.local, f.localKey.x963(), f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_DIRECTORY, "identity: a file is not a directory",
                () -> new PairedRouteStore(f.file(), f.local, f.localKey.x963(), f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: null local key",
                () -> new PairedRouteStore(f.directory, null, f.localKey.x963(), f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: null pinned key",
                () -> new PairedRouteStore(f.directory, f.local, null, f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: short pinned key",
                () -> new PairedRouteStore(f.directory, f.local, Arrays.copyOf(f.localKey.x963(), 64), f.peers));
            expectFailure(PairedRouteStore.Error.INVALID_KEY, "identity: pinned key is not on the curve",
                () -> {
                    byte[] offCurve = f.localKey.x963();
                    offCurve[64] ^= 0x01;
                    new PairedRouteStore(f.directory, f.local, offCurve, f.peers);
                });
            expectFailure(PairedRouteStore.Error.STORE_UNAVAILABLE, "identity: null trusted store",
                () -> new PairedRouteStore(f.directory, f.local, f.localKey.x963(), null));
        } finally {
            f.close();
        }
    }

    // MARK: - 可信记录变化

    private static void trustChanges() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, ENDPOINT, ROUTE);
            check(ROUTE.equals(store.load(target, ENDPOINT)), "trust: baseline");

            // 改名和记成功不改变身份：路由仍可用。
            f.peers.rename(f.mac, "Renamed");
            check(ROUTE.equals(store.load(target, ENDPOINT)), "trust: rename keeps the route");
            f.peers.recordSuccess(f.mac, PAIRED_AT + 1);
            check(ROUTE.equals(store.load(target, ENDPOINT)), "trust: success keeps the route");

            // 可信记录实例落后于磁盘：按不可信处理。
            new TrustedPeers(f.directory).rename(f.mac, "Again");
            expectFailure(PairedRouteStore.Error.STORE_UNAVAILABLE, "trust: stale trusted store on load",
                () -> store.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.STORE_UNAVAILABLE, "trust: stale trusted store on save",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
            TrustedPeers freshPeers = new TrustedPeers(f.directory);
            PairedRouteStore reopened = new PairedRouteStore(f.directory, f.local, f.localKey.x963(),
                freshPeers);
            Presence.Target freshTarget = Presence.target(f.local, f.localKey.x963(), freshPeers, f.macId,
                f.mac.x963(), PAIRED_AT);
            check(ROUTE.equals(reopened.load(freshTarget, ENDPOINT)),
                "trust: a reopened trusted store still sees the route");
        } finally {
            f.close();
        }

        Fixture revoked = new Fixture();
        try {
            PairedRouteStore store = revoked.store();
            Presence.Target target = revoked.target();
            store.save(target, ENDPOINT, ROUTE);
            byte[] before = revoked.fileBytes();
            revoked.peers.revoke(revoked.mac, PAIRED_AT + 1);
            check(store.load(target, ENDPOINT) == null, "trust: revoked peer has no route");
            check(revoked.store().load(target, ENDPOINT) == null, "trust: revoked after reopening");
            expectFailure(PairedRouteStore.Error.PEER_UNTRUSTED, "trust: save for a revoked peer",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
            check(Arrays.equals(before, revoked.fileBytes()), "trust: revoked save does not write");

            // 撤销后用完全相同的参数重配：旧记录会再次可用，调用方须显式清除。
            revoked.peers.forget(revoked.mac);
            revoked.peers.pair(revoked.mac, "Mac", PAIRED_AT);
            check(ROUTE.equals(store.load(target, ENDPOINT)),
                "trust: an identical re-pairing makes the old record usable again");
            check(store.forget(revoked.mac), "trust: explicit clear after re-pairing");
            check(store.load(target, ENDPOINT) == null, "trust: cleared route stays gone");
        } finally {
            revoked.close();
        }

        Fixture forgotten = new Fixture();
        try {
            PairedRouteStore store = forgotten.store();
            Presence.Target target = forgotten.target();
            store.save(target, ENDPOINT, ROUTE);
            forgotten.peers.forget(forgotten.mac);
            check(store.load(target, ENDPOINT) == null, "trust: forgotten peer has no route");
            expectFailure(PairedRouteStore.Error.PEER_UNTRUSTED, "trust: save for a forgotten peer",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
        } finally {
            forgotten.close();
        }

        Fixture repaired = new Fixture();
        try {
            PairedRouteStore store = repaired.store();
            Presence.Target old = repaired.target();
            store.save(old, ENDPOINT, ROUTE);
            repaired.peers.revoke(repaired.mac, PAIRED_AT + 1);
            repaired.peers.repair(repaired.mac, "Mac", PAIRED_AT + 5);
            Presence.Target renewed = repaired.target(repaired.mac, PAIRED_AT + 5);
            check(store.load(old, ENDPOINT) == null, "trust: re-paired peer has no route under the old target");
            check(store.load(renewed, ENDPOINT) == null, "trust: re-paired peer has no route under the new target");
            store.save(renewed, ENDPOINT, OTHER_ROUTE);
            check(OTHER_ROUTE.equals(store.load(renewed, ENDPOINT)), "trust: re-paired peer keeps a new route");
        } finally {
            repaired.close();
        }

        Fixture swapped = new Fixture();
        try {
            PairedRouteStore store = swapped.store();
            Presence.Target target = swapped.target();
            store.save(target, ENDPOINT, ROUTE);
            swapped.peers.forget(swapped.mac);
            swapped.peers.pair(syntheticKey(), "New Mac", PAIRED_AT);
            check(store.load(target, ENDPOINT) == null, "trust: replaced peer key has no route");
            expectFailure(PairedRouteStore.Error.PEER_UNTRUSTED, "trust: save for a replaced peer key",
                () -> store.save(target, ENDPOINT, OTHER_ROUTE));
        } finally {
            swapped.close();
        }

        Fixture other = new Fixture();
        try {
            Presence.Target target = other.target();
            PairedRouteStore store = new PairedRouteStore(other.directory, other.local, other.localKey.x963(),
                new TrustedPeers(freshDirectory()));
            expectFailure(PairedRouteStore.Error.PEER_UNTRUSTED, "trust: peer unknown to this store",
                () -> store.save(target, ENDPOINT, ROUTE));
            check(store.load(target, ENDPOINT) == null, "trust: unknown peer has no route");
            check(!other.file().exists(), "trust: nothing is written for an unknown peer");
        } finally {
            other.close();
        }
    }

    // MARK: - 端点与路由

    private static void endpointAndRoute() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, ENDPOINT, ROUTE);
            check(ROUTE.equals(store.load(target, ENDPOINT)), "endpoint: baseline");

            for (String endpoint : new String[] {"https://example.test:8443/v1", OTHER_ENDPOINT,
                "https://example.test./v1", "https://sub.example.test/v1"}) {
                check(store.load(target, endpoint) == null, "endpoint: a changed endpoint has no route");
            }
            store.save(target, OTHER_ENDPOINT, OTHER_ROUTE);
            check(OTHER_ROUTE.equals(store.load(target, OTHER_ENDPOINT)), "endpoint: re-enrolled under a new endpoint");
            check(store.load(target, ENDPOINT) == null, "endpoint: the old endpoint no longer serves a route");

            String longest = "https://" + repeat("a", PairedRouteStore.MAX_ENDPOINT_LENGTH - 16) + ".test/v1";
            store.save(target, longest, ROUTE);
            check(ROUTE.equals(store.load(target, longest)), "endpoint: longest accepted endpoint");
            store.save(target, ENDPOINT, ROUTE);

            byte[] before = f.fileBytes();
            String[] badEndpoints = {null, "", "http://127.0.0.1:18787/v1", "http://example.test/v1",
                "https://example.test/v2", "https://example.test/V1", "https://example.test/v1/",
                "https://example.test/v1?x=1", "https://example.test/v1#f",
                "https://user:pass@example.test/v1", "https://example.test/v1 ", " https://example.test/v1",
                "https://example.test/v1\t", "https://example.test/v1\n", "https://example.test/\u0000v1",
                "https://example.test/\u007fv1", "https://\u4f8b.test/v1", "https://example.test/v1/../v1",
                "https:///v1", "https://example.test:0/v1", "https://example.test:70000/v1", "not a url",
                "https://example.test/" + repeat("a", PairedRouteStore.MAX_ENDPOINT_LENGTH)};
            for (String endpoint : badEndpoints) {
                expectFailure(PairedRouteStore.Error.INVALID_ENDPOINT, "endpoint: refused on load",
                    () -> store.load(target, endpoint));
                expectFailure(PairedRouteStore.Error.INVALID_ENDPOINT, "endpoint: refused on save",
                    () -> store.save(target, endpoint, ROUTE));
            }
            String[] badRoutes = {null, "", ROUTE.toUpperCase(), ROUTE.substring(1), ROUTE + "0",
                repeat("z", 64), " " + ROUTE.substring(1)};
            for (String route : badRoutes) {
                expectFailure(PairedRouteStore.Error.INVALID_ROUTE, "route: refused on save",
                    () -> store.save(target, ENDPOINT, route));
            }
            check(Arrays.equals(before, f.fileBytes()), "endpoint: refused input does not write");
            check(ROUTE.equals(f.store().load(f.target(), ENDPOINT)), "endpoint: record intact after refusals");
        } finally {
            f.close();
        }
    }

    // MARK: - 清除

    private static void clearing() throws Exception {
        Fixture f = new Fixture();
        try {
            DeviceKeyPublic second = syntheticKey();
            f.peers.pair(second, "Second", PAIRED_AT + 1);
            Presence.Target target = f.target();
            Presence.Target secondTarget = f.target(second, PAIRED_AT + 1);
            PairedRouteStore store = f.store();
            check(!store.forget(f.mac) && store.forgetAll() == 0, "clear: nothing to clear");
            check(!f.file().exists(), "clear: an empty store is not written");

            store.save(target, ENDPOINT, ROUTE);
            store.save(secondTarget, OTHER_ENDPOINT, OTHER_ROUTE);
            check(store.forget(f.mac), "clear: forget an existing peer");
            check(!store.forget(f.mac), "clear: forget again");
            check(store.load(target, ENDPOINT) == null, "clear: forgotten peer has no route");
            check(OTHER_ROUTE.equals(store.load(secondTarget, OTHER_ENDPOINT)), "clear: the other peer is kept");
            PairedRouteStore reopened = f.store();
            check(reopened.load(f.target(), ENDPOINT) == null
                && OTHER_ROUTE.equals(reopened.load(secondTarget, OTHER_ENDPOINT)), "clear: survives reopening");

            check(reopened.forget(second), "clear: forget the last peer");
            check(reopened.load(secondTarget, OTHER_ENDPOINT) == null, "clear: last peer has no route");
            check("PairedRouteStore[0 routes]".equals(f.store().toString()), "clear: empty after reopening");

            reopened.save(target, ENDPOINT, ROUTE);
            reopened.save(secondTarget, OTHER_ENDPOINT, OTHER_ROUTE);
            check(reopened.forgetAll() == 2, "clear: forget all returns the count");
            check(reopened.forgetAll() == 0, "clear: nothing left");
            check(reopened.load(target, ENDPOINT) == null && reopened.load(secondTarget, OTHER_ENDPOINT) == null,
                "clear: no route after forget all");
            check("PairedRouteStore[0 routes]".equals(f.store().toString()), "clear: empty file reopens");

            // 清除不要求本机密钥，也不要求对端仍可信。
            PairedRouteStore last = f.store();
            last.save(target, ENDPOINT, ROUTE);
            last.save(secondTarget, OTHER_ENDPOINT, OTHER_ROUTE);
            f.peers.revoke(f.mac, PAIRED_AT + 1);
            f.backend.lose();
            check(last.forget(f.mac), "clear: forget a revoked peer without the local key");
            check(last.forgetAll() == 1, "clear: forget all without the local key");
            check("PairedRouteStore[0 routes]".equals(f.store().toString()), "clear: file is empty");

            expectFailure(PairedRouteStore.Error.INVALID_KEY, "clear: null peer", () -> last.forget(null));
        } finally {
            f.close();
        }
    }

    // MARK: - 损坏

    private static void corruption() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            store.save(f.target(), ENDPOINT, ROUTE);
            String valid = new String(f.fileBytes(), StandardCharsets.UTF_8);
            String line = routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, ROUTE);
            String other = repeat("0", 64);
            String otherLine = routeLine(f.localId, other, Long.toString(PAIRED_AT), ENDPOINT, OTHER_ROUTE);
            String[] many = new String[65];
            Arrays.fill(many, line);

            Object[][] cases = {
                {"", PairedRouteStore.Error.CORRUPT},
                {"videocall-paired-routes\t1\n", PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("videocall-paired-routes", "videocall-other"),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("\t1\n", "\t2\n"), PairedRouteStore.Error.UNSUPPORTED_VERSION},
                {bodyText("1", "1", line).replace("\t1\n", "\t0\n"), PairedRouteStore.Error.UNSUPPORTED_VERSION},
                {bodyText("1", "1", line).replace("\t1\n", "\tx\n"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("\t1\n", "\t01\n"), PairedRouteStore.Error.CORRUPT},
                {bodyText("0", "1", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("01", "1", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("-1", "1", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("x", "1", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("", "1", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "2", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "0", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "x", line), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "65", many), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "2", line, otherLine).replace("\troute\t", "\tother\t"),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("end\n", ""), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("end\n", "end"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("end\n", "end\n\n"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("end\n", "end\textra\n"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("\n", "\r\n"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line) + "extra\n", PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).substring(0, line.length() / 2), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line + "\textra"), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", "route\t" + f.localId + "\t" + f.macId + "\t" + PAIRED_AT + "\t" + ENDPOINT),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(f.localId, f.localId.toUpperCase())),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(f.macId, f.macId.toUpperCase())),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ROUTE, ROUTE.toUpperCase())), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(f.macId, f.macId.substring(1))), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ROUTE, ROUTE + "0")), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ROUTE, repeat("z", 64))), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ROUTE, ROUTE.substring(0, 63) + "g")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace("\t" + PAIRED_AT + "\t", "\t0" + PAIRED_AT + "\t")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace("\t" + PAIRED_AT + "\t", "\t-1\t")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace("\t" + PAIRED_AT + "\t", "\t1.5\t")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace("\t" + PAIRED_AT + "\t", "\t17000000000000000000\t")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace("\t" + PAIRED_AT + "\t", "\t\t")), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ENDPOINT, "http://example.test/v1")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ENDPOINT, "https://example.test/v1 ")),
                    PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line.replace(ENDPOINT, "")), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "2", line, line), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "2", line, otherLine), PairedRouteStore.Error.CORRUPT},
                {bodyText("1", "1", line).replace("end", "end\u0000"), PairedRouteStore.Error.CORRUPT},
            };
            // 每个用例都是"正文有偏差、校验和按正文重算"的文件：结构检查不能靠校验和兜底。
            for (int index = 0; index < cases.length; index++) {
                byte[] content = utf8(signed((String) cases[index][0]));
                Files.write(f.file().toPath(), content);
                PairedRouteStore.Error kind = (PairedRouteStore.Error) cases[index][1];
                expectFailure(kind, "corrupt: open " + index, f::store);
                check(Arrays.equals(content, f.fileBytes()), "corrupt: a refused file is not rewritten " + index);
            }

            // 非 UTF-8 字节和超长文件。
            byte[] invalidBody = utf8(bodyText("1", "1", line));
            invalidBody[invalidBody.length - 2] = (byte) 0xff;
            Files.write(f.file().toPath(), signedBytes(invalidBody));
            expectFailure(PairedRouteStore.Error.CORRUPT, "corrupt: invalid UTF-8", f::store);
            byte[] oversized = new byte[PairedRouteStore.MAX_FILE_BYTES + 1];
            Arrays.fill(oversized, (byte) '\n');
            Files.write(f.file().toPath(), oversized);
            expectFailure(PairedRouteStore.Error.CORRUPT, "corrupt: oversized file", f::store);
            check(Arrays.equals(oversized, f.fileBytes()), "corrupt: oversized file is not rewritten");

            // 合法文件仍可打开；运行中的实例遇到磁盘上被改坏的文件：报错并停用，不返回旧路由。
            Files.write(f.file().toPath(), utf8(valid));
            PairedRouteStore live = f.store();
            Presence.Target target = f.target();
            check(ROUTE.equals(live.load(target, ENDPOINT)), "corrupt: valid file opens");
            Files.write(f.file().toPath(), utf8(signed(bodyText("1", "1", line).replace(ROUTE, ROUTE.toUpperCase()))));
            expectFailure(PairedRouteStore.Error.CORRUPT, "corrupt: live instance sees a broken file",
                () -> live.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.STALE, "corrupt: live instance stays disabled",
                () -> live.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.STALE, "corrupt: disabled instance cannot save",
                () -> live.save(target, ENDPOINT, OTHER_ROUTE));
        } finally {
            f.close();
        }
    }

    // MARK: - 旧实例

    private static void staleInstances() throws Exception {
        Fixture f = new Fixture();
        try {
            Presence.Target target = f.target();
            PairedRouteStore old = f.store();
            PairedRouteStore fresh = f.store();
            fresh.save(target, ENDPOINT, ROUTE);
            byte[] afterFresh = f.fileBytes();

            expectFailure(PairedRouteStore.Error.STALE, "stale: old instance cannot overwrite",
                () -> old.save(target, ENDPOINT, OTHER_ROUTE));
            expectFailure(PairedRouteStore.Error.STALE, "stale: old instance cannot load",
                () -> old.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.STALE, "stale: old instance cannot forget",
                () -> old.forget(f.mac));
            expectFailure(PairedRouteStore.Error.STALE, "stale: old instance cannot forget all",
                old::forgetAll);
            check(Arrays.equals(afterFresh, f.fileBytes()), "stale: the newer record is intact");

            PairedRouteStore reopened = f.store();
            check(ROUTE.equals(reopened.load(target, ENDPOINT)), "stale: a reopened instance sees the record");
            reopened.save(target, ENDPOINT, OTHER_ROUTE);
            expectFailure(PairedRouteStore.Error.STALE, "stale: the other instance is now behind",
                () -> fresh.save(target, ENDPOINT, ROUTE));
            check(OTHER_ROUTE.equals(reopened.load(target, ENDPOINT)), "stale: latest write wins");

            // 文件被删除：实例落后；重新打开得到空记录。
            PairedRouteStore beforeDelete = f.store();
            Files.delete(f.file().toPath());
            expectFailure(PairedRouteStore.Error.STALE, "stale: file removed under the instance",
                () -> beforeDelete.load(target, ENDPOINT));
            check(f.store().load(f.target(), ENDPOINT) == null, "stale: reopened after removal is empty");

            // 把旧的合法文件拷回磁盘：字节不同，实例落后。
            Files.write(f.file().toPath(), afterFresh);
            PairedRouteStore rolledBack = f.store();
            check(ROUTE.equals(rolledBack.load(target, ENDPOINT)), "stale: reads the restored file");
            Files.write(f.file().toPath(), utf8(signed(bodyText("2", "1",
                routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, OTHER_ROUTE)))));
            expectFailure(PairedRouteStore.Error.STALE, "stale: file replaced by another valid file",
                () -> rolledBack.load(target, ENDPOINT));
        } finally {
            f.close();
        }
    }

    // MARK: - 原子写入与私有目录

    private static void atomicAndPrivate() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            store.save(f.target(), ENDPOINT, ROUTE);
            File temp = new File(f.directory, PairedRouteStore.TEMP_NAME);
            check(!temp.exists(), "atomic: no temporary file is left behind");

            // 残留的临时文件从不读取，打开时删除。
            Files.write(temp.toPath(), utf8(bodyText("9", "1",
                routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, OTHER_ROUTE))));
            check(ROUTE.equals(f.store().load(f.target(), ENDPOINT)), "atomic: a leftover temp file is not read");
            check(!temp.exists(), "atomic: a leftover temp file is removed");

            try {
                Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(f.file().toPath());
                check(permissions.equals(PosixFilePermissions.fromString("rw-------")), "private: record file is 0600");
            } catch (UnsupportedOperationException error) {
                check(true, "private: POSIX permissions are unavailable on this platform");
            }

            // 写入失败：报 IO，不留临时文件，原文件不变。
            File blocked = freshDirectory();
            try {
                PairedRouteStore blockedStore = new PairedRouteStore(blocked, f.local, f.localKey.x963(), f.peers);
                blockedStore.save(f.target(), ENDPOINT, ROUTE);
                File blockedFile = new File(blocked, PairedRouteStore.FILE_NAME);
                byte[] blockedBefore = Files.readAllBytes(blockedFile.toPath());
                blocked.setWritable(false, false);
                if (!blocked.canWrite()) {
                    expectFailure(PairedRouteStore.Error.IO, "atomic: a failed write reports IO",
                        () -> blockedStore.forgetAll());
                    check(!new File(blocked, PairedRouteStore.TEMP_NAME).exists(),
                        "atomic: a failed write leaves no temp file");
                    check(Arrays.equals(blockedBefore, Files.readAllBytes(blockedFile.toPath())),
                        "atomic: a failed write leaves the record file unchanged");
                } else {
                    check(true, "atomic: read-only directory cannot be simulated here");
                }
            } finally {
                blocked.setWritable(true, true);
                deleteTree(blocked);
            }

            // 对其他用户可写的目录会被拒绝。
            File open = freshDirectory();
            try {
                open.setWritable(true, false);
                boolean worldWritable;
                try {
                    worldWritable = Files.getPosixFilePermissions(open.toPath())
                        .contains(PosixFilePermission.OTHERS_WRITE);
                } catch (UnsupportedOperationException error) {
                    worldWritable = false;
                }
                if (worldWritable) {
                    expectFailure(PairedRouteStore.Error.INVALID_DIRECTORY, "private: world-writable directory",
                        () -> new PairedRouteStore(open, f.local, f.localKey.x963(), f.peers));
                } else {
                    check(true, "private: world-writable directory cannot be simulated here");
                }
            } finally {
                open.setWritable(true, true);
                deleteTree(open);
            }
        } finally {
            f.close();
        }
    }

    // MARK: - 容量

    private static void capacity() throws Exception {
        Fixture f = new Fixture();
        try {
            f.peers.forget(f.mac);
            List<Presence.Target> targets = new ArrayList<>();
            for (int index = 0; index < PairedRouteStore.MAX_ROUTES; index++) {
                DeviceKeyPublic peer = syntheticKey();
                f.peers.pair(peer, "Mac " + index, PAIRED_AT + index);
                targets.add(f.target(peer, PAIRED_AT + index));
            }
            PairedRouteStore store = f.store();
            for (int index = 0; index < targets.size(); index++) {
                store.save(targets.get(index), ENDPOINT, indexRoute(index));
            }
            PairedRouteStore reopened = f.store();
            check(("PairedRouteStore[" + PairedRouteStore.MAX_ROUTES + " routes]").equals(reopened.toString()),
                "capacity: every record is kept");
            boolean allLoad = true;
            for (int index = 0; index < targets.size(); index++) {
                allLoad &= indexRoute(index).equals(reopened.load(targets.get(index), ENDPOINT));
            }
            check(allLoad, "capacity: every record loads");
            reopened.save(targets.get(0), ENDPOINT, ROUTE);
            check(ROUTE.equals(reopened.load(targets.get(0), ENDPOINT)), "capacity: an existing peer is replaced");
            check(reopened.forget(DeviceKeyPublic.parse(targets.get(0).publicKey())),
                "capacity: clearing removes a record");
            check(("PairedRouteStore[" + (PairedRouteStore.MAX_ROUTES - 1) + " routes]")
                .equals(f.store().toString()), "capacity: the cleared slot stays free");

            // 用收紧的上限核对 CAPACITY：三个可信对端，只允许两条记录。
            Fixture small = new Fixture();
            try {
                small.peers.forget(small.mac);
                List<Presence.Target> three = new ArrayList<>();
                for (int index = 0; index < 3; index++) {
                    DeviceKeyPublic peer = syntheticKey();
                    small.peers.pair(peer, "Mac " + index, PAIRED_AT + index);
                    three.add(small.target(peer, PAIRED_AT + index));
                }
                PairedRouteStore limited = new PairedRouteStore(small.directory, small.local,
                    small.localKey.x963(), small.peers, 2);
                limited.save(three.get(0), ENDPOINT, ROUTE);
                limited.save(three.get(1), ENDPOINT, OTHER_ROUTE);
                byte[] before = small.fileBytes();
                expectFailure(PairedRouteStore.Error.CAPACITY, "capacity: one more peer is refused",
                    () -> limited.save(three.get(2), ENDPOINT, ROUTE));
                check(Arrays.equals(before, small.fileBytes()), "capacity: a refused save does not write");
                limited.save(three.get(0), ENDPOINT, OTHER_ROUTE);
                check(OTHER_ROUTE.equals(limited.load(three.get(0), ENDPOINT)),
                    "capacity: an existing peer is replaced at the limit");
                check(limited.forget(DeviceKeyPublic.parse(three.get(1).publicKey())),
                    "capacity: clearing frees a slot");
                limited.save(three.get(2), ENDPOINT, ROUTE);
                check(ROUTE.equals(limited.load(three.get(2), ENDPOINT)), "capacity: a freed slot can be used");
                expectFailure(PairedRouteStore.Error.INVALID_KEY, "capacity: an impossible limit is refused",
                    () -> new PairedRouteStore(small.directory, small.local, small.localKey.x963(), small.peers, 0));
            } finally {
                small.close();
            }
        } finally {
            f.close();
        }
    }

    // MARK: - 并发

    private static void concurrency() throws Exception {
        Fixture f = new Fixture();
        try {
            Presence.Target target = f.target();
            int workers = 8;
            CountDownLatch ready = new CountDownLatch(workers);
            CountDownLatch start = new CountDownLatch(1);
            AtomicInteger saved = new AtomicInteger();
            AtomicInteger stale = new AtomicInteger();
            AtomicInteger other = new AtomicInteger();
            List<Thread> threads = new ArrayList<>();
            for (int index = 0; index < workers; index++) {
                final String route = indexRoute(index);
                Thread thread = new Thread(() -> {
                    try {
                        PairedRouteStore store = f.store();
                        ready.countDown();
                        start.await();
                        store.save(target, ENDPOINT, route);
                        saved.incrementAndGet();
                    } catch (PairedRouteStore.Failure error) {
                        if (error.kind() == PairedRouteStore.Error.STALE) stale.incrementAndGet();
                        else other.incrementAndGet();
                    } catch (InterruptedException error) {
                        Thread.currentThread().interrupt();
                        other.incrementAndGet();
                    }
                });
                thread.setDaemon(true);
                threads.add(thread);
                thread.start();
            }
            ready.await();
            start.countDown();
            for (Thread thread : threads) thread.join(10000);
            check(saved.get() == 1 && stale.get() == workers - 1 && other.get() == 0,
                "concurrency: exactly one instance writes, the others are stale");
            PairedRouteStore reopened = f.store();
            String route = reopened.load(target, ENDPOINT);
            check(route != null && route.matches("[0-9a-f]{64}") && "PairedRouteStore[1 routes]".equals(
                reopened.toString()), "concurrency: one intact record remains");
            // 留下的路由必须正是胜出者写入的那一条。
            boolean winner = false;
            for (int index = 0; index < workers; index++) {
                winner |= route.equals(indexRoute(index));
            }
            check(winner, "concurrency: the surviving record is one of the writes");
        } finally {
            f.close();
        }
    }

    // MARK: - 端点规范化

    private static void endpointCanonical() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, "https://EXAMPLE.test:443/v1", ROUTE);
            check(new String(f.fileBytes(), StandardCharsets.UTF_8).contains("\thttps://example.test/v1\t"),
                "canonical: the stored endpoint is lowercase without the default port");
            String[] same = {"https://example.test/v1", "https://EXAMPLE.test/v1", "https://example.test:443/v1",
                "https://Example.Test:443/v1"};
            for (String endpoint : same) {
                check(ROUTE.equals(store.load(target, endpoint)), "canonical: another spelling of the same endpoint");
            }
            // 重启后同样成立。
            PairedRouteStore reopened = f.store();
            for (String endpoint : same) {
                check(ROUTE.equals(reopened.load(target, endpoint)), "canonical: another spelling after reopening");
            }
            String[] different = {"https://example.test:8443/v1", OTHER_ENDPOINT, "https://example.test./v1",
                "https://sub.example.test/v1", "https://example.test:444/v1"};
            for (String endpoint : different) {
                check(store.load(target, endpoint) == null && reopened.load(target, endpoint) == null,
                    "canonical: a different endpoint has no route, before or after reopening");
            }

            // 其他端口保留。
            store.save(target, "https://Example.test:8443/v1", OTHER_ROUTE);
            check(new String(f.fileBytes(), StandardCharsets.UTF_8).contains("\thttps://example.test:8443/v1\t"),
                "canonical: a non-default port is kept");
            check(OTHER_ROUTE.equals(f.store().load(target, "https://EXAMPLE.test:8443/v1")),
                "canonical: non-default port after reopening");
            check(f.store().load(target, ENDPOINT) == null, "canonical: the default port no longer matches");

            // IPv6：一对方括号、十六进制小写。
            store.save(target, "https://[2001:DB8::1]:443/v1", ROUTE);
            check(new String(f.fileBytes(), StandardCharsets.UTF_8).contains("\thttps://[2001:db8::1]/v1\t"),
                "canonical: IPv6 host is bracketed and lowercase");
            check(ROUTE.equals(f.store().load(target, "https://[2001:db8::1]/v1"))
                && ROUTE.equals(f.store().load(target, "https://[2001:DB8::1]:443/v1")),
                "canonical: IPv6 after reopening");
            check(f.store().load(target, "https://[2001:db8::2]/v1") == null
                && f.store().load(target, "https://[2001:db8:0::1]/v1") == null,
                "canonical: another IPv6 host has no route");

            // 末尾点保留。
            store.save(target, "https://example.test./v1", ROUTE);
            check(ROUTE.equals(f.store().load(target, "https://EXAMPLE.test./v1")),
                "canonical: trailing dot after reopening");
            check(f.store().load(target, ENDPOINT) == null, "canonical: a trailing dot is a different endpoint");

            // 含百分号的主机有歧义：一律拒绝。
            byte[] before = f.fileBytes();
            for (String ambiguous : new String[] {"https://ex%61mple.test/v1", "https://%65xample.test/v1",
                "https://example.test%2e/v1", "https://[fe80::1%25eth0]/v1", "https://[fe80::1%eth0]/v1"}) {
                expectFailure(PairedRouteStore.Error.INVALID_ENDPOINT, "canonical: percent host on load",
                    () -> store.load(target, ambiguous));
                expectFailure(PairedRouteStore.Error.INVALID_ENDPOINT, "canonical: percent host on save",
                    () -> store.save(target, ambiguous, ROUTE));
            }
            check(Arrays.equals(before, f.fileBytes()), "canonical: a refused endpoint does not write");

            // 同一端点的不同写法只占一条记录。
            store.save(target, ENDPOINT, ROUTE);
            store.save(target, "https://EXAMPLE.test:443/v1", OTHER_ROUTE);
            check("PairedRouteStore[1 routes]".equals(f.store().toString())
                && OTHER_ROUTE.equals(f.store().load(target, ENDPOINT)), "canonical: one record per peer");

            // 规范化结果可以直接取到。
            check("https://example.test/v1".equals(PairedRouteStore.canonicalEndpoint("https://EXAMPLE.test:443/v1"))
                && "https://[2001:db8::1]:8443/v1".equals(
                PairedRouteStore.canonicalEndpoint("https://[2001:DB8::1]:8443/v1"))
                && "https://example.test./v1".equals(PairedRouteStore.canonicalEndpoint("https://example.test./v1")),
                "canonical: canonical form");
        } finally {
            f.close();
        }
    }

    // MARK: - 完整性

    private static void integrity() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, ENDPOINT, ROUTE);
            byte[] valid = f.fileBytes();
            String text = new String(valid, StandardCharsets.UTF_8);
            String line = routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, ROUTE);
            String digestLine = text.substring(text.length() - 72);
            check(digestLine.startsWith("sha256\t") && digestLine.endsWith("\n"),
                "integrity: the file ends with a checksum line");
            check(text.equals(signed(bodyText("1", "1", line))), "integrity: checksum covers the whole body");

            // 改一个仍然合法的路由字符：重开必须报损坏。
            String changedRoute = text.replace("\t" + ROUTE + "\n", "\tb" + ROUTE.substring(1) + "\n");
            check(!changedRoute.equals(text), "integrity: one route character changed");
            Files.write(f.file().toPath(), utf8(changedRoute));
            expectFailure(PairedRouteStore.Error.CORRUPT, "integrity: one valid route character changed",
                f::store);

            // 逐字节：任何一个字节被改动，重开都报损坏。
            int detected = 0;
            for (int index = 0; index < valid.length; index++) {
                byte[] mutated = valid.clone();
                mutated[index] ^= 0x01;
                Files.write(f.file().toPath(), mutated);
                try {
                    f.store();
                } catch (PairedRouteStore.Failure error) {
                    if (error.kind() == PairedRouteStore.Error.CORRUPT) detected++;
                }
            }
            check(detected == valid.length, "integrity: every single-byte change is detected");

            // 校验和行本身。
            String body = text.substring(0, text.length() - 72);
            String digest = digestLine.substring(7, 71);
            String otherDigest = sha256Hex(utf8(bodyText("1", "1",
                routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, OTHER_ROUTE))));
            String[] bad = {
                body + "sha256\t" + ("0".equals(digest.substring(0, 1)) ? "1" : "0") + digest.substring(1) + "\n",
                body + "sha256\t" + digest.toUpperCase() + "\n",
                body + "sha256\t" + digest.substring(1) + "\n",
                body + "sha256\t" + digest + "0\n",
                body + "sha256\t" + digest,
                body + "sha256\t" + digest + "\r\n",
                body + "sha256\t" + digest + "\textra\n",
                body + "sha256\t" + otherDigest + "\n",
                body + "SHA256\t" + digest + "\n",
                body + "sha256 " + digest + "\n",
                body + digest + "\n",
                body,
                text + "x",
                text + "\n",
            };
            for (int index = 0; index < bad.length; index++) {
                Files.write(f.file().toPath(), utf8(bad[index]));
                expectFailure(PairedRouteStore.Error.CORRUPT, "integrity: bad checksum line " + index, f::store);
            }

            // 校验和不是防恶意修改：重算之后，改过的路由照样能打开。
            Files.write(f.file().toPath(), utf8(signed(bodyText("1", "1",
                routeLine(f.localId, f.macId, Long.toString(PAIRED_AT), ENDPOINT, OTHER_ROUTE)))));
            check(OTHER_ROUTE.equals(f.store().load(f.target(), ENDPOINT)),
                "integrity: a recomputed checksum does not stop a deliberate rewrite");

            // 运行中的实例遇到被改动的文件：报损坏并停用，不返回旧路由。
            Files.write(f.file().toPath(), valid);
            PairedRouteStore live = f.store();
            check(ROUTE.equals(live.load(target, ENDPOINT)), "integrity: live instance reads the valid file");
            byte[] mutated = valid.clone();
            mutated[body.length() - 3] ^= 0x01;
            Files.write(f.file().toPath(), mutated);
            expectFailure(PairedRouteStore.Error.CORRUPT, "integrity: live instance sees a changed byte",
                () -> live.load(target, ENDPOINT));
            expectFailure(PairedRouteStore.Error.STALE, "integrity: live instance stays disabled",
                () -> live.load(target, ENDPOINT));
            check(Arrays.equals(mutated, f.fileBytes()), "integrity: a refused file is not rewritten");
        } finally {
            f.close();
        }
    }

    // MARK: - 不泄露

    private static void secrecy() throws Exception {
        Fixture f = new Fixture();
        try {
            PairedRouteStore store = f.store();
            Presence.Target target = f.target();
            store.save(target, ENDPOINT, ROUTE);
            List<String> messages = new ArrayList<>();
            messages.add(failureMessage(() -> store.load(target, "http://example.test/v1")));
            messages.add(failureMessage(() -> store.save(target, ENDPOINT, ROUTE.toUpperCase())));
            messages.add(failureMessage(() -> store.load(null, ENDPOINT)));
            f.backend.lose();
            messages.add(failureMessage(() -> store.load(target, ENDPOINT)));
            String[] secrets = {ROUTE, OTHER_ROUTE, ENDPOINT, f.macId, f.localId, hex(f.mac.x963()),
                hex(f.localKey.x963())};
            for (String message : messages) {
                boolean clean = message != null && message.startsWith("rendezvous") == false
                    && message.matches("[A-Z_]+ at [a-z-]+");
                for (String secret : secrets) {
                    clean &= !message.contains(secret);
                }
                check(clean, "secrecy: failure text is a fixed kind and stage");
            }
            check("PairedRouteStore[1 routes]".equals(store.toString()), "secrecy: store text is fixed");
            check("INVALID_ENDPOINT at endpoint".equals(messages.get(0)), "secrecy: endpoint failure text");
            check("INVALID_ROUTE at route".equals(messages.get(1)), "secrecy: route failure text");
            check("LOCAL_KEY_UNAVAILABLE at load".equals(messages.get(3)), "secrecy: identity failure text");
        } finally {
            f.close();
        }
    }

    private static String failureMessage(Call body) {
        try {
            body.run();
            return null;
        } catch (PairedRouteStore.Failure error) {
            return error.getMessage();
        }
    }
}
