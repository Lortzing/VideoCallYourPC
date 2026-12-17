package com.lortzing.videocall;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

// 合成单元测试：只用 JVM 内存替身、临时软件密钥和假数据，不访问真实 Keystore、真实设备、网络或 UI。
// 真实适配层 AndroidKeyStoreBackend 不在这里加载，只由 android/test-device-key.sh 做编译检查。

public final class DeviceKeyCheck {
    private static final String LABEL = "video-call-your-pc.device.synthetic";
    private static int passed;
    private static int failed;

    private DeviceKeyCheck() {
    }

    public static void main(String[] args) throws Exception {
        valueTypes();
        pointValidation();
        createAndLoad();
        restart();
        signing();
        faults();
        repeatedCreate();
        concurrency();
        configuration();

        System.out.println("DeviceKey checks: " + passed + " passed, " + failed + " failed");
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

    private static void expectError(DeviceKeyError kind, int code, String label, DeviceKeyCall body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (DeviceKeyException error) {
            check(error.kind() == kind && error.code() == code,
                label + ": expected " + kind + " (" + code + "), got " + error.kind() + " (" + error.code() + ")");
        }
    }

    private interface DeviceKeyCall {
        void run() throws DeviceKeyException;
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sha256(byte[] data) {
        return DeviceKeyPublic.sha256(data);
    }

    /** 合成样例：JVM 临时软件密钥的真实 P256 点。 */
    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static ECParameterSpec p256() throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    /** 独立于被测代码的曲线判定：x、y 必须在 [1, p-1] 且满足 y² = x³ + ax + b (mod p)。 */
    private static boolean onCurve(BigInteger x, BigInteger y, ECParameterSpec curve) {
        BigInteger p = ((ECFieldFp) curve.getCurve().getField()).getP();
        if (x.signum() <= 0 || y.signum() <= 0 || x.compareTo(p) >= 0 || y.compareTo(p) >= 0) return false;
        BigInteger right = x.pow(3).add(curve.getCurve().getA().multiply(x)).add(curve.getCurve().getB()).mod(p);
        return y.multiply(y).mod(p).equals(right);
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

    private static byte[] encode(BigInteger x, BigInteger y) {
        byte[] key = new byte[65];
        key[0] = 0x04;
        System.arraycopy(fixed32(x), 0, key, 1, 32);
        System.arraycopy(fixed32(y), 0, key, 33, 32);
        return key;
    }

    /** 找一个 x 很小的曲线点，用来确认坐标里的前导零字节不会被当成全零坐标。 */
    private static BigInteger[] smallPoint(ECParameterSpec curve) {
        BigInteger p = ((ECFieldFp) curve.getCurve().getField()).getP();
        BigInteger exponent = p.add(BigInteger.ONE).shiftRight(2);
        for (int candidate = 1; candidate <= 64; candidate++) {
            BigInteger x = BigInteger.valueOf(candidate);
            BigInteger right = x.pow(3).add(curve.getCurve().getA().multiply(x)).add(curve.getCurve().getB()).mod(p);
            if (right.signum() == 0) continue;
            BigInteger y = right.modPow(exponent, p);
            if (y.multiply(y).mod(p).equals(right)) return new BigInteger[] {x, y};
        }
        return null;
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    // MARK: - 值类型

    private static void valueTypes() throws Exception {
        // 样例是临时软件密钥的真实曲线点，不是拼接出来的字节。
        byte[] sample = InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic());
        DeviceKeyPublic parsed = DeviceKeyPublic.parse(sample);
        check(parsed != null, "real X9.63 public key accepted");
        if (parsed == null) return;
        check(Arrays.equals(parsed.x963(), sample), "public key keeps X9.63 bytes");
        check(Arrays.equals(parsed.fingerprint(), sha256(sample)), "fingerprint is SHA256 of X9.63");
        check(parsed.fingerprint().length == DeviceKeyPublic.FINGERPRINT_LENGTH, "fingerprint is 32 bytes");
        check(DeviceKeyPublic.parse(new byte[0]) == null, "empty public key rejected");
        check(DeviceKeyPublic.parse(null) == null, "null public key rejected");
        byte[] shortKey = Arrays.copyOf(sample, 64);
        check(DeviceKeyPublic.parse(shortKey) == null, "64 byte public key rejected");
        byte[] longKey = Arrays.copyOf(sample, 66);
        check(DeviceKeyPublic.parse(longKey) == null, "66 byte public key rejected");
        byte[] compressed = sample.clone();
        compressed[0] = 0x03;
        check(DeviceKeyPublic.parse(compressed) == null, "compressed public key rejected");
        check(!parsed.verify(new byte[] {0x30, 0x06}, utf8("x")), "real key verifies no malformed signature");
        check(!parsed.verify(null, utf8("x")), "null signature rejected");
        check(!parsed.verify(new byte[] {0x30, 0x06}, null), "null data rejected");
        check(parsed.equals(DeviceKeyPublic.parse(sample)), "public key value equality");
        check(parsed.x963() != parsed.x963(), "public key bytes are copied out");

        // 标签校验。
        DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
        String[] invalid = {"", null, repeat("k", 129), "a\u0000b", "a\nb", "a\u0007b", "a\u0085b",
            "a​b", "a‮b", "a﻿b"};
        for (String label : invalid) {
            String shown = label == null ? "null" : "length " + label.length();
            expectError(DeviceKeyError.INVALID_LABEL, 0, "invalid label create " + shown, () -> store.create(label));
            expectError(DeviceKeyError.INVALID_LABEL, 0, "invalid label load " + shown, () -> store.load(label));
            expectError(DeviceKeyError.INVALID_LABEL, 0, "invalid label sign " + shown,
                () -> store.sign(label, utf8("x")));
            expectError(DeviceKeyError.INVALID_LABEL, 0, "invalid label facade " + shown,
                () -> new DeviceKey(label, store));
        }
        check(DeviceKeyLabel.isValid(repeat("k", 128)), "128 character label accepted");
        check(DeviceKeyLabel.isValid("with space"), "label with space accepted");
        check(DeviceKeyLabel.isValid("设备.手机"), "non-ASCII label accepted");

        // 别名由 tag 唯一确定。
        check(DeviceKeyLabel.aliasFor(utf8("ab")).equals("6162"), "alias is lowercase hex of tag");
        check(!DeviceKeyLabel.aliasFor(utf8("ab")).equals(DeviceKeyLabel.aliasFor(utf8("ab "))),
            "different tags give different aliases");
    }

    // MARK: - 公钥点校验

    private static void pointValidation() throws Exception {
        ECParameterSpec curve = p256();
        BigInteger p = ((ECFieldFp) curve.getCurve().getField()).getP();
        BigInteger zero = BigInteger.ZERO;
        BigInteger one = BigInteger.ONE;

        KeyPair pair = softwareKey();
        byte[] sample = InMemoryBackend.x963((ECPublicKey) pair.getPublic());
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(sample, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(sample, 33, 65));
        check(onCurve(x, y, curve), "sample is a real P256 point");
        check(DeviceKeyPublic.parse(sample) != null, "real P256 point accepted");

        // 旧样例：0x04 后接 1..64 的拼接字节，不是曲线点，必须拒绝。
        byte[] stitched = new byte[65];
        stitched[0] = 0x04;
        for (int index = 1; index < 65; index++) stitched[index] = (byte) index;
        check(DeviceKeyPublic.parse(stitched) == null, "stitched non-curve bytes rejected");

        // 全零坐标。
        check(DeviceKeyPublic.parse(encode(zero, zero)) == null,
            "reject all-zero coordinates before assigning identity");
        check(DeviceKeyPublic.parse(encode(zero, y)) == null, "zero x with real y rejected");
        check(DeviceKeyPublic.parse(encode(x, zero)) == null, "zero y with real x rejected");

        // 越界坐标：p、p+1 和全 0xFF 都必须拒绝。
        BigInteger[] outOfRange = {p, p.add(one), BigInteger.valueOf(2).pow(256).subtract(one)};
        for (BigInteger value : outOfRange) {
            check(DeviceKeyPublic.parse(encode(value, y)) == null, "out-of-range x rejected");
            check(DeviceKeyPublic.parse(encode(x, value)) == null, "out-of-range y rejected");
        }
        // p-1 在范围内：只按曲线判定，不因范围被拒。
        BigInteger inRange = p.subtract(one);
        check((DeviceKeyPublic.parse(encode(inRange, y)) != null) == onCurve(inRange, y, curve),
            "largest in-range x judged by curve only");

        // 不在曲线上的点：同一 x 换 y，或同一 y 换 x。每个 x 最多两个曲线点，第三个候选必然不在曲线上。
        BigInteger offY = y;
        for (int step = 1; step <= 3; step++) {
            BigInteger candidate = y.add(BigInteger.valueOf(step)).mod(p);
            if (!onCurve(x, candidate, curve)) {
                offY = candidate;
                break;
            }
        }
        BigInteger offX = x;
        for (int step = 1; step <= 3; step++) {
            BigInteger candidate = x.add(BigInteger.valueOf(step)).mod(p);
            if (!onCurve(candidate, y, curve)) {
                offX = candidate;
                break;
            }
        }
        check(!onCurve(x, offY, curve) && DeviceKeyPublic.parse(encode(x, offY)) == null,
            "off-curve y rejected");
        check(!onCurve(offX, y, curve) && DeviceKeyPublic.parse(encode(offX, y)) == null,
            "off-curve x rejected");
        byte[] flipped = sample.clone();
        flipped[64] ^= (byte) 0x80;
        BigInteger flippedY = new BigInteger(1, Arrays.copyOfRange(flipped, 33, 65));
        check((DeviceKeyPublic.parse(flipped) != null) == onCurve(x, flippedY, curve),
            "flipped high bit judged by curve only");

        // 合法的小坐标：前导零字节不是全零坐标。
        BigInteger[] small = smallPoint(curve);
        check(small != null, "found a P256 point with small x");
        if (small != null) {
            byte[] smallKey = encode(small[0], small[1]);
            check(small[0].bitLength() <= 248 && smallKey[1] == 0, "small x has leading zero bytes");
            check(onCurve(small[0], small[1], curve) && DeviceKeyPublic.parse(smallKey) != null,
                "leading zero coordinate bytes accepted");
        }

        // 先复制再校验：调用方之后改动入参不影响已解析的公钥。
        byte[] input = sample.clone();
        DeviceKeyPublic parsed = DeviceKeyPublic.parse(input);
        Arrays.fill(input, (byte) 0);
        check(parsed != null && Arrays.equals(parsed.x963(), sample), "input is copied before validation");
        check(parsed != null && Arrays.equals(parsed.fingerprint(), sha256(sample)),
            "fingerprint comes from the validated copy");

        // 与软件私钥配套：真实签名可验。
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(utf8("point-validation"));
        check(parsed != null && parsed.verify(signer.sign(), utf8("point-validation")),
            "real point verifies its own signature");

        // 存储里读出的坏公钥不会成为身份。
        InMemoryBackend backend = new InMemoryBackend();
        DeviceKeyService store = new DeviceKeyService(backend);
        store.create(LABEL);
        backend.corruptedX963 = encode(zero, zero);
        expectError(DeviceKeyError.INVALID_PUBLIC_KEY, 0, "all-zero stored key", () -> store.load(LABEL));
        backend.corruptedX963 = encode(x, offY);
        expectError(DeviceKeyError.INVALID_PUBLIC_KEY, 0, "off-curve stored key", () -> store.load(LABEL));
        backend.corruptedX963 = encode(p, y);
        expectError(DeviceKeyError.INVALID_PUBLIC_KEY, 0, "out-of-range stored key", () -> store.load(LABEL));
        backend.corruptedX963 = null;
        check(store.load(LABEL) != null, "valid stored key loads");
    }

    // MARK: - 创建与读取

    private static void createAndLoad() throws Exception {
        DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
        expectError(DeviceKeyError.NOT_FOUND, 0, "load before create", () -> store.load(LABEL));
        expectError(DeviceKeyError.NOT_FOUND, 0, "sign before create", () -> store.sign(LABEL, utf8("x")));

        // 读取失败没有顺手创建。
        DeviceKeyPublic created = store.create(LABEL);
        check(created.x963().length == DeviceKeyPublic.X963_LENGTH, "created public key is 65 bytes");
        check(created.x963()[0] == 0x04, "created public key is uncompressed");
        check(Arrays.equals(created.fingerprint(), sha256(created.x963())),
            "created fingerprint is SHA256 of X9.63");
        check(Arrays.equals(store.load(LABEL).x963(), created.x963()), "load returns the created key");

        // 两把不同的钥指纹不同。
        DeviceKeyPublic other = store.create(LABEL + ".other");
        check(!Arrays.equals(other.fingerprint(), created.fingerprint()),
            "different keys have different fingerprints");
        check(!Arrays.equals(other.x963(), created.x963()), "different keys have different public keys");
        check(Arrays.equals(store.load(LABEL + ".other").x963(), other.x963()), "second key loads independently");
    }

    // MARK: - 重启

    private static void restart() throws Exception {
        InMemoryBackend backend = new InMemoryBackend();
        DeviceKeyService before = new DeviceKeyService(backend);
        DeviceKeyPublic created = before.create(LABEL);

        // 重启：新的替身实例接到同一份内容上。
        DeviceKeyService after = new DeviceKeyService(backend);
        DeviceKeyPublic loaded = after.load(LABEL);
        byte[] signature = after.sign(LABEL, utf8("restart"));
        check(Arrays.equals(loaded.x963(), created.x963()), "identity survives restart");
        check(Arrays.equals(loaded.fingerprint(), created.fingerprint()), "fingerprint survives restart");
        check(created.verify(signature, utf8("restart")),
            "signature after restart verifies with pre-restart public key");

        // 全新安装：内容为空，读取失败且不会恢复旧钥。
        DeviceKeyService fresh = new DeviceKeyService(new InMemoryBackend());
        expectError(DeviceKeyError.NOT_FOUND, 0, "fresh install load", () -> fresh.load(LABEL));
        DeviceKeyPublic freshKey = fresh.create(LABEL);
        check(!Arrays.equals(freshKey.fingerprint(), created.fingerprint()),
            "fresh install is a different identity");
        check(!created.verify(fresh.sign(LABEL, utf8("restart")), utf8("restart")),
            "fresh install signature does not verify against old identity");
    }

    // MARK: - 签名

    private static void signing() throws Exception {
        DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
        DeviceKeyPublic key = store.create(LABEL);
        byte[] message = utf8("challenge-0123456789");

        byte[] signature = store.sign(LABEL, message);
        check(signature[0] == 0x30, "signature is DER");
        // DER 长度随 r、s 的前导零变化，可能小于 70；不设下限，以实际验签为准。
        check(key.verify(signature, message), "signature verifies");
        check(!key.verify(signature, utf8("challenge-0123456780")),
            "signature does not verify for other data");
        check(!key.verify(signature, new byte[0]), "signature does not verify for empty data");

        byte[] tampered = signature.clone();
        tampered[tampered.length / 2] ^= 0x01;
        check(!key.verify(tampered, message), "tampered signature rejected");
        byte[] truncated = Arrays.copyOf(signature, signature.length - 1);
        check(!key.verify(truncated, message), "truncated signature rejected");
        check(!key.verify(new byte[0], message), "empty signature rejected");
        check(!key.verify(new byte[] {0x30, 0x00}, message), "malformed signature rejected");

        byte[] again = store.sign(LABEL, message);
        check(key.verify(again, message), "second signature verifies");

        // 批量签名：不论 DER 长度如何，都必须能验签。
        int verifiedBatch = 0;
        for (int index = 0; index < 512; index++) {
            byte[] data = utf8("batch-" + index);
            byte[] batch = store.sign(LABEL, data);
            if (batch[0] == 0x30 && key.verify(batch, data) && !key.verify(batch, message)) verifiedBatch++;
        }
        check(verifiedBatch == 512, "512 signatures verify regardless of DER length");

        // 空数据与大消息。
        byte[] empty = store.sign(LABEL, new byte[0]);
        check(key.verify(empty, new byte[0]), "empty data signature verifies");
        byte[] large = new byte[1_000_000];
        for (int index = 0; index < large.length; index++) large[index] = (byte) (index % 251);
        byte[] big = store.sign(LABEL, large);
        check(key.verify(big, large), "large data signature verifies");

        // 篡改消息：签名不再通过。
        byte[] changed = message.clone();
        changed[changed.length - 1] ^= 0x01;
        check(!key.verify(signature, changed), "tampered message rejected");

        // 另一把钥的签名不能通过。
        DeviceKeyPublic other = store.create(LABEL + ".other");
        byte[] otherSignature = store.sign(LABEL + ".other", message);
        check(!key.verify(otherSignature, message), "other key signature rejected");
        check(other.verify(otherSignature, message), "other key signature verifies with its own key");
    }

    // MARK: - 故障

    private static void faults() throws Exception {
        InMemoryBackend backend = new InMemoryBackend();
        DeviceKeyService store = new DeviceKeyService(backend);
        DeviceKeyPublic created = store.create(LABEL);
        byte[] message = utf8("faults");

        // 权限错误：不换钥，也不创建。
        backend.loadFault = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "load");
        expectError(DeviceKeyError.PERMISSION_DENIED, 0, "load permission denied", () -> store.load(LABEL));
        final DeviceKey facade = new DeviceKey(LABEL, store);
        expectError(DeviceKeyError.PERMISSION_DENIED, 0, "facade load permission denied", facade::load);
        backend.loadFault = null;
        check(Arrays.equals(store.load(LABEL).x963(), created.x963()), "key unchanged after permission error");
        expectError(DeviceKeyError.ALREADY_EXISTS, 0, "create after permission error", () -> store.create(LABEL));

        // 读取失败的其他形态。
        DeviceKeyException[] loadFaults = {
            DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, -1, "load"),
            DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "load"),
            DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "load")
        };
        for (DeviceKeyException fault : loadFaults) {
            backend.loadFault = fault;
            expectError(fault.kind(), fault.code(), "load fault " + fault.kind(), () -> store.load(LABEL));
        }
        backend.loadFault = null;
        check(Arrays.equals(store.load(LABEL).x963(), created.x963()), "key unchanged after load faults");

        // 查找报错：读取和签名都失败，创建也被拒绝，不产生新钥。
        backend.lookupFault = DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, 7, "lookup");
        expectError(DeviceKeyError.KEYSTORE_FAILURE, 7, "lookup fault on load", () -> store.load(LABEL));
        expectError(DeviceKeyError.KEYSTORE_FAILURE, 7, "lookup fault on sign",
            () -> store.sign(LABEL, message));
        expectError(DeviceKeyError.KEYSTORE_FAILURE, 7, "lookup fault on create", () -> store.create(LABEL));
        expectError(DeviceKeyError.KEYSTORE_FAILURE, 7, "lookup fault on create new label",
            () -> store.create(LABEL + ".new"));
        backend.lookupFault = null;
        expectError(DeviceKeyError.NOT_FOUND, 0, "lookup fault leaves no key", () -> store.load(LABEL + ".new"));

        // 创建失败：不留下任何钥。
        backend.createFault = DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, -34018, "generate");
        expectError(DeviceKeyError.KEYSTORE_FAILURE, -34018, "create fault",
            () -> store.create(LABEL + ".new"));
        backend.createFault = null;
        expectError(DeviceKeyError.NOT_FOUND, 0, "failed create leaves no key", () -> store.load(LABEL + ".new"));

        // 签名失败：钥仍在。
        backend.signFault = DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, -1, "sign");
        expectError(DeviceKeyError.SIGNING_FAILED, -1, "sign fault", () -> store.sign(LABEL, message));
        backend.signFault = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "sign");
        expectError(DeviceKeyError.PERMISSION_DENIED, 0, "sign permission denied",
            () -> store.sign(LABEL, message));
        backend.signFault = null;
        check(created.verify(store.sign(LABEL, message), message), "key still signs after sign faults");

        // 故障只影响对应操作。
        backend.loadFault = DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "load");
        check(store.sign(LABEL, message) != null, "load fault does not block signing");
        backend.loadFault = null;

        // 空数据：服务层直接拒绝，不触碰存储。
        expectError(DeviceKeyError.SIGNING_FAILED, 1, "null data", () -> store.sign(LABEL, null));
    }

    // MARK: - 重复创建

    private static void repeatedCreate() throws Exception {
        DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
        DeviceKeyPublic first = store.create(LABEL);
        for (int index = 0; index < 3; index++) {
            expectError(DeviceKeyError.ALREADY_EXISTS, 0, "repeated create " + index, () -> store.create(LABEL));
        }
        check(Arrays.equals(store.load(LABEL).x963(), first.x963()), "repeated create leaves the original key");
        byte[] message = utf8("repeat");
        check(first.verify(store.sign(LABEL, message), message),
            "original key still signs after repeated create");

        // 外层同样不提供"取不到就创建"。
        DeviceKey key = new DeviceKey(LABEL, store);
        expectError(DeviceKeyError.ALREADY_EXISTS, 0, "facade repeated create", key::create);
        check(Arrays.equals(key.load().x963(), first.x963()), "facade load returns original key");
    }

    // MARK: - 并发

    private static void concurrency() throws Exception {
        // 并发创建同一标签：只有一次成功，其余报已存在，最终只有一把钥。
        boolean allRoundsClean = true;
        for (int round = 0; round < 50 && allRoundsClean; round++) {
            DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
            Result result = new Result();
            race(16, index -> {
                try {
                    result.created.add(store.create(LABEL));
                } catch (DeviceKeyException error) {
                    result.errors.add(error);
                }
            });
            if (result.created.size() != 1 || result.errors.size() != 15
                    || !allAlreadyExists(result.errors)
                    || !Arrays.equals(store.load(LABEL).x963(), result.created.get(0).x963())) {
                allRoundsClean = false;
                check(false, "concurrent create round " + round + ": " + result.created.size()
                    + " created, " + result.errors.size() + " errors");
            }
        }
        check(allRoundsClean, "concurrent create yields exactly one key in 50 rounds");

        // 并发签名：全部可用同一公钥验证。
        DeviceKeyService store = new DeviceKeyService(new InMemoryBackend());
        DeviceKeyPublic key = store.create(LABEL);
        byte[][] messages = new byte[32][];
        for (int index = 0; index < messages.length; index++) messages[index] = utf8("message-" + index);
        byte[][] signatures = new byte[32][];
        race(32, index -> {
            try {
                signatures[index] = store.sign(LABEL, messages[index]);
            } catch (DeviceKeyException error) {
                // 记录在 verified 计数里。
            }
        });
        int verified = 0;
        for (int index = 0; index < messages.length; index++) {
            if (signatures[index] != null && key.verify(signatures[index], messages[index])) verified++;
        }
        check(verified == 32, "all concurrent signatures verify");
    }

    private static boolean allAlreadyExists(List<DeviceKeyException> errors) {
        for (DeviceKeyException error : errors) {
            if (error.kind() != DeviceKeyError.ALREADY_EXISTS) return false;
        }
        return true;
    }

    private static final class Result {
        // 多个线程同时写入，必须用同步列表，否则会丢计数。
        final List<DeviceKeyPublic> created = Collections.synchronizedList(new ArrayList<DeviceKeyPublic>());
        final List<DeviceKeyException> errors = Collections.synchronizedList(new ArrayList<DeviceKeyException>());
    }

    private interface Indexed {
        void run(int index);
    }

    private static void race(int count, Indexed body) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(count);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(count);
        for (int index = 0; index < count; index++) {
            final int position = index;
            pool.execute(() -> {
                try {
                    start.await();
                    body.run(position);
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        check(done.await(30, TimeUnit.SECONDS), "race finished");
        pool.shutdownNow();
    }

    // MARK: - 配置与判定

    private static void configuration() throws Exception {
        DeviceKeyAttributes standard = DeviceKeyAttributes.STANDARD;
        standard.requireStandard();
        check(standard.keySizeInBits == 256, "standard key is P256");
        check(!standard.synchronizable, "standard key is never synchronized");
        check(standard.protection == DeviceKeyAttributes.Protection.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
            "standard key is this device only");
        check(standard.isPermanent, "standard key is permanent");

        DeviceKeyAttributes.Protection protection =
            DeviceKeyAttributes.Protection.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY;
        DeviceKeyAttributes[] invalid = {
            new DeviceKeyAttributes(256, true, protection, true),
            new DeviceKeyAttributes(384, false, protection, true),
            new DeviceKeyAttributes(256, false, protection, false)
        };
        for (DeviceKeyAttributes attributes : invalid) {
            expectError(DeviceKeyError.INVALID_ATTRIBUTES, 0, "invalid configuration " + attributes,
                attributes::requireStandard);
        }

        // 纯判定。
        check(DeviceKeyService.createDecision(DeviceKeyMatch.MISSING).create, "missing allows create");
        check(DeviceKeyService.createDecision(DeviceKeyMatch.SINGLE).refusal.kind() == DeviceKeyError.ALREADY_EXISTS,
            "single refuses create");
        check(DeviceKeyService.createDecision(DeviceKeyMatch.MULTIPLE).refusal.kind() == DeviceKeyError.AMBIGUOUS_KEY,
            "multiple refuses create");
        DeviceKeyException lookupError = DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, "lookup");
        check(DeviceKeyService.createDecision(lookupError).refusal == lookupError,
            "lookup error refuses create with the same error");
        check(DeviceKeyMatch.of(0) == DeviceKeyMatch.MISSING, "count 0 is missing");
        check(DeviceKeyMatch.of(1) == DeviceKeyMatch.SINGLE, "count 1 is single");
        check(DeviceKeyMatch.of(2) == DeviceKeyMatch.MULTIPLE, "count 2 is multiple");
        DeviceKeyService.requireSingle(DeviceKeyMatch.SINGLE);
        expectError(DeviceKeyError.NOT_FOUND, 0, "requireSingle missing",
            () -> DeviceKeyService.requireSingle(DeviceKeyMatch.MISSING));
        expectError(DeviceKeyError.AMBIGUOUS_KEY, 0, "requireSingle multiple",
            () -> DeviceKeyService.requireSingle(DeviceKeyMatch.MULTIPLE));

        // 错误对象：同种类同码相等，文本不含密钥。
        check(DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 5, "sign")
                .equals(DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 5, "sign")),
            "error equality by kind and code");
        check(!DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 5, "sign")
                .equals(DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 6, "sign")),
            "error code distinguishes");
        check(!DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "load").getMessage().contains(LABEL),
            "error text carries no label");
    }

    // MARK: - 内存替身

    /**
     * 模拟"Keystore 内容"：进程重启后内容仍在，新建替身实例即可取回同一把钥。
     * 密钥是 JVM 生成的临时软件密钥，仅用于合成测试。
     */
    static final class InMemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<>();
        private final Object lock = new Object();

        volatile DeviceKeyException lookupFault;
        volatile DeviceKeyException loadFault;
        volatile DeviceKeyException createFault;
        volatile DeviceKeyException signFault;
        /** 非空时，读取返回这份原始公钥字节，用来模拟存储里读出坏公钥。 */
        volatile byte[] corruptedX963;

        @Override
        public DeviceKeyMatch lookup(byte[] tag) throws DeviceKeyException {
            synchronized (lock) {
                if (lookupFault != null) throw lookupFault;
                return keys.containsKey(DeviceKeyLabel.aliasFor(tag))
                    ? DeviceKeyMatch.SINGLE : DeviceKeyMatch.MISSING;
            }
        }

        @Override
        public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
            synchronized (lock) {
                if (loadFault != null) throw loadFault;
                KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
                if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "publicKey");
                byte[] raw = corruptedX963 != null ? corruptedX963 : x963((ECPublicKey) pair.getPublic());
                DeviceKeyPublic parsed = DeviceKeyPublic.parse(raw);
                if (parsed == null) {
                    throw DeviceKeyException.of(DeviceKeyError.INVALID_PUBLIC_KEY, "publicKey");
                }
                return parsed;
            }
        }

        @Override
        public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
            synchronized (lock) {
                if (createFault != null) throw createFault;
                String alias = DeviceKeyLabel.aliasFor(tag);
                if (keys.containsKey(alias)) {
                    throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "generate");
                }
                try {
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
                    generator.initialize(new ECGenParameterSpec("secp256r1"));
                    KeyPair pair = generator.generateKeyPair();
                    keys.put(alias, pair);
                    DeviceKeyPublic parsed = DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
                    if (parsed == null) {
                        throw DeviceKeyException.of(DeviceKeyError.INVALID_PUBLIC_KEY, "generate");
                    }
                    return parsed;
                } catch (java.security.GeneralSecurityException error) {
                    throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, "generate");
                }
            }
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            synchronized (lock) {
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
        }

        /** 与适配层相同的 X9.63 编码：0x04 || X(32) || Y(32)，高位零补齐。 */
        static byte[] x963(ECPublicKey key) {
            java.math.BigInteger x = key.getW().getAffineX();
            java.math.BigInteger y = key.getW().getAffineY();
            if (x.signum() < 0 || y.signum() < 0 || x.bitLength() > 256 || y.bitLength() > 256) {
                throw new IllegalStateException("unexpected P256 coordinate size");
            }
            byte[] x963 = new byte[DeviceKeyPublic.X963_LENGTH];
            x963[0] = 0x04;
            copyFixed(x.toByteArray(), x963, 1);
            copyFixed(y.toByteArray(), x963, 33);
            return x963;
        }

        private static void copyFixed(byte[] value, byte[] target, int offset) {
            int length = value.length;
            if (length > 32) {
                System.arraycopy(value, length - 32, target, offset, 32);
            } else {
                System.arraycopy(value, 0, target, offset + 32 - length, length);
            }
        }
    }
}
