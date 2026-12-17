package com.lortzing.videocall;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECField;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.locks.ReentrantLock;

// 本机 P256 签名身份（Android 侧）：私钥只在 Android Keystore 内部使用，对外只给出
// 公钥 X9.63（未压缩 65 字节）、SHA256 指纹和 DER 签名。接口与 native/DeviceKey.swift 对齐。
// 创建与读取分开：读取失败一律抛错，不存在"读取不到就创建"的路径。
// 创建前先在同一把进程级锁内查找同 tag：明确缺失才创建，已存在或查找报错都拒绝，多个匹配一律拒绝使用。
// 真实适配层（AndroidKeyStoreBackend）只做编译检查；合成测试注入 JVM 内存替身，不访问真实 Keystore。
// Java 8 语法，兼容 Android API 26；不依赖 android.*，可在普通 JVM 上测试。

/** 公钥：只接受未压缩的 P256 X9.63 公钥，且点必须在 P256 曲线上。 */
final class DeviceKeyPublic {
    public static final int X963_LENGTH = 65;
    public static final int FINGERPRINT_LENGTH = 32;
    private static final int COORDINATE_LENGTH = 32;

    // P256 未压缩公钥的 SubjectPublicKeyInfo 固定前缀（prime256v1）。
    private static final byte[] SPKI_PREFIX = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00
    };

    private final byte[] x963;
    private final byte[] fingerprint;

    private DeviceKeyPublic(byte[] x963) {
        this.x963 = x963;
        this.fingerprint = sha256(x963);
    }

    /**
     * 只接受未压缩的 P256 X9.63 公钥，与 Apple 端 P256.Signing.PublicKey(x963Representation:) 一致。
     * 先复制字节，再在副本上校验：长度 65、首字节 0x04、坐标在 [1, p-1]、点在曲线上。
     * 任一不满足返回 null；平台不提供 P256 标准参数时抛 IllegalStateException，不退化为只检查长度。
     */
    public static DeviceKeyPublic parse(byte[] x963) {
        if (x963 == null) return null;
        byte[] copy = x963.clone();
        if (copy.length != X963_LENGTH || copy[0] != 0x04) return null;
        if (!isOnP256(copy)) return null;
        return new DeviceKeyPublic(copy);
    }

    /** 曲线判定：越界坐标、全零坐标和不在曲线上的点一律拒绝。copy 必须是 65 字节且以 0x04 开头。 */
    static boolean isOnP256(byte[] copy) {
        ECParameterSpec curve = P256Curve.PARAMETERS;
        ECField field = curve.getCurve().getField();
        if (!(field instanceof ECFieldFp)) throw new IllegalStateException("P256 field is not a prime field");
        BigInteger p = ((ECFieldFp) field).getP();
        BigInteger x = coordinate(copy, 1);
        BigInteger y = coordinate(copy, 1 + COORDINATE_LENGTH);
        // 全零坐标：P256 上没有 x=0 或 y=0 的点，直接拒绝，不进入模运算。
        if (x.signum() == 0 || y.signum() == 0) return false;
        // 越界坐标：X9.63 的定长字段不自动约简，x、y 必须小于 p。
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) return false;
        BigInteger left = y.multiply(y).mod(p);
        BigInteger right = x.multiply(x).add(curve.getCurve().getA()).multiply(x)
            .add(curve.getCurve().getB()).mod(p);
        return left.equals(right);
    }

    private static BigInteger coordinate(byte[] copy, int offset) {
        return new BigInteger(1, Arrays.copyOfRange(copy, offset, offset + COORDINATE_LENGTH));
    }

    /** 平台标准 P256（secp256r1）参数，按需加载一次；加载失败即显式失败。 */
    private static final class P256Curve {
        static final ECParameterSpec PARAMETERS = load();

        private static ECParameterSpec load() {
            try {
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
                parameters.init(new ECGenParameterSpec("secp256r1"));
                return parameters.getParameterSpec(ECParameterSpec.class);
            } catch (GeneralSecurityException error) {
                throw new IllegalStateException("P256 parameters unavailable", error);
            }
        }
    }

    public byte[] x963() {
        return x963.clone();
    }

    public byte[] fingerprint() {
        return fingerprint.clone();
    }

    /** 验证 data 的 ECDSA P256 SHA256 签名（DER）。任何解析或验证错误都返回 false，不抛异常。 */
    public boolean verify(byte[] signature, byte[] data) {
        if (signature == null || data == null) return false;
        try {
            byte[] spki = new byte[SPKI_PREFIX.length + X963_LENGTH];
            System.arraycopy(SPKI_PREFIX, 0, spki, 0, SPKI_PREFIX.length);
            System.arraycopy(x963, 0, spki, SPKI_PREFIX.length, X963_LENGTH);
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException error) {
            return false;
        }
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("SHA-256 unavailable", error);
        }
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) return true;
        if (!(other instanceof DeviceKeyPublic)) return false;
        DeviceKeyPublic that = (DeviceKeyPublic) other;
        return Arrays.equals(x963, that.x963) && Arrays.equals(fingerprint, that.fingerprint);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(fingerprint);
    }

    @Override
    public String toString() {
        // 不输出密钥内容，只给出长度。
        return "DeviceKeyPublic[" + x963.length + " bytes]";
    }
}

/** 错误种类。与 Swift 侧 DeviceKeyError 一一对应；KEYSTORE_FAILURE / SIGNING_FAILED 带数字码。 */
enum DeviceKeyError {
    INVALID_LABEL,
    INVALID_ATTRIBUTES,
    ALREADY_EXISTS,
    NOT_FOUND,
    AMBIGUOUS_KEY,
    PERMISSION_DENIED,
    KEYSTORE_FAILURE,
    INVALID_PUBLIC_KEY,
    SIGNING_FAILED
}

/** 设备身份错误。只含固定种类、数字码和固定阶段说明，不含密钥、别名或原始异常文本。 */
final class DeviceKeyException extends Exception {
    private static final long serialVersionUID = 1L;

    private final DeviceKeyError kind;
    private final int code;

    public DeviceKeyException(DeviceKeyError kind, int code, String stage) {
        super(kind + (code == 0 ? "" : " (" + code + ")") + " at " + stage);
        this.kind = kind;
        this.code = code;
    }

    public static DeviceKeyException of(DeviceKeyError kind, String stage) {
        return new DeviceKeyException(kind, 0, stage);
    }

    public static DeviceKeyException of(DeviceKeyError kind, int code, String stage) {
        return new DeviceKeyException(kind, code, stage);
    }

    public DeviceKeyError kind() {
        return kind;
    }

    public int code() {
        return code;
    }

    /** 同种类且同数字码视为同一个错误。 */
    public boolean sameAs(DeviceKeyException other) {
        return other != null && kind == other.kind && code == other.code;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DeviceKeyException && sameAs((DeviceKeyException) other);
    }

    @Override
    public int hashCode() {
        return kind.hashCode() * 31 + code;
    }
}

/** 钥匙属性。本机 P256 私钥：永不同步、只限本机、首次解锁后可用、永久保存。 */
final class DeviceKeyAttributes {
    public enum Protection {
        AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY
    }

    public static final DeviceKeyAttributes STANDARD =
        new DeviceKeyAttributes(256, false, Protection.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY, true);

    public final int keySizeInBits;
    public final boolean synchronizable;
    public final Protection protection;
    public final boolean isPermanent;

    public DeviceKeyAttributes(int keySizeInBits, boolean synchronizable, Protection protection,
                               boolean isPermanent) {
        this.keySizeInBits = keySizeInBits;
        this.synchronizable = synchronizable;
        this.protection = protection;
        this.isPermanent = isPermanent;
    }

    /** 纯校验，不访问任何存储。真实适配层构造时调用。 */
    public void requireStandard() throws DeviceKeyException {
        if (keySizeInBits != 256 || synchronizable || !isPermanent
                || protection != Protection.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY) {
            throw DeviceKeyException.of(DeviceKeyError.INVALID_ATTRIBUTES, "attributes");
        }
    }

    @Override
    public String toString() {
        return "DeviceKeyAttributes[" + keySizeInBits + "," + synchronizable + "," + protection
            + "," + isPermanent + "]";
    }
}

/** 标签校验：非空、不超过 128 个 Unicode 标量、不含控制字符（Cc）和格式字符（Cf）。 */
final class DeviceKeyLabel {
    private static final int MAX_SCALARS = 128;

    // Unicode 通用类别 Cf 的 BMP 区段（U+FEFF 之后的补充平面区段极少用于标签，按同样规则追加）。
    private static final int[][] FORMAT_RANGES = {
        {0x00AD, 0x00AD}, {0x0600, 0x0605}, {0x061C, 0x061C}, {0x06DD, 0x06DD},
        {0x070F, 0x070F}, {0x08E2, 0x08E2}, {0x180E, 0x180E}, {0x200B, 0x200F},
        {0x202A, 0x202E}, {0x2060, 0x2064}, {0x2066, 0x206F}, {0xFEFF, 0xFEFF},
        {0xFFF9, 0xFFFB}, {0x110BD, 0x110BD}, {0x1D173, 0x1D17A}, {0xE0001, 0xE0001},
        {0xE0020, 0xE007F}
    };

    private DeviceKeyLabel() {
    }

    public static boolean isValid(String label) {
        if (label == null || label.isEmpty()) return false;
        if (label.codePointCount(0, label.length()) > MAX_SCALARS) return false;
        for (int offset = 0; offset < label.length(); ) {
            int codePoint = label.codePointAt(offset);
            if (Character.isISOControl(codePoint) || isFormat(codePoint)) return false;
            offset += Character.charCount(codePoint);
        }
        return true;
    }

    private static boolean isFormat(int codePoint) {
        for (int[] range : FORMAT_RANGES) {
            if (codePoint >= range[0] && codePoint <= range[1]) return true;
        }
        return false;
    }

    /** 标签的 UTF-8 字节即 tag；非法标签抛 INVALID_LABEL。 */
    public static byte[] tag(String label) throws DeviceKeyException {
        if (!isValid(label)) throw DeviceKeyException.of(DeviceKeyError.INVALID_LABEL, "label");
        return label.getBytes(StandardCharsets.UTF_8);
    }

    /** tag 的十六进制小写文本，用作 Keystore 别名。单向确定，tag 与别名一一对应。 */
    public static String aliasFor(byte[] tag) {
        StringBuilder alias = new StringBuilder(tag.length * 2);
        for (byte value : tag) {
            alias.append(Character.forDigit((value >> 4) & 0x0f, 16));
            alias.append(Character.forDigit(value & 0x0f, 16));
        }
        return alias.toString();
    }
}

/** 查找结果。 */
enum DeviceKeyMatch {
    MISSING,
    SINGLE,
    MULTIPLE;

    public static DeviceKeyMatch of(int count) {
        if (count < 1) return MISSING;
        return count == 1 ? SINGLE : MULTIPLE;
    }
}

/** 创建判定：只有明确缺失才创建。 */
final class DeviceKeyCreateDecision {
    public final boolean create;
    /** create 为 true 时为 null。 */
    public final DeviceKeyException refusal;

    private DeviceKeyCreateDecision(boolean create, DeviceKeyException refusal) {
        this.create = create;
        this.refusal = refusal;
    }

    static DeviceKeyCreateDecision allow() {
        return new DeviceKeyCreateDecision(true, null);
    }

    static DeviceKeyCreateDecision refuse(DeviceKeyException error) {
        return new DeviceKeyCreateDecision(false, error);
    }
}

/** 对外存储接口：创建、读取、签名各自独立；没有 exists 或 loadOrCreate。 */
interface DeviceKeyStore {
    DeviceKeyPublic create(String label) throws DeviceKeyException;

    DeviceKeyPublic load(String label) throws DeviceKeyException;

    byte[] sign(String label, byte[] data) throws DeviceKeyException;
}

/** 底层存储原语。查找条件由实现限定为私钥和 P256。查找抛错表示"不知道"，与明确缺失是两回事。 */
interface DeviceKeyBackend {
    DeviceKeyMatch lookup(byte[] tag) throws DeviceKeyException;

    DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException;

    DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException;

    byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException;
}

/** 进程级串行：同一进程内所有实例的查找与创建在锁内成对完成。 */
interface DeviceKeySerialGate {
    <T> T withLock(DeviceKeyCall<T> call) throws DeviceKeyException;

    interface DeviceKeyCall<T> {
        T call() throws DeviceKeyException;
    }
}

/** 默认实现：全进程共用一把锁，跨实例生效；不跨进程。 */
final class ProcessDeviceKeyGate implements DeviceKeySerialGate {
    private static final ReentrantLock LOCK = new ReentrantLock();

    @Override
    public <T> T withLock(DeviceKeyCall<T> call) throws DeviceKeyException {
        LOCK.lock();
        try {
            return call.call();
        } finally {
            LOCK.unlock();
        }
    }
}

/** 共用逻辑：真实适配层与测试替身共用查找、判定和串行。 */
final class DeviceKeyService implements DeviceKeyStore {
    private final DeviceKeyBackend backend;
    private final DeviceKeySerialGate gate;

    public DeviceKeyService(DeviceKeyBackend backend, DeviceKeySerialGate gate) {
        this.backend = backend;
        this.gate = gate;
    }

    public DeviceKeyService(DeviceKeyBackend backend) {
        this(backend, new ProcessDeviceKeyGate());
    }

    /** 纯判定：只有明确缺失才创建。 */
    public static DeviceKeyCreateDecision createDecision(DeviceKeyMatch match) {
        switch (match) {
            case MISSING:
                return DeviceKeyCreateDecision.allow();
            case SINGLE:
                return DeviceKeyCreateDecision.refuse(
                    DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "create"));
            default:
                return DeviceKeyCreateDecision.refuse(
                    DeviceKeyException.of(DeviceKeyError.AMBIGUOUS_KEY, "create"));
        }
    }

    /** 纯判定：查找报错一律拒绝，不创建。 */
    public static DeviceKeyCreateDecision createDecision(DeviceKeyException lookupError) {
        return DeviceKeyCreateDecision.refuse(lookupError);
    }

    /** 纯判定：读取和签名只接受唯一匹配。 */
    public static void requireSingle(DeviceKeyMatch match) throws DeviceKeyException {
        switch (match) {
            case SINGLE:
                return;
            case MISSING:
                throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "lookup");
            default:
                throw DeviceKeyException.of(DeviceKeyError.AMBIGUOUS_KEY, "lookup");
        }
    }

    /** 显式创建。已存在或查找报错时抛错，原钥不变；多个匹配时拒绝使用。 */
    @Override
    public DeviceKeyPublic create(final String label) throws DeviceKeyException {
        final byte[] tag = DeviceKeyLabel.tag(label);
        return gate.withLock(new DeviceKeySerialGate.DeviceKeyCall<DeviceKeyPublic>() {
            @Override
            public DeviceKeyPublic call() throws DeviceKeyException {
                DeviceKeyCreateDecision decision;
                try {
                    decision = createDecision(backend.lookup(tag));
                } catch (DeviceKeyException error) {
                    decision = createDecision(error);
                }
                if (!decision.create) throw decision.refusal;
                return backend.generate(tag);
            }
        });
    }

    /** 只读取。缺失抛 NOT_FOUND，权限错误抛 PERMISSION_DENIED，都不创建新钥。 */
    @Override
    public DeviceKeyPublic load(final String label) throws DeviceKeyException {
        final byte[] tag = DeviceKeyLabel.tag(label);
        return gate.withLock(new DeviceKeySerialGate.DeviceKeyCall<DeviceKeyPublic>() {
            @Override
            public DeviceKeyPublic call() throws DeviceKeyException {
                requireSingle(backend.lookup(tag));
                return backend.publicKey(tag);
            }
        });
    }

    /** 对 data 做 ECDSA P256 SHA256 签名，返回 DER。 */
    @Override
    public byte[] sign(final String label, final byte[] data) throws DeviceKeyException {
        if (data == null) throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 1, "sign");
        final byte[] tag = DeviceKeyLabel.tag(label);
        return gate.withLock(new DeviceKeySerialGate.DeviceKeyCall<byte[]>() {
            @Override
            public byte[] call() throws DeviceKeyException {
                requireSingle(backend.lookup(tag));
                return backend.sign(tag, data);
            }
        });
    }
}

/** 标签级外观。 */
public final class DeviceKey {
    public final String label;
    private final DeviceKeyStore store;

    public DeviceKey(String label, DeviceKeyStore store) throws DeviceKeyException {
        if (!DeviceKeyLabel.isValid(label)) {
            throw DeviceKeyException.of(DeviceKeyError.INVALID_LABEL, "label");
        }
        this.label = label;
        this.store = store;
    }

    /** 显式创建。已存在时抛 ALREADY_EXISTS，原钥不变。 */
    public DeviceKeyPublic create() throws DeviceKeyException {
        return store.create(label);
    }

    /** 只读取。缺失抛 NOT_FOUND，都不创建新钥。 */
    public DeviceKeyPublic load() throws DeviceKeyException {
        return store.load(label);
    }

    /** 对 data 做 ECDSA P256 SHA256 签名，返回 DER。 */
    public byte[] sign(byte[] data) throws DeviceKeyException {
        return store.sign(label, data);
    }
}
