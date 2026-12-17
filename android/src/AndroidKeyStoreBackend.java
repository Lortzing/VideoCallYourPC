package com.lortzing.videocall;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;

// 真实 Android Keystore 适配层。只在 Android 真机上使用；回归只做编译检查，不调用这里的任何 Keystore 方法。
// 属性与 native/DeviceKey.swift 对齐：P256、永不同步、只限本机、不要求每次用户认证、永久保存。
// 只导出公钥；私钥只以 Keystore 句柄参与签名，从不离开 Keystore。
// 生成前是否允许生成由 DeviceKeyService 在进程锁内先查找后决定；这里生成前再查一次，
// 跨进程竞争下已存在则抛 ALREADY_EXISTS，不删除、不覆盖、不重试。
final class AndroidKeyStoreBackend implements DeviceKeyBackend {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String CURVE = "secp256r1";
    private static final String SIGNATURE = "SHA256withECDSA";

    // 固定阶段数字码，只用于区分失败位置，不携带异常文本。
    private static final int STAGE_KEYSTORE = 1;
    private static final int STAGE_LOOKUP = 2;
    private static final int STAGE_GENERATE = 3;
    private static final int STAGE_PUBLIC_KEY = 4;
    private static final int STAGE_SIGN = 5;

    private final DeviceKeyAttributes attributes;

    /** 只接受标准属性；构造时不接触 Keystore。 */
    AndroidKeyStoreBackend(DeviceKeyAttributes attributes) throws DeviceKeyException {
        attributes.requireStandard();
        this.attributes = attributes;
    }

    @Override
    public DeviceKeyMatch lookup(byte[] tag) throws DeviceKeyException {
        // 别名在 Keystore 内唯一，所以只有缺失或唯一两种结果；查找报错一律抛出，不当作缺失。
        KeyStore store = keyStore(STAGE_LOOKUP);
        try {
            return store.containsAlias(DeviceKeyLabel.aliasFor(tag))
                ? DeviceKeyMatch.SINGLE : DeviceKeyMatch.MISSING;
        } catch (KeyStoreException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_LOOKUP, "lookup");
        }
    }

    @Override
    public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
        KeyStore store = keyStore(STAGE_PUBLIC_KEY);
        try {
            Certificate certificate = store.getCertificate(DeviceKeyLabel.aliasFor(tag));
            if (certificate == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "publicKey");
            java.security.PublicKey key = certificate.getPublicKey();
            if (!(key instanceof ECPublicKey)) {
                throw DeviceKeyException.of(DeviceKeyError.INVALID_PUBLIC_KEY, "publicKey");
            }
            DeviceKeyPublic parsed = DeviceKeyPublic.parse(x963((ECPublicKey) key));
            if (parsed == null) throw DeviceKeyException.of(DeviceKeyError.INVALID_PUBLIC_KEY, "publicKey");
            return parsed;
        } catch (KeyStoreException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_PUBLIC_KEY, "publicKey");
        }
    }

    @Override
    public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
        String alias = DeviceKeyLabel.aliasFor(tag);
        KeyStore store = keyStore(STAGE_GENERATE);
        try {
            // 再次确认：已存在就拒绝，绝不删除或覆盖原钥。
            if (store.containsAlias(alias)) {
                throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "generate");
            }
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER);
            generator.initialize(new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setKeySize(attributes.keySizeInBits)
                .setAlgorithmParameterSpec(new ECGenParameterSpec(CURVE))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .setInvalidatedByBiometricEnrollment(false)
                .build());
            generator.generateKeyPair();
        } catch (KeyStoreException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_GENERATE, "generate");
        } catch (GeneralSecurityException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_GENERATE, "generate");
        } catch (RuntimeException error) {
            // ProviderException 等：结果未知，不重试，按创建失败报告。
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_GENERATE, "generate");
        }
        return publicKey(tag);
    }

    @Override
    public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
        KeyStore store = keyStore(STAGE_SIGN);
        String alias = DeviceKeyLabel.aliasFor(tag);
        Key key;
        try {
            key = store.getKey(alias, null);
        } catch (UnrecoverableKeyException error) {
            throw DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, STAGE_SIGN, "sign");
        } catch (KeyStoreException | NoSuchAlgorithmException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_SIGN, "sign");
        }
        if (key == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "sign");
        if (!(key instanceof PrivateKey)) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_SIGN, "sign");
        }
        try {
            Signature signer = Signature.getInstance(SIGNATURE);
            signer.initSign((PrivateKey) key);
            signer.update(data);
            return signer.sign();
        } catch (UserNotAuthenticatedException error) {
            throw DeviceKeyException.of(DeviceKeyError.PERMISSION_DENIED, STAGE_SIGN, "sign");
        } catch (KeyPermanentlyInvalidatedException error) {
            // 密钥已失效：必须重新配对，不在本层换钥。
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, STAGE_SIGN, "sign");
        } catch (GeneralSecurityException error) {
            throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, STAGE_SIGN, "sign");
        } catch (RuntimeException error) {
            throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, STAGE_SIGN, "sign");
        }
    }

    private static KeyStore keyStore(int stage) throws DeviceKeyException {
        try {
            KeyStore store = KeyStore.getInstance(PROVIDER);
            store.load(null, null);
            return store;
        } catch (GeneralSecurityException | java.io.IOException error) {
            throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, stage, "keystore");
        }
    }

    /** ECPublicKey → 未压缩 X9.63：0x04 || X(32) || Y(32)。 */
    static byte[] x963(ECPublicKey key) {
        ECPoint point = key.getW();
        byte[] x963 = new byte[DeviceKeyPublic.X963_LENGTH];
        x963[0] = 0x04;
        copyFixed(point.getAffineX().toByteArray(), x963, 1);
        copyFixed(point.getAffineY().toByteArray(), x963, 33);
        return x963;
    }

    private static void copyFixed(byte[] value, byte[] target, int offset) {
        int length = value.length;
        if (length > 32) {
            // BigInteger 可能带符号前导零：只取低 32 字节。
            System.arraycopy(value, length - 32, target, offset, 32);
        } else {
            System.arraycopy(value, 0, target, offset + 32 - length, length);
        }
    }

    /** DeviceKeyStore 外层：与 Swift 侧 KeychainDeviceKeyStore 同构。 */
    static final class Store implements DeviceKeyStore {
        private final DeviceKeyService service;

        Store() throws DeviceKeyException {
            this(DeviceKeyAttributes.STANDARD);
        }

        Store(DeviceKeyAttributes attributes) throws DeviceKeyException {
            this.service = new DeviceKeyService(new AndroidKeyStoreBackend(attributes));
        }

        @Override
        public DeviceKeyPublic create(String label) throws DeviceKeyException {
            return service.create(label);
        }

        @Override
        public DeviceKeyPublic load(String label) throws DeviceKeyException {
            return service.load(label);
        }

        @Override
        public byte[] sign(String label, byte[] data) throws DeviceKeyException {
            return service.sign(label, data);
        }
    }
}
