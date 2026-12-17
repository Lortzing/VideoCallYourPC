import Foundation
import CryptoKit
import Security

// 本机 P256 签名身份：私钥只在钥匙串内部使用，对外只给出公钥 X9.63、SHA256 指纹和 DER 签名。
// 创建与读取分开：读取失败一律抛错，不存在"读取不到就创建"的路径。
// 创建前先在同一把进程级锁内查找同 tag：明确缺失才创建，已存在或查找报错都拒绝，多个匹配一律拒绝使用。
// 真实适配层只做编译检查；合成测试向 DeviceKeyService 注入内存替身，不访问真实钥匙串。
// 仅依赖 Foundation、CryptoKit、Security；与 native/ 其他文件互不引用。

// MARK: - 公钥

public struct DeviceKeyPublic: Sendable, Equatable {
    public static let x963Length = 65
    public static let fingerprintLength = 32

    public let x963: Data
    public let fingerprint: Data

    /// 只接受未压缩的 P256 X9.63 公钥。
    public init?(x963: Data) {
        guard x963.count == Self.x963Length, x963.first == 0x04,
              (try? P256.Signing.PublicKey(x963Representation: x963)) != nil else { return nil }
        self.x963 = x963
        self.fingerprint = Data(SHA256.hash(data: x963))
    }

    public func verify(_ signature: Data, for data: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: x963),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
            return false
        }
        return key.isValidSignature(parsed, for: data)
    }
}

// MARK: - 错误

public enum DeviceKeyError: Error, Equatable, Sendable {
    case invalidLabel
    case invalidAttributes
    case alreadyExists
    case notFound
    case ambiguousKey
    case permissionDenied
    case keychainFailure(Int32)
    case invalidPublicKey
    case signingFailed(Int32)

    /// 纯映射，不访问钥匙串。
    public static func from(status: OSStatus) -> DeviceKeyError {
        switch status {
        case errSecItemNotFound: return .notFound
        case errSecDuplicateItem: return .alreadyExists
        case errSecAuthFailed, errSecUserCanceled, errSecInteractionNotAllowed,
             errSecInteractionRequired, errSecMissingEntitlement:
            return .permissionDenied
        default: return .keychainFailure(status)
        }
    }

    /// 签名失败时按签名错误归类，其余沿用通用映射。
    public static func fromSigning(status: OSStatus) -> DeviceKeyError {
        switch status {
        case errSecItemNotFound: return .notFound
        case errSecAuthFailed, errSecUserCanceled, errSecInteractionNotAllowed,
             errSecInteractionRequired, errSecMissingEntitlement:
            return .permissionDenied
        default: return .signingFailed(status)
        }
    }
}

// MARK: - 钥匙串属性

public enum DeviceKeyProtection: String, Sendable, Equatable {
    case afterFirstUnlockThisDeviceOnly
}

public struct DeviceKeyAttributes: Sendable, Equatable {
    public let keySizeInBits: Int
    public let synchronizable: Bool
    public let protection: DeviceKeyProtection
    public let isPermanent: Bool

    public init(keySizeInBits: Int = 256, synchronizable: Bool = false,
                protection: DeviceKeyProtection = .afterFirstUnlockThisDeviceOnly,
                isPermanent: Bool = true) {
        self.keySizeInBits = keySizeInBits
        self.synchronizable = synchronizable
        self.protection = protection
        self.isPermanent = isPermanent
    }

    /// 本机 P256 私钥：永不同步，只限本机，首次解锁后可用。
    public static let standard = DeviceKeyAttributes()
}

// MARK: - 标签

public enum DeviceKeyLabel {
    public static func isValid(_ label: String) -> Bool {
        guard !label.isEmpty, label.unicodeScalars.count <= 128 else { return false }
        return label.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
    }

    public static func tag(for label: String) throws -> Data {
        guard isValid(label) else { throw DeviceKeyError.invalidLabel }
        return Data(label.utf8)
    }
}

// MARK: - 查找结果与创建判定

public enum DeviceKeyMatch: Equatable, Sendable {
    case missing
    case single
    case multiple(Int)

    public init(count: Int) {
        switch count {
        case ..<1: self = .missing
        case 1: self = .single
        default: self = .multiple(count)
        }
    }
}

public enum DeviceKeyCreateDecision: Equatable, Sendable {
    case create
    case refuse(DeviceKeyError)
}

// MARK: - 存储接口

/// 创建、读取、签名三个操作各自独立；没有 exists 或 loadOrCreate，
/// 调用方无法在读取失败时顺手换钥。
public protocol DeviceKeyStore: Sendable {
    func create(label: String) throws -> DeviceKeyPublic
    func load(label: String) throws -> DeviceKeyPublic
    func sign(label: String, data: Data) throws -> Data
}

// MARK: - 底层原语与串行锁

/// 底层钥匙串原语。查找条件由实现限定为私钥和 P256。
/// 查找抛错表示"不知道"，与明确缺失是两回事。
public protocol DeviceKeyBackend: Sendable {
    func lookup(tag: Data) throws -> DeviceKeyMatch
    func publicKey(tag: Data) throws -> DeviceKeyPublic
    func generate(tag: Data) throws -> DeviceKeyPublic
    func sign(tag: Data, data: Data) throws -> Data
}

/// 进程级串行：同一进程内所有实例的查找与创建在锁内成对完成。
public protocol DeviceKeySerialGate: Sendable {
    func withLock<T>(_ body: () throws -> T) rethrows -> T
}

/// 默认实现：全进程共用一把锁，跨实例生效；不跨进程。
public struct ProcessDeviceKeyGate: DeviceKeySerialGate {
    private static let lock = NSLock()

    public init() {}

    public func withLock<T>(_ body: () throws -> T) rethrows -> T {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return try body()
    }
}

// MARK: - 共用逻辑

/// 真实适配层与测试替身共用这一层：查找、判定、串行都在这里。
public struct DeviceKeyService: DeviceKeyStore, Sendable {
    public let backend: any DeviceKeyBackend
    public let gate: any DeviceKeySerialGate

    public init(backend: any DeviceKeyBackend, gate: any DeviceKeySerialGate = ProcessDeviceKeyGate()) {
        self.backend = backend
        self.gate = gate
    }

    /// 纯判定：只有明确缺失才创建。
    public static func createDecision(for match: DeviceKeyMatch) -> DeviceKeyCreateDecision {
        switch match {
        case .missing: return .create
        case .single: return .refuse(.alreadyExists)
        case .multiple: return .refuse(.ambiguousKey)
        }
    }

    /// 纯判定：查找报错一律拒绝，不创建。
    public static func createDecision(lookupError: DeviceKeyError) -> DeviceKeyCreateDecision {
        .refuse(lookupError)
    }

    /// 显式创建。已存在或查找报错时抛错，原钥不变；多个匹配时拒绝使用。
    public func create(label: String) throws -> DeviceKeyPublic {
        let tag = try DeviceKeyLabel.tag(for: label)
        return try gate.withLock {
            let decision: DeviceKeyCreateDecision
            do {
                decision = Self.createDecision(for: try backend.lookup(tag: tag))
            } catch let error as DeviceKeyError {
                decision = Self.createDecision(lookupError: error)
            }
            switch decision {
            case .create: return try backend.generate(tag: tag)
            case .refuse(let error): throw error
            }
        }
    }

    /// 只读取。缺失抛 notFound，权限错误抛 permissionDenied，都不创建新钥。
    public func load(label: String) throws -> DeviceKeyPublic {
        let tag = try DeviceKeyLabel.tag(for: label)
        return try gate.withLock {
            try Self.requireSingle(try backend.lookup(tag: tag))
            return try backend.publicKey(tag: tag)
        }
    }

    /// 对 data 做 ECDSA P256 SHA256 签名，返回 DER。
    public func sign(label: String, data: Data) throws -> Data {
        let tag = try DeviceKeyLabel.tag(for: label)
        return try gate.withLock {
            try Self.requireSingle(try backend.lookup(tag: tag))
            return try backend.sign(tag: tag, data: data)
        }
    }

    /// 纯判定：读取和签名只接受唯一匹配。
    public static func requireSingle(_ match: DeviceKeyMatch) throws {
        switch match {
        case .missing: throw DeviceKeyError.notFound
        case .single: return
        case .multiple: throw DeviceKeyError.ambiguousKey
        }
    }
}

public struct DeviceKey: Sendable {
    public let label: String
    private let store: any DeviceKeyStore

    public init(label: String, store: any DeviceKeyStore) throws {
        guard DeviceKeyLabel.isValid(label) else { throw DeviceKeyError.invalidLabel }
        self.label = label
        self.store = store
    }

    /// 显式创建。已存在时抛 alreadyExists，原钥不变。
    public func create() throws -> DeviceKeyPublic { try store.create(label: label) }

    /// 只读取。缺失抛 notFound，权限错误抛 permissionDenied，都不创建新钥。
    public func load() throws -> DeviceKeyPublic { try store.load(label: label) }

    /// 对 data 做 ECDSA P256 SHA256 签名，返回 DER。
    public func sign(_ data: Data) throws -> Data { try store.sign(label: label, data: data) }
}

// MARK: - 真实钥匙串适配层

/// 只在 macOS 真机上使用。测试不调用这里的任何钥匙串方法。
public final class KeychainDeviceKeyStore: DeviceKeyStore, @unchecked Sendable {
    public let attributes: DeviceKeyAttributes
    private let service: DeviceKeyService

    /// 只接受 P256、永不同步、只限本机的配置。
    public init(attributes: DeviceKeyAttributes = .standard) throws {
        guard attributes.keySizeInBits == 256, !attributes.synchronizable,
              attributes.protection == .afterFirstUnlockThisDeviceOnly, attributes.isPermanent else {
            throw DeviceKeyError.invalidAttributes
        }
        self.attributes = attributes
        self.service = DeviceKeyService(backend: KeychainDeviceKeyBackend(attributes: attributes))
    }

    public func create(label: String) throws -> DeviceKeyPublic { try service.create(label: label) }
    public func load(label: String) throws -> DeviceKeyPublic { try service.load(label: label) }
    public func sign(label: String, data: Data) throws -> Data {
        try service.sign(label: label, data: data)
    }

    static func isValidLabel(_ label: String) -> Bool { DeviceKeyLabel.isValid(label) }
}

public struct KeychainDeviceKeyBackend: DeviceKeyBackend {
    public let attributes: DeviceKeyAttributes

    public init(attributes: DeviceKeyAttributes = .standard) {
        self.attributes = attributes
    }

    public func lookup(tag: Data) throws -> DeviceKeyMatch {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(
            Self.lookupQuery(tag: tag, attributes: attributes) as CFDictionary, &result)
        if status == errSecItemNotFound { return .missing }
        guard status == errSecSuccess else { throw DeviceKeyError.from(status: status) }
        return DeviceKeyMatch(count: Self.matchCount(result))
    }

    public func publicKey(tag: Data) throws -> DeviceKeyPublic {
        try Self.publicKey(of: try privateKey(tag: tag))
    }

    /// 只负责生成并保存。是否允许生成由 DeviceKeyService 在进程锁内先查找后决定；
    /// 跨进程竞争下钥匙串若拒绝重复，这里只映射错误，不重试、不覆盖。
    public func generate(tag: Data) throws -> DeviceKeyPublic {
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(
            Self.privateKeyAttributes(tag: tag, attributes: attributes) as CFDictionary, &error) else {
            throw Self.failure(error, signing: false, fallback: errSecParam)
        }
        return try Self.publicKey(of: key)
    }

    public func sign(tag: Data, data: Data) throws -> Data {
        let key = try privateKey(tag: tag)
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) else {
            throw Self.failure(error, signing: true, fallback: errSecParam)
        }
        return signature as Data
    }

    // MARK: 查询

    /// 查找同 tag 的全部 P256 私钥，只取属性，不取密钥引用。
    public static func lookupQuery(tag: Data, attributes: DeviceKeyAttributes) -> [String: Any] {
        var query = baseQuery(tag: tag, attributes: attributes)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        return query
    }

    /// 取同 tag 的全部 P256 私钥引用；使用前必须恰好一个。
    public static func referenceQuery(tag: Data, attributes: DeviceKeyAttributes) -> [String: Any] {
        var query = baseQuery(tag: tag, attributes: attributes)
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        return query
    }

    /// 限定：钥匙类、私钥、P256、本机、不同步、同 tag。
    private static func baseQuery(tag: Data, attributes: DeviceKeyAttributes) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: attributes.keySizeInBits,
            kSecAttrApplicationTag as String: tag,
            kSecAttrSynchronizable as String: attributes.synchronizable ? kCFBooleanTrue! : kCFBooleanFalse!,
        ]
    }

    private static func privateKeyAttributes(tag: Data,
                                             attributes: DeviceKeyAttributes) -> [String: Any] {
        [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: attributes.keySizeInBits,
            kSecAttrSynchronizable as String: attributes.synchronizable ? kCFBooleanTrue! : kCFBooleanFalse!,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: attributes.isPermanent,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrSynchronizable as String: attributes.synchronizable
                    ? kCFBooleanTrue! : kCFBooleanFalse!,
            ] as [String: Any],
        ]
    }

    // MARK: 结果解码

    /// 纯解码：匹配数量。单个结果按一个计，数组按元素数计。
    public static func matchCount(_ result: CFTypeRef?) -> Int {
        guard let result else { return 0 }
        if CFGetTypeID(result) == CFArrayGetTypeID() {
            return CFArrayGetCount((result as! CFArray))
        }
        return 1
    }

    /// 取唯一匹配的私钥引用；缺失报 notFound，多个匹配报 ambiguousKey，不挑其中任何一个。
    private func privateKey(tag: Data) throws -> SecKey {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(
            Self.referenceQuery(tag: tag, attributes: attributes) as CFDictionary, &result)
        if status == errSecItemNotFound { throw DeviceKeyError.notFound }
        guard status == errSecSuccess else { throw DeviceKeyError.from(status: status) }
        let match = DeviceKeyMatch(count: Self.matchCount(result))
        try DeviceKeyService.requireSingle(match)
        guard let result else { throw DeviceKeyError.notFound }
        let item: CFTypeRef
        if CFGetTypeID(result) == CFArrayGetTypeID() {
            let array = (result as! CFArray)
            guard CFArrayGetCount(array) == 1, let value = CFArrayGetValueAtIndex(array, 0) else {
                throw DeviceKeyError.ambiguousKey
            }
            item = Unmanaged<CFTypeRef>.fromOpaque(value).takeUnretainedValue()
        } else {
            item = result
        }
        guard CFGetTypeID(item) == SecKeyGetTypeID() else { throw DeviceKeyError.invalidPublicKey }
        return item as! SecKey
    }

    /// 只导出公钥；私钥从不离开钥匙串。
    private static func publicKey(of privateKey: SecKey) throws -> DeviceKeyPublic {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else { throw DeviceKeyError.invalidPublicKey }
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) else {
            throw Self.failure(error, signing: false, fallback: errSecParam)
        }
        guard let parsed = DeviceKeyPublic(x963: raw as Data) else { throw DeviceKeyError.invalidPublicKey }
        return parsed
    }

    private static func failure(_ error: Unmanaged<CFError>?, signing: Bool,
                                fallback: OSStatus) -> DeviceKeyError {
        let status: OSStatus
        if let error {
            let value = error.takeRetainedValue() as Error as NSError
            status = value.domain == NSOSStatusErrorDomain ? OSStatus(value.code) : fallback
        } else {
            status = fallback
        }
        return signing ? DeviceKeyError.fromSigning(status: status) : DeviceKeyError.from(status: status)
    }
}
