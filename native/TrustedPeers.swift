import Foundation
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif

// 可信设备记录层（P05/P06）：只记录"已确认的对端公钥"，不保存私钥、地址和授权凭证。
// 身份 = 不透明 peerID + 已确认的 DeviceKeyPublic；SHA256 指纹是唯一索引，名称只是显示，不参与身份。
// 名称重复、同一 peerID 换钥、同一把钥换 peerID 都不能得到信任；撤销记录保留为墓碑，
// 重启后仍是撤销，只有显式重新配对（repair，且配对时间严格晚于撤销时间）才能恢复。
// 记录只代表"记住设备"，默认每次响铃手动接听；免接听等授权属于 AccessPolicy，不在这里持久化。
// 时间一律由调用方以毫秒传入，本文件不读系统时钟、不访问网络、不接触 UI。
// 存储是唯一事实来源：每次读写都在存储门内重新核对快照。别的实例撤销后，旧实例的读取立即反映撤销，
// 写入也基于最新快照，不会把旧快照回写。写入失败时内存不更新。
// 撤销写入失败时，撤销先在同进程内同一后端的所有实例上生效（待补写登记簿），并抛 revocationNotSaved；
// 补写成功并复读确认之前，旧快照和任何 repair 都不能恢复信任。
// 边界：登记簿只存在于本进程。存储完全不可写时，其他进程和重启后的实例仍会读到旧的已信任快照，
// 本层无法解决；宿主必须把 revocationNotSaved 当作"撤销未完成"处理，不得显示撤销完成，
// 不得据此继续自动接听，应重试 flushPendingRevocation，并在重启后重新核对。
// 存储后端由调用方注入：测试用临时目录和合成密钥，真实适配层只做编译检查。
// 仅依赖 Foundation、CryptoKit、DeviceKey.swift 的 DeviceKeyPublic。

// MARK: - 错误

public enum TrustedPeerError: Error, Equatable, Sendable {
    case invalidPeerID
    case invalidName
    case invalidTime
    case peerLimitReached
    case alreadyTrusted
    case notFound
    case revoked              // 已撤销：必须重新配对
    case keyMismatch          // 换钥或一把钥对应多个 peerID
    case stalePairing         // 重新配对用的记录不晚于撤销时间
    case corruptStore         // 读取校验失败：拒绝使用，不当作空表
    case unsupportedVersion(Int)
    case insecureDirectory
    case insecureFile
    case storageFailure(Int32) // 平台错误码，仅用于诊断
    case revocationNotSaved   // 本进程内已拦截，但写入失败；其他进程和重启后可能仍视为已信任
    case concurrentModification // 写入后复核发现别的实例抢先写入；本次变更未生效
}

extension TrustedPeerError: CustomStringConvertible {
    /// 固定文案，不含密钥、名称或存储内容。
    public var description: String {
        switch self {
        case .invalidPeerID: return "invalid peer id"
        case .invalidName: return "invalid name"
        case .invalidTime: return "invalid time"
        case .peerLimitReached: return "peer limit reached"
        case .alreadyTrusted: return "already trusted"
        case .notFound: return "peer not found"
        case .revoked: return "peer revoked"
        case .keyMismatch: return "key mismatch"
        case .stalePairing: return "stale pairing"
        case .corruptStore: return "corrupt store"
        case .unsupportedVersion(let version): return "unsupported store version \(version)"
        case .insecureDirectory: return "insecure directory"
        case .insecureFile: return "insecure file"
        case .storageFailure(let code): return "storage failure \(code)"
        case .revocationNotSaved: return "revocation not saved"
        case .concurrentModification: return "concurrent modification"
        }
    }
}

// MARK: - 规则

public enum TrustedPeerRules {
    public static let maxNameLength = 64
    public static let maxPeerIDLength = 128
    /// 毫秒时间戳上限：2100-01-01T00:00:00Z。
    public static let maxTimeMs: Int64 = 4_102_444_800_000

    /// 与 AccessDeviceID 同一规则：不透明标识，不含空白和控制字符。
    public static func isValidPeerID(_ value: String) -> Bool {
        guard !value.isEmpty, value.unicodeScalars.count <= maxPeerIDLength else { return false }
        return value.unicodeScalars.allSatisfy {
            !CharacterSet.whitespacesAndNewlines.contains($0) && !CharacterSet.controlCharacters.contains($0)
        }
    }

    /// 显示名：首尾无空白、不含控制字符和换行，长度受限。允许与其他设备重名。
    public static func isValidName(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= maxNameLength, value.unicodeScalars.count <= 256 else { return false }
        guard value == value.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
        return value.unicodeScalars.allSatisfy {
            !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
        }
    }

    public static func isValidTimeMs(_ value: Int64) -> Bool {
        value >= 0 && value <= maxTimeMs
    }
}

// MARK: - 记录

/// 记住设备后的接听方式。本层不保存任何免接听授权，因此只有这一种。
public enum TrustedAnswerMode: String, Sendable, Equatable {
    case manual
}

public enum TrustedPeerStatus: String, Sendable, Equatable {
    case trusted
    case unknown
    case revoked
    case keyMismatch
}

public struct TrustedPeer: Sendable, Equatable {
    public let peerID: String
    public let key: DeviceKeyPublic
    /// SHA256(公钥 X9.63)，与 key.fingerprint 相同，是记录的索引。
    public let fingerprint: Data
    public let name: String
    public let pairedAtMs: Int64
    public let lastConnectedAtMs: Int64?
    public let isRevoked: Bool
    public let revokedAtMs: Int64?

    /// 记录本身不携带授权：被记住的设备仍然每次手动接听。
    public var answerMode: TrustedAnswerMode { .manual }

    init(peerID: String, key: DeviceKeyPublic, name: String, pairedAtMs: Int64,
         lastConnectedAtMs: Int64?, isRevoked: Bool, revokedAtMs: Int64?) {
        self.peerID = peerID
        self.key = key
        self.fingerprint = key.fingerprint
        self.name = name
        self.pairedAtMs = pairedAtMs
        self.lastConnectedAtMs = lastConnectedAtMs
        self.isRevoked = isRevoked
        self.revokedAtMs = revokedAtMs
    }
}

extension TrustedPeer: CustomStringConvertible {
    /// 脱敏摘要：只给出指纹前四字节，不含完整公钥。
    public var description: String {
        let state = isRevoked ? "revoked" : "trusted"
        return "TrustedPeer(peerID: \(peerID), name: \(name), fingerprint: \(fingerprint.trustedPeerHexPrefix(4))…, "
            + "pairedAtMs: \(pairedAtMs), lastConnectedAtMs: \(lastConnectedAtMs.map(String.init) ?? "nil"), "
            + "\(state), answer: \(answerMode.rawValue))"
    }
}

extension Data {
    func trustedPeerHexPrefix(_ count: Int) -> String {
        let bytes = prefix(count).map { String(format: "%02x", $0) }.joined()
        return bytes
    }
}

// MARK: - 存储接口

/// 存储门：访问同一份存储的所有实例都在同一把锁内完成"读取—判定—写入"。
public protocol TrustedPeerSerialGate: Sendable {
    func withLock<T>(_ body: () throws -> T) throws -> T
}

/// 进程内的一把锁。供内存替身和只在一个进程、一个实例中使用的后端使用。
public final class LocalTrustedPeerGate: TrustedPeerSerialGate, @unchecked Sendable {
    private let lock = NSLock()

    public init() {}

    public func withLock<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}

/// 读取与写入各自独立。load 返回 nil 只表示"尚无记录"；存在但读不出必须抛错，
/// 调用方没有"读不到就当空表"的路径。save 必须原子替换：成功时新内容完整可见，失败时旧内容不变。
/// load 和 save 是不带锁的原语，调用方必须先持有 gate；TrustedPeerStore 负责加锁。
public protocol TrustedPeerStorage: Sendable {
    var gate: any TrustedPeerSerialGate { get }
    /// 待补写撤销的共享范围。同一进程内，键相同的存储视为同一份后端，共享尚未写入的撤销；
    /// 键不同的存储互不影响。键只在本进程内使用，不写入任何文件，也不包含密钥或记录内容。
    var pendingRevocationScope: String { get }
    func load() throws -> Data?
    func save(_ data: Data) throws
}

// MARK: - 待补写撤销登记簿

/// 进程内共享的"已生效但尚未写入存储"的撤销，按后端范围分开。
/// 只存在于本进程，不写入任何文件；其他进程和重启后的实例看不到这些撤销。
final class PendingRevocationLedger: @unchecked Sendable {
    static let shared = PendingRevocationLedger()

    private let lock = NSLock()
    private var byScope: [String: [String: Int64]] = [:] // 范围 → peerID → 撤销时间

    func pending(scope: String) -> [String: Int64] {
        lock.lock()
        defer { lock.unlock() }
        return byScope[scope] ?? [:]
    }

    func has(scope: String) -> Bool { !pending(scope: scope).isEmpty }

    func add(scope: String, peerID: String, atMs: Int64) {
        lock.lock()
        defer { lock.unlock() }
        byScope[scope, default: [:]][peerID] = atMs
    }

    /// 复读到的存储内容里已经撤销、或已不存在记录的 peerID 视为了结并移除；其余保留。
    /// 只移除已了结的键，调用期间新登记的撤销不会丢。
    func resolve(scope: String, stored: [TrustedPeer]) {
        var state: [String: Bool] = [:]
        for peer in stored { state[peer.peerID] = peer.isRevoked }
        lock.lock()
        defer { lock.unlock() }
        guard var entries = byScope[scope] else { return }
        for peerID in Array(entries.keys) where state[peerID] != false {
            entries.removeValue(forKey: peerID)
        }
        byScope[scope] = entries.isEmpty ? nil : entries
    }
}

// MARK: - 编码与严格校验

/// 磁盘格式（全部大端）：
///   magic "VCYPTRST"(8) | version u16 | bodyLength u32 | body | SHA256(body)(32)
/// body：count u32，随后 count 条记录，按指纹字节严格升序：
///   fingerprint(32) | key X9.63(65) | peerID len u16 + UTF-8 | name len u16 + UTF-8
///   | pairedAtMs i64 | lastConnected 标志 u8 [i64] | revoked 标志 u8 [i64]
/// 读取时任何一项不符都抛 corruptStore：长度、校验和、版本、曲线点、指纹与公钥一致、
/// 字段规则、时间先后、指纹与 peerID 唯一、顺序规范、记录数上限、尾部无多余字节。
enum TrustedPeerCodec {
    static let magic = Data("VCYPTRST".utf8)
    static let version: UInt16 = 1
    static let maxPeers = 64
    static let maxBytes = 64 * 1024
    static let headerLength = 8 + 2 + 4
    static let checksumLength = 32
    static let maxPeerIDBytes = 512
    static let maxNameBytes = 1024

    private struct Reader {
        let bytes: [UInt8]
        var offset = 0

        var remaining: Int { bytes.count - offset }

        mutating func take(_ count: Int) throws -> ArraySlice<UInt8> {
            guard count >= 0, count <= bytes.count - offset else { throw TrustedPeerError.corruptStore }
            defer { offset += count }
            return bytes[offset..<(offset + count)]
        }

        mutating func u8() throws -> UInt8 { try take(1).first! }

        mutating func u16() throws -> UInt16 {
            let slice = try take(2)
            return UInt16(slice[slice.startIndex]) << 8 | UInt16(slice[slice.startIndex + 1])
        }

        mutating func u32() throws -> UInt32 {
            let slice = try take(4)
            var value: UInt32 = 0
            for byte in slice { value = value << 8 | UInt32(byte) }
            return value
        }

        mutating func i64() throws -> Int64 {
            let slice = try take(8)
            var value: UInt64 = 0
            for byte in slice { value = value << 8 | UInt64(byte) }
            return Int64(bitPattern: value)
        }

        mutating func string(maxBytes: Int) throws -> String {
            let length = Int(try u16())
            guard length <= maxBytes else { throw TrustedPeerError.corruptStore }
            let slice = try take(length)
            guard let value = String(bytes: slice, encoding: .utf8) else { throw TrustedPeerError.corruptStore }
            return value
        }
    }

    private static func appendU16(_ value: UInt16, to bytes: inout [UInt8]) {
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value))
    }

    private static func appendU32(_ value: UInt32, to bytes: inout [UInt8]) {
        for shift in stride(from: 24, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: value >> UInt32(shift)))
        }
    }

    private static func appendI64(_ value: Int64, to bytes: inout [UInt8]) {
        let raw = UInt64(bitPattern: value)
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: raw >> UInt64(shift)))
        }
    }

    private static func appendString(_ value: String, to bytes: inout [UInt8]) {
        let utf8 = Array(value.utf8)
        appendU16(UInt16(utf8.count), to: &bytes)
        bytes.append(contentsOf: utf8)
    }

    private static func appendOptional(_ value: Int64?, to bytes: inout [UInt8]) {
        guard let value else {
            bytes.append(0)
            return
        }
        bytes.append(1)
        appendI64(value, to: &bytes)
    }

    /// 字段规则与时间先后。编码和读取共用，任何一条不满足都拒绝。
    static func validate(_ peer: TrustedPeer) throws {
        guard TrustedPeerRules.isValidPeerID(peer.peerID) else { throw TrustedPeerError.invalidPeerID }
        guard TrustedPeerRules.isValidName(peer.name) else { throw TrustedPeerError.invalidName }
        guard peer.fingerprint == peer.key.fingerprint else { throw TrustedPeerError.corruptStore }
        guard TrustedPeerRules.isValidTimeMs(peer.pairedAtMs) else { throw TrustedPeerError.invalidTime }
        if let last = peer.lastConnectedAtMs {
            guard TrustedPeerRules.isValidTimeMs(last), last >= peer.pairedAtMs else {
                throw TrustedPeerError.invalidTime
            }
        }
        switch (peer.isRevoked, peer.revokedAtMs) {
        case (false, nil): break
        case (true, let revokedAt?):
            guard TrustedPeerRules.isValidTimeMs(revokedAt), revokedAt >= peer.pairedAtMs else {
                throw TrustedPeerError.invalidTime
            }
        default: throw TrustedPeerError.corruptStore
        }
    }

    static func encode(_ peers: [TrustedPeer]) throws -> Data {
        guard peers.count <= maxPeers else { throw TrustedPeerError.peerLimitReached }
        var seenFingerprints = Set<Data>()
        var seenPeerIDs = Set<String>()
        for peer in peers {
            try validate(peer)
            guard seenFingerprints.insert(peer.fingerprint).inserted,
                  seenPeerIDs.insert(peer.peerID).inserted else {
                throw TrustedPeerError.corruptStore
            }
        }
        let sorted = peers.sorted { $0.fingerprint.lexicographicallyPrecedes($1.fingerprint) }

        var body: [UInt8] = []
        appendU32(UInt32(sorted.count), to: &body)
        for peer in sorted {
            body.append(contentsOf: peer.fingerprint)
            body.append(contentsOf: peer.key.x963)
            appendString(peer.peerID, to: &body)
            appendString(peer.name, to: &body)
            appendI64(peer.pairedAtMs, to: &body)
            appendOptional(peer.lastConnectedAtMs, to: &body)
            appendOptional(peer.revokedAtMs, to: &body)
        }

        var bytes: [UInt8] = Array(magic)
        appendU16(version, to: &bytes)
        appendU32(UInt32(body.count), to: &bytes)
        bytes.append(contentsOf: body)
        bytes.append(contentsOf: SHA256.hash(data: Data(body)))
        return Data(bytes)
    }

    static func decode(_ data: Data) throws -> [TrustedPeer] {
        guard data.count <= maxBytes else { throw TrustedPeerError.corruptStore }
        var reader = Reader(bytes: [UInt8](data))
        guard Array(try reader.take(magic.count)) == [UInt8](magic) else {
            throw TrustedPeerError.corruptStore
        }
        let version = try reader.u16()
        guard version == Self.version else { throw TrustedPeerError.unsupportedVersion(Int(version)) }
        let bodyLength = Int(try reader.u32())
        guard bodyLength == reader.remaining - checksumLength, bodyLength >= 0 else {
            throw TrustedPeerError.corruptStore
        }
        let body = try reader.take(bodyLength)
        let checksum = try reader.take(checksumLength)
        guard Data(SHA256.hash(data: Data(body))) == Data(checksum) else {
            throw TrustedPeerError.corruptStore
        }

        var bodyReader = Reader(bytes: Array(body))
        let count = Int(try bodyReader.u32())
        guard count <= maxPeers else { throw TrustedPeerError.corruptStore }
        var peers: [TrustedPeer] = []
        peers.reserveCapacity(count)
        var previousFingerprint: Data?
        var seenPeerIDs = Set<String>()
        for _ in 0..<count {
            let fingerprint = Data(try bodyReader.take(DeviceKeyPublic.fingerprintLength))
            let keyBytes = Data(try bodyReader.take(DeviceKeyPublic.x963Length))
            guard let key = DeviceKeyPublic(x963: keyBytes), key.fingerprint == fingerprint else {
                throw TrustedPeerError.corruptStore
            }
            if let previous = previousFingerprint {
                guard previous.lexicographicallyPrecedes(fingerprint) else {
                    throw TrustedPeerError.corruptStore
                }
            }
            previousFingerprint = fingerprint
            let peerID = try bodyReader.string(maxBytes: maxPeerIDBytes)
            guard seenPeerIDs.insert(peerID).inserted else { throw TrustedPeerError.corruptStore }
            let name = try bodyReader.string(maxBytes: maxNameBytes)
            let pairedAtMs = try bodyReader.i64()
            var lastConnectedAtMs: Int64?
            switch try bodyReader.u8() {
            case 0: break
            case 1: lastConnectedAtMs = try bodyReader.i64()
            default: throw TrustedPeerError.corruptStore
            }
            var isRevoked = false
            var revokedAtMs: Int64?
            switch try bodyReader.u8() {
            case 0: break
            case 1:
                isRevoked = true
                revokedAtMs = try bodyReader.i64()
            default: throw TrustedPeerError.corruptStore
            }
            let peer = TrustedPeer(peerID: peerID, key: key, name: name, pairedAtMs: pairedAtMs,
                                   lastConnectedAtMs: lastConnectedAtMs, isRevoked: isRevoked,
                                   revokedAtMs: revokedAtMs)
            do {
                try validate(peer)
            } catch {
                throw TrustedPeerError.corruptStore
            }
            peers.append(peer)
        }
        guard bodyReader.remaining == 0 else { throw TrustedPeerError.corruptStore }
        return peers
    }
}

// MARK: - 私有目录文件后端

/// 私有目录文件后端的存储门：进程内一把锁，加上目录内锁文件上的 flock。
/// 同一目录的多个实例、多个进程都串行；锁文件打不开或权限不符时拒绝，不带锁读写。
public struct FileTrustedPeerGate: TrustedPeerSerialGate {
    private static let processLock = NSLock()

    public let lockFileURL: URL

    public init(lockFileURL: URL) {
        self.lockFileURL = lockFileURL
    }

    public func withLock<T>(_ body: () throws -> T) throws -> T {
        Self.processLock.lock()
        defer { Self.processLock.unlock() }
        let fd = open(lockFileURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw errno == ELOOP ? TrustedPeerError.insecureFile : TrustedPeerError.storageFailure(errno)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw TrustedPeerError.storageFailure(errno) }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_mode & 0o077 == 0 else {
            throw TrustedPeerError.insecureFile
        }
        while flock(fd, LOCK_EX) != 0 {
            if errno == EINTR { continue }
            throw TrustedPeerError.storageFailure(errno)
        }
        return try body()
    }
}

/// 目录权限必须是 0700（不含组和其他人任何权限），文件 0600；目录或文件是符号链接一律拒绝。
/// 写入：同目录临时文件（O_EXCL、0600）→ fsync → rename 原子替换 → fsync 目录。
/// 读取：O_NOFOLLOW 打开后核对类型、权限和大小，不跟随链接。
public struct PrivateFileTrustedPeerStorage: TrustedPeerStorage {
    public static let defaultFileName = "trusted-peers.bin"

    public let directory: URL
    public let fileName: String
    public let gate: any TrustedPeerSerialGate
    /// 规范化后的数据文件路径：同一目录、同一文件名的不同实例共享待补写撤销，其他目录互不影响。
    public let pendingRevocationScope: String
    private let fileURL: URL

    public init(directory: URL, fileName: String = defaultFileName) throws {
        guard Self.isValidFileName(fileName) else { throw TrustedPeerError.insecureFile }
        try Self.prepareDirectory(directory)
        self.directory = directory
        self.fileName = fileName
        self.fileURL = directory.appendingPathComponent(fileName, isDirectory: false)
        let canonical = URL(fileURLWithPath: directory.path).resolvingSymlinksInPath().standardizedFileURL
        self.gate = FileTrustedPeerGate(
            lockFileURL: canonical.appendingPathComponent(Self.lockFileName(for: fileName), isDirectory: false))
        self.pendingRevocationScope = "file:" + canonical.appendingPathComponent(fileName, isDirectory: false).path
    }

    public static func lockFileName(for fileName: String) -> String { ".\(fileName).lock" }

    static func isValidFileName(_ name: String) -> Bool {
        guard !name.isEmpty, name.unicodeScalars.count <= 128, name != ".", name != ".." else { return false }
        return name.unicodeScalars.allSatisfy {
            $0 != "/" && $0 != "\0" && !CharacterSet.controlCharacters.contains($0)
        }
    }

    private static func prepareDirectory(_ directory: URL) throws {
        let manager = FileManager.default
        let path = directory.path
        if let attributes = try? manager.attributesOfItem(atPath: path) {
            guard attributes[.type] as? FileAttributeType == .typeDirectory else {
                throw TrustedPeerError.insecureDirectory
            }
        } else {
            let parent = directory.deletingLastPathComponent()
            if !manager.fileExists(atPath: parent.path) {
                do {
                    try manager.createDirectory(at: parent, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: NSNumber(value: 0o700)])
                } catch {
                    throw TrustedPeerError.storageFailure(Int32(truncatingIfNeeded: (error as NSError).code))
                }
            }
            if mkdir(path, 0o700) != 0, errno != EEXIST {
                throw TrustedPeerError.storageFailure(errno)
            }
        }
        // 创建后再核对一次：已存在、权限过宽、或是链接都拒绝，不自动改权限。
        guard let attributes = try? manager.attributesOfItem(atPath: path),
              attributes[.type] as? FileAttributeType == .typeDirectory,
              let permissions = (attributes[.posixPermissions] as? NSNumber)?.uint16Value,
              permissions & 0o077 == 0 else {
            throw TrustedPeerError.insecureDirectory
        }
    }

    public func load() throws -> Data? {
        let fd = open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            if errno == ELOOP { throw TrustedPeerError.insecureFile } // 路径末段是符号链接
            throw TrustedPeerError.storageFailure(errno)
        }
        defer { close(fd) }

        var info = stat()
        guard fstat(fd, &info) == 0 else { throw TrustedPeerError.storageFailure(errno) }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else { throw TrustedPeerError.insecureFile }
        guard info.st_mode & 0o077 == 0 else { throw TrustedPeerError.insecureFile }
        guard info.st_size <= Int64(TrustedPeerCodec.maxBytes) else { throw TrustedPeerError.corruptStore }

        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let read = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if read < 0 {
                if errno == EINTR { continue }
                throw TrustedPeerError.storageFailure(errno)
            }
            if read == 0 { break }
            data.append(contentsOf: buffer[0..<read])
            guard data.count <= TrustedPeerCodec.maxBytes else { throw TrustedPeerError.corruptStore }
        }
        return data
    }

    public func save(_ data: Data) throws {
        let tempURL = directory.appendingPathComponent(".\(fileName).\(UUID().uuidString).tmp",
                                                       isDirectory: false)
        let fd = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw TrustedPeerError.storageFailure(errno) }
        var closed = false
        var replaced = false
        defer {
            if !closed { close(fd) }
            if !replaced { unlink(tempURL.path) }
        }
        try Self.writeAll(fd: fd, data: data)
        guard fsync(fd) == 0 else { throw TrustedPeerError.storageFailure(errno) }
        closed = true
        guard close(fd) == 0 else { throw TrustedPeerError.storageFailure(errno) }
        guard rename(tempURL.path, fileURL.path) == 0 else { throw TrustedPeerError.storageFailure(errno) }
        replaced = true

        // 目录项落盘；失败不影响已完成的原子替换。
        let directoryFD = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        if directoryFD >= 0 {
            _ = fsync(directoryFD)
            close(directoryFD)
        }
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let written = write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw TrustedPeerError.storageFailure(errno)
                }
                guard written > 0 else { throw TrustedPeerError.storageFailure(EIO) }
                offset += written
            }
        }
    }
}

// MARK: - 记录表

/// 全部读写都在存储门内完成，每次操作先重新核对存储快照：
/// - 快照没变：直接用内存索引；
/// - 快照变了：整体重新读取并严格校验，校验失败则抛错，内存状态不变；
/// - 记录被外部删除：抛 corruptStore，不当作空表。
/// 写入先落盘再改内存；写入后复读，发现别的实例抢先写入则本次变更作废（concurrentModification）。
/// 撤销先在内存和待补写登记簿里生效（立即阻止本进程内同一后端所有实例的新连接），再落盘；
/// 落盘失败抛 revocationNotSaved，撤销留在登记簿里，直到补写成功并复读确认。
/// 登记簿按后端范围共享：同一目录的不同文件后端实例、之后新开的实例都看得到，其他目录不受影响。
/// 登记簿只在本进程内有效：存储完全不可写时，其他进程和重启后的实例仍按旧快照判定，这一点由宿主处理。
/// 读取校验失败时构造即抛错，不存在"损坏后从空表开始"的路径。
public final class TrustedPeerStore: @unchecked Sendable {
    public static let maxPeers = TrustedPeerCodec.maxPeers

    private let storage: any TrustedPeerStorage
    private let gate: any TrustedPeerSerialGate
    private let scope: String
    private var byFingerprint: [Data: TrustedPeer] = [:]
    private var fingerprintByPeerID: [String: Data] = [:]
    private var snapshot: Data?

    public init(storage: any TrustedPeerStorage) throws {
        self.storage = storage
        self.gate = storage.gate
        self.scope = storage.pendingRevocationScope
        try gate.withLock {
            try adoptLocked(try storage.load())
        }
    }

    /// 本进程内该后端是否存在已生效但尚未写入存储的撤销。存储门打不开时按 true 处理。
    public var hasUnsavedRevocation: Bool {
        (try? gate.withLock { PendingRevocationLedger.shared.has(scope: scope) }) ?? true
    }

    // MARK: 查询

    public func count() throws -> Int {
        try gate.withLock {
            try syncLocked()
            return byFingerprint.count
        }
    }

    public func peer(peerID: String) throws -> TrustedPeer? {
        try gate.withLock {
            try syncLocked()
            guard let fingerprint = fingerprintByPeerID[peerID] else { return nil }
            return byFingerprint[fingerprint]
        }
    }

    public func peer(fingerprint: Data) throws -> TrustedPeer? {
        try gate.withLock {
            try syncLocked()
            return byFingerprint[fingerprint]
        }
    }

    /// 按 peerID 和已验证的公钥判定：两者都与同一条未撤销记录一致才算可信。
    public func status(peerID: String, key: DeviceKeyPublic) throws -> TrustedPeerStatus {
        try gate.withLock {
            try syncLocked()
            return statusLocked(peerID: peerID, key: key)
        }
    }

    /// 任何读取或校验失败都返回 false。
    public func isTrusted(peerID: String, key: DeviceKeyPublic) -> Bool {
        (try? status(peerID: peerID, key: key)) == .trusted
    }

    /// 全部记录（含已撤销），按指纹升序。
    public func all() throws -> [TrustedPeer] {
        try gate.withLock {
            try syncLocked()
            return sortedLocked()
        }
    }

    public func trustedPeers() throws -> [TrustedPeer] {
        try all().filter { !$0.isRevoked }
    }

    // MARK: 配对

    /// 显式配对成功后登记。已撤销的 peerID、已登记的 peerID 或公钥都拒绝，原记录不变。
    @discardableResult
    public func trust(peerID: String, name: String, key: DeviceKeyPublic, pairedAtMs: Int64) throws -> TrustedPeer {
        try gate.withLock {
            try syncLocked()
            try Self.checkIdentity(peerID: peerID, name: name, pairedAtMs: pairedAtMs)
            if let known = fingerprintByPeerID[peerID], let existing = byFingerprint[known] {
                if existing.isRevoked { throw TrustedPeerError.revoked }
                throw existing.fingerprint == key.fingerprint
                    ? TrustedPeerError.alreadyTrusted
                    : TrustedPeerError.keyMismatch
            }
            guard byFingerprint[key.fingerprint] == nil else { throw TrustedPeerError.keyMismatch }
            guard byFingerprint.count < Self.maxPeers else { throw TrustedPeerError.peerLimitReached }
            let peer = TrustedPeer(peerID: peerID, key: key, name: name, pairedAtMs: pairedAtMs,
                                   lastConnectedAtMs: nil, isRevoked: false, revokedAtMs: nil)
            var next = byFingerprint
            next[peer.fingerprint] = peer
            try writeLocked(next)
            return peer
        }
    }

    /// 撤销后的显式重新配对：只接受已撤销的 peerID，且配对时间必须严格晚于撤销时间，
    /// 旧的配对记录不能用来恢复信任。可以接受同一把或新的公钥。
    @discardableResult
    public func repair(peerID: String, name: String, key: DeviceKeyPublic, pairedAtMs: Int64, startedAtMs: Int64? = nil) throws -> TrustedPeer {
        try gate.withLock {
            try syncLocked()
            try Self.checkIdentity(peerID: peerID, name: name, pairedAtMs: pairedAtMs)
            guard let known = fingerprintByPeerID[peerID], let existing = byFingerprint[known] else {
                throw TrustedPeerError.notFound
            }
            guard existing.isRevoked else { throw TrustedPeerError.alreadyTrusted }
            guard let revokedAtMs = existing.revokedAtMs, (startedAtMs ?? pairedAtMs) > revokedAtMs,
                  (startedAtMs ?? pairedAtMs) <= pairedAtMs else {
                throw TrustedPeerError.stalePairing
            }
            // 撤销尚未补写并复读确认之前，不接受重新配对。
            guard !PendingRevocationLedger.shared.pending(scope: scope).keys.contains(peerID) else {
                throw TrustedPeerError.revocationNotSaved
            }
            if let owner = byFingerprint[key.fingerprint]?.peerID, owner != peerID {
                throw TrustedPeerError.keyMismatch
            }
            let peer = TrustedPeer(peerID: peerID, key: key, name: name, pairedAtMs: pairedAtMs,
                                   lastConnectedAtMs: nil, isRevoked: false, revokedAtMs: nil)
            var next = byFingerprint
            next.removeValue(forKey: existing.fingerprint)
            next[peer.fingerprint] = peer
            try writeLocked(next)
            return peer
        }
    }

    // MARK: 改名与连接时间

    @discardableResult
    public func rename(peerID: String, to name: String, pairedAtMs: Int64? = nil) throws -> TrustedPeer {
        try gate.withLock {
            try syncLocked()
            guard TrustedPeerRules.isValidName(name) else { throw TrustedPeerError.invalidName }
            let existing = try requireActiveLocked(peerID: peerID)
            if let pairedAtMs, existing.pairedAtMs != pairedAtMs { throw TrustedPeerError.keyMismatch }
            guard existing.name != name else { return existing }
            let peer = TrustedPeer(peerID: existing.peerID, key: existing.key, name: name,
                                   pairedAtMs: existing.pairedAtMs,
                                   lastConnectedAtMs: existing.lastConnectedAtMs,
                                   isRevoked: false, revokedAtMs: nil)
            var next = byFingerprint
            next[peer.fingerprint] = peer
            try writeLocked(next)
            return peer
        }
    }

    /// 记录一次身份验证通过的成功连接。时间不得早于配对时间和上一次记录。
    @discardableResult
    public func noteConnected(peerID: String, key: DeviceKeyPublic, atMs: Int64, pairedAtMs: Int64? = nil) throws -> TrustedPeer {
        try gate.withLock {
            try syncLocked()
            if let owner = byFingerprint[key.fingerprint]?.peerID, owner != peerID {
                throw TrustedPeerError.keyMismatch
            }
            let existing = try requireActiveLocked(peerID: peerID)
            guard existing.fingerprint == key.fingerprint else { throw TrustedPeerError.keyMismatch }
            if let pairedAtMs, existing.pairedAtMs != pairedAtMs { throw TrustedPeerError.keyMismatch }
            guard TrustedPeerRules.isValidTimeMs(atMs), atMs >= existing.pairedAtMs,
                  atMs >= existing.lastConnectedAtMs ?? 0 else {
                throw TrustedPeerError.invalidTime
            }
            let peer = TrustedPeer(peerID: existing.peerID, key: existing.key, name: existing.name,
                                   pairedAtMs: existing.pairedAtMs, lastConnectedAtMs: atMs,
                                   isRevoked: false, revokedAtMs: nil)
            var next = byFingerprint
            next[peer.fingerprint] = peer
            try writeLocked(next)
            return peer
        }
    }

    // MARK: 撤销

    /// 按设备撤销。已撤销的记录原样返回，不重复写入；此时若有待补写的撤销会一并补写。
    /// 撤销时间夹在配对时间与时间上限之间，调用方时钟异常不阻止撤销。
    @discardableResult
    public func revoke(peerID: String, atMs: Int64) throws -> TrustedPeer {
        try gate.withLock {
            try syncLocked()
            guard let fingerprint = fingerprintByPeerID[peerID], let existing = byFingerprint[fingerprint] else {
                throw TrustedPeerError.notFound
            }
            if existing.isRevoked {
                try flushForRevokeLocked()
                return existing
            }
            let peer = existing.revoked(atMs: atMs)
            var next = byFingerprint
            next[peer.fingerprint] = peer
            try revokeLocked(next, newlyRevoked: [peer])
            return peer
        }
    }

    /// 全部撤销，返回本次新撤销的记录。之后新配对的设备不受影响。
    /// 没有新记录可撤销时，如果还有未落盘的撤销，会在这里补写。
    @discardableResult
    public func revokeAll(atMs: Int64) throws -> [TrustedPeer] {
        try gate.withLock {
            try syncLocked()
            var next = byFingerprint
            var revoked: [TrustedPeer] = []
            for peer in byFingerprint.values where !peer.isRevoked {
                let record = peer.revoked(atMs: atMs)
                next[record.fingerprint] = record
                revoked.append(record)
            }
            guard !revoked.isEmpty else {
                try flushForRevokeLocked()
                return []
            }
            try revokeLocked(next, newlyRevoked: revoked)
            return revoked.sorted { $0.fingerprint.lexicographicallyPrecedes($1.fingerprint) }
        }
    }

    /// 把本进程内该后端已生效但此前写入失败的撤销补写到存储，并复读确认。
    /// 成功返回 true；没有待补写的返回 false。失败时抛错，撤销继续在本进程内生效。
    @discardableResult
    public func flushPendingRevocation() throws -> Bool {
        try gate.withLock {
            try syncLocked()
            return try flushLocked()
        }
    }

    // MARK: 内部

    private static func checkIdentity(peerID: String, name: String, pairedAtMs: Int64) throws {
        guard TrustedPeerRules.isValidPeerID(peerID) else { throw TrustedPeerError.invalidPeerID }
        guard TrustedPeerRules.isValidName(name) else { throw TrustedPeerError.invalidName }
        guard TrustedPeerRules.isValidTimeMs(pairedAtMs) else { throw TrustedPeerError.invalidTime }
    }

    private func statusLocked(peerID: String, key: DeviceKeyPublic) -> TrustedPeerStatus {
        if let known = fingerprintByPeerID[peerID] {
            guard let record = byFingerprint[known] else { return .unknown }
            if record.isRevoked { return .revoked }
            return record.fingerprint == key.fingerprint ? .trusted : .keyMismatch
        }
        return byFingerprint[key.fingerprint] == nil ? .unknown : .keyMismatch
    }

    private func sortedLocked() -> [TrustedPeer] {
        byFingerprint.values.sorted { $0.fingerprint.lexicographicallyPrecedes($1.fingerprint) }
    }

    private func requireActiveLocked(peerID: String) throws -> TrustedPeer {
        guard let fingerprint = fingerprintByPeerID[peerID], let existing = byFingerprint[fingerprint] else {
            throw TrustedPeerError.notFound
        }
        guard !existing.isRevoked else { throw TrustedPeerError.revoked }
        return existing
    }

    private func rebuildIndex() {
        var peerIDs: [String: Data] = [:]
        peerIDs.reserveCapacity(byFingerprint.count)
        for peer in byFingerprint.values where peerIDs[peer.peerID] == nil {
            peerIDs[peer.peerID] = peer.fingerprint
        }
        fingerprintByPeerID = peerIDs
    }

    /// 用存储内容整体替换内存状态。存储里已经撤销的 peerID 视为待补写撤销已了结，其余继续生效。
    private func adoptLocked(_ data: Data?) throws {
        let peers = try data.map { try TrustedPeerCodec.decode($0) } ?? []
        var index: [Data: TrustedPeer] = [:]
        var peerIDs: [String: Data] = [:]
        for peer in peers {
            index[peer.fingerprint] = peer
            peerIDs[peer.peerID] = peer.fingerprint
        }
        byFingerprint = index
        fingerprintByPeerID = peerIDs
        snapshot = data
        PendingRevocationLedger.shared.resolve(scope: scope, stored: peers)
        applyPendingLocked()
    }

    /// 把登记簿里的撤销并入内存状态：已撤销的记录不变，未撤销的记录标记为撤销。
    private func applyPendingLocked() {
        for (peerID, atMs) in PendingRevocationLedger.shared.pending(scope: scope) {
            guard let fingerprint = fingerprintByPeerID[peerID], let peer = byFingerprint[fingerprint],
                  !peer.isRevoked else { continue }
            byFingerprint[fingerprint] = peer.revoked(atMs: atMs)
        }
    }

    /// 核对存储快照并并入待补写撤销。读取失败、校验失败或记录被外部删除都抛错，内存状态保持不变。
    private func syncLocked() throws {
        let current = try storage.load()
        if current != snapshot {
            guard let current else { throw TrustedPeerError.corruptStore }
            try adoptLocked(current)
        }
        applyPendingLocked()
    }

    /// 落盘、复读确认，成功后替换内存状态，并了结登记簿里已经写入的撤销。
    private func writeLocked(_ next: [Data: TrustedPeer]) throws {
        var state = next
        // 写入前再并入一次：其他实例刚登记的撤销不能被这次写入覆盖。
        var fingerprints: [String: Data] = [:]
        for peer in state.values { fingerprints[peer.peerID] = peer.fingerprint }
        for (peerID, atMs) in PendingRevocationLedger.shared.pending(scope: scope) {
            guard let fingerprint = fingerprints[peerID], let peer = state[fingerprint], !peer.isRevoked else { continue }
            state[fingerprint] = peer.revoked(atMs: atMs)
        }
        let data = try TrustedPeerCodec.encode(Array(state.values))
        try storage.save(data)
        guard let reread = try storage.load(), reread == data,
              let stored = try? TrustedPeerCodec.decode(reread) else {
            try? syncLocked()
            throw TrustedPeerError.concurrentModification
        }
        byFingerprint = state
        rebuildIndex()
        snapshot = reread
        PendingRevocationLedger.shared.resolve(scope: scope, stored: stored)
    }

    /// 先登记并生效再落盘：写入失败时撤销留在登记簿里，并抛 revocationNotSaved。
    private func revokeLocked(_ next: [Data: TrustedPeer], newlyRevoked: [TrustedPeer]) throws {
        for peer in newlyRevoked {
            guard let revokedAtMs = peer.revokedAtMs else { continue }
            PendingRevocationLedger.shared.add(scope: scope, peerID: peer.peerID, atMs: revokedAtMs)
        }
        byFingerprint = next
        rebuildIndex()
        do {
            try writeLocked(next)
        } catch {
            throw TrustedPeerError.revocationNotSaved
        }
    }

    private func flushLocked() throws -> Bool {
        guard PendingRevocationLedger.shared.has(scope: scope) else { return false }
        try writeLocked(byFingerprint)
        return true
    }

    /// 撤销调用里的补写：失败一律报告撤销未保存。
    private func flushForRevokeLocked() throws {
        do {
            _ = try flushLocked()
        } catch {
            throw TrustedPeerError.revocationNotSaved
        }
    }
}

extension TrustedPeer {
    func revoked(atMs: Int64) -> TrustedPeer {
        TrustedPeer(peerID: peerID, key: key, name: name, pairedAtMs: pairedAtMs,
                    lastConnectedAtMs: lastConnectedAtMs, isRevoked: true,
                    revokedAtMs: min(max(atMs, pairedAtMs), TrustedPeerRules.maxTimeMs))
    }
}
