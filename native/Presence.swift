import Foundation

// N03 已配对设备在线登记和呼叫：原生签名入口（PAIRING.md 最后一节）。
// 纯逻辑：无网络、无持久化、无界面、不读系统时钟。每次签名的时间由调用方以毫秒注入。
// 只做四件事：核对操作与角色、核对挑战格式和时限、从可信记录重新核对已选对端、用本机已有密钥签名。
// 客户端不接受任意消息正文：message 只能由操作名生成，调用方没有传入正文的入口。
// 本机公钥、角色、已选对端（peerID、指纹、pairedAtMs）都由调用方显式给出，不从签名结果或消息里推断。
// 只加载本机已有密钥：没有"读不到就创建"的路径，钥匙缺失、不可用或与固定公钥不符都拒绝。
// 登记不包含地址或媒体；dial 的签名只证明"这台已配对手机请求一个新的短期协商会话"，
// 不授予屏幕、语音或任务权限。挑战的一次消费、旧登记和旧挑战在重配时废弃，属于服务端职责，不在这里。
// 仅依赖 Foundation、SignalInput.swift、DeviceKey.swift、TrustedPeers.swift。

// MARK: - 规则

public enum PresenceRules {
    /// 信封协议标识，与 direct/signed-session.js 的 PROTOCOL 相同。
    public static let protocolID = "vcdirect/1"
    /// message 的固定前缀；后面只接操作名，精确 ASCII，无换行、无 JSON。
    public static let messagePrefix = "vcdirect-presence/1/"
    /// 服务端签发挑战后 expiresAt 的偏移：15000 毫秒。
    public static let challengeLifetimeMs: Int64 = 15_000
    /// 挑战为 32 个随机字节的小写十六进制。
    public static let challengeByteCount = 32
    public static let sessionLength = challengeByteCount * 2

    /// 恰好 64 个 ASCII 字符，且全部是小写十六进制。大写、多一位、少一位、含空白都拒绝。
    public static func isValidSession(_ value: String) -> Bool {
        let bytes = value.utf8
        guard bytes.count == sessionLength else { return false }
        return bytes.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// 操作对应的精确 message 字节。
    public static func message(for operation: PresenceOperation) -> Data {
        Data((messagePrefix + operation.rawValue).utf8)
    }
}

// MARK: - 角色与操作

public enum PresenceRole: String, Sendable, Equatable, CaseIterable {
    case mac
    case phone

    var signalRole: SignalInput.Role {
        switch self {
        case .mac: return .mac
        case .phone: return .phone
        }
    }
}

public enum PresenceOperation: String, Sendable, Equatable, CaseIterable {
    /// Mac：待机登记或续约。
    case register
    /// Mac：停止待机。
    case offline
    /// 手机：查看已配对 Mac 的登记状态。
    case lookup
    /// 手机：请求一个新的短期协商会话。
    case dial

    /// 手机不得签发 register 或 offline；Mac 也不签发 lookup 或 dial。
    public func isAllowed(for role: PresenceRole) -> Bool {
        switch (role, self) {
        case (.mac, .register), (.mac, .offline), (.phone, .lookup), (.phone, .dial): return true
        default: return false
        }
    }
}

// MARK: - 挑战

/// 服务端为一次操作签发的挑战。是否可用由 PresenceSigner 按注入的时间判定。
public struct PresenceChallenge: Sendable, Equatable {
    public let session: String
    public let expiresAtMs: Int64

    public init(session: String, expiresAtMs: Int64) {
        self.session = session
        self.expiresAtMs = expiresAtMs
    }
}

// MARK: - 信封

/// 签名结果。六个线字段与 direct/signed-session.js 的信封一一对应：
/// protocolID→protocol，role，session，expiresAtMs→expiresAt，signature，message。
/// 其余字段是调用方核对过的上下文，方便宿主记账，不参与签名。
public struct PresenceEnvelope: Sendable, Equatable {
    public let protocolID: String
    public let role: PresenceRole
    public let session: String
    public let expiresAtMs: Int64
    /// ECDSA P256 SHA256，DER。
    public let signature: Data
    public let message: Data
    public let operation: PresenceOperation
    public let peerID: String
    public let peerFingerprint: Data
    public let pairedAtMs: Int64
}

// MARK: - 错误

/// 固定错误，不含密钥、挑战、会话或记录内容。
public enum PresenceError: Error, Equatable, Sendable {
    case operationNotAllowed     // 角色不允许这个操作
    case invalidChallenge        // 挑战格式不符
    case challengeExpired        // 挑战已到期
    case clockAnomaly            // 注入时间无效、挑战超出一生时长，或时间早于配对时间
    case peerNotFound            // 可信记录里没有这个对端
    case peerRevoked             // 对端已撤销，必须重新配对
    case peerKeyChanged          // 对端换了钥，或指纹不属于这个对端
    case pairingChanged          // 配对代次变化：pairedAtMs 与已选值不符
    case localKeyMissing         // 本机密钥不存在
    case localKeyUnavailable     // 本机密钥读取或签名失败
    case localKeyChanged         // 本机密钥与显式固定的公钥不符
    case trustStoreUnavailable   // 可信记录读取或校验失败
}

extension PresenceError: CustomStringConvertible {
    public var description: String {
        switch self {
        case .operationNotAllowed: return "operation not allowed"
        case .invalidChallenge: return "invalid challenge"
        case .challengeExpired: return "challenge expired"
        case .clockAnomaly: return "clock anomaly"
        case .peerNotFound: return "peer not found"
        case .peerRevoked: return "peer revoked"
        case .peerKeyChanged: return "peer key changed"
        case .pairingChanged: return "pairing changed"
        case .localKeyMissing: return "local key missing"
        case .localKeyUnavailable: return "local key unavailable"
        case .localKeyChanged: return "local key changed"
        case .trustStoreUnavailable: return "trust store unavailable"
        }
    }
}

// MARK: - 签名入口

public struct PresenceSigner: Sendable {
    /// 固定的角色：决定用哪一把钥签，以及允许哪些操作。
    public let role: PresenceRole
    /// 固定的本机公钥。实际加载到的密钥必须与它逐字节一致。
    public let localKey: DeviceKeyPublic
    public let keyLabel: String
    private let key: DeviceKey
    private let peers: TrustedPeerStore

    public init(role: PresenceRole, localKey: DeviceKeyPublic, key: DeviceKey, peers: TrustedPeerStore) {
        self.role = role
        self.localKey = localKey
        self.keyLabel = key.label
        self.key = key
        self.peers = peers
    }

    /// 为一次操作签名。任何一项核对不过都抛错，不产生签名。
    /// - Parameters:
    ///   - peerID: 已选对端。
    ///   - peerFingerprint: 已选对端在配对时确认的公钥指纹。
    ///   - pairedAtMs: 已选对端在配对时记录的配对时间。
    ///   - challenge: 服务端签发的挑战。
    ///   - nowMs: 注入的当前时间，毫秒。
    public func sign(operation: PresenceOperation, peerID: String, peerFingerprint: Data,
                     pairedAtMs: Int64, challenge: PresenceChallenge, nowMs: Int64) throws -> PresenceEnvelope {
        guard operation.isAllowed(for: role) else { throw PresenceError.operationNotAllowed }
        guard PresenceRules.isValidSession(challenge.session) else { throw PresenceError.invalidChallenge }
        guard TrustedPeerRules.isValidTimeMs(nowMs),
              TrustedPeerRules.isValidTimeMs(challenge.expiresAtMs) else { throw PresenceError.clockAnomaly }
        guard challenge.expiresAtMs > nowMs else { throw PresenceError.challengeExpired }
        // 挑战最远只能在一生时长之后到期：超出说明本机时钟落后或挑战不是刚签发的。
        guard challenge.expiresAtMs - nowMs <= PresenceRules.challengeLifetimeMs else {
            throw PresenceError.clockAnomaly
        }

        let loaded = try loadLocalKey()
        let record = try requirePeer(peerID: peerID, fingerprint: peerFingerprint,
                                     pairedAtMs: pairedAtMs, nowMs: nowMs)
        guard record.key.fingerprint != loaded.fingerprint else { throw PresenceError.peerKeyChanged }

        let mac = role == .mac ? loaded : record.key
        let phone = role == .mac ? record.key : loaded
        let message = PresenceRules.message(for: operation)
        let input: Data
        do {
            input = try SignalInput.encode(role: role.signalRole, mac: mac, phone: phone,
                                           session: challenge.session,
                                           expiresAt: UInt64(challenge.expiresAtMs), message: message)
        } catch {
            throw PresenceError.invalidChallenge
        }

        let signature: Data
        do {
            signature = try key.sign(input)
        } catch let error as DeviceKeyError {
            throw Self.localKeyError(error)
        } catch {
            throw PresenceError.localKeyUnavailable
        }

        return PresenceEnvelope(protocolID: PresenceRules.protocolID, role: role, session: challenge.session,
                                expiresAtMs: challenge.expiresAtMs, signature: signature, message: message,
                                operation: operation, peerID: record.peerID,
                                peerFingerprint: record.fingerprint, pairedAtMs: record.pairedAtMs)
    }

    // MARK: 内部

    /// 只读取本机已有密钥；与固定公钥不符一律拒绝。
    // Revalidate a pinned installation after asynchronous work. Never create a
    // replacement key if the device was revoked, repaired or lost its key.
    func checkedPair(peerID:String, fingerprint:Data, pairedAtMs:Int64, nowMs:Int64) throws
        -> (mac:DeviceKeyPublic, phone:DeviceKeyPublic, key:DeviceKey) {
        let own = try loadLocalKey()
        let peer = try requirePeer(peerID:peerID, fingerprint:fingerprint, pairedAtMs:pairedAtMs, nowMs:nowMs)
        guard own != peer.key else { throw PresenceError.peerKeyChanged }
        return role == .mac ? (own,peer.key,key) : (peer.key,own,key)
    }

    private func loadLocalKey() throws -> DeviceKeyPublic {
        let loaded: DeviceKeyPublic
        do {
            loaded = try key.load()
        } catch let error as DeviceKeyError {
            throw Self.localKeyError(error)
        } catch {
            throw PresenceError.localKeyUnavailable
        }
        guard loaded.x963 == localKey.x963, loaded.fingerprint == localKey.fingerprint else {
            throw PresenceError.localKeyChanged
        }
        return loaded
    }

    /// 从可信记录重新核对已选对端：未撤销、指纹一致、pairedAtMs 一致，且存储自身的判定为可信。
    private func requirePeer(peerID: String, fingerprint: Data, pairedAtMs: Int64, nowMs: Int64) throws -> TrustedPeer {
        guard TrustedPeerRules.isValidPeerID(peerID) else { throw PresenceError.peerNotFound }
        let record: TrustedPeer
        let status: TrustedPeerStatus
        do {
            guard let found = try peers.peer(peerID: peerID) else { throw PresenceError.peerNotFound }
            record = found
            status = try peers.status(peerID: peerID, key: found.key)
        } catch let error as PresenceError {
            throw error
        } catch {
            // 读取或校验失败一律拒绝，不当作空表，也不退回到调用方给的值。
            throw PresenceError.trustStoreUnavailable
        }
        guard !record.isRevoked else { throw PresenceError.peerRevoked }
        switch status {
        case .trusted: break
        case .revoked: throw PresenceError.peerRevoked
        case .keyMismatch: throw PresenceError.peerKeyChanged
        case .unknown: throw PresenceError.peerNotFound
        }
        guard record.fingerprint == fingerprint, record.key.fingerprint == fingerprint else {
            throw PresenceError.peerKeyChanged
        }
        guard record.pairedAtMs == pairedAtMs else { throw PresenceError.pairingChanged }
        guard nowMs >= record.pairedAtMs else { throw PresenceError.clockAnomaly }
        return record
    }

    private static func localKeyError(_ error: DeviceKeyError) -> PresenceError {
        error == .notFound ? .localKeyMissing : .localKeyUnavailable
    }
}

// MARK: - 已配对路由登记

/// 登记域的规则（direct/enrollment.js）。信封与 presence 相同，消息只可能是下面两个精确的 ASCII 字节串之一，
/// 所以登记信封不会被当成 presence 或描述，presence 和描述信封也不会被当成登记。
public enum EnrollmentRules {
    public static let messagePrefix = "vcdirect-enroll/1/"
    /// 挑战的最长有效期，毫秒。
    public static let challengeLifetimeMs: Int64 = 15_000

    public enum Action: String, Sendable, Equatable, CaseIterable {
        case agree
        case poll
    }

    /// 一次登记动作要签的精确字节。调用方没有传入正文的入口。
    public static func message(for action: Action) -> Data {
        Data((messagePrefix + action.rawValue).utf8)
    }
}

/// 一次登记挑战：服务端签发的 64 个小写十六进制字符和它的到期时间。
public struct EnrollmentChallenge: Sendable, Equatable {
    public let session: String
    public let expiresAtMs: Int64

    public init(session: String, expiresAtMs: Int64) {
        self.session = session
        self.expiresAtMs = expiresAtMs
    }
}

/// 登记签名结果。六个线字段与 presence 信封相同；其余是调用方核对过的上下文，不参与签名。
public struct EnrollmentEnvelope: Sendable, Equatable {
    public let protocolID: String
    public let role: PresenceRole
    public let session: String
    public let expiresAtMs: Int64
    public let signature: Data
    public let message: Data
    public let action: EnrollmentRules.Action
    public let peerID: String
    public let peerFingerprint: Data
    public let pairedAtMs: Int64
}

extension PresenceSigner {
    /// 为一次登记动作签名。动作只有 agree 和 poll，消息由本方法生成；两端都可以签这两个动作。
    /// 挑战格式、时限、本机已有密钥和已选对端（peerID、指纹、pairedAtMs）任何一项核对不过都不签名。
    public func signEnrollment(action: EnrollmentRules.Action, peerID: String, peerFingerprint: Data,
                               pairedAtMs: Int64, challenge: EnrollmentChallenge, nowMs: Int64) throws
        -> EnrollmentEnvelope {
        guard PresenceRules.isValidSession(challenge.session) else { throw PresenceError.invalidChallenge }
        guard TrustedPeerRules.isValidTimeMs(nowMs),
              TrustedPeerRules.isValidTimeMs(challenge.expiresAtMs) else { throw PresenceError.clockAnomaly }
        guard challenge.expiresAtMs > nowMs else { throw PresenceError.challengeExpired }
        guard challenge.expiresAtMs - nowMs <= EnrollmentRules.challengeLifetimeMs else {
            throw PresenceError.clockAnomaly
        }

        let loaded = try loadLocalKey()
        let record = try requirePeer(peerID: peerID, fingerprint: peerFingerprint,
                                     pairedAtMs: pairedAtMs, nowMs: nowMs)
        guard record.key.fingerprint != loaded.fingerprint else { throw PresenceError.peerKeyChanged }

        let mac = role == .mac ? loaded : record.key
        let phone = role == .phone ? loaded : record.key
        let message = EnrollmentRules.message(for: action)
        let input: Data
        do {
            input = try SignalInput.encode(role: role.signalRole, mac: mac, phone: phone,
                                           session: challenge.session,
                                           expiresAt: UInt64(challenge.expiresAtMs), message: message)
        } catch {
            throw PresenceError.invalidChallenge
        }

        let signature: Data
        do {
            signature = try key.sign(input)
        } catch let error as DeviceKeyError {
            throw Self.localKeyError(error)
        } catch {
            throw PresenceError.localKeyUnavailable
        }

        return EnrollmentEnvelope(protocolID: PresenceRules.protocolID, role: role, session: challenge.session,
                                  expiresAtMs: challenge.expiresAtMs, signature: signature, message: message,
                                  action: action, peerID: record.peerID,
                                  peerFingerprint: record.fingerprint, pairedAtMs: record.pairedAtMs)
    }
}
