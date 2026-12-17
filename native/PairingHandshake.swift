import Foundation
import Security

// P04 原生配对 v2 的握手状态机：Mac 和手机两种角色，只在内存里运行。
// 规范实现是 direct/pairing.js，规则见 PAIRING.md；字节层是 native/PairingWire.swift。
// 这里不做界面、不保存、不联网；消息是完整原生字节，外层长度框由调用方处理。
//
// 顺序
//   0. invite  mac -> phone，扫码或粘贴。绑定 pairing id、Mac 公钥和 Mac 的挑战承诺。
//   1. offer   phone -> mac。手机公钥和手机的挑战承诺。
//   2. answer  mac -> phone。揭示 Mac 的挑战。
//   3. reveal  phone -> mac。揭示手机的挑战。
//   4. accept  两端各自显式确认，签在 reveal 之后的固定链头上，可以交叉。
//      reject  任一方向，在身份被取出之前都有效。
//
// 先承诺后揭示：Mac 在 invite 里承诺，手机在 offer 里承诺，各自都在看到对方挑战之前。
// 核对码取决于双方挑战和整条链，所以后揭示的一方不能挑选挑战来凑出想要的码。
//
// 校验顺序与参考实现一致：先验签，再依次核对版本、pairing、角色、步骤、key、链头和承诺，
// 全部通过之后才改变状态。pairing id 按 UTF-8 原始字节比对，不做 Unicode 规范化。
// 核对码只是显示和比对的令牌，不进入任何消息，不写日志；compare 用固定时间。
//
// 终止：收到有效的 reject、确认时输错核对码、过期（超时、时钟倒退、时间不是有限数）和取出身份，
// 本轮都不能再恢复。receive 的其他校验失败只抛出错误，不改变状态，本轮可以继续。
//
// 签名器和时间源由调用方注入；挑战默认取系统安全随机数。类不是线程安全的，调用方自行串行。

// MARK: - 状态

public enum PairingState: String, Sendable, Equatable, CaseIterable {
    case new
    case awaitingOffer = "awaiting-offer"
    case awaitingAnswer = "awaiting-answer"
    case awaitingReveal = "awaiting-reveal"
    case confirming
    case awaitingAccept = "awaiting-accept"
    case verified
    case consumed
    case rejected
    case expired

    /// 拒绝、过期和已消费是终态，不能恢复。
    public var isTerminal: Bool { self == .consumed || self == .rejected || self == .expired }
}

// MARK: - 错误

/// 固定错误码，不携带任何输入内容。`code` 与参考实现的 error.code 相同。
public enum PairingHandshakeError: Error, Equatable, Sendable {
    /// 配置不合法：角色与参数不匹配、ID 不合法、签名器与公钥不匹配、TTL 或时间不合法。
    case invalidConfig
    /// 消息结构、长度、编码、尾随或截断不合法。
    case invalidMessage
    /// 签名与消息内公钥不匹配。
    case badSignature
    case unsupportedProtocol
    case unknownPairing
    case unexpectedRole
    case unexpectedStep
    case transcriptMismatch
    case keyMismatch
    /// 还没有绑定任何对端时收到的拒绝。
    case unboundPeer
    case commitmentMismatch
    /// 输入的核对码不是六位 ASCII 数字。
    case invalidCode
    /// 输入的核对码与本轮不符，本轮随之终止。
    case codeMismatch
    /// 当前状态不允许该操作，前缀为 pairing-。
    case pairing(PairingState)

    public var code: String {
        switch self {
        case .invalidConfig: return "invalid-config"
        case .invalidMessage: return "invalid-message"
        case .badSignature: return "bad-signature"
        case .unsupportedProtocol: return "unsupported-protocol"
        case .unknownPairing: return "unknown-pairing"
        case .unexpectedRole: return "unexpected-role"
        case .unexpectedStep: return "unexpected-step"
        case .transcriptMismatch: return "transcript-mismatch"
        case .keyMismatch: return "key-mismatch"
        case .unboundPeer: return "unbound-peer"
        case .commitmentMismatch: return "commitment-mismatch"
        case .invalidCode: return "invalid-code"
        case .codeMismatch: return "code-mismatch"
        case .pairing(let state): return "pairing-" + state.rawValue
        }
    }
}

// MARK: - 结果

/// 取出一次的待保存身份：只含对端公钥和指纹，默认手动接听。
public struct PairingIdentity: Sendable, Equatable {
    public let protocolName: String
    public let role: PairingRole
    public let pairing: String
    public let peerKey: DeviceKeyPublic
    public let peerFingerprint: Data
    public let macFingerprint: Data
    public let phoneFingerprint: Data
    /// 取出时的时间源读数，毫秒。
    public let verifiedAt: Double
}

public struct PairingStatus: Sendable, Equatable {
    public let state: PairingState
    public let role: PairingRole
    public let pairing: String
    /// 本轮到期时间，毫秒。
    public let expiresAt: Double
}

// MARK: - 握手

public final class PairingHandshake {
    /// 对 signingInput 做 SHA256withECDSA 签名，返回 DER 字节。
    public typealias Signer = (Data) throws -> Data
    /// 当前时间，毫秒。
    public typealias TimeSource = () -> Double
    /// 32 字节挑战。
    public typealias ChallengeSource = () throws -> Data

    public static let defaultTTLMilliseconds: Double = 120_000
    /// 时间读数与到期时间都必须在这个范围内（2 的 53 次方减一）。
    public static let maxSafeMilliseconds: Double = 9_007_199_254_740_991

    /// 默认时间源：系统墙上时间。
    public static func systemTime() -> Double { (Date().timeIntervalSince1970 * 1000).rounded(.down) }

    /// 默认挑战来源：系统安全随机数。
    public static func secureChallenge() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: PairingWire.nonceBytes)
        let status = bytes.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, PairingWire.nonceBytes, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw PairingHandshakeError.invalidConfig }
        return Data(bytes)
    }

    public let role: PairingRole
    /// 本轮 pairing id。
    public let pairing: String
    public var protocolName: String { PairingWire.protocolName }

    private struct Peer {
        let key: DeviceKeyPublic
        let commitment: Data
    }

    private struct Chained {
        let message: PairingMessage
        let head: Data
    }

    private let key: DeviceKeyPublic
    private let signer: Signer
    private let now: TimeSource
    private let expiresAt: Double
    private let peerRole: PairingRole
    private let pairingBytes: Data
    private let pinned: DeviceKeyPublic?

    private var state: PairingState = .new
    private var commitment = Data()
    private var head = PairingWire.zeroHead
    private var confirmHead: Data?
    private var peer: Peer?
    private var ownNonce: Data?
    private var peerNonce: Data?
    private var code: String?
    private var confirmed = false
    private var accepted = false
    let startedAtMs: Double
    private var lastSeen: Double
    private var invitation: Data?
    // 收到对端最后一条消息之后的链头；没有收到过任何消息时是 invite 之后的链头。
    private var ackHead = PairingWire.zeroHead
    // 本端持有过的全部链头，最旧在前。
    private var heads: [Data] = []

    /// Mac：给出新的 pairing id，生成 invite 后等待 offer。
    /// 手机：给出已收到的 invite，生成 offer 后等待 answer。
    /// peerKey 可选，固定对端公钥。签名器的错误原样抛出；签名与 key 不匹配时抛 invalidConfig。
    public init(role: PairingRole, key: DeviceKeyPublic, signer: @escaping Signer,
                pairingID: String? = nil, invite: Data? = nil, peerKey: DeviceKeyPublic? = nil,
                now: @escaping TimeSource = PairingHandshake.systemTime,
                ttlMilliseconds: Double = PairingHandshake.defaultTTLMilliseconds,
                challenge: @escaping ChallengeSource = PairingHandshake.secureChallenge) throws {
        guard ttlMilliseconds.rounded() == ttlMilliseconds, ttlMilliseconds.isFinite, ttlMilliseconds > 0, ttlMilliseconds <= Self.maxSafeMilliseconds
        else { throw PairingHandshakeError.invalidConfig }
        let created = now()
        let expiresAt = created + ttlMilliseconds
        guard created.isFinite, created.rounded() == created, abs(created) <= Self.maxSafeMilliseconds,
              expiresAt.isFinite, expiresAt <= Self.maxSafeMilliseconds
        else { throw PairingHandshakeError.invalidConfig }
        if let peerKey, peerKey.x963 == key.x963 { throw PairingHandshakeError.invalidConfig }

        self.role = role
        self.key = key
        self.signer = signer
        self.now = now
        self.expiresAt = expiresAt
        self.startedAtMs = created
        self.lastSeen = created
        self.peerRole = role == .mac ? .phone : .mac
        self.pinned = peerKey

        switch role {
        case .mac:
            guard invite == nil, let pairingID,
                  PairingWire.isValidID(pairingID, maxBytes: PairingWire.maxPairingIDBytes)
            else { throw PairingHandshakeError.invalidConfig }
            self.pairing = pairingID
            self.pairingBytes = Data(pairingID.utf8)
            let nonce = try Self.challenge(challenge)
            self.ownNonce = nonce
            self.commitment = try Self.commitment(pairing: pairingID, role: .mac, key: key, nonce: nonce)
            let chained = try chain(step: .invite, previous: PairingWire.zeroHead, nonce: nil)
            self.invitation = try encode(chained.message)
            extend(chained.head)
            self.ackHead = chained.head
            self.state = .awaitingOffer

        case .phone:
            guard pairingID == nil, let invite else { throw PairingHandshakeError.invalidConfig }
            let parts: PairingMessage
            do { parts = try PairingWire.decode(invite) } catch { throw PairingHandshakeError.invalidConfig }
            guard PairingWire.verify(parts) else { throw PairingHandshakeError.badSignature }
            guard parts.step == .invite else { throw PairingHandshakeError.unexpectedStep }
            do { try PairingWire.requireProtocol(parts) }
            catch { throw PairingHandshakeError.unsupportedProtocol }
            guard parts.role == .mac else { throw PairingHandshakeError.unexpectedRole }
            guard parts.previous == PairingWire.zeroHead else { throw PairingHandshakeError.transcriptMismatch }
            guard parts.key.x963 != key.x963 else { throw PairingHandshakeError.invalidConfig }
            if let peerKey, peerKey.x963 != parts.key.x963 { throw PairingHandshakeError.invalidConfig }
            self.pairing = parts.pairing
            self.pairingBytes = Data(parts.pairing.utf8)
            self.peer = Peer(key: parts.key, commitment: parts.commitment)
            let nonce = try Self.challenge(challenge)
            self.ownNonce = nonce
            self.commitment = try Self.commitment(pairing: parts.pairing, role: .phone, key: key, nonce: nonce)
            let first = try Self.transcript(previous: PairingWire.zeroHead,
                                            signingInput: PairingWire.signingInput(of: parts))
            self.head = first
            self.ackHead = first
            self.heads = [first]
            self.state = .new
        }
    }

    // MARK: 操作

    /// Mac 的 invite，完整原生消息。每次返回同样的字节。
    public func invite() throws -> Data {
        guard role == .mac else { throw PairingHandshakeError.unexpectedRole }
        guard let invitation else { throw PairingHandshakeError.invalidConfig }
        return invitation
    }

    /// 手机在 new 状态发送 offer。
    public func offer() throws -> Data {
        guard role == .phone else { throw PairingHandshakeError.unexpectedRole }
        let current = live()
        guard current == .new else { throw PairingHandshakeError.pairing(current) }
        let chained = try chain(step: .offer, previous: head, nonce: nil)
        extend(chained.head)
        state = .awaitingAnswer
        return try encode(chained.message)
    }

    /// 处理一条对端消息。需要回复时返回完整原生消息，否则返回 nil。
    /// offer -> answer，answer -> reveal，accept 和 reject 不回复。
    public func receive(_ message: Data) throws -> Data? {
        let current = live()
        if current.isTerminal { throw PairingHandshakeError.pairing(current) }
        let parts: PairingMessage
        do { parts = try PairingWire.decode(message) } catch { throw PairingHandshakeError.invalidMessage }
        // 每条消息先在自己的内容上验签，然后才判断别的。
        guard PairingWire.verify(parts) else { throw PairingHandshakeError.badSignature }
        // 已通过验证的握手只还听拒绝。
        if current == .verified && parts.step != .reject { throw PairingHandshakeError.pairing(.verified) }
        do { try PairingWire.requireProtocol(parts) }
        catch { throw PairingHandshakeError.unsupportedProtocol }
        guard Data(parts.pairing.utf8) == pairingBytes else { throw PairingHandshakeError.unknownPairing }
        guard parts.role == peerRole else { throw PairingHandshakeError.unexpectedRole }
        // 当前状态等待的步骤；拒绝在任何未终止的状态都可能出现。
        let expected: PairingStep
        switch current {
        case .awaitingOffer: expected = .offer
        case .awaitingReveal: expected = .reveal
        case .awaitingAnswer: expected = .answer
        case .confirming, .awaitingAccept: expected = .accept
        default: expected = .reject
        }
        if parts.step != .reject && parts.step != expected { throw PairingHandshakeError.unexpectedStep }
        // 发送者必须是本轮绑定的对端。
        let expectedKey = peer?.key ?? pinned
        if parts.step == .reject && expectedKey == nil { throw PairingHandshakeError.unboundPeer }
        guard parts.key.x963 != key.x963 else { throw PairingHandshakeError.keyMismatch }
        if let expectedKey, expectedKey.x963 != parts.key.x963 { throw PairingHandshakeError.keyMismatch }
        if parts.step == .accept {
            if accepted { throw PairingHandshakeError.unexpectedStep }
            guard let confirmHead, confirmHead == parts.previous else { throw PairingHandshakeError.transcriptMismatch }
        } else if parts.step == .reject {
            guard heads.contains(parts.previous) else { throw PairingHandshakeError.transcriptMismatch }
        } else {
            guard head == parts.previous else { throw PairingHandshakeError.transcriptMismatch }
        }
        if let peer, peer.commitment != parts.commitment { throw PairingHandshakeError.commitmentMismatch }
        // 揭示的挑战必须打开此前提交的承诺，在任何状态变化之前检查。
        if let nonce = parts.nonce {
            guard let peer else { throw PairingHandshakeError.commitmentMismatch }
            let opened = try Self.commitment(pairing: pairing, role: parts.role, key: parts.key, nonce: nonce)
            guard opened == peer.commitment else { throw PairingHandshakeError.commitmentMismatch }
        }

        // 以上都不改变握手。从这里起消息有效。
        if parts.step == .reject {
            finish(.rejected)
            return nil
        }
        if parts.step == .accept {
            // accept 确认的是 reveal 之后的链头，不再推进链。
            accepted = true
            if confirmed { state = .verified }
            return nil
        }
        let incoming = try Self.transcript(previous: head, signingInput: PairingWire.signingInput(of: parts))
        switch parts.step {
        case .offer:
            let answer = try chain(step: .answer, previous: incoming, nonce: ownNonce)
            peer = Peer(key: parts.key, commitment: parts.commitment)
            extend(incoming)
            ackHead = incoming
            extend(answer.head)
            state = .awaitingReveal
            return try encode(answer.message)
        case .answer:
            // 核对码覆盖的链包含本端自己的 reveal，所以先入链再取码。
            let reveal = try chain(step: .reveal, previous: incoming, nonce: ownNonce)
            extend(incoming)
            ackHead = incoming
            extend(reveal.head)
            peerNonce = parts.nonce
            confirmHead = reveal.head
            code = try derive()
            state = .confirming
            return try encode(reveal.message)
        case .reveal:
            extend(incoming)
            ackHead = incoming
            peerNonce = parts.nonce
            confirmHead = incoming
            code = try derive()
            state = .confirming
            return nil
        case .invite, .accept, .reject:
            throw PairingHandshakeError.unexpectedStep
        }
    }

    /// 本端显示的六位核对码。只在 confirming、awaiting-accept、verified 可取。
    public func checkCode() throws -> String {
        let current = live()
        guard current == .confirming || current == .awaitingAccept || current == .verified
        else { throw PairingHandshakeError.pairing(current) }
        guard let code else { throw PairingHandshakeError.invalidConfig }
        return code
    }

    /// 本端用户的显式确认，返回要发送的 accept。输错核对码立即终止本轮，不能重试。
    public func confirm(_ entered: String) throws -> Data {
        let current = live()
        guard current == .confirming else { throw PairingHandshakeError.pairing(current) }
        let digits = Data(entered.utf8)
        guard digits.count == PairingWire.checkCodeDigits,
              digits.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else { throw PairingHandshakeError.invalidCode }
        guard let code, let confirmHead else { throw PairingHandshakeError.invalidConfig }
        guard Self.sameBytes(digits, Data(code.utf8)) else {
            finish(.rejected)
            throw PairingHandshakeError.codeMismatch
        }
        let accept = try chain(step: .accept, previous: confirmHead, nonce: nil)
        confirmed = true
        state = accepted ? .verified : .awaitingAccept
        return try encode(accept.message)
    }

    /// 本端用户的拒绝，签在最近收到的消息之后，对端在本端消息仍在路上时也能验证。
    public func reject() throws -> Data {
        let current = live()
        if current.isTerminal || current == .verified { throw PairingHandshakeError.pairing(current) }
        let message = try sign(step: .reject, previous: ackHead, nonce: nil)
        finish(.rejected)
        return try encode(message)
    }

    /// 取出待保存的身份，只一次。取出后本轮结束，之后的拒绝走独立撤销流程。
    public func take() throws -> PairingIdentity {
        let current = live()
        guard current == .verified else { throw PairingHandshakeError.pairing(current) }
        guard let peer else { throw PairingHandshakeError.invalidConfig }
        let identity = PairingIdentity(
            protocolName: PairingWire.protocolName,
            role: role,
            pairing: pairing,
            peerKey: peer.key,
            peerFingerprint: peer.key.fingerprint,
            macFingerprint: role == .mac ? key.fingerprint : peer.key.fingerprint,
            phoneFingerprint: role == .phone ? key.fingerprint : peer.key.fingerprint,
            verifiedAt: lastSeen)
        finish(.consumed)
        return identity
    }

    /// 当前状态。读取时同样检查有效期。
    public func status() -> PairingStatus {
        PairingStatus(state: live(), role: role, pairing: pairing, expiresAt: expiresAt)
    }

    // MARK: 内部

    /// 检查有效期。终态保持终态；时间不是有限数、倒退或已到期都结束本轮。
    private func live() -> PairingState {
        let at = now()
        if state.isTerminal { return state }
        if !at.isFinite || at < lastSeen || at >= expiresAt {
            finish(.expired)
        } else {
            lastSeen = at
        }
        return state
    }

    private func finish(_ next: PairingState) {
        state = next
        ownNonce = nil
        peerNonce = nil
        code = nil
        confirmed = false
        accepted = false
    }

    /// 把一条消息接到链上：签在 previous 之后，返回消息和它之后的链头。不改变状态。
    private func chain(step: PairingStep, previous: Data, nonce: Data?) throws -> Chained {
        let message = try sign(step: step, previous: previous, nonce: nonce)
        let head = try Self.transcript(previous: previous, signingInput: PairingWire.signingInput(of: message))
        return Chained(message: message, head: head)
    }

    private func sign(step: PairingStep, previous: Data, nonce: Data?) throws -> PairingMessage {
        let unsigned: PairingMessage
        do {
            unsigned = try PairingMessage(protocolName: PairingWire.protocolName, role: role, step: step,
                                          pairing: pairing, key: key, commitment: commitment,
                                          nonce: nonce, previous: previous)
        } catch {
            throw PairingHandshakeError.invalidConfig
        }
        let input = PairingWire.signingInput(of: unsigned)
        // 签名器自身的错误（例如钥匙串错误）原样抛出。
        let signature = try signer(input)
        // 签名必须正好由本端公钥验证通过，否则签名器与 key 不匹配。
        guard let message = try? unsigned.signed(with: signature), key.verify(signature, for: input)
        else { throw PairingHandshakeError.invalidConfig }
        return message
    }

    /// 一条入链的消息之后推进链头：发出和收到的 invite、offer、answer、reveal 都入链。
    /// ackHead 只在收到对端消息时更新，所以本端刚发出的消息不会成为拒绝的链头。
    private func extend(_ newHead: Data) {
        head = newHead
        heads.append(newHead)
    }

    private func encode(_ message: PairingMessage) throws -> Data {
        do { return try PairingWire.encode(message) } catch { throw PairingHandshakeError.invalidConfig }
    }

    private func derive() throws -> String {
        guard let peer, let ownNonce, let peerNonce, let confirmHead else {
            throw PairingHandshakeError.invalidConfig
        }
        let isMac = role == .mac
        do {
            return try PairingWire.checkCode(
                protocolName: PairingWire.protocolName, pairing: pairing,
                macKey: isMac ? key : peer.key,
                phoneKey: isMac ? peer.key : key,
                macCommitment: isMac ? commitment : peer.commitment,
                phoneCommitment: isMac ? peer.commitment : commitment,
                macNonce: isMac ? ownNonce : peerNonce,
                phoneNonce: isMac ? peerNonce : ownNonce,
                transcript: confirmHead)
        } catch {
            throw PairingHandshakeError.invalidConfig
        }
    }

    private static func challenge(_ source: ChallengeSource) throws -> Data {
        let nonce = try source()
        guard nonce.count == PairingWire.nonceBytes else { throw PairingHandshakeError.invalidConfig }
        return nonce
    }

    private static func commitment(pairing: String, role: PairingRole, key: DeviceKeyPublic,
                                   nonce: Data) throws -> Data {
        do {
            return try PairingWire.commitment(protocolName: PairingWire.protocolName, pairing: pairing,
                                              role: role, key: key, nonce: nonce)
        } catch {
            throw PairingHandshakeError.invalidConfig
        }
    }

    private static func transcript(previous: Data, signingInput: Data) throws -> Data {
        do { return try PairingWire.transcript(previous: previous, signingInput: signingInput) }
        catch { throw PairingHandshakeError.invalidConfig }
    }

    /// 固定时间比较，长度不同时直接返回。
    private static func sameBytes(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for offset in 0..<lhs.count {
            difference |= lhs[lhs.startIndex + offset] ^ rhs[rhs.startIndex + offset]
        }
        return difference == 0
    }
}
