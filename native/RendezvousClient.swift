import Foundation

// N03/N05 原生信令客户端：与 direct/rendezvous.js 的 /v1 完全兼容的单步客户端。
//
// 每次操作 = 申请新挑战 → 核对挑战的角色、操作、时限 → 用已有 PresenceSigner 签名 → POST → 核对响应。
// 不做自动轮询、不带 SDK、不带界面、不实现服务端；调用方自己决定何时再调一次。
// 签名只用 native/Presence.swift 的 PresenceSigner；本端描述只接受 SignedDescription 已签好的 Packet。
// 时间由调用方以毫秒注入，测试不读系统时钟。
//
// 传输：只用系统信任的 HTTPS。唯一例外是调用方显式给出测试端口时，
// 恰好 http://127.0.0.1:<该端口>/v1 才放行，其余 HTTP 一律在构造时拒绝。
// 不跟随重定向；响应按字节流读取，超过上限立即停止；请求和整个响应都受同一个超时限制。
//
// 收到的对端描述只做结构核对（协议、对端角色、session、expiresAt、尺寸），
// 原样保留字节，命名为 RendezvousPeerDescription（未验签）：
// 必须再交给 SignedDescription.receive 验签后才能使用，本文件不代替那一步。
//
// 错误全部是固定枚举，没有关联输入，不会带上路由、挑战、会话、签名、SDP 或地址。
// 与其他原生模块一样是模块内部类型，由 App 目标整体编译。
// 仅依赖 Foundation、Presence.swift、SignedDescription.swift（及其间接依赖）。

// MARK: - 规则

enum RendezvousRules {
    static let path = "/v1"
    static let challengeAction = "challenge"
    static let presenceAction = "presence"
    static let signalAction = "signal"
    static let packetKey = "packet"
    /// 登记请求的字段（direct/enrollment.js 的 HTTP 形态）。登记请求没有路由 id。
    static let opKey = "op"
    static let phoneKeyField = "phoneKey"
    static let enrollChallengeOp = "enroll-challenge"
    static let enrollAgreeOp = "enroll-agree"
    static let enrollPollOp = "enroll-poll"
    /// 服务端对请求体的上限（direct/rendezvous.js 的 limit）。
    static let maxRequestBytes = 180_224
    /// 响应上限：一份合法快照（131072 字节 message 的 base64 加信封）小于它。
    static let maxResponseBytes = 196_608
    static let minSignatureBytes = 8
    static let maxSignatureBytes = 72
    static let maxMessageBytes = 131_072
    static let minTimeoutSeconds: TimeInterval = 1
    static let maxTimeoutSeconds: TimeInterval = 30
    static let defaultTimeoutSeconds: TimeInterval = 10
    static let loopbackHost = "127.0.0.1"
    /// 最低的测试端口：1024 以上都是非特权端口。
    static let minTestPort = 1024
    /// 请求体里字符串值允许出现的字符：固定字面量、十六进制和 base64。
    static func isPlainToken(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A) ||
            byte == 0x2B || byte == 0x2F || byte == 0x3D || byte == 0x2D || byte == 0x5F || byte == 0x2E
        }
    }
}

// MARK: - 错误

/// 固定错误，不含路由、挑战、会话、签名、描述或地址。
enum RendezvousError: Error, Equatable, Sendable {
    case invalidConfiguration    // endpoint、路由 id、目标或超时不合规
    case invalidRequest          // 调用方传入的 call 或 packet 不合规
    case requestTooLarge         // 请求体超过服务端上限
    case transport               // 网络失败、超时、取消或 TLS 失败
    case responseTooLarge        // 响应超过上限
    case malformedResponse       // 状态码、类型、JSON 或字段不合规
    case rejected                // 服务端 400 rejected
    case busy                    // 服务端 400 busy
    case peerOffline             // 服务端 400 offline
    case tooManyChallenges       // 服务端 400 too-many-challenges
    case challengeMismatch       // 挑战的角色或操作与本次操作不符
    case challengeExpired        // 挑战已到期
    case clockAnomaly            // 注入时间无效，或挑战期限超出一生时长
    case callExpired             // 呼叫期限已过
    case callMismatch            // 快照里的呼叫不是调用方等待的那一个
    case notAccepted             // 服务端没有确认 accepted
    case notAllowed              // 本角色不允许这个操作
    case presence(PresenceError) // 现有签名入口拒绝
}

extension RendezvousError: CustomStringConvertible {
    var description: String {
        switch self {
        case .invalidConfiguration: return "invalid configuration"
        case .invalidRequest: return "invalid request"
        case .requestTooLarge: return "request too large"
        case .transport: return "transport failure"
        case .responseTooLarge: return "response too large"
        case .malformedResponse: return "malformed response"
        case .rejected: return "rejected"
        case .busy: return "busy"
        case .peerOffline: return "peer offline"
        case .tooManyChallenges: return "too many challenges"
        case .challengeMismatch: return "challenge mismatch"
        case .challengeExpired: return "challenge expired"
        case .clockAnomaly: return "clock anomaly"
        case .callExpired: return "call expired"
        case .callMismatch: return "call mismatch"
        case .notAccepted: return "not accepted"
        case .notAllowed: return "operation not allowed"
        case .presence(let error): return "presence: \(error)"
        }
    }
}

// MARK: - 结果

/// 一个已配对目标：调用方显式给出，签名时由 PresenceSigner 在可信记录里重新核对。
struct RendezvousTarget: Sendable, Equatable {
    let peerID: String
    let peerFingerprint: Data
    let pairedAtMs: Int64

    init(peerID: String, peerFingerprint: Data, pairedAtMs: Int64) {
        self.peerID = peerID
        self.peerFingerprint = peerFingerprint
        self.pairedAtMs = pairedAtMs
    }
}

/// 一次短期协商会话。dial 返回它，轮询和提交描述都以它为准。
struct RendezvousCall: Sendable, Equatable {
    let session: String
    let expiresAtMs: Int64

    init(session: String, expiresAtMs: Int64) {
        self.session = session
        self.expiresAtMs = expiresAtMs
    }
}

/// 对端描述：未验签。只核对了协议、对端角色、session、expiresAt 和尺寸，字节原样保留。
/// 必须交给 SignedDescription.receive 验签并解析后才能使用。
struct RendezvousPeerDescription: Sendable, Equatable {
    /// 对端角色（与本端角色相反）。
    let role: PresenceRole
    let session: String
    let expiresAtMs: Int64
    /// 对端签名的原始字节，没有重新序列化。
    let message: Data
    let signature: Data

    /// 交给 SignedDescription.receive 的线格式。
    var packet: SignedDescription.Packet { SignedDescription.Packet(message: message, signature: signature) }
}

/// 一次单步操作的结果。
enum RendezvousResult: Sendable, Equatable {
    /// Mac 登记成功，在线且没有待接来电；附在线租约到期时间。
    case registered(leaseExpiresAtMs: Int64)
    /// 手机查到 Mac 在线且没有待处理呼叫；附在线租约到期时间。
    case online(leaseExpiresAtMs: Int64)
    /// Mac 已下线，或手机查到 Mac 不在线。
    case offline
    /// 有待接来电，还没有对端描述。
    case incoming(RendezvousCall)
    /// 轮询快照：待处理呼叫带着对端的未验签描述。
    case snapshot(RendezvousCall, RendezvousPeerDescription)
    /// 手机拨号成功。
    case dialed(RendezvousCall)
}

/// 一次登记轮次的查询结果。
enum EnrollmentPoll: Sendable, Equatable {
    /// 对端还没有同意。
    case pending
    /// 两端都已同意，路由已分配。
    case route(String)
}

// MARK: - 严格 JSON 读取

/// 只接受服务端实际会返回的 JSON 子集：对象、字符串、整数、true、false、null。
/// 拒绝小数、指数、数组、重复键、嵌套超过四层、尾随内容、非 UTF-8 和控制字符。
enum RendezvousJSON {
    case object([String: RendezvousJSON])
    case string(String)
    case integer(Int64)
    case boolean(Bool)
    case null
}

struct RendezvousJSONParser {
    private let bytes: [UInt8]
    private var index = 0
    private var depth = 0

    static func parse(_ data: Data) -> RendezvousJSON? {
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        var parser = RendezvousJSONParser(bytes: Array(text.utf8))
        guard let value = parser.value(), parser.skipSpace(), parser.index == parser.bytes.count else { return nil }
        return value
    }

    private mutating func skipSpace() -> Bool {
        while index < bytes.count {
            let byte = bytes[index]
            guard byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D else { return true }
            index += 1
        }
        return true
    }

    private func peek() -> UInt8? { index < bytes.count ? bytes[index] : nil }

    private mutating func value() -> RendezvousJSON? {
        guard skipSpace(), let byte = peek() else { return nil }
        switch byte {
        case 0x7B: return object()
        case 0x22: return string().map { .string($0) }
        case 0x74: return literal("true").map { _ in .boolean(true) }
        case 0x66: return literal("false").map { _ in .boolean(false) }
        case 0x6E: return literal("null").map { _ in .null }
        default: return integer()
        }
    }

    private mutating func literal(_ text: String) -> Bool? {
        let expected = Array(text.utf8)
        guard index + expected.count <= bytes.count,
              Array(bytes[index..<(index + expected.count)]) == expected else { return nil }
        index += expected.count
        return true
    }

    private mutating func object() -> RendezvousJSON? {
        depth += 1
        defer { depth -= 1 }
        guard depth <= 4 else { return nil }
        index += 1
        var result: [String: RendezvousJSON] = [:]
        guard skipSpace(), let first = peek() else { return nil }
        if first == 0x7D {
            index += 1
            return .object(result)
        }
        while true {
            guard skipSpace(), let key = string(), result[key] == nil, skipSpace(), peek() == 0x3A else { return nil }
            index += 1
            guard let item = value(), skipSpace(), let next = peek() else { return nil }
            result[key] = item
            if next == 0x2C {
                index += 1
            } else if next == 0x7D {
                index += 1
                return .object(result)
            } else {
                return nil
            }
        }
    }

    private mutating func string() -> String? {
        guard peek() == 0x22 else { return nil }
        index += 1
        var out: [UInt8] = []
        while index < bytes.count {
            let byte = bytes[index]
            if byte == 0x22 {
                index += 1
                return String(decoding: out, as: UTF8.self)
            }
            if byte == 0x5C {
                index += 1
                guard index < bytes.count else { return nil }
                let escape = bytes[index]
                index += 1
                switch escape {
                case 0x22, 0x5C, 0x2F: out.append(escape)
                case 0x62: out.append(0x08)
                case 0x66: out.append(0x0C)
                case 0x6E: out.append(0x0A)
                case 0x72: out.append(0x0D)
                case 0x74: out.append(0x09)
                case 0x75:
                    guard let first = hexQuad() else { return nil }
                    var scalarValue = UInt32(first)
                    if first >= 0xD800 && first <= 0xDBFF {
                        guard peek() == 0x5C, index + 1 < bytes.count, bytes[index + 1] == 0x75,
                              let second = hexQuad(), second >= 0xDC00, second <= 0xDFFF else { return nil }
                        scalarValue = 0x10000 + (UInt32(first - 0xD800) << 10) + UInt32(second - 0xDC00)
                    } else if first >= 0xDC00 && first <= 0xDFFF {
                        return nil
                    }
                    guard let scalar = Unicode.Scalar(scalarValue) else { return nil }
                    out.append(contentsOf: Array(String(scalar).utf8))
                default: return nil
                }
            } else if byte < 0x20 {
                return nil
            } else {
                out.append(byte)
                index += 1
            }
        }
        return nil
    }

    /// 读取 \u 之后的四个十六进制数字。
    private mutating func hexQuad() -> UInt16? {
        guard index + 4 <= bytes.count else { return nil }
        var value: UInt16 = 0
        for offset in 0..<4 {
            let byte = bytes[index + offset]
            let digit: UInt16
            if byte >= 0x30 && byte <= 0x39 {
                digit = UInt16(byte - 0x30)
            } else if byte >= 0x41 && byte <= 0x46 {
                digit = UInt16(byte - 0x41 + 10)
            } else if byte >= 0x61 && byte <= 0x66 {
                digit = UInt16(byte - 0x61 + 10)
            } else {
                return nil
            }
            value = value << 4 | digit
        }
        index += 4
        return value
    }

    /// 整数：可选负号，无前导零，最多 18 位；小数和指数一律拒绝。
    private mutating func integer() -> RendezvousJSON? {
        let start = index
        if peek() == 0x2D { index += 1 }
        let digitsStart = index
        guard let first = peek(), first >= 0x30 && first <= 0x39 else { return nil }
        if first == 0x30 {
            index += 1
            if let next = peek(), next >= 0x30 && next <= 0x39 { return nil }
        } else {
            while let byte = peek(), byte >= 0x30 && byte <= 0x39 { index += 1 }
        }
        guard index - digitsStart <= 18 else { return nil }
        if let next = peek(), next == 0x2E || next == 0x65 || next == 0x45 { return nil }
        guard let value = Int64(String(decoding: bytes[start..<index], as: UTF8.self)) else { return nil }
        return .integer(value)
    }
}

// MARK: - 传输

struct RendezvousHTTPResponse: Sendable {
    let status: Int
    let contentType: String?
    let body: Data
}

/// 一次 POST 的抽象。默认实现是 URLSession；测试可以注入替身来产生非法响应。
protocol RendezvousTransport: Sendable {
    func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse
}

/// URLSession 传输：系统信任评估、不跟随重定向、按字节限制响应长度。
struct URLSessionRendezvousTransport: RendezvousTransport {
    let session: URLSession
    let limit: Int

    init(timeoutSeconds: TimeInterval, maxResponseBytes: Int) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.urlCache = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.httpMaximumConnectionsPerHost = 1
        configuration.waitsForConnectivity = false
        session = URLSession(configuration: configuration)
        limit = maxResponseBytes
    }

    func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
        let (bytes, response) = try await session.bytes(for: request, delegate: NoRedirect())
        guard let http = response as? HTTPURLResponse else { throw RendezvousError.transport }
        var body = Data()
        for try await byte in bytes {
            body.append(byte)
            if body.count > limit { throw RendezvousError.responseTooLarge }
        }
        return RendezvousHTTPResponse(status: http.statusCode,
                                      contentType: http.value(forHTTPHeaderField: "Content-Type"), body: body)
    }

    /// 任何重定向都不跟随：任务以重定向响应本身结束，随后按非 200 拒绝。
    private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
}

// MARK: - 客户端

struct RendezvousClient: Sendable {
    let endpoint: URL
    let routeID: String
    let signer: PresenceSigner
    let target: RendezvousTarget
    private let nowMs: @Sendable () -> Int64
    private let timeoutSeconds: TimeInterval
    private let transport: any RendezvousTransport

    /// - Parameters:
    ///   - endpoint: 必须是 https://<host>/v1；只有同时给出 testLoopbackPort 时，
    ///     恰好 http://127.0.0.1:<testLoopbackPort>/v1 才放行。
    ///   - routeID: 路由 id，64 个小写十六进制字符。
    ///   - signer: 现有 PresenceSigner，角色决定可用的操作和签名密钥。
    ///   - target: 已配对目标，签名时在可信记录里重新核对。
    ///   - nowMs: 注入的当前时间，毫秒。
    ///   - timeoutSeconds: 单次请求和整个响应的上限，1 到 30 秒。
    ///   - testLoopbackPort: 仅测试用的回环端口；不给则不接受任何 HTTP。
    ///   - transport: 仅测试用的传输替身；不给则用 URLSession。
    init(endpoint: URL, routeID: String, signer: PresenceSigner, target: RendezvousTarget,
         nowMs: @escaping @Sendable () -> Int64,
         timeoutSeconds: TimeInterval = RendezvousRules.defaultTimeoutSeconds,
         testLoopbackPort: UInt16? = nil,
         transport: (any RendezvousTransport)? = nil) throws {
        guard Self.isValidEndpoint(endpoint, testLoopbackPort: testLoopbackPort),
              PresenceRules.isValidSession(routeID),
              TrustedPeerRules.isValidPeerID(target.peerID),
              target.peerFingerprint.count == DeviceKeyPublic.fingerprintLength,
              TrustedPeerRules.isValidTimeMs(target.pairedAtMs),
              timeoutSeconds.isFinite,
              (RendezvousRules.minTimeoutSeconds...RendezvousRules.maxTimeoutSeconds).contains(timeoutSeconds)
        else { throw RendezvousError.invalidConfiguration }
        self.endpoint = endpoint
        self.routeID = routeID
        self.signer = signer
        self.target = target
        self.nowMs = nowMs
        self.timeoutSeconds = timeoutSeconds
        self.transport = transport ?? URLSessionRendezvousTransport(timeoutSeconds: timeoutSeconds,
                                                                   maxResponseBytes: RendezvousRules.maxResponseBytes)
    }

    /// Mac：登记或续约。expecting 非空时，快照里的呼叫必须正是它，否则抛 callMismatch。
    func register(expecting: RendezvousCall? = nil) async throws -> RendezvousResult {
        try await presence(.register, expecting: expecting)
    }

    /// Mac：停止待机。
    func goOffline() async throws -> RendezvousResult {
        try await presence(.offline, expecting: nil)
    }

    /// 手机：查看 Mac 是否在线以及有没有待处理呼叫。
    func lookup(expecting: RendezvousCall? = nil) async throws -> RendezvousResult {
        try await presence(.lookup, expecting: expecting)
    }

    /// 手机：请求一个新的短期协商会话。
    func dial() async throws -> RendezvousResult {
        try await presence(.dial, expecting: nil)
    }

    /// 提交本端已由 SignedDescription 签名的描述。服务端必须确认 accepted。
    /// 本方法不签名、不验签、不解析描述内容。
    func submit(_ packet: SignedDescription.Packet, call: RendezvousCall) async throws {
        let now = try clock()
        guard Self.isValidCall(call) else { throw RendezvousError.invalidRequest }
        guard call.expiresAtMs > now else { throw RendezvousError.callExpired }
        guard (1...RendezvousRules.maxMessageBytes).contains(packet.message.count),
              (RendezvousRules.minSignatureBytes...RendezvousRules.maxSignatureBytes).contains(packet.signature.count)
        else { throw RendezvousError.invalidRequest }
        let response = try await post(fields: [
            ("action", RendezvousRules.signalAction),
            (RendezvousRules.packetKey, Self.packetJSON(protocolID: PresenceRules.protocolID, role: signer.role,
                                       session: call.session, expiresAtMs: call.expiresAtMs,
                                       message: packet.message, signature: packet.signature)),
        ])
        guard case .object(let fields) = response, fields.count == 1,
              case .boolean(true)? = fields["accepted"] else { throw RendezvousError.notAccepted }
    }

    // MARK: 内部

    func checkedPair() throws -> (mac:DeviceKeyPublic, phone:DeviceKeyPublic, key:DeviceKey) {
        do {
            return try signer.checkedPair(peerID:target.peerID, fingerprint:target.peerFingerprint,
                                          pairedAtMs:target.pairedAtMs, nowMs:clock())
        } catch let error as PresenceError { throw RendezvousError.presence(error) }
    }

    // Only the Mac may sign a removal, before its local ledger is revoked.
    // Capture the finished bytes and transport, never a reusable signer.
    func prepareRetirement() throws -> @Sendable () async -> Bool {
        guard signer.role == .mac else { throw RendezvousError.invalidRequest }
        let pair = try checkedPair()
        let expiry = try clock() + 45_000
        let message = Data("vcdirect-retire/1".utf8)
        let input = try SignalInput.encode(role: .mac, mac: pair.mac, phone: pair.phone,
            session: routeID, expiresAt: UInt64(expiry), message: message)
        let packet = Self.packetJSON(protocolID: PresenceRules.protocolID, role: .mac,
            session: routeID, expiresAtMs: expiry, message: message, signature: try pair.key.sign(input))
        let body = try Self.enrollmentBody(fields: [("op","retire-route"), ("packet",packet)])
        return { [endpoint,timeoutSeconds,transport,nowMs] in
            guard !Task.isCancelled, nowMs() < expiry, let value = try? await Self.exchange(endpoint: endpoint, timeoutSeconds: timeoutSeconds,
                                                       transport: transport, body: body),
                  case .object(let fields) = value, fields.count == 1,
                  case .boolean(true)? = fields["retired"] else { return false }
            return true
        }
    }

    func clock() throws -> Int64 {
        let now = nowMs()
        guard TrustedPeerRules.isValidTimeMs(now) else { throw RendezvousError.clockAnomaly }
        return now
    }

    private func presence(_ operation: PresenceOperation, expecting: RendezvousCall?) async throws -> RendezvousResult {
        // 发请求前先确认注入的时间可用；时限核对用收到挑战之后的时间。
        _ = try clock()
        if let expecting, !Self.isValidCall(expecting) { throw RendezvousError.invalidRequest }
        let ticket = try await requestChallenge(operation)
        let envelope: PresenceEnvelope
        do {
            envelope = try signer.sign(operation: operation, peerID: target.peerID,
                                       peerFingerprint: target.peerFingerprint, pairedAtMs: target.pairedAtMs,
                                       challenge: ticket.challenge, nowMs: ticket.nowMs)
        } catch let error as PresenceError {
            throw RendezvousError.presence(error)
        }
        let response = try await post(fields: [
            ("action", RendezvousRules.presenceAction),
            (RendezvousRules.packetKey, Self.packetJSON(protocolID: envelope.protocolID, role: envelope.role,
                                       session: envelope.session, expiresAtMs: envelope.expiresAtMs,
                                       message: envelope.message, signature: envelope.signature)),
        ])
        return try Self.presenceResult(operation, response, expecting: expecting,
                                      ownRole: signer.role, now: try clock())
    }

    /// 挑战和核对它时的时间。签名入口用同一个时间复核，时钟不前进也不会出现两种结论。
    private struct Ticket {
        let challenge: PresenceChallenge
        let nowMs: Int64
    }

    /// 申请新挑战，并在签名之前核对角色、操作和时限。
    /// 时限以收到挑战之后读到的注入时间为准：挑战由服务端按它签发时的时间定时，
    /// 用发出请求前的时间去比会把往返耗时算进去。
    private func requestChallenge(_ operation: PresenceOperation) async throws -> Ticket {
        let response = try await post(fields: [
            ("action", RendezvousRules.challengeAction), ("operation", operation.rawValue),
        ])
        guard case .object(let fields) = response, fields.count == 4,
              case .string(let session)? = fields["session"], PresenceRules.isValidSession(session),
              case .string(let roleText)? = fields["role"], let role = PresenceRole(rawValue: roleText),
              case .string(let actionText)? = fields["action"], let action = PresenceOperation(rawValue: actionText),
              case .integer(let expiresAt)? = fields["expiresAt"], TrustedPeerRules.isValidTimeMs(expiresAt)
        else { throw RendezvousError.malformedResponse }
        let now = try clock()
        guard action == operation, role == operation.rendezvousRole else { throw RendezvousError.challengeMismatch }
        guard expiresAt > now else { throw RendezvousError.challengeExpired }
        guard expiresAt - now <= PresenceRules.challengeLifetimeMs else { throw RendezvousError.clockAnomaly }
        return Ticket(challenge: PresenceChallenge(session: session, expiresAtMs: expiresAt), nowMs: now)
    }

    private func post(fields: [(String, String)]) async throws -> RendezvousJSON {
        try await Self.exchange(endpoint: endpoint, timeoutSeconds: timeoutSeconds, transport: transport,
                                body: try Self.body(routeID: routeID, fields: fields))
    }

    /// 同一 endpoint、目标、时间和传输下的登记客户端。
    func enrollment() -> EnrollmentClient {
        EnrollmentClient(endpoint: endpoint, signer: signer, target: target, nowMs: nowMs,
                         timeoutSeconds: timeoutSeconds, transport: transport)
    }

    // MARK: 纯函数

    /// 发送一次 POST 并核对响应：状态码、内容类型和严格 JSON。登记请求没有路由 id，也走这里。
    static func exchange(endpoint: URL, timeoutSeconds: TimeInterval, transport: any RendezvousTransport,
                         body: Data) async throws -> RendezvousJSON {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = timeoutSeconds
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.httpBody = body
        let response: RendezvousHTTPResponse
        do {
            response = try await transport.send(request)
        } catch let error as RendezvousError {
            throw error
        } catch {
            // URLSession 的错误里带 URL 和响应片段，一律换成固定错误。
            throw RendezvousError.transport
        }
        guard response.status == 200 else {
            if response.status == 400, case .object(let fields)? = RendezvousJSONParser.parse(response.body),
               fields.count == 1, case .string(let code)? = fields["error"] {
                switch code {
                case "busy": throw RendezvousError.busy
                case "offline": throw RendezvousError.peerOffline
                case "too-many-challenges": throw RendezvousError.tooManyChallenges
                case "rejected": throw RendezvousError.rejected
                default: break
                }
            }
            throw RendezvousError.malformedResponse
        }
        guard let contentType = response.contentType,
              contentType.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)[0]
                  .trimmingCharacters(in: .whitespaces).lowercased() == "application/json",
              let value = RendezvousJSONParser.parse(response.body), case .object = value
        else { throw RendezvousError.malformedResponse }
        return value
    }

    static func isValidEndpoint(_ endpoint: URL, testLoopbackPort: UInt16?) -> Bool {
        guard let components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false),
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.percentEncodedPath == RendezvousRules.path,
              let host = components.host, !host.isEmpty
        else { return false }
        switch components.scheme?.lowercased() {
        case "https":
            // HTTPS 用默认端口或显式的 1 到 65535；信任由系统评估。
            guard let port = components.port else { return true }
            return (1...65535).contains(port)
        case "http":
            // HTTP 只认显式开启的那一个回环端口，必须写明端口，没有默认端口。
            guard let port = components.port, let allowed = testLoopbackPort, Int(allowed) == port,
                  port >= RendezvousRules.minTestPort, host == RendezvousRules.loopbackHost else { return false }
            return true
        default:
            return false
        }
    }

    static func isValidCall(_ call: RendezvousCall) -> Bool {
        PresenceRules.isValidSession(call.session) && TrustedPeerRules.isValidTimeMs(call.expiresAtMs)
    }

    /// 请求体：{"id":"<路由>", ...}。普通字段的值只含固定字面量、十六进制和 base64，按原样写出，不做 JSON 转义。
    /// packet 字段的值是由 packetJSON 生成的 JSON 对象，原样写出。
    static func body(routeID: String, fields: [(String, String)]) throws -> Data {
        try encode(prefix: "{\"id\":\"\(routeID)\"", fields: fields)
    }

    /// 登记请求体：{"op":"...", ...}，没有路由 id。
    static func enrollmentBody(fields: [(String, String)]) throws -> Data {
        try encode(prefix: "{", fields: fields)
    }

    private static func encode(prefix: String, fields: [(String, String)]) throws -> Data {
        var text = prefix
        for (key, value) in fields {
            guard RendezvousRules.isPlainToken(key) else { throw RendezvousError.invalidRequest }
            // 登记请求体以 "{" 开头，第一个字段前面没有逗号。
            let separator = text.hasSuffix("{") ? "" : ","
            if key == RendezvousRules.packetKey {
                guard value.hasPrefix("{"), value.hasSuffix("}"),
                      value.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F }) else { throw RendezvousError.invalidRequest }
                text += "\(separator)\"\(key)\":\(value)"
            } else {
                guard RendezvousRules.isPlainToken(value) else { throw RendezvousError.invalidRequest }
                text += "\(separator)\"\(key)\":\"\(value)\""
            }
        }
        text += "}"
        let data = Data(text.utf8)
        guard data.count <= RendezvousRules.maxRequestBytes else { throw RendezvousError.requestTooLarge }
        return data
    }

    /// 信封的 JSON 对象文本，六个字段与 direct/signed-session.js 一一对应。
    static func packetJSON(protocolID: String, role: PresenceRole, session: String, expiresAtMs: Int64,
                           message: Data, signature: Data) -> String {
        "{\"protocol\":\"\(protocolID)\",\"role\":\"\(role.rawValue)\",\"session\":\"\(session)\"," +
        "\"expiresAt\":\(expiresAtMs),\"signature\":\"\(signature.base64EncodedString())\"," +
        "\"message\":\"\(message.base64EncodedString())\"}"
    }

    static func presenceResult(_ operation: PresenceOperation, _ response: RendezvousJSON,
                               expecting: RendezvousCall?, ownRole: PresenceRole, now: Int64) throws -> RendezvousResult {
        guard case .object(let fields) = response else { throw RendezvousError.malformedResponse }
        if operation == .dial {
            guard fields.count == 2, case .string(let session)? = fields["session"],
                  PresenceRules.isValidSession(session),
                  case .integer(let expiresAt)? = fields["expiresAt"], TrustedPeerRules.isValidTimeMs(expiresAt)
            else { throw RendezvousError.malformedResponse }
            guard expiresAt > now else { throw RendezvousError.callExpired }
            return .dialed(RendezvousCall(session: session, expiresAtMs: expiresAt))
        }
        guard fields.count == 3, case .boolean(let online)? = fields["online"],
              case .integer(let lease)? = fields["expiresAt"], TrustedPeerRules.isValidTimeMs(lease)
        else { throw RendezvousError.malformedResponse }
        if !online {
            guard lease == 0, case .null? = fields["call"] else { throw RendezvousError.malformedResponse }
            guard expecting == nil else { throw RendezvousError.callMismatch }
            return .offline
        }
        guard lease > now else { throw RendezvousError.malformedResponse }
        switch fields["call"] {
        case .none, .null:
            guard expecting == nil else { throw RendezvousError.callMismatch }
            return operation == .register ? .registered(leaseExpiresAtMs: lease) : .online(leaseExpiresAtMs: lease)
        case .object(let callFields):
            guard callFields.count == 3, case .string(let session)? = callFields["session"],
                  PresenceRules.isValidSession(session),
                  case .integer(let expiresAt)? = callFields["expiresAt"], TrustedPeerRules.isValidTimeMs(expiresAt)
            else { throw RendezvousError.malformedResponse }
            guard expiresAt > now else { throw RendezvousError.callExpired }
            let call = RendezvousCall(session: session, expiresAtMs: expiresAt)
            if let expecting, expecting != call { throw RendezvousError.callMismatch }
            switch callFields["packet"] {
            case .none, .null:
                return .incoming(call)
            case .object(let packet):
                let peerRole: PresenceRole = ownRole == .mac ? .phone : .mac
                return .snapshot(call, try peerDescription(packet, call: call, peerRole: peerRole))
            default:
                throw RendezvousError.malformedResponse
            }
        default:
            throw RendezvousError.malformedResponse
        }
    }

    /// 只核对结构：协议、对端角色、session、expiresAt、尺寸。字节原样保留，不验签。
    static func peerDescription(_ packet: [String: RendezvousJSON], call: RendezvousCall,
                                peerRole: PresenceRole) throws -> RendezvousPeerDescription {
        guard packet.count == 6,
              case .string(let protocolID)? = packet["protocol"], protocolID == PresenceRules.protocolID,
              case .string(let roleText)? = packet["role"], let role = PresenceRole(rawValue: roleText),
              case .string(let session)? = packet["session"], session == call.session,
              case .integer(let expiresAt)? = packet["expiresAt"], expiresAt == call.expiresAtMs,
              case .string(let signatureText)? = packet["signature"],
              case .string(let messageText)? = packet["message"]
        else { throw RendezvousError.malformedResponse }
        guard role == peerRole else { throw RendezvousError.malformedResponse }
        guard let signature = Data(base64Encoded: signatureText),
              signature.base64EncodedString() == signatureText,
              (RendezvousRules.minSignatureBytes...RendezvousRules.maxSignatureBytes).contains(signature.count),
              let message = Data(base64Encoded: messageText),
              message.base64EncodedString() == messageText,
              (1...RendezvousRules.maxMessageBytes).contains(message.count)
        else { throw RendezvousError.malformedResponse }
        return RendezvousPeerDescription(role: role, session: session, expiresAtMs: expiresAt,
                                         message: message, signature: signature)
    }
}

/// 已配对路由登记（direct/enrollment.js 的 HTTP 形态）。
/// 不依赖已分配的 route：请求体只有 op 和一个字段，没有路由 id；endpoint 规则、传输、超时和响应核对
/// 与 RendezvousClient 相同。签名只用 PresenceSigner.signEnrollment，消息只有 agree 和 poll 两个固定值。
struct EnrollmentClient: Sendable {
    let endpoint: URL
    let signer: PresenceSigner
    let target: RendezvousTarget
    private let nowMs: @Sendable () -> Int64
    private let timeoutSeconds: TimeInterval
    private let transport: any RendezvousTransport

    /// - Parameters:
    ///   - endpoint: 必须是 https://<host>/v1；只有同时给出 testLoopbackPort 时，
    ///     恰好 http://127.0.0.1:<testLoopbackPort>/v1 才放行。
    ///   - signer: 现有 PresenceSigner，角色决定签名密钥；每次签名都在可信记录里重新核对目标。
    ///   - target: 已配对目标。
    ///   - nowMs: 注入的当前时间，毫秒。
    ///   - timeoutSeconds: 单次请求和整个响应的上限，1 到 30 秒。
    ///   - testLoopbackPort: 仅测试用的回环端口；不给则不接受任何 HTTP。
    ///   - transport: 仅测试用的传输替身；不给则用 URLSession。
    init(endpoint: URL, signer: PresenceSigner, target: RendezvousTarget,
         nowMs: @escaping @Sendable () -> Int64,
         timeoutSeconds: TimeInterval = RendezvousRules.defaultTimeoutSeconds,
         testLoopbackPort: UInt16? = nil,
         transport: (any RendezvousTransport)? = nil) throws {
        guard RendezvousClient.isValidEndpoint(endpoint, testLoopbackPort: testLoopbackPort),
              TrustedPeerRules.isValidPeerID(target.peerID),
              target.peerFingerprint.count == DeviceKeyPublic.fingerprintLength,
              TrustedPeerRules.isValidTimeMs(target.pairedAtMs),
              timeoutSeconds.isFinite,
              (RendezvousRules.minTimeoutSeconds...RendezvousRules.maxTimeoutSeconds).contains(timeoutSeconds)
        else { throw RendezvousError.invalidConfiguration }
        self.endpoint = endpoint
        self.signer = signer
        self.target = target
        self.nowMs = nowMs
        self.timeoutSeconds = timeoutSeconds
        self.transport = transport ?? URLSessionRendezvousTransport(timeoutSeconds: timeoutSeconds,
                                                                   maxResponseBytes: RendezvousRules.maxResponseBytes)
    }

    init(endpoint: URL, signer: PresenceSigner, target: RendezvousTarget,
         nowMs: @escaping @Sendable () -> Int64, timeoutSeconds: TimeInterval,
         transport: any RendezvousTransport) {
        self.endpoint = endpoint
        self.signer = signer
        self.target = target
        self.nowMs = nowMs
        self.timeoutSeconds = timeoutSeconds
        self.transport = transport
    }

    /// 只由 Mac 调用：为可信记录里已固定的这台手机申请一次登记挑战。
    /// 请求体严格是 {"op":"enroll-challenge","phoneKey":"<标准 base64>"}；挑战由调用方通过配对通道交给手机。
    func challenge() async throws -> EnrollmentChallenge {
        guard signer.role == .mac else { throw RendezvousError.notAllowed }
        let pair = try checkedPair()
        let response = try await exchange(fields: [
            (RendezvousRules.opKey, RendezvousRules.enrollChallengeOp),
            (RendezvousRules.phoneKeyField, pair.phone.x963.base64EncodedString()),
        ])
        guard case .object(let fields) = response, fields.count == 2,
              case .string(let session)? = fields["session"], PresenceRules.isValidSession(session),
              case .integer(let expiresAt)? = fields["expiresAt"], TrustedPeerRules.isValidTimeMs(expiresAt)
        else { throw RendezvousError.malformedResponse }
        let challenge = EnrollmentChallenge(session: session, expiresAtMs: expiresAt)
        return try live(challenge)
    }

    /// 两端：签署并提交本端对这一轮的同意。返回 true 表示对端也已同意，路由已分配。
    func agree(_ challenge: EnrollmentChallenge) async throws -> Bool {
        let envelope = try sign(.agree, challenge)
        let response = try await exchange(fields: [
            (RendezvousRules.opKey, RendezvousRules.enrollAgreeOp),
            (RendezvousRules.packetKey, RendezvousClient.packetJSON(protocolID: envelope.protocolID, role: envelope.role,
                                       session: envelope.session, expiresAtMs: envelope.expiresAtMs,
                                       message: envelope.message, signature: envelope.signature)),
        ])
        guard case .object(let fields) = response, fields.count == 2,
              case .boolean(true)? = fields["agreed"], case .boolean(let complete)? = fields["complete"]
        else { throw RendezvousError.malformedResponse }
        return complete
    }

    /// 两端：签署并查询这一轮的结果。
    func poll(_ challenge: EnrollmentChallenge) async throws -> EnrollmentPoll {
        let envelope = try sign(.poll, challenge)
        let response = try await exchange(fields: [
            (RendezvousRules.opKey, RendezvousRules.enrollPollOp),
            (RendezvousRules.packetKey, RendezvousClient.packetJSON(protocolID: envelope.protocolID, role: envelope.role,
                                       session: envelope.session, expiresAtMs: envelope.expiresAtMs,
                                       message: envelope.message, signature: envelope.signature)),
        ])
        guard case .object(let fields) = response, fields.count == 1 else {
            throw RendezvousError.malformedResponse
        }
        switch fields["route"] {
        case .none:
            guard case .boolean(true)? = fields["pending"] else { throw RendezvousError.malformedResponse }
            return .pending
        case .string(let route)?:
            guard PresenceRules.isValidSession(route) else { throw RendezvousError.malformedResponse }
            return .route(route)
        default:
            throw RendezvousError.malformedResponse
        }
    }

    // MARK: 内部

    private func clock() throws -> Int64 {
        let now = nowMs()
        guard TrustedPeerRules.isValidTimeMs(now) else { throw RendezvousError.clockAnomaly }
        return now
    }

    /// 可信记录里重新核对已选对端：未撤销、指纹一致、pairedAtMs 一致。返回核对过的两把公钥和本机密钥。
    private func checkedPair() throws -> (mac: DeviceKeyPublic, phone: DeviceKeyPublic, key: DeviceKey) {
        do {
            return try signer.checkedPair(peerID: target.peerID, fingerprint: target.peerFingerprint,
                                          pairedAtMs: target.pairedAtMs, nowMs: clock())
        } catch let error as PresenceError {
            throw RendezvousError.presence(error)
        }
    }

    /// 挑战格式和时限：最长 15000 毫秒，且此刻尚未到期。
    private func live(_ challenge: EnrollmentChallenge) throws -> EnrollmentChallenge {
        guard PresenceRules.isValidSession(challenge.session) else { throw RendezvousError.invalidRequest }
        let now = try clock()
        guard challenge.expiresAtMs > now else { throw RendezvousError.challengeExpired }
        guard challenge.expiresAtMs - now <= EnrollmentRules.challengeLifetimeMs else {
            throw RendezvousError.clockAnomaly
        }
        return challenge
    }

    private func sign(_ action: EnrollmentRules.Action, _ challenge: EnrollmentChallenge) throws -> EnrollmentEnvelope {
        let challenge = try live(challenge)
        do {
            return try signer.signEnrollment(action: action, peerID: target.peerID,
                                             peerFingerprint: target.peerFingerprint,
                                             pairedAtMs: target.pairedAtMs, challenge: challenge, nowMs: clock())
        } catch let error as PresenceError {
            throw RendezvousError.presence(error)
        }
    }

    private func exchange(fields: [(String, String)]) async throws -> RendezvousJSON {
        try await RendezvousClient.exchange(endpoint: endpoint, timeoutSeconds: timeoutSeconds, transport: transport,
                                            body: try RendezvousClient.enrollmentBody(fields: fields))
    }
}

extension PresenceOperation {
    /// 操作在服务端对应的角色：register、offline 属于 Mac，lookup、dial 属于手机。
    var rendezvousRole: PresenceRole {
        switch self {
        case .register, .offline: return .mac
        case .lookup, .dial: return .phone
        }
    }
}
