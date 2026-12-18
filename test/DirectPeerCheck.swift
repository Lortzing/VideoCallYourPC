#if canImport(WebRTC)
import Foundation
import CryptoKit
import WebRTC

// DirectPeer 的纯离线检查：内存软件密钥、内存可信记录、内存信令服务和内存引擎。
// 不创建 PeerConnection 或工厂，不监听端口，不访问外网、真实设备、真实钥匙串或 UI，
// 不打印密钥、挑战、会话、签名、SDP 或地址；失败只报固定阶段名。
// 信令服务照 direct/rendezvous.js、direct/presence.js 的规则核对签名、挑战、期限和描述形状，
// 所以这里通过的顺序和形状也是真实服务会接受的。
// 编译（-D RTC_LOOP 让 RendezvousClientCheck 不带入口）：
//   xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 -D RTC_LOOP \
//     -F <SDK> -framework WebRTC -Xlinker -rpath -Xlinker <SDK> \
//     native/{DirectICE,ICENegotiation,DirectRTC,ScreenStream,DeviceKey,TrustedPeers,Presence,SignalInput,SignedDescription,RendezvousClient,RendezvousFlow}.swift \
//     native/RTC/{WebRTCBridge,ScreenChannel,DirectPeer}.swift test/{RendezvousClientCheck,DirectPeerCheck}.swift -o .local/phase2-apple/direct-peer-check

private enum CheckFailure: Error { case failed(String) }

@MainActor
private func expect(_ condition: Bool, _ stage: String) throws {
    guard condition else { throw CheckFailure.failed(stage) }
}

@MainActor
private func waitUntil(_ stage: String, timeout: TimeInterval = 5, _ condition: () -> Bool) async throws {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() >= deadline { throw CheckFailure.failed(stage) }
        try await Task.sleep(nanoseconds: 2_000_000)
    }
}

// MARK: - 内存信令服务

/// 一对已配对设备的 /v1：挑战、在线登记、拨号、快照、签名描述和挂断。
final class Broker: RendezvousTransport, @unchecked Sendable {
    struct Rejected: Error { let code: String }
    struct Ticket { let role: PresenceRole; let action: String; let expiresAt: Int64 }
    struct Call { let session: String; let expiresAt: Int64; var mac: Data?; var phone: Data? }
    struct Envelope { let role: PresenceRole; let session: String; let expiresAt: Int64; let message: Data; let packet: Data }
    enum JSON {
        case string(String), integer(Int64), boolean(Bool), null, raw(Data)
    }

    static let roles: [String: PresenceRole] = ["register": .mac, "offline": .mac, "lookup": .phone, "dial": .phone]

    let mac: DeviceKeyPublic
    let phone: DeviceKeyPublic
    let now: @Sendable () -> Int64
    var callLifetimeMs: Int64 = 30_000

    private let lock = NSLock()
    private var pending: [String: Ticket] = [:]
    private var until: Int64 = 0
    private var current: Call?
    private var last: Int64 = 0
    private var counter: UInt64 = 0
    private var hangupCount = 0
    private var macCount = 0
    private var phoneCount = 0

    init(mac: DeviceKeyPublic, phone: DeviceKeyPublic, now: @escaping @Sendable () -> Int64) {
        self.mac = mac
        self.phone = phone
        self.now = now
    }

    var hangups: Int { lock.withLock { hangupCount } }
    var descriptions: (mac: Int, phone: Int) { lock.withLock { (macCount, phoneCount) } }
    var hasCall: Bool { lock.withLock { current != nil } }

    func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
        let request = request.httpBody ?? Data()
        return lock.withLock {
            do {
                return RendezvousHTTPResponse(status: 200, contentType: "application/json",
                                              body: try dispatch(request))
            } catch let error as Rejected {
                return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                              body: Data("{\"error\":\"\(error.code)\"}".utf8))
            } catch {
                return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                              body: Data("{\"error\":\"rejected\"}".utf8))
            }
        }
    }

    // MARK: 规则

    private func dispatch(_ body: Data) throws -> Data {
        guard case .object(let fields)? = RendezvousJSONParser.parse(body),
              case .string(let id)? = fields["id"], id == RendezvousClientCheck.route,
              case .string(let action)? = fields["action"] else { throw Rejected(code: "rejected") }
        switch action {
        case "challenge":
            guard fields.count == 3, case .string(let operation)? = fields["operation"],
                  let role = Self.roles[operation] else { throw Rejected(code: "rejected") }
            let time = try tick()
            guard pending.count < 32 else { throw Rejected(code: "too-many-challenges") }
            let session = token()
            let expiresAt = time + 15_000
            pending[session] = Ticket(role: role, action: operation, expiresAt: expiresAt)
            return Self.json([("session", .string(session)), ("role", .string(role.rawValue)),
                              ("action", .string(operation)), ("expiresAt", .integer(expiresAt))])
        case "presence":
            guard fields.count == 3, let packet = fields["packet"] else { throw Rejected(code: "rejected") }
            return try presence(try unpack(packet))
        case "signal":
            guard fields.count == 3, let packet = fields["packet"] else { throw Rejected(code: "rejected") }
            return try signal(try unpack(packet))
        default:
            throw Rejected(code: "rejected")
        }
    }

    private func tick() throws -> Int64 {
        let time = now()
        guard time >= 0, time >= last, time <= 9_007_199_254_740_991 - 90_000 else {
            pending.removeAll()
            until = 0
            current = nil
            throw Rejected(code: "rejected")
        }
        last = time
        pending = pending.filter { $0.value.expiresAt > time }
        if until > 0, time >= until {
            until = 0
            current = nil
        }
        if let call = current, time >= call.expiresAt { current = nil }
        return time
    }

    private func token() -> String {
        counter += 1
        var bytes = [UInt8](repeating: 0, count: 32)
        withUnsafeBytes(of: counter.bigEndian) { raw in
            for index in 0..<8 { bytes[31 - index] = raw[index] }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// 六个字段的签名信封：协议、角色、挑战会话、期限、签名和正文，逐项核对后用配对公钥验签。
    private func unpack(_ value: RendezvousJSON) throws -> Envelope {
        guard case .object(let packet) = value, packet.count == 6,
              case .string(let protocolID)? = packet["protocol"], protocolID == PresenceRules.protocolID,
              case .string(let roleText)? = packet["role"], let role = PresenceRole(rawValue: roleText),
              case .string(let session)? = packet["session"], PresenceRules.isValidSession(session),
              case .integer(let expiresAt)? = packet["expiresAt"], expiresAt >= 0,
              case .string(let signatureText)? = packet["signature"],
              case .string(let messageText)? = packet["message"],
              let signature = Data(base64Encoded: signatureText),
              signature.base64EncodedString() == signatureText, (8...72).contains(signature.count),
              let message = Data(base64Encoded: messageText),
              message.base64EncodedString() == messageText, (1...131_072).contains(message.count),
              let input = try? SignalInput.encode(role: role.signalRole, mac: mac, phone: phone,
                                                  session: session, expiresAt: UInt64(expiresAt), message: message),
              (role == .mac ? mac : phone).verify(signature, for: input),
              let object = Self.jsonObject(packet)
        else { throw Rejected(code: "rejected") }
        return Envelope(role: role, session: session, expiresAt: expiresAt, message: message, packet: object)
    }

    private func presence(_ envelope: Envelope) throws -> Data {
        let time = try tick()
        guard envelope.expiresAt > time, let ticket = pending[envelope.session],
              ticket.role == envelope.role, ticket.expiresAt == envelope.expiresAt,
              envelope.message == Data(("vcdirect-presence/1/" + ticket.action).utf8)
        else { throw Rejected(code: "rejected") }
        pending[envelope.session] = nil
        switch ticket.action {
        case "register":
            until = time + 90_000
        case "offline":
            pending.removeAll()
            until = 0
            current = nil
        case "dial":
            guard until > 0 else { throw Rejected(code: "offline") }
            guard current == nil else { throw Rejected(code: "busy") }
            let session = token()
            let expiresAt = min(until, time + callLifetimeMs)
            current = Call(session: session, expiresAt: expiresAt, mac: nil, phone: nil)
            return Self.json([("session", .string(session)), ("expiresAt", .integer(expiresAt))])
        default:
            break
        }
        let online = until > time
        if !online { current = nil }
        var call: JSON = .null
        if let value = current {
            let packet = envelope.role == .mac ? value.phone : value.mac
            call = .raw(Self.json([("session", .string(value.session)), ("expiresAt", .integer(value.expiresAt)),
                                   ("packet", packet.map(JSON.raw) ?? .null)]))
        }
        return Self.json([("online", .boolean(online)), ("expiresAt", .integer(online ? until : 0)), ("call", call)])
    }

    private func signal(_ envelope: Envelope) throws -> Data {
        _ = try tick()
        guard var call = current, envelope.session == call.session, envelope.expiresAt == call.expiresAt else {
            throw Rejected(code: "rejected")
        }
        let hangup = envelope.message == Data("{\"seq\":2,\"session\":\"\(call.session)\",\"type\":\"hangup\"}".utf8)
        if !hangup {
            let already = envelope.role == .mac ? call.mac != nil : call.phone != nil
            guard !already, envelope.role == .mac || call.mac != nil else { throw Rejected(code: "rejected") }
            try Self.description(envelope.message, session: call.session, role: envelope.role)
        }
        if hangup {
            current = nil
            hangupCount += 1
        } else if envelope.role == .mac {
            call.mac = envelope.packet
            macCount += 1
            current = call
        } else {
            call.phone = envelope.packet
            phoneCount += 1
            current = call
        }
        return Self.json([("accepted", .boolean(true))])
    }

    /// 签名描述：规范 JSON、单一数据通道、指纹、setup 角色、sctp 端口和至少一条候选。
    static func description(_ message: Data, session: String, role: PresenceRole) throws {
        guard case .object(let fields)? = RendezvousJSONParser.parse(message), fields.count == 4,
              case .string(let sdp)? = fields["sdp"], case .integer(let seq)? = fields["seq"], seq == 1,
              case .string(let bound)? = fields["session"], bound == session,
              case .string(let type)? = fields["type"], type == "description",
              let canonical = try? JSONSerialization.data(
                withJSONObject: ["sdp": sdp, "seq": 1, "session": session, "type": "description"],
                options: [.sortedKeys, .withoutEscapingSlashes]),
              canonical == message
        else { throw Rejected(code: "rejected") }

        var lines = sdp.components(separatedBy: "\r\n")
        guard lines.popLast() == "", lines.first == "v=0" else { throw Rejected(code: "rejected") }
        var names = Set<String>()
        var candidates = 0
        var media = 0
        var fingerprint = 0
        var setup = 0
        var sctp = 0
        for line in lines {
            let bytes = Array(line.utf8)
            guard bytes.count <= 1024, bytes.count >= 3, (0x61...0x7a).contains(bytes[0]), bytes[1] == 0x3d,
                  bytes.dropFirst(2).allSatisfy({ (0x20...0x7e).contains($0) }) else { throw Rejected(code: "rejected") }
            func digits(_ text: Substring, _ range: ClosedRange<Int>) -> Bool {
                let count = text.count
                return count >= range.lowerBound && count <= range.upperBound
                    && text.allSatisfy { $0.isASCII && $0.isNumber }
            }
            func address(_ text: Substring) -> Bool {
                !text.isEmpty && text.allSatisfy { $0.isASCII && ($0.isHexDigit || $0 == "." || $0 == ":") }
            }
            func ice(_ text: Substring) -> Bool {
                (4...256).contains(text.count) && text.allSatisfy {
                    $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/")
                }
            }
            if line.hasPrefix("a=candidate:") {
                candidates += 1
                continue
            }
            let name = line.hasPrefix("a=") ? String(line.prefix(while: { $0 != ":" })) : String(line.prefix(1))
            guard names.insert(name).inserted else { throw Rejected(code: "rejected") }
            let allowed: Bool
            switch true {
            case line == "v=0", line == "s=-", line == "t=0 0", line == "a=extmap-allow-mixed",
                 line == "a=end-of-candidates", line == "a=ice-options:trickle",
                 line == "a=ice-options:trickle renomination":
                allowed = true
            case line.hasPrefix("o=- "):
                let parts = line.dropFirst(4).split(separator: " ", omittingEmptySubsequences: false)
                allowed = parts.count == 5 && digits(parts[0], 1...20) && digits(parts[1], 1...20)
                    && parts[2] == "IN" && (parts[3] == "IP4" || parts[3] == "IP6") && address(parts[4])
            case line.hasPrefix("c=IN IP4 "):
                allowed = address(line.dropFirst(9))
            case line.hasPrefix("c=IN IP6 "):
                allowed = address(line.dropFirst(9))
            case line.hasPrefix("a=group:BUNDLE "):
                allowed = digits(line.dropFirst(15), 1...Int.max)
            case line.hasPrefix("a=msid-semantic: WMS"):
                let rest = line.dropFirst(20)
                allowed = rest.isEmpty || rest == " *"
            case line.hasPrefix("a=ice-ufrag:"):
                allowed = ice(line.dropFirst(12))
            case line.hasPrefix("a=ice-pwd:"):
                allowed = ice(line.dropFirst(10))
            case line.hasPrefix("a=mid:"):
                allowed = digits(line.dropFirst(6), 1...Int.max)
            case line.hasPrefix("a=max-message-size:"):
                allowed = digits(line.dropFirst(19), 1...10)
            case line.hasPrefix("a=fingerprint:"):
                let parts = line.dropFirst(14).split(separator: " ", omittingEmptySubsequences: false)
                fingerprint += 1
                allowed = parts.count == 2 && parts[0].lowercased() == "sha-256"
                    && parts[1].split(separator: ":").count == 32
                    && parts[1].allSatisfy { $0.isASCII && ($0.isHexDigit || $0 == ":") }
            case line.hasPrefix("a=setup:"):
                let value = line.dropFirst(8)
                setup += 1
                allowed = role == .mac ? value == "actpass" : (value == "active" || value == "passive")
            case line.hasPrefix("a=sctp-port:"):
                let value = line.dropFirst(12)
                sctp += 1
                allowed = digits(value, 1...5) && value.first != "0"
            case line.hasPrefix("m="):
                media += 1
                let parts = line.dropFirst(2).split(separator: " ", omittingEmptySubsequences: false)
                allowed = parts.count == 4 && parts[0] == "application" && digits(parts[1], 1...5)
                    && parts[1].first != "0" && parts[2] == "UDP/DTLS/SCTP" && parts[3] == "webrtc-datachannel"
            default:
                allowed = false
            }
            guard allowed else { throw Rejected(code: "rejected") }
        }
        guard media == 1, fingerprint == 1, setup == 1, sctp == 1, candidates >= 1 else {
            throw Rejected(code: "rejected")
        }
    }

    // MARK: JSON

    static func json(_ fields: [(String, JSON)]) -> Data {
        let text = fields.map { key, value -> String in
            switch value {
            case .string(let text): return "\"\(key)\":\"\(text)\""
            case .integer(let number): return "\"\(key)\":\(number)"
            case .boolean(let flag): return "\"\(key)\":\(flag ? "true" : "false")"
            case .null: return "\"\(key)\":null"
            case .raw(let data): return "\"\(key)\":\(String(decoding: data, as: UTF8.self))"
            }
        }.joined(separator: ",")
        return Data("{\(text)}".utf8)
    }

    /// 信封原样回放：只接受字符串和整数两种字段值。
    static func jsonObject(_ object: [String: RendezvousJSON]) -> Data? {
        var fields: [(String, JSON)] = []
        for key in object.keys.sorted() {
            switch object[key] {
            case .string(let text)?: fields.append((key, .string(text)))
            case .integer(let number)?: fields.append((key, .integer(number)))
            default: return nil
            }
        }
        return json(fields)
    }
}

// MARK: - 内存引擎

/// 引擎内部的原始通道；对外只给同一个包装对象，与 SDKEngine 的做法一致。
final class FakeRaw {
    var open: Bool
    init(open: Bool) { self.open = open }
}

final class FakeChannel: DirectChannel, @unchecked Sendable {
    let raw: FakeRaw
    let isOrdered: Bool
    let isReliable: Bool

    init(_ raw: FakeRaw, ordered: Bool, reliable: Bool) {
        self.raw = raw
        isOrdered = ordered
        isReliable = reliable
    }

    var isOpen: Bool { raw.open }
    func close() { raw.open = false }
}

/// 两个引擎之间的内存连线：描述、候选收集、选路和通道打开都可以按用例卡住或改坏。
@MainActor
final class Wire {
    var gathers = true
    var connects = true
    var macSelectedType: String?
    var phoneSelectedType: String?
    var receivedOrdered = true
    var receivedReliable = true
    var extraChannel = false
    private var engines: [PresenceRole: FakeEngine] = [:]

    /// 交接前由 DirectPeer 关闭的引擎数。
    var closedEngines: Int { engines.values.filter(\.closedByOwner).count }
    /// 交接后由屏幕连接的结束回调解绑的引擎数。
    var unboundEngines: Int { engines.values.filter(\.unbound).count }

    func engine(_ role: PresenceRole, gate: DirectRTC) -> FakeEngine {
        let engine = FakeEngine(role: role, wire: self, gate: gate)
        engines[role] = engine
        return engine
    }

    func selectedType(_ role: PresenceRole) -> String? {
        role == .mac ? macSelectedType : phoneSelectedType
    }

    func candidate(_ role: PresenceRole, type: String? = nil) -> String {
        let address = role == .mac ? "192.0.2.10" : "192.0.2.20"
        let port = role == .mac ? 51000 : 52000
        guard let type, type != "host" else {
            return "candidate:1 1 udp 2122260223 \(address) \(port) typ host generation 0 ufrag abcd"
        }
        return "candidate:1 1 udp 2122260223 \(address) \(port) typ \(type) raddr 192.0.2.1 rport 40000 generation 0 ufrag abcd"
    }

    /// 与 SDK 数据通道描述同形的 SDP；candidate 为空表示收集之前。
    static func sdp(role: PresenceRole, candidate: String?) -> String {
        var lines = [
            "v=0",
            "o=- 1 2 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            "a=msid-semantic: WMS *",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:abcd",
            "a=ice-pwd:abcdefghijklmnopqrstuv",
            "a=fingerprint:sha-256 " + Array(repeating: "00", count: 32).joined(separator: ":"),
            role == .mac ? "a=setup:actpass" : "a=setup:active",
            "a=mid:0",
            "a=sctp-port:5000",
            "a=max-message-size:262144",
        ]
        if let candidate { lines.append("a=" + candidate) }
        lines.append("a=end-of-candidates")
        return lines.joined(separator: "\r\n") + "\r\n"
    }
}

@MainActor
final class FakeEngine: DirectEngine {
    let gathering = DirectSignal<Void>()
    let opened = DirectSignal<any DirectChannel>()

    private let role: PresenceRole
    private let wire: Wire
    private let gate: DirectRTC
    private var local: DirectDescription?
    private var remote: DirectDescription?
    private var gathered = false
    private var raw: FakeRaw?
    private var wrapper: FakeChannel?
    private var pending: (String, String)?
    private var gateReady = false
    private var failed = false
    private var firstFailure: Error?
    private(set) var closed = false
    private(set) var closedByOwner = false
    private(set) var unbound = false

    init(role: PresenceRole, wire: Wire, gate: DirectRTC) {
        self.role = role
        self.wire = wire
        self.gate = gate
    }

    var failure: Error? { firstFailure }

    var localDescription: DirectDescription? {
        guard let local else { return nil }
        guard gathered else { return local }
        return DirectDescription(kind: local.kind, sdp: Wire.sdp(role: role, candidate: wire.candidate(role)))
    }

    func offer() async throws -> DirectDescription {
        DirectDescription(kind: .offer, sdp: Wire.sdp(role: role, candidate: nil))
    }

    func answer() async throws -> DirectDescription {
        DirectDescription(kind: .answer, sdp: Wire.sdp(role: role, candidate: nil))
    }

    func setLocal(_ description: DirectDescription) async throws {
        local = description
        if wire.gathers {
            // 收集比选路晚一点：选中对变化先到，引擎必须等门控收齐描述后再送入。
            Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(20))
                self?.finishGathering()
            }
        }
        connectIfReady()
    }

    func setRemote(_ description: DirectDescription) async throws {
        remote = description
        connectIfReady()
    }

    /// 只包装一次；之后的打开事件和状态变化都给出同一个对象。
    func makeChannel() throws -> any DirectChannel {
        guard !closed, role == .mac, wrapper == nil else { throw DirectPeerFailure.setup }
        return adopt(FakeRaw(open: false), ordered: true, reliable: true)
    }

    func selectionReady() {
        gateReady = true
        if let pending { feed(pending.0, pending.1) }
    }

    func close() {
        guard !closed else { return }
        closed = true
        closedByOwner = true
        wrapper?.close()
        gate.close()
        fail(DirectPeerFailure.closed)
    }

    func unbind() {
        guard !closed else { return }
        closed = true
        unbound = true
        raw = nil
        wrapper = nil
    }

    /// 第二条通道：拒绝，并把失败交给等待的一方。
    func openExtraChannel() {
        _ = adopt(FakeRaw(open: true), ordered: true, reliable: true)
    }

    // MARK: 内部

    private func adopt(_ raw: FakeRaw, ordered: Bool, reliable: Bool) -> FakeChannel {
        guard !closed, wrapper == nil else {
            fail(DirectPeerFailure.channel)
            return FakeChannel(raw, ordered: ordered, reliable: reliable)
        }
        let wrapper = FakeChannel(raw, ordered: ordered, reliable: reliable)
        self.raw = raw
        self.wrapper = wrapper
        return wrapper
    }

    private func finishGathering() {
        guard !closed, !gathered else { return }
        gathered = true
        gathering.resolve(.success(()))
    }

    /// 与真实 ICE 一样：本端两份描述都设置之后就开始连通，不必等对端应用。
    private func connectIfReady() {
        guard wire.connects, local != nil, remote != nil else { return }
        gate.state(.connected)
        let other: PresenceRole = role == .mac ? .phone : .mac
        pending = (wire.candidate(role, type: wire.selectedType(role)),
                   wire.candidate(other, type: wire.selectedType(other)))
        if gateReady, let pending { feed(pending.0, pending.1) }
        if role == .mac {
            guard let raw, let wrapper else { return }
            raw.open = true
            opened.resolve(.success(wrapper))
        } else {
            // 先交付第一条通道；用例要求时再模拟对端打开第二条，由引擎拒绝。
            let wrapper = adopt(FakeRaw(open: true), ordered: wire.receivedOrdered, reliable: wire.receivedReliable)
            opened.resolve(.success(wrapper))
            if wire.extraChannel { openExtraChannel() }
        }
    }

    private func feed(_ local: String, _ remote: String) {
        do { try gate.selected(local: local, remote: remote) }
        catch let error as DirectRTC.Rejected { fail(DirectPeerFailure.rejected(error.code)) }
        catch { fail(DirectPeerFailure.closed) }
    }

    private func fail(_ error: Error) {
        guard !failed else { return }
        failed = true
        firstFailure = error
        gathering.resolve(.failure(error))
        opened.resolve(.failure(error))
    }
}

// MARK: - 交接替身与两端

@MainActor
final class StubLink: ScreenConnection {
    private let flow: RendezvousFlow
    private let call: RendezvousCall
    private var endHandlers: [() -> Void] = []
    private(set) var closed = false

    init(flow: RendezvousFlow, call: RendezvousCall) {
        self.flow = flow
        self.call = call
    }

    /// 与 ScreenChannel.addEndHandler 相同：close 时执行一次。
    func addEndHandler(_ handler: @escaping () -> Void) {
        endHandlers.append(handler)
    }

    var isAuthorized: Bool { !closed }
    func send(_ bytes: Data) async throws {}
    func sendScreen(_ bytes: Data, allowed: () -> Bool) async throws {}
    func receive() async throws -> Data { Data() }

    func close() {
        guard !closed else { return }
        closed = true
        flow.ended(call)
        for handler in endHandlers { handler() }
        endHandlers = []
    }
}

/// 一对已配对的两端、它们各自的 RendezvousFlow、内存信令服务和内存连线。
@MainActor
final class Rig {
    let broker: Broker
    let wire = Wire()
    let mac: RendezvousClientCheck.Side
    let phone: RendezvousClientCheck.Side
    let macFlow: RendezvousFlow
    let phoneFlow: RendezvousFlow
    let now: @Sendable () -> Int64
    /// 交接前插入的一次本地动作，用来在交接那一刻改变信任记录。
    var beforeClaim: ((RendezvousCall) throws -> Void)?
    private(set) var claims = 0
    private(set) var verified = 0

    init() throws {
        let pair = try RendezvousClientCheck.makePair()
        let fixed = RendezvousClientCheck.now
        let clock: @Sendable () -> Int64 = { fixed }
        let service = Broker(mac: pair.mac.publicKey, phone: pair.phone.publicKey, now: clock)
        func flow(_ side: RendezvousClientCheck.Side) throws -> RendezvousFlow {
            let client = try RendezvousClient(endpoint: RendezvousClientCheck.endpoint,
                                              routeID: RendezvousClientCheck.route, signer: side.signer,
                                              target: side.target, nowMs: clock, testLoopbackPort: 54321,
                                              transport: service)
            return RendezvousFlow(client)
        }
        mac = pair.mac
        phone = pair.phone
        now = clock
        broker = service
        macFlow = try flow(pair.mac)
        phoneFlow = try flow(pair.phone)
    }

    /// Mac 登记、手机拨号、Mac 收到来电；返回这一通呼叫。
    func call(lifetimeMs: Int64 = 30_000) async throws -> RendezvousCall {
        broker.callLifetimeMs = lifetimeMs
        guard try await macFlow.poll() == .available else { throw CheckFailure.failed("register") }
        let call = try await phoneFlow.dial()
        guard try await macFlow.waitForIncoming() == call else { throw CheckFailure.failed("incoming") }
        return call
    }

    func peer(_ role: PresenceRole, _ call: RendezvousCall) -> DirectPeer {
        DirectPeer(flow: role == .mac ? macFlow : phoneFlow, call: call,
                   engine: { [wire] gate in wire.engine(role, gate: gate) },
                   handoff: { [weak self] call, flow, channel, engine, gate, local, remote in
                       guard let self else { throw DirectPeerFailure.closed }
                       return try await self.handoff(call, flow, channel, engine, gate, local, remote)
                   },
                   nowMs: now)
    }

    func outcome(_ peer: DirectPeer) -> Task<Result<any ScreenConnection, Error>, Never> {
        Task { do { return .success(try await peer.connect()) } catch { return .failure(error) } }
    }

    /// 与 ScreenChannel.claim 相同的顺序：先核对服务器名额，再用门控核对一份统计报告。
    private func handoff(_ call: RendezvousCall, _ flow: RendezvousFlow, _ channel: any DirectChannel,
                         _ engine: any DirectEngine, _ gate: DirectRTC,
                         _ local: [String], _ remote: [String]) async throws -> any ScreenConnection {
        do {
            try beforeClaim?(call)
            try await flow.claim(call)
            claims += 1
            let direct = await withCheckedContinuation { continuation in
                let consume = gate.statsCheck(localCandidates: local, remoteCandidates: remote) {
                    continuation.resume(returning: $0)
                }
                // 回调先于报告创建；报告描述的是引擎刚报告的选中对。
                consume(Self.report(local: local.first ?? "", remote: remote.first ?? ""))
            }
            verified += 1
            guard direct, channel.isOpen else { throw ScreenStreamError.unverified }
            let link = StubLink(flow: flow, call: call)
            link.addEndHandler { engine.unbind() }
            return link
        } catch {
            flow.ended(call)
            gate.close()
            engine.close()
            throw error
        }
    }

    static func report(local: String, remote: String) -> DirectRTC.StatisticsReport {
        func row(_ id: String, _ type: String, _ values: [String: NSObject]) -> DirectRTC.Statistics {
            DirectRTC.Statistics(id: id, type: type, values: values)
        }
        func candidate(_ id: String, _ type: String, _ text: String) -> DirectRTC.Statistics {
            let fields = text.split(separator: " ")
            return row(id, type, ["address": String(fields[4]) as NSString, "protocol": String(fields[2]) as NSString,
                                  "port": NSNumber(value: Int(fields[5]) ?? 0),
                                  "candidateType": String(fields[7]) as NSString])
        }
        return DirectRTC.StatisticsReport(statistics: [
            "t": row("t", "transport", ["selectedCandidatePairId": "p" as NSString]),
            "p": row("p", "candidate-pair", ["state": "succeeded" as NSString, "localCandidateId": "l" as NSString,
                                             "remoteCandidateId": "r" as NSString]),
            "l": candidate("l", "local-candidate", local),
            "r": candidate("r", "remote-candidate", remote),
        ])
    }
}

// MARK: - 检查

@main
struct DirectPeerCheck {
    @MainActor
    static func main() async {
        let stages: [(String, @MainActor () async throws -> Void)] = [
            ("rules", rules),
            ("paired", paired),
            ("expired", expired),
            ("cancel", cancelled),
            ("revoked", revoked),
            ("relay", relay),
            ("channel", channelPolicy),
            ("busy", busy),
            ("identity", identity),
        ]
        for (name, stage) in stages {
            do {
                try await stage()
                print("DirectPeer \(name) passed")
            } catch CheckFailure.failed(let detail) {
                print("DirectPeer \(name) failed: \(detail)")
                exit(1)
            } catch {
                print("DirectPeer \(name) failed: \(type(of: error))")
                exit(1)
            }
        }
        print("DirectPeer offline checks passed")
    }

    // 描述规则和 SDK 值对象映射：不需要连接。
    @MainActor
    static func rules() async throws {
        let candidate = "candidate:1 1 udp 2122260223 192.0.2.10 51000 typ host generation 0 ufrag abcd"
        let mac = Wire.sdp(role: .mac, candidate: candidate)
        let phone = Wire.sdp(role: .phone, candidate: candidate)
        let fingerprint = "a=fingerprint:sha-256 " + Array(repeating: "00", count: 32).joined(separator: ":")
        try expect(DirectSDP.isScreenOnly(mac) && DirectSDP.isScreenOnly(phone), "shape")
        try expect(!DirectSDP.isScreenOnly(mac.replacingOccurrences(
            of: "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", with: "m=audio 9 UDP/TLS/RTP/SAVPF")), "shape-audio")
        try expect(!DirectSDP.isScreenOnly(mac.replacingOccurrences(
            of: "a=mid:0", with: "a=mid:0\r\nm=application 10 UDP/DTLS/SCTP webrtc-datachannel")), "shape-two-channels")
        try expect(!DirectSDP.isScreenOnly(mac.replacingOccurrences(of: fingerprint, with: "")), "shape-no-fingerprint")
        try expect(!DirectSDP.isScreenOnly(mac.replacingOccurrences(
            of: "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", with: "m=application 9 UDP/DTLS/SCTP")), "shape-not-datachannel")
        try expect(!DirectSDP.isScreenOnly(""), "shape-empty")
        try expect(DirectSDP.candidates(in: mac) == [candidate], "candidates")
        try expect(DirectSDP.candidateText("a=" + candidate) == candidate && DirectSDP.candidateText(candidate) == candidate,
                   "candidate-text")
        try expect(DirectSDP.kind(of: .offer) == .offer && DirectSDP.kind(of: .answer) == .answer
                    && DirectSDP.kind(of: .prAnswer) == .other && DirectSDP.kind(of: .rollback) == .other, "kinds")
        try expect(try DirectSDP.description(RTCSessionDescription(type: .answer, sdp: "v=0"))
                    == DirectDescription(kind: .answer, sdp: "v=0"), "sdk-description")
        try expect(try DirectSDP.session(DirectDescription(kind: .offer, sdp: "v=0")).type == .offer, "sdk-session")
        for rejected in [RTCSessionDescription(type: .prAnswer, sdp: "v=0"), RTCSessionDescription(type: .rollback, sdp: "v=0")] {
            do {
                _ = try DirectSDP.description(rejected)
                throw CheckFailure.failed("sdk-description-accepted")
            } catch DirectPeerFailure.setup {}
        }
        do {
            _ = try DirectSDP.session(DirectDescription(kind: .other, sdp: "v=0"))
            throw CheckFailure.failed("sdk-session-accepted")
        } catch DirectPeerFailure.setup {}

        // 配置：没有服务或只有 STUN；不启用 relay，不带测试用的回环限制。
        let none = try DirectRTC.sdkConfiguration()
        try expect(none.iceServers.isEmpty && none.iceTransportPolicy == .all
                    && none.tcpCandidatePolicy != .disabled && none.bundlePolicy == .maxBundle, "config-none")
        let stun = try DirectRTC.sdkConfiguration(stunHost: "stun.example.test", port: 3478)
        try expect(stun.iceServers.count == 1 && stun.iceServers[0].urlStrings == ["stun:stun.example.test:3478"]
                    && stun.iceTransportPolicy == .all, "config-stun")
        for invalid in [("stun.example.test", 0), ("stun.example.test", 70000), ("localhost", 3478), ("", 3478)] {
            do {
                _ = try DirectRTC.sdkConfiguration(stunHost: invalid.0, port: invalid.1)
                throw CheckFailure.failed("config-accepted")
            } catch is DirectRTC.Rejected {}
        }
        // 信令服务自己也会拒绝这些形状，客户端的形状检查是第二道。
        let session = RendezvousClientCheck.route
        for broken in [mac.replacingOccurrences(of: "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
                                                with: "m=audio 9 UDP/TLS/RTP/SAVPF"),
                       mac.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active")] {
            let quoted = String(decoding: try JSONSerialization.data(withJSONObject: ["sdp": broken],
                                                                    options: [.withoutEscapingSlashes]),
                                as: UTF8.self)
            let message = Data("{\"sdp\":\(quoted),\"seq\":1,\"session\":\"\(session)\",\"type\":\"description\"}".utf8)
            do {
                try Broker.description(message, session: session, role: .mac)
                throw CheckFailure.failed("service-accepted")
            } catch is Broker.Rejected {}
        }
    }

    // 双端完整流程：Mac 的 offer、手机的 answer、一条通道、交接、挂断。
    @MainActor
    static func paired() async throws {
        let rig = try Rig()
        let call = try await rig.call()
        let mac = rig.peer(.mac, call)
        let phone = rig.peer(.phone, call)
        let macTask = rig.outcome(mac)
        let phoneTask = rig.outcome(phone)
        let macResult = await macTask.value
        let phoneResult = await phoneTask.value
        guard case .success(let macLink) = macResult, case .success(let phoneLink) = phoneResult else {
            throw CheckFailure.failed("paired-connect")
        }
        try expect(macLink is StubLink && phoneLink is StubLink && mac.isConnected && phone.isConnected, "paired-links")
        try expect(rig.claims == 2 && rig.verified == 2, "paired-claims")
        let described = rig.broker.descriptions
        try expect(described.mac == 1 && described.phone == 1, "paired-descriptions")
        try expect(rig.macFlow.isCurrent(call) && rig.phoneFlow.isCurrent(call), "paired-current")
        try expect(rig.broker.hasCall && rig.broker.hangups == 0, "paired-slot")
        try expect(rig.wire.closedEngines == 0, "paired-engines")

        mac.cancel()
        try expect(!mac.isConnected && (macLink as? StubLink)?.closed == true, "paired-hangup")
        // 交接后的引擎由屏幕连接的结束回调释放，不走交接前的关闭路径。
        try expect(rig.wire.unboundEngines == 1 && rig.wire.closedEngines == 0, "paired-engine-released")
        try await waitUntil("paired-hangup-signal") { rig.broker.hangups == 1 && !rig.broker.hasCall }
        try expect(!rig.macFlow.isCurrent(call), "paired-hangup-flow")
        phone.cancel()
        try expect(!phone.isConnected, "paired-phone-hangup")
    }

    // 期限：候选一直收集不完，两端都在呼叫到期前失败，不留连接和名额。
    @MainActor
    static func expired() async throws {
        let rig = try Rig()
        rig.wire.gathers = false
        let call = try await rig.call(lifetimeMs: 300)
        let mac = rig.peer(.mac, call)
        let phone = rig.peer(.phone, call)
        let macTask = rig.outcome(mac)
        let phoneTask = rig.outcome(phone)
        let macResult = await macTask.value
        let phoneResult = await phoneTask.value
        guard case .failure(let macError) = macResult, case .failure(let phoneError) = phoneResult else {
            throw CheckFailure.failed("expired-connected")
        }
        try expect(macError as? DirectPeerFailure == .expired, "expired-mac")
        try expect(phoneError as? DirectPeerFailure == .expired || phoneError as? DirectPeerFailure == .signaling,
                   "expired-phone")
        try expect(!mac.isConnected && !phone.isConnected && rig.claims == 0, "expired-no-link")
        try expect(rig.wire.closedEngines == 2, "expired-released")
        try await waitUntil("expired-hangup") { rig.broker.hangups == 1 && !rig.broker.hasCall }
    }

    // 取消：协商途中取消或取消任务，都释放连接并发出签名挂断。两个用例各用一通独立的呼叫。
    @MainActor
    static func cancelled() async throws {
        do {
            let rig = try Rig()
            rig.wire.gathers = false
            let call = try await rig.call()
            let mac = rig.peer(.mac, call)
            let phone = rig.peer(.phone, call)
            let first = rig.outcome(mac)
            try await Task.sleep(nanoseconds: 100_000_000)
            mac.cancel()
            guard case .failure(let cancelled) = await first.value else {
                throw CheckFailure.failed("cancel-connected")
            }
            try expect(cancelled as? DirectPeerFailure == .closed, "cancel-error")
            try expect(rig.wire.closedEngines == 1 && !mac.isConnected, "cancel-released")
            try await waitUntil("cancel-hangup") { rig.broker.hangups == 1 && !rig.broker.hasCall }
            phone.cancel()
        }
        do {
            let rig = try Rig()
            rig.wire.gathers = false
            let call = try await rig.call()
            let mac = rig.peer(.mac, call)
            let phone = rig.peer(.phone, call)
            let task = Task { try await mac.connect() }
            try await Task.sleep(nanoseconds: 100_000_000)
            task.cancel()
            do {
                _ = try await task.value
                throw CheckFailure.failed("cancel-task-connected")
            } catch is CancellationError {
            } catch DirectPeerFailure.closed {}
            try expect(rig.wire.closedEngines == 1 && !mac.isConnected, "cancel-task-released")
            try await waitUntil("cancel-task-hangup") { rig.broker.hangups == 1 && !rig.broker.hasCall }
            phone.cancel()
        }
    }

    // 信任复核：交接那一刻 Mac 的可信记录里手机已被撤销，Mac 拒绝交接。
    @MainActor
    static func revoked() async throws {
        let rig = try Rig()
        let call = try await rig.call()
        let mac = rig.peer(.mac, call)
        let phone = rig.peer(.phone, call)
        rig.beforeClaim = { [rig] _ in
            try rig.mac.peers.revoke(peerID: rig.mac.peerID, atMs: RendezvousClientCheck.now)
        }
        let macTask = rig.outcome(mac)
        let phoneTask = rig.outcome(phone)
        guard case .failure(let macError) = await macTask.value else { throw CheckFailure.failed("revoked-connected") }
        try expect(macError as? DirectPeerFailure == .signaling, "revoked-error")
        try expect(!mac.isConnected && rig.wire.closedEngines == 1, "revoked-released")
        try expect(!rig.macFlow.isCurrent(call), "revoked-flow")
        _ = await phoneTask.value
        phone.cancel()
    }

    // ICE 门控：SDK 报告的选中对含 relay。选中对是两端共享的，两端都看到 relay；
    // 先拒绝的一端不再提交描述，另一端看到呼叫结束。两端都不交接，连接全部释放。
    @MainActor
    static func relay() async throws {
        let rig = try Rig()
        rig.wire.macSelectedType = "relay"
        rig.wire.phoneSelectedType = "relay"
        let call = try await rig.call()
        let mac = rig.peer(.mac, call)
        let phone = rig.peer(.phone, call)
        let macTask = rig.outcome(mac)
        let phoneTask = rig.outcome(phone)
        guard case .failure(let macError) = await macTask.value,
              case .failure(let phoneError) = await phoneTask.value else {
            throw CheckFailure.failed("relay-connected")
        }
        try expect(phoneError as? DirectPeerFailure == .rejected("relay-not-allowed"), "relay-phone")
        try expect(macError as? DirectPeerFailure == .signaling
                    || macError as? DirectPeerFailure == .rejected("relay-not-allowed"), "relay-mac")
        try expect(rig.claims == 0 && rig.wire.closedEngines == 2 && rig.wire.unboundEngines == 0, "relay-released")
        try expect(rig.broker.descriptions.phone == 0, "relay-not-submitted")
        try await waitUntil("relay-hangup") { rig.broker.hangups == 1 && !rig.broker.hasCall }
    }

    // 数据通道：手机收到的通道不是可靠有序的唯一一条，就不交接。
    @MainActor
    static func channelPolicy() async throws {
        for broken in [{(rig: Rig) in rig.wire.receivedOrdered = false},
                       {(rig: Rig) in rig.wire.receivedReliable = false},
                       {(rig: Rig) in rig.wire.extraChannel = true}] {
            let rig = try Rig()
            broken(rig)
            let call = try await rig.call()
            let mac = rig.peer(.mac, call)
            let phone = rig.peer(.phone, call)
            let macTask = rig.outcome(mac)
            let phoneTask = rig.outcome(phone)
            guard case .failure(let phoneError) = await phoneTask.value else {
                throw CheckFailure.failed("channel-connected")
            }
            try expect(phoneError as? DirectPeerFailure == .channel, "channel-error")
            try expect(!phone.isConnected, "channel-no-link")
            _ = await macTask.value
            mac.cancel()
            phone.cancel()
        }
    }

    // 引擎对同一条通道只给同一个包装对象：创建通道的一端和打开通道的一端拿到的是同一实例；
    // 第二条通道被拒绝；解绑之后不再创建。
    @MainActor
    static func identity() async throws {
        let rig = try Rig()
        let engine = rig.wire.engine(.mac, gate: DirectRTC())
        let created = try engine.makeChannel()
        try await engine.setLocal(DirectDescription(kind: .offer, sdp: Wire.sdp(role: .mac, candidate: nil)))
        try await engine.setRemote(DirectDescription(kind: .answer, sdp: Wire.sdp(role: .phone, candidate: nil)))
        let opened = try await engine.opened.wait(until: .now + .seconds(2))
        try expect(opened === created && opened.isOpen, "identity-same-wrapper")
        engine.openExtraChannel()
        try expect(engine.failure as? DirectPeerFailure == .channel, "identity-second-channel")
        engine.unbind()
        do {
            _ = try engine.makeChannel()
            throw CheckFailure.failed("identity-after-unbind")
        } catch DirectPeerFailure.setup {}
    }

    // 同一个实例只能连接一次。
    @MainActor
    static func busy() async throws {
        let rig = try Rig()
        rig.wire.gathers = false
        let call = try await rig.call()
        let mac = rig.peer(.mac, call)
        let first = rig.outcome(mac)
        try await Task.sleep(nanoseconds: 50_000_000)
        do {
            _ = try await mac.connect()
            throw CheckFailure.failed("busy-connected")
        } catch DirectPeerFailure.busy {}
        _ = await first.value
        mac.cancel()
    }
}
#endif
