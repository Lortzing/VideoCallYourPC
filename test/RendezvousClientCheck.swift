import Foundation
import CryptoKit
import Network
import os

// 合成检查：只用内存软件密钥、内存可信记录、临时数据和 127.0.0.1 随机端口。
// 不访问外网、真实设备、真实钥匙串或 UI，不录屏、不取音频，不打印密钥、挑战、会话、签名、SDP 或地址。
// 分四部分：构造校验、传输替身（非法响应、过期、身份不匹配、正确请求）、回环 URLSession（重定向、超长、超时）、
// 与 test/rtc-service.js 的真实 /v1 联调（登记、查询、拨号、待接来电、提交描述、快照、下线）。
// 编译：
//   swiftc -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow}.swift \
//     test/RendezvousClientCheck.swift -o .local/rtc/dial-swift/check
// 运行（项目根目录）：.local/rtc/dial-swift/check；加 --offline 只跑注入替身部分（含已配对路由登记），不监听端口。

#if !RTC_LOOP
@main
#endif
struct RendezvousClientCheck {
    enum Failure: Error { case setup, server, timeout }

    static let now: Int64 = 1_800_000_000_000
    static let pairedAt: Int64 = 1_799_000_000_000
    static let lease: Int64 = now + 90_000
    static let route = String(repeating: "ab", count: 32)
    static let endpoint = URL(string: "http://127.0.0.1:54321/v1")!
    static let label = "rendezvous-client-check.synthetic"

    final class Tally: @unchecked Sendable {
        private let lock = NSLock()
        private var passed = 0
        private var failed = 0
        func pass() { lock.lock(); passed += 1; lock.unlock() }
        func fail(_ label: String) { lock.lock(); failed += 1; lock.unlock(); print("FAIL: \(label)") }
        var counts: (Int, Int) { lock.lock(); defer { lock.unlock() }; return (passed, failed) }
    }
    static let tally = Tally()

    static func check(_ condition: Bool, _ label: String) {
        condition ? tally.pass() : tally.fail(label)
    }

    static func expectError(_ expected: RendezvousError, _ label: String,
                            _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as RendezvousError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
    }

    @discardableResult
    static func outcome(_ label: String, _ body: () async throws -> RendezvousResult) async -> RendezvousResult? {
        do {
            return try await body()
        } catch let error as RendezvousError {
            check(false, "\(label): unexpected \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
        return nil
    }

    @discardableResult
    static func ok<T>(_ label: String, _ body: () throws -> T) -> T? {
        do {
            return try body()
        } catch {
            check(false, "\(label): unexpected error")
            return nil
        }
    }

    static func hexSession(_ seed: UInt8 = 0) -> String {
        (0..<PresenceRules.challengeByteCount).map { index in
            String(format: "%02x", UInt8((Int(index) * 7 + Int(seed) * 13 + 1) % 256))
        }.joined()
    }

    // MARK: 替身

    /// 内存软件密钥：不接触钥匙串。
    final class MemoryKeyStore: DeviceKeyStore, @unchecked Sendable {
        let key: P256.Signing.PrivateKey
        init(_ key: P256.Signing.PrivateKey) { self.key = key }
        func create(label: String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }
        func load(label: String) throws -> DeviceKeyPublic {
            DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }
        func sign(label: String, data: Data) throws -> Data {
            try key.signature(for: data).derRepresentation
        }
    }

    /// 内存可信记录存储：每个实例有自己的待补写范围。
    final class MemoryStorage: TrustedPeerStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Data?
        let gate: any TrustedPeerSerialGate
        let pendingRevocationScope: String
        init() {
            gate = LocalTrustedPeerGate()
            pendingRevocationScope = "rendezvous-client-check:" + UUID().uuidString
        }
        func load() throws -> Data? { lock.lock(); defer { lock.unlock() }; return stored }
        func save(_ data: Data) throws { lock.lock(); stored = data; lock.unlock() }
    }

    /// 一端：固定的角色、本机密钥、可信记录、签名入口和已选对端。
    struct Side {
        let role: PresenceRole
        let key: P256.Signing.PrivateKey
        let publicKey: DeviceKeyPublic
        let deviceKey: DeviceKey
        let peers: TrustedPeerStore
        let signer: PresenceSigner
        let peerID: String
        let peerKey: DeviceKeyPublic
        let pairedAtMs: Int64
        var target: RendezvousTarget {
            RendezvousTarget(peerID: peerID, peerFingerprint: peerKey.fingerprint, pairedAtMs: pairedAtMs)
        }
        func sign(_ data: Data) throws -> Data { try deviceKey.sign(data) }
    }

    static func makeSide(role: PresenceRole, key: P256.Signing.PrivateKey, peerID: String,
                         peerKey: DeviceKeyPublic, pairedAtMs: Int64 = RendezvousClientCheck.pairedAt) throws -> Side {
        let publicKey = DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        let deviceKey = try DeviceKey(label: label, store: MemoryKeyStore(key))
        let peers = try TrustedPeerStore(storage: MemoryStorage())
        try peers.trust(peerID: peerID, name: peerID, key: peerKey, pairedAtMs: pairedAtMs)
        let signer = PresenceSigner(role: role, localKey: publicKey, key: deviceKey, peers: peers)
        return Side(role: role, key: key, publicKey: publicKey, deviceKey: deviceKey, peers: peers,
                    signer: signer, peerID: peerID, peerKey: peerKey, pairedAtMs: pairedAtMs)
    }

    /// 一对互相登记的已配对两端。
    static func makePair(pairedAtMs: Int64 = RendezvousClientCheck.pairedAt) throws -> (mac: Side, phone: Side) {
        let macKey = P256.Signing.PrivateKey(), phoneKey = P256.Signing.PrivateKey()
        let macPublic = DeviceKeyPublic(x963: macKey.publicKey.x963Representation)!
        let phonePublic = DeviceKeyPublic(x963: phoneKey.publicKey.x963Representation)!
        let mac = try makeSide(role: .mac, key: macKey, peerID: "phone-1", peerKey: phonePublic, pairedAtMs: pairedAtMs)
        let phone = try makeSide(role: .phone, key: phoneKey, peerID: "mac-1", peerKey: macPublic, pairedAtMs: pairedAtMs)
        return (mac, phone)
    }

    /// 传输替身：按顺序返回预设响应，记录收到的请求。
    final class StubTransport: RendezvousTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var replies: [RendezvousHTTPResponse]
        private var seen: [URLRequest] = []

        init(_ replies: [RendezvousHTTPResponse]) { self.replies = replies }

        convenience init(_ texts: [String]) {
            self.init(texts.map { text in StubTransport.reply(200, "application/json", text) })
        }

        static func reply(_ status: Int = 200, _ type: String? = "application/json", _ text: String) -> RendezvousHTTPResponse {
            RendezvousHTTPResponse(status: status, contentType: type, body: Data(text.utf8))
        }

        var requests: [URLRequest] { lock.withLock { seen } }

        func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
            let reply: RendezvousHTTPResponse? = lock.withLock {
                seen.append(request)
                return replies.isEmpty ? nil : replies.removeFirst()
            }
            guard let reply else { throw RendezvousError.transport }
            return reply
        }
    }

    static func stubClient(_ side: Side, _ transport: any RendezvousTransport, nowMs: Int64 = now,
                           timeout: TimeInterval = 5) throws -> RendezvousClient {
        try RendezvousClient(endpoint: endpoint, routeID: route, signer: side.signer, target: side.target,
                             nowMs: { nowMs }, timeoutSeconds: timeout, testLoopbackPort: 54321,
                             transport: transport)
    }

    static func ticket(_ operation: PresenceOperation, role: PresenceRole? = nil, session: String? = nil,
                       expiresAt: Int64 = now + PresenceRules.challengeLifetimeMs) -> String {
        "{\"session\":\"\(session ?? hexSession())\",\"role\":\"\(role?.rawValue ?? operation.rendezvousRole.rawValue)\"," +
        "\"action\":\"\(operation.rawValue)\",\"expiresAt\":\(expiresAt)}"
    }

    static func status(online: Bool = true, lease: Int64 = RendezvousClientCheck.lease, call: String = "null") -> String {
        "{\"online\":\(online),\"expiresAt\":\(lease),\"call\":\(call)}"
    }

    static func packetJSON(role: PresenceRole, session: String, expiresAt: Int64,
                           message: Data = Data("{\"type\":\"description\"}".utf8),
                           signature: Data = Data(repeating: 7, count: 64),
                           protocolID: String = PresenceRules.protocolID) -> String {
        "{\"protocol\":\"\(protocolID)\",\"role\":\"\(role.rawValue)\",\"session\":\"\(session)\"," +
        "\"expiresAt\":\(expiresAt),\"signature\":\"\(signature.base64EncodedString())\"," +
        "\"message\":\"\(message.base64EncodedString())\"}"
    }

    static func object(_ value: RendezvousJSON?) -> [String: RendezvousJSON]? {
        guard case .object(let fields)? = value else { return nil }
        return fields
    }

    static func string(_ value: RendezvousJSON?) -> String? {
        guard case .string(let text)? = value else { return nil }
        return text
    }

    static func integer(_ value: RendezvousJSON?) -> Int64? {
        guard case .integer(let number)? = value else { return nil }
        return number
    }

    static func enrollmentStub(_ side: Side, _ transport: any RendezvousTransport, nowMs: Int64 = now,
                               timeout: TimeInterval = 5) throws -> EnrollmentClient {
        try EnrollmentClient(endpoint: endpoint, signer: side.signer, target: side.target, nowMs: { nowMs },
                             timeoutSeconds: timeout, testLoopbackPort: 54321, transport: transport)
    }

    static func enrollTicket(_ session: String? = nil,
                             expiresAt: Int64 = now + EnrollmentRules.challengeLifetimeMs) -> String {
        "{\"session\":\"\(session ?? hexSession(9))\",\"expiresAt\":\(expiresAt)}"
    }

    static func enrollmentError(_ label: String, _ expected: RendezvousError,
                                _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as RendezvousError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
    }

    /// direct/enrollment.js 的内存替身：同样的签名核对、挑战、同意、轮询和路由分配规则。
    /// 请求体只接受 {"op":"enroll-challenge","phoneKey":...} 和 {"op":"enroll-agree|enroll-poll","packet":...}。
    final class MemoryEnrollment: RendezvousTransport, @unchecked Sendable {
        struct Rejected: Error { let code: String }
        struct Round {
            let phone: DeviceKeyPublic
            let expiresAt: Int64
            var agreed: Set<PresenceRole> = []
            var route: String?
        }

        let mac: DeviceKeyPublic
        let now: @Sendable () -> Int64
        private let lock = NSLock()
        private var rounds: [String: Round] = [:]
        private var enrolled: [Data: String] = [:]
        private var counter: UInt64 = 0

        init(mac: DeviceKeyPublic, now: @escaping @Sendable () -> Int64) {
            self.mac = mac
            self.now = now
        }

        func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
            let body = request.httpBody ?? Data()
            return lock.withLock {
                do {
                    return RendezvousHTTPResponse(status: 200, contentType: "application/json",
                                                  body: try dispatch(body))
                } catch let error as Rejected {
                    // 与 direct/rendezvous.js 相同：只有这三个错误码原样返回，其余一律 rejected。
                    let code = ["busy", "offline", "too-many-challenges"].contains(error.code) ? error.code : "rejected"
                    return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                                  body: Data("{\"error\":\"\(code)\"}".utf8))
                } catch {
                    return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                                  body: Data("{\"error\":\"rejected\"}".utf8))
                }
            }
        }

        private func token() -> String {
            counter += 1
            var bytes = [UInt8](repeating: 0, count: 32)
            withUnsafeBytes(of: counter.bigEndian) { raw in
                for index in 0..<8 { bytes[31 - index] = raw[index] }
            }
            return bytes.map { String(format: "%02x", $0) }.joined()
        }

        private func dispatch(_ body: Data) throws -> Data {
            guard case .object(let fields)? = RendezvousJSONParser.parse(body),
                  case .string(let op)? = fields["op"] else { throw Rejected(code: "rejected") }
            let time = now()
            switch op {
            case "enroll-challenge":
                guard fields.count == 2, case .string(let text)? = fields["phoneKey"],
                      let key = Data(base64Encoded: text), key.base64EncodedString() == text,
                      let phone = DeviceKeyPublic(x963: key), phone != mac
                else { throw Rejected(code: "rejected") }
                let session = token()
                let expiresAt = time + 15_000
                rounds[session] = Round(phone: phone, expiresAt: expiresAt)
                return Data("{\"session\":\"\(session)\",\"expiresAt\":\(expiresAt)}".utf8)
            case "enroll-agree", "enroll-poll":
                guard fields.count == 2, let packet = RendezvousClientCheck.object(fields["packet"]), packet.count == 6,
                      RendezvousClientCheck.string(packet["protocol"]) == "vcdirect/1",
                      let roleText = RendezvousClientCheck.string(packet["role"]),
                      let role = PresenceRole(rawValue: roleText),
                      let session = RendezvousClientCheck.string(packet["session"]),
                      PresenceRules.isValidSession(session),
                      let expiresAt = RendezvousClientCheck.integer(packet["expiresAt"]), expiresAt >= 0,
                      let signatureText = RendezvousClientCheck.string(packet["signature"]),
                      let signature = Data(base64Encoded: signatureText),
                      signature.base64EncodedString() == signatureText, (8...72).contains(signature.count),
                      let messageText = RendezvousClientCheck.string(packet["message"]),
                      let message = Data(base64Encoded: messageText),
                      message.base64EncodedString() == messageText, (1...131_072).contains(message.count)
                else { throw Rejected(code: "rejected") }
                guard expiresAt > time else { throw Rejected(code: "expired") }
                guard var round = rounds[session] else { throw Rejected(code: "unknown-challenge") }
                guard expiresAt == round.expiresAt else { throw Rejected(code: "challenge-mismatch") }
                guard let input = try? SignalInput.encode(role: role.signalRole, mac: mac, phone: round.phone,
                                                          session: session, expiresAt: UInt64(expiresAt), message: message),
                      (role == .mac ? mac : round.phone).verify(signature, for: input)
                else { throw Rejected(code: "bad-signature") }
                let action = EnrollmentRules.Action.allCases.first { EnrollmentRules.message(for: $0) == message }
                guard action?.rawValue == (op == "enroll-agree" ? "agree" : "poll") else {
                    throw Rejected(code: "unknown-action")
                }
                if op == "enroll-poll" {
                    guard round.agreed.contains(role) else { throw Rejected(code: "not-agreed") }
                    guard let route = round.route else { return Data("{\"pending\":true}".utf8) }
                    return Data("{\"route\":\"\(route)\"}".utf8)
                }
                guard !round.agreed.contains(role) else { throw Rejected(code: "replay") }
                round.agreed.insert(role)
                guard round.agreed.count == 2 else {
                    rounds[session] = round
                    return Data("{\"agreed\":true,\"complete\":false}".utf8)
                }
                let route = token()
                round.route = route
                enrolled[round.phone.fingerprint] = route
                // 这一对的其他轮次全部作废，包括之前完成的那一轮。
                rounds = rounds.filter { $0.value.phone != round.phone }
                rounds[session] = round
                return Data("{\"agreed\":true,\"complete\":true}".utf8)
            default:
                throw Rejected(code: "rejected")
            }
        }
    }

    // MARK: 入口

    static func main() async {
        Task {
            try? await Task.sleep(nanoseconds: 120_000_000_000)
            FileHandle.standardError.write(Data("rendezvous client check timed out\n".utf8))
            exit(2)
        }
        configurationChecks()
        await stubChecks()
        await lateResponseChecks()
        await enrollmentChecks()
        // --offline 只跑注入替身部分：不监听端口，不启动服务。
        if !CommandLine.arguments.contains("--offline") {
            await loopbackChecks()
            await serviceChecks()
        }
        let (passed, failed) = tally.counts
        print("rendezvous client checks: \(passed) passed, \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: 五、已配对路由登记（不依赖 route，只用注入替身）

    static func enrollmentChecks() async {
        guard let pair = ok("enroll pair", { try makePair() }) else { return }
        let mac = pair.mac
        let phone = pair.phone
        let issued = EnrollmentChallenge(session: hexSession(9),
                                         expiresAtMs: now + EnrollmentRules.challengeLifetimeMs)

        // 构造：HTTPS 规则、目标和超时与现有客户端相同，不需要 route。
        func accepts(_ text: String, port: UInt16?, target: RendezvousTarget = mac.target,
                     timeout: TimeInterval = 5) -> Bool {
            guard let url = URL(string: text) else { return false }
            return (try? EnrollmentClient(endpoint: url, signer: mac.signer, target: target, nowMs: { now },
                                          timeoutSeconds: timeout, testLoopbackPort: port)) != nil
        }
        check(accepts("https://signal.example/v1", port: nil), "enroll: https endpoint accepted")
        check(accepts("http://127.0.0.1:54321/v1", port: 54321), "enroll: exact loopback test endpoint accepted")
        check(!accepts("http://127.0.0.1:54321/v1", port: nil), "enroll: http without test port rejected")
        check(!accepts("http://127.0.0.1:54321/v1", port: 54322), "enroll: http with another test port rejected")
        check(!accepts("http://127.0.0.1:54321/v2", port: 54321), "enroll: http other path rejected")
        check(!accepts("https://signal.example/v2", port: nil), "enroll: https other path rejected")
        check(!accepts("https://signal.example/v1", port: nil,
                       target: RendezvousTarget(peerID: "", peerFingerprint: mac.target.peerFingerprint,
                                                pairedAtMs: pairedAt)), "enroll: empty peer id rejected")
        check(!accepts("https://signal.example/v1", port: nil,
                       target: RendezvousTarget(peerID: "phone-1", peerFingerprint: Data(repeating: 1, count: 31),
                                                pairedAtMs: pairedAt)), "enroll: short fingerprint rejected")
        check(!accepts("https://signal.example/v1", port: nil,
                       target: RendezvousTarget(peerID: "phone-1", peerFingerprint: mac.target.peerFingerprint,
                                                pairedAtMs: -1)), "enroll: invalid paired time rejected")
        check(!accepts("https://signal.example/v1", port: nil, timeout: 0), "enroll: zero timeout rejected")
        check(!accepts("https://signal.example/v1", port: nil, timeout: 31), "enroll: long timeout rejected")
        check(!accepts("https://signal.example/v1", port: nil, timeout: .nan), "enroll: non-finite timeout rejected")

        // Mac 申请挑战：请求体只有 op 和已固定手机公钥的标准 base64，没有路由 id。
        do {
            let stub = StubTransport([enrollTicket(issued.session, expiresAt: issued.expiresAtMs)])
            let client = try enrollmentStub(mac, stub)
            let challenge = try await client.challenge()
            check(challenge == issued, "enroll: challenge parsed")
            check(stub.requests.count == 1, "enroll: one challenge request")
            if let request = stub.requests.first {
                check(request.url == endpoint && request.httpMethod == "POST", "enroll: challenge request target")
                check(request.value(forHTTPHeaderField: "Content-Type") == "application/json"
                        && request.value(forHTTPHeaderField: "Cache-Control") == "no-store",
                      "enroll: challenge request headers")
                let expected = "{\"op\":\"enroll-challenge\",\"phoneKey\":\""
                    + phone.publicKey.x963.base64EncodedString() + "\"}"
                check(request.httpBody == Data(expected.utf8), "enroll: challenge body is exact")
            }
        } catch {
            check(false, "enroll: challenge unexpected error")
        }

        // 同一 endpoint 下的现有客户端可以给出登记客户端，行为相同。
        do {
            let stub = StubTransport([enrollTicket(issued.session, expiresAt: issued.expiresAtMs)])
            let client = try stubClient(mac, stub).enrollment()
            check(try await client.challenge() == issued, "enroll: client from rendezvous client")
            let fields = RendezvousClientCheck.object(RendezvousJSONParser.parse(stub.requests.first?.httpBody ?? Data()))
            check(fields?.count == 2 && fields?["id"] == nil, "enroll: no route id in body")
        } catch {
            check(false, "enroll: client from rendezvous client unexpected error")
        }

        // 挑战响应严格解析。
        let badChallenges: [(String, String)] = [
            ("extra field", "{\"session\":\"\(issued.session)\",\"expiresAt\":\(issued.expiresAtMs),\"role\":\"mac\"}"),
            ("missing expiresAt", "{\"session\":\"\(issued.session)\"}"),
            ("missing session", "{\"expiresAt\":\(issued.expiresAtMs)}"),
            ("short session", enrollTicket(String(issued.session.dropLast()))),
            ("uppercase session", enrollTicket(issued.session.uppercased())),
            ("expiresAt string", "{\"session\":\"\(issued.session)\",\"expiresAt\":\"\(issued.expiresAtMs)\"}"),
            ("expiresAt fraction", "{\"session\":\"\(issued.session)\",\"expiresAt\":1.5}"),
            ("expiresAt exponent", "{\"session\":\"\(issued.session)\",\"expiresAt\":1e3}"),
            ("array", "[]"),
            ("null", "null"),
            ("trailing", enrollTicket() + "x"),
            ("duplicate key", "{\"session\":\"\(issued.session)\",\"session\":\"\(issued.session)\","
                + "\"expiresAt\":\(issued.expiresAtMs)}"),
        ]
        for (label, text) in badChallenges {
            let stub = StubTransport([text])
            guard let client = ok("enroll: client", { try enrollmentStub(mac, stub) }) else { return }
            await enrollmentError("enroll: challenge \(label)", .malformedResponse) { _ = try await client.challenge() }
        }
        let badReplies: [(String, RendezvousHTTPResponse, RendezvousError)] = [
            ("status 201", StubTransport.reply(201, "application/json", enrollTicket()), .malformedResponse),
            ("status 500", StubTransport.reply(500, "application/json", enrollTicket()), .malformedResponse),
            ("status 302", StubTransport.reply(302, "application/json", enrollTicket()), .malformedResponse),
            ("text/html", StubTransport.reply(200, "text/html", enrollTicket()), .malformedResponse),
            ("missing content type", StubTransport.reply(200, nil, enrollTicket()), .malformedResponse),
            ("unknown 400 code", StubTransport.reply(400, "application/json", "{\"error\":\"unknown-challenge\"}"),
             .malformedResponse),
            ("400 with two fields", StubTransport.reply(400, "application/json", "{\"error\":\"rejected\",\"x\":1}"),
             .malformedResponse),
            ("rejected", StubTransport.reply(400, "application/json", "{\"error\":\"rejected\"}"), .rejected),
            ("too many challenges", StubTransport.reply(400, "application/json", "{\"error\":\"too-many-challenges\"}"),
             .tooManyChallenges),
            ("expires now", StubTransport.reply(200, "application/json", enrollTicket(issued.session, expiresAt: now)),
             .challengeExpired),
            ("already expired", StubTransport.reply(200, "application/json",
                                                     enrollTicket(issued.session, expiresAt: now - 1)), .challengeExpired),
            ("lifetime too long", StubTransport.reply(200, "application/json",
                                                      enrollTicket(issued.session, expiresAt: now + 15_001)), .clockAnomaly),
        ]
        for (label, reply, expected) in badReplies {
            let stub = StubTransport([reply])
            guard let client = ok("enroll: client", { try enrollmentStub(mac, stub) }) else { return }
            await enrollmentError("enroll: challenge \(label)", expected) { _ = try await client.challenge() }
        }
        let outage = StubTransport([RendezvousHTTPResponse]())
        if let client = ok("enroll: client", { try enrollmentStub(mac, outage) }) {
            await enrollmentError("enroll: challenge transport failure", .transport) { _ = try await client.challenge() }
        }

        // 手机不能申请挑战：拒绝发生在任何请求之前。
        let phoneStub = StubTransport([enrollTicket()])
        if let phoneClient = ok("enroll: client", { try enrollmentStub(phone, phoneStub) }) {
            await enrollmentError("enroll: phone cannot request a challenge", .notAllowed) {
                _ = try await phoneClient.challenge()
            }
            check(phoneStub.requests.isEmpty, "enroll: refused before any request")
        }

        // 两端签署 agree 和 poll：请求体只有 op 和六字段信封，消息是精确的 ASCII。
        func packetCheck(_ label: String, _ side: Side, _ body: Data?, _ op: String,
                         _ action: EnrollmentRules.Action) {
            guard let fields = RendezvousClientCheck.object(RendezvousJSONParser.parse(body ?? Data())) else {
                check(false, "\(label): body is an object")
                return
            }
            check(fields.count == 2 && RendezvousClientCheck.string(fields["op"]) == op && fields["id"] == nil,
                  "\(label): body fields")
            guard let packet = RendezvousClientCheck.object(fields["packet"]) else {
                check(false, "\(label): packet is an object")
                return
            }
            check(packet.count == 6 && RendezvousClientCheck.string(packet["protocol"]) == "vcdirect/1"
                    && RendezvousClientCheck.string(packet["role"]) == side.role.rawValue
                    && RendezvousClientCheck.string(packet["session"]) == issued.session
                    && RendezvousClientCheck.integer(packet["expiresAt"]) == issued.expiresAtMs,
                  "\(label): packet fields")
            let message = RendezvousClientCheck.string(packet["message"]).flatMap { Data(base64Encoded: $0) }
            check(message == EnrollmentRules.message(for: action), "\(label): exact message")
            let signature = RendezvousClientCheck.string(packet["signature"]).flatMap { Data(base64Encoded: $0) }
            let input = try? SignalInput.encode(role: side.role.signalRole, mac: mac.publicKey, phone: phone.publicKey,
                                                session: issued.session, expiresAt: UInt64(issued.expiresAtMs),
                                                message: EnrollmentRules.message(for: action))
            let own = side.role == .mac ? mac.publicKey : phone.publicKey
            let other = side.role == .mac ? phone.publicKey : mac.publicKey
            check(signature != nil && input != nil && own.verify(signature!, for: input!),
                  "\(label): signature verifies with the signer key")
            check(signature != nil && input != nil && !other.verify(signature!, for: input!),
                  "\(label): the other key does not verify")
        }

        for (side, other) in [(mac, phone), (phone, mac)] {
            for (label, text, expected) in [("incomplete", "{\"agreed\":true,\"complete\":false}", false),
                                             ("complete", "{\"agreed\":true,\"complete\":true}", true)] {
                let stub = StubTransport([text])
                guard let client = ok("enroll: client", { try enrollmentStub(side, stub) }) else { return }
                do {
                    let complete = try await client.agree(issued)
                    let name = "\(side.role) agree \(label)"
                    check(complete == expected, "\(name): result")
                    check(stub.requests.count == 1, "\(name): one request")
                    packetCheck(name, side, stub.requests.first?.httpBody, "enroll-agree", .agree)
                } catch {
                    check(false, "\(side.role) agree \(label): unexpected error")
                }
            }
            let route = hexSession(21)
            for (label, text, expected) in [("pending", "{\"pending\":true}", EnrollmentPoll.pending),
                                             ("route", "{\"route\":\"\(route)\"}", EnrollmentPoll.route(route))] {
                let stub = StubTransport([text])
                guard let client = ok("enroll: client", { try enrollmentStub(side, stub) }) else { return }
                do {
                    let result = try await client.poll(issued)
                    let name = "\(side.role) poll \(label)"
                    check(result == expected, "\(name): result")
                    check(stub.requests.count == 1, "\(name): one request")
                    packetCheck(name, side, stub.requests.first?.httpBody, "enroll-poll", .poll)
                    _ = other
                } catch {
                    check(false, "\(side.role) poll \(label): unexpected error")
                }
            }
        }

        // 同意和查询的响应严格解析。
        let route = hexSession(21)
        let badAgreements: [(String, String)] = [
            ("agreed false", "{\"agreed\":false,\"complete\":true}"),
            ("missing complete", "{\"agreed\":true}"),
            ("complete number", "{\"agreed\":true,\"complete\":1}"),
            ("complete null", "{\"agreed\":true,\"complete\":null}"),
            ("extra field", "{\"agreed\":true,\"complete\":true,\"route\":\"\(route)\"}"),
            ("agreed string", "{\"agreed\":\"true\",\"complete\":true}"),
            ("empty", "{}"),
            ("array", "[]"),
        ]
        for (label, text) in badAgreements {
            let stub = StubTransport([text])
            guard let client = ok("enroll: client", { try enrollmentStub(mac, stub) }) else { return }
            await enrollmentError("enroll: agree \(label)", .malformedResponse) { _ = try await client.agree(issued) }
        }
        let badPolls: [(String, String)] = [
            ("pending false", "{\"pending\":false}"),
            ("pending with route", "{\"pending\":true,\"route\":\"\(route)\"}"),
            ("route with pending", "{\"route\":\"\(route)\",\"pending\":true}"),
            ("uppercase route", "{\"route\":\"\(route.uppercased())\"}"),
            ("short route", "{\"route\":\"\(route.dropLast())\"}"),
            ("route number", "{\"route\":123}"),
            ("route null", "{\"route\":null}"),
            ("empty", "{}"),
            ("accepted", "{\"accepted\":true}"),
            ("online", status()),
        ]
        for (label, text) in badPolls {
            let stub = StubTransport([text])
            guard let client = ok("enroll: client", { try enrollmentStub(phone, stub) }) else { return }
            await enrollmentError("enroll: poll \(label)", .malformedResponse) { _ = try await client.poll(issued) }
        }

        // 签名之前先核对挑战和可信记录；不通过时不发任何请求。
        let badChallengesForSigning: [(String, EnrollmentChallenge, RendezvousError)] = [
            ("expires now", EnrollmentChallenge(session: issued.session, expiresAtMs: now), .challengeExpired),
            ("already expired", EnrollmentChallenge(session: issued.session, expiresAtMs: now - 1), .challengeExpired),
            ("lifetime too long", EnrollmentChallenge(session: issued.session, expiresAtMs: now + 15_001), .clockAnomaly),
            ("bad session", EnrollmentChallenge(session: "abc", expiresAtMs: issued.expiresAtMs), .invalidRequest),
            ("empty session", EnrollmentChallenge(session: "", expiresAtMs: issued.expiresAtMs), .invalidRequest),
        ]
        for (label, challenge, expected) in badChallengesForSigning {
            for (name, agree) in [("agree", true), ("poll", false)] {
                let stub = StubTransport(["{}"])
                guard let client = ok("enroll: client", { try enrollmentStub(mac, stub) }) else { return }
                await enrollmentError("enroll: \(name) \(label)", expected) {
                    if agree { _ = try await client.agree(challenge) } else { _ = try await client.poll(challenge) }
                }
                check(stub.requests.isEmpty, "enroll: \(name) \(label) sends nothing")
            }
        }
        do {
            let revoked = try makeSide(role: .mac, key: mac.key, peerID: mac.peerID, peerKey: mac.peerKey,
                                       pairedAtMs: pairedAt)
            try revoked.peers.revoke(peerID: mac.peerID, atMs: now - 1)
            let stub = StubTransport(["{}"])
            let client = try enrollmentStub(revoked, stub)
            await enrollmentError("enroll: revoked peer challenge", .presence(.peerRevoked)) {
                _ = try await client.challenge()
            }
            await enrollmentError("enroll: revoked peer agree", .presence(.peerRevoked)) {
                _ = try await client.agree(issued)
            }
            await enrollmentError("enroll: revoked peer poll", .presence(.peerRevoked)) {
                _ = try await client.poll(issued)
            }
            check(stub.requests.isEmpty, "enroll: revoked peer sends nothing")

            let stale = StubTransport(["{}"])
            let staleClient = try EnrollmentClient(
                endpoint: endpoint, signer: mac.signer,
                target: RendezvousTarget(peerID: mac.peerID, peerFingerprint: mac.peerKey.fingerprint,
                                         pairedAtMs: pairedAt + 1),
                nowMs: { now }, timeoutSeconds: 5, testLoopbackPort: 54321, transport: stale)
            await enrollmentError("enroll: previous generation", .presence(.pairingChanged)) {
                _ = try await staleClient.agree(issued)
            }
            check(stale.requests.isEmpty, "enroll: previous generation sends nothing")
        } catch {
            check(false, "enroll: trust setup")
        }

        // 两端完整一轮：Mac 申请挑战，挑战经配对通道交给手机，两端各自签名同意，再各自查询。
        do {
            let service = MemoryEnrollment(mac: mac.publicKey, now: { now })
            let macClient = try enrollmentStub(mac, service)
            let phoneClient = try enrollmentStub(phone, service)
            let challenge = try await macClient.challenge()
            check(challenge.expiresAtMs == now + 15_000, "enroll round: challenge lifetime")
            let phoneFirst = try await phoneClient.agree(challenge)
            check(phoneFirst == false, "enroll round: phone agreed first")
            let early = try await phoneClient.poll(challenge)
            check(early == .pending, "enroll round: pending before both agree")
            let macSecond = try await macClient.agree(challenge)
            check(macSecond == true, "enroll round: both agreed")
            let viaMac = try await macClient.poll(challenge)
            let viaPhone = try await phoneClient.poll(challenge)
            check(viaMac == viaPhone, "enroll round: both sides read the same route")
            if case .route(let enrolled) = viaMac {
                check(PresenceRules.isValidSession(enrolled), "enroll round: route is 64 lowercase hex")
            } else {
                check(false, "enroll round: route returned")
            }
            await enrollmentError("enroll round: replay", .rejected) { _ = try await macClient.agree(challenge) }
            await enrollmentError("enroll round: unknown challenge", .rejected) {
                _ = try await macClient.agree(EnrollmentChallenge(session: hexSession(31),
                                                                   expiresAtMs: now + 15_000))
            }
            // 新的一轮顶掉旧路由，旧轮次不能再查询。
            let second = try await macClient.challenge()
            _ = try await phoneClient.agree(second)
            _ = try await macClient.agree(second)
            let next = try await macClient.poll(second)
            check(next != viaMac && next != .pending, "enroll round: new route supersedes the old one")
            await enrollmentError("enroll round: superseded round", .rejected) {
                _ = try await phoneClient.poll(challenge)
            }
            // 登记服务只认登记消息：同一挑战下签名的 presence 消息被拒绝。
            let presenceMessage = PresenceRules.message(for: .register)
            let input = try SignalInput.encode(role: .phone, mac: mac.publicKey, phone: phone.publicKey,
                                               session: second.session, expiresAt: UInt64(second.expiresAtMs),
                                               message: presenceMessage)
            let signature = try phone.key.signature(for: input).derRepresentation
            let packet = packetJSON(role: .phone, session: second.session, expiresAt: second.expiresAtMs,
                                    message: presenceMessage, signature: signature)
            var request = URLRequest(url: endpoint)
            request.httpBody = Data("{\"op\":\"enroll-agree\",\"packet\":\(packet)}".utf8)
            let reply = try await service.send(request)
            check(reply.status == 400, "enroll round: presence message is not an enrollment message")
            // 请求体多出路由 id 也被拒绝。
            request.httpBody = Data("{\"id\":\"\(route)\",\"op\":\"enroll-agree\",\"packet\":\(packet)}".utf8)
            check(try await service.send(request).status == 400, "enroll round: route id in body rejected")
        } catch {
            check(false, "enroll round: unexpected error")
        }
    }

    // MARK: 一、构造校验

    static func configurationChecks() {
        guard let pair = ok("pair", { try makePair() }) else { return }
        func accepts(_ text: String, port: UInt16?) -> Bool {
            guard let url = URL(string: text) else { return false }
            return (try? RendezvousClient(endpoint: url, routeID: route, signer: pair.mac.signer,
                                          target: pair.mac.target, nowMs: { now }, testLoopbackPort: port)) != nil
        }
        let allowed = RendezvousRules.minTestPort
        check(accepts("https://signal.example/v1", port: nil), "https endpoint accepted")
        check(accepts("https://signal.example:8443/v1", port: nil), "https endpoint with port accepted")
        check(accepts("http://127.0.0.1:54321/v1", port: 54321), "exact loopback test endpoint accepted")
        check(!accepts("http://127.0.0.1:54321/v1", port: nil), "http without test port rejected")
        check(!accepts("http://127.0.0.1:54321/v1", port: 54322), "http with another test port rejected")
        check(!accepts("http://127.0.0.1/v1", port: 80), "http default port rejected")
        check(!accepts("http://127.0.0.1:80/v1", port: 80), "http privileged port rejected")
        check(!accepts("http://127.0.0.1:0/v1", port: 0), "http zero port rejected")
        check(!accepts("http://localhost:54321/v1", port: 54321), "http localhost rejected")
        check(!accepts("http://127.1:54321/v1", port: 54321), "http short loopback form rejected")
        check(!accepts("http://127.0.0.1.:54321/v1", port: 54321), "http trailing dot host rejected")
        check(!accepts("http://[::1]:54321/v1", port: 54321), "http IPv6 loopback rejected")
        check(!accepts("http://127.0.0.1:54321/v2", port: 54321), "http other path rejected")
        check(!accepts("http://127.0.0.1:54321/v1/", port: 54321), "http trailing slash rejected")
        check(!accepts("http://127.0.0.1:54321/v1?x=1", port: 54321), "http query rejected")
        check(!accepts("http://127.0.0.1:54321/v1#f", port: 54321), "http fragment rejected")
        check(!accepts("http://user@127.0.0.1:54321/v1", port: 54321), "http userinfo rejected")
        check(!accepts("https://signal.example/", port: nil), "https root path rejected")
        check(!accepts("https://signal.example/v1?x=1", port: nil), "https query rejected")
        check(!accepts("https://user:pw@signal.example/v1", port: nil), "https userinfo rejected")
        check(!accepts("https:///v1", port: nil), "https empty host rejected")
        check(!accepts("ftp://signal.example/v1", port: nil), "other scheme rejected")
        check(!accepts("signal.example/v1", port: nil), "scheme-less rejected")
        check(accepts("https://signal.example/v1", port: UInt16(allowed)), "https unaffected by test port")

        func rejected(routeID: String, target: RendezvousTarget, timeout: TimeInterval = 5) -> Bool {
            (try? RendezvousClient(endpoint: endpoint, routeID: routeID, signer: pair.mac.signer, target: target,
                                   nowMs: { now }, timeoutSeconds: timeout, testLoopbackPort: 54321)) == nil
        }
        let target = pair.mac.target
        check(rejected(routeID: String(route.dropLast()), target: target), "short route id rejected")
        check(rejected(routeID: route.uppercased(), target: target), "uppercase route id rejected")
        check(rejected(routeID: "", target: target), "empty route id rejected")
        check(rejected(routeID: route, target: RendezvousTarget(peerID: "", peerFingerprint: target.peerFingerprint,
                                                               pairedAtMs: pairedAt)), "empty peer id rejected")
        check(rejected(routeID: route, target: RendezvousTarget(peerID: "phone-1", peerFingerprint: Data(repeating: 1, count: 31),
                                                               pairedAtMs: pairedAt)), "short fingerprint rejected")
        check(rejected(routeID: route, target: RendezvousTarget(peerID: "phone-1", peerFingerprint: target.peerFingerprint,
                                                               pairedAtMs: -1)), "invalid paired time rejected")
        check(rejected(routeID: route, target: target, timeout: 0), "zero timeout rejected")
        check(rejected(routeID: route, target: target, timeout: 31), "long timeout rejected")
        check(rejected(routeID: route, target: target, timeout: .nan), "non-finite timeout rejected")
    }

    // MARK: 二、传输替身

    @MainActor final class CancelDuringPoll: RendezvousTransport {
        weak var owner: RendezvousFlow?
        let replies: StubTransport
        init(_ replies:StubTransport) { self.replies = replies }
        func send(_ request:URLRequest) async throws -> RendezvousHTTPResponse {
            let result = try await replies.send(request)
            if replies.requests.count == 2 { owner?.invalidate() }
            return result
        }
    }

    @MainActor static func lateResponseChecks() async {
        do {
            let pair = try makePair()
            let incoming = status(call:"{\"session\":\"\(hexSession(9))\",\"expiresAt\":\(now+30000),\"packet\":null}")
            let stub = CancelDuringPoll(StubTransport([ticket(.register),incoming]))
            let owner = RendezvousFlow(try stubClient(pair.mac,stub))
            stub.owner = owner
            await expectError(.callMismatch,"stop during outstanding poll") { _ = try await owner.poll() }
            check(owner.call == nil,"late result cannot restore stopped call")
            let queue = StubTransport([ticket(.register), status(), ticket(.register), incoming])
            let idle = RendezvousFlow(try stubClient(pair.mac,queue))
            var sleeps = [Duration]()
            let ring = try await idle.waitForIncoming { duration in
                sleeps.append(duration)
                await expectError(.busy,"no concurrent standby") { _ = try await idle.waitForIncoming() }
                await expectError(.busy,"no withdrawal during standby") { try await idle.withdraw() }
            }
            check(sleeps == [.seconds(1)] && idle.call == ring && queue.requests.count == 4,"standby renews until ring")
            await expectError(.invalidRequest,"no withdrawal during ring") { try await idle.withdraw() }
            await expectError(.callMismatch,"no answer before offer") { _ = try await idle.waitForDescription(ring) }
            let empty = StubTransport([String]())
            let retry = RendezvousFlow(try stubClient(pair.mac,empty))
            var delays = [Duration]()
            await expectError(.callMismatch,"stop during backoff") {
                _ = try await retry.waitForIncoming { duration in
                    delays.append(duration)
                    if delays.count == 4 { retry.invalidate() }
                }
            }
            check(delays == [.seconds(2),.seconds(4),.seconds(8),.seconds(8)] && empty.requests.count == 4,"bounded retry")
            let cancellation = StubTransport([ticket(.register),status(),ticket(.offline),status(online:false,lease:0)])
            let cancellable = RendezvousFlow(try stubClient(pair.mac,cancellation))
            let standby = Task { @MainActor in
                try await cancellable.waitForIncoming { _ in
                    withUnsafeCurrentTask { $0?.cancel() }
                }
            }
            do {
                _ = try await standby.value
                check(false,"cancelled standby delivered a call")
            } catch RendezvousError.callMismatch {
                check(cancellation.requests.count == 2,"cancelled standby did not renew")
            }
            try await cancellable.withdraw()
            check(cancellation.requests.count == 4,"withdraw after cancellation")
            let phone = RendezvousFlow(try stubClient(pair.phone,empty))
            await expectError(.invalidRequest,"phone cannot register") { _ = try await phone.waitForIncoming() }
            await expectError(.invalidRequest,"phone cannot withdraw") { try await phone.withdraw() }
            let shortDial = "{\"session\":\"\(hexSession(9))\",\"expiresAt\":\(now+600)}"
            let outage = StubTransport([ticket(.dial),shortDial])
            let clock = OSAllocatedUnfairLock(initialState:now)
            let waiting = RendezvousFlow(try RendezvousClient(endpoint:endpoint,routeID:route,
                signer:pair.phone.signer,target:pair.phone.target,nowMs:{clock.withLock { $0 }},
                testLoopbackPort:54321,transport:outage))
            let pending = try await waiting.dial()
            var backoff = [Duration]()
            await expectError(.callExpired,"network outage cannot extend dial") {
                _ = try await waiting.waitForDescription(pending) { delay in
                    backoff.append(delay)
                    let advance:Int64 = backoff.count == 1 ? 500 : 100
                    clock.withLock { $0 += advance }
                }
            }
            check(backoff == [.milliseconds(500),.milliseconds(100)] && waiting.call == nil &&
                outage.requests.count == 4,"retry only until original deadline")
        } catch { check(false,"late response fixture") }
    }

    static func stubChecks() async {
        guard let pair = ok("pair", { try makePair() }) else { return }
        let mac = pair.mac, phone = pair.phone
        let call = RendezvousCall(session: hexSession(9), expiresAtMs: now + 30_000)

        // 正确请求：每次操作先申请新挑战，再提交签名信封。
        do {
            let session = hexSession(1)
            let stub = StubTransport([ticket(.register, session: session),
                                      status(call: "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"packet\":null}")])
            let client = try stubClient(mac, stub)
            let result = await outcome("register", { try await client.register() })
            check(result == .incoming(call), "register with pending call returns incoming")
            check(stub.requests.count == 2, "register uses two requests")
            if stub.requests.count == 2 {
                let first = stub.requests[0], second = stub.requests[1]
                check(first.httpMethod == "POST" && first.url == endpoint, "challenge is POST to the endpoint")
                check(first.value(forHTTPHeaderField: "Content-Type") == "application/json", "content type header set")
                check(first.timeoutInterval == 5 && first.httpBody?.isEmpty == false, "timeout and body set")
                check(first.httpBody.map { String(decoding: $0, as: UTF8.self) } ==
                      "{\"id\":\"\(route)\",\"action\":\"challenge\",\"operation\":\"register\"}", "challenge body exact")
                guard let fields = object(RendezvousJSONParser.parse(second.httpBody ?? Data())),
                      case .string(let action)? = fields["action"], case .string(let id)? = fields["id"],
                      let packet = object(fields["packet"]) else {
                    check(false, "presence body parses")
                    return
                }
                check(fields.count == 3 && action == "presence" && id == route, "presence body envelope")
                check(packet.count == 6, "presence packet has six fields")
                check(string(packet["protocol"]) == PresenceRules.protocolID, "presence protocol")
                check(string(packet["role"]) == "mac", "presence role")
                check(string(packet["session"]) == session, "presence session is the challenge")
                check(integer(packet["expiresAt"]) == now + PresenceRules.challengeLifetimeMs, "presence expiry is the challenge expiry")
                let message = string(packet["message"]).flatMap { Data(base64Encoded: $0) }
                check(message == PresenceRules.message(for: .register), "presence message is fixed")
                if let signatureText = string(packet["signature"]), let signature = Data(base64Encoded: signatureText),
                   let message, let input = try? SignalInput.encode(role: .mac, mac: mac.publicKey, phone: phone.publicKey,
                                                                    session: session, expiresAt: UInt64(now + 15_000),
                                                                    message: message) {
                    check(mac.publicKey.verify(signature, for: input), "presence signature verifies with the mac key")
                    check(!phone.publicKey.verify(signature, for: input), "presence signature is not the phone key")
                } else {
                    check(false, "presence signature decodes")
                }
            }
        } catch {
            check(false, "register stub: unexpected error")
        }

        // 每次操作都申请新挑战：两次登记用两个不同的挑战。
        do {
            let stub = StubTransport([ticket(.register, session: hexSession(1)), status(),
                                      ticket(.register, session: hexSession(2)), status()])
            let client = try stubClient(mac, stub)
            _ = await outcome("register twice", { try await client.register() })
            _ = await outcome("register twice", { try await client.register() })
            check(stub.requests.count == 4, "two operations use four requests")
            let sessions = stub.requests.compactMap { request -> String? in
                guard let fields = object(RendezvousJSONParser.parse(request.httpBody ?? Data())),
                      let packet = object(fields["packet"]) else { return nil }
                return string(packet["session"])
            }
            check(sessions.count == 2 && sessions[0] == hexSession(1) && sessions[1] == hexSession(2),
                  "each operation signs its own challenge")
        } catch {
            check(false, "register twice: unexpected error")
        }

        // 结果类型。
        do {
            let stub = StubTransport([ticket(.lookup), status()])
            let result = await outcome("lookup") { try await stubClient(phone, stub).lookup() }
            check(result == .online(leaseExpiresAtMs: lease), "lookup online")
        }
        do {
            let stub = StubTransport([ticket(.register), status()])
            let result = await outcome("register") { try await stubClient(mac, stub).register() }
            check(result == .registered(leaseExpiresAtMs: lease), "register online without call")
        }
        do {
            let stub = StubTransport([ticket(.offline), status(online: false, lease: 0)])
            let result = await outcome("offline") { try await stubClient(mac, stub).goOffline() }
            check(result == .offline, "offline result")
        }
        do {
            let stub = StubTransport([ticket(.lookup), status(online: false, lease: 0)])
            let result = await outcome("lookup offline") { try await stubClient(phone, stub).lookup() }
            check(result == .offline, "lookup offline result")
        }
        do {
            let stub = StubTransport([ticket(.dial),
                                      "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs)}"])
            let result = await outcome("dial") { try await stubClient(phone, stub).dial() }
            check(result == .dialed(call), "dial result")
        }

        // 快照：带对端 packet，字节原样保留，角色是对端。
        let message = Data("{\"sdp\":\"v=0\"}".utf8), signature = Data((0..<70).map { UInt8($0) })
        let snapshot = "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"packet\":" +
            packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, message: message, signature: signature) + "}"
        let snapshotStub = StubTransport([ticket(.lookup), status(call: snapshot)])
        let snapshotResult = await outcome("snapshot") { try await stubClient(phone, snapshotStub).lookup(expecting: call) }
        if case .snapshot(let seen, let description)? = snapshotResult {
            check(seen == call, "snapshot call")
            check(description.role == .mac && description.session == call.session &&
                  description.expiresAtMs == call.expiresAtMs, "snapshot description binding")
            check(description.message == message && description.signature == signature, "snapshot keeps raw bytes")
            check(description.packet.message == message && description.packet.signature == signature,
                  "snapshot converts to a signed description packet")
        } else {
            check(false, "snapshot with peer packet")
        }
        let macSnapshot = "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"packet\":" +
            packetJSON(role: .phone, session: call.session, expiresAt: call.expiresAtMs, message: message, signature: signature) + "}"
        let macSnapshotStub = StubTransport([ticket(.register), status(call: macSnapshot)])
        let macSnapshotResult = await outcome("mac snapshot") { try await stubClient(mac, macSnapshotStub).register(expecting: call) }
        if case .snapshot(_, let description)? = macSnapshotResult {
            check(description.role == .phone, "mac snapshot sees the phone role as peer")
        } else {
            check(false, "mac register snapshot")
        }

        // 非法响应。
        let malformed: [(String, String)] = [
            ("not json", "ok"),
            ("empty body", ""),
            ("top-level array", "[1]"),
            ("top-level string", "\"online\""),
            ("trailing content", status() + " x"),
            ("missing call", "{\"online\":true,\"expiresAt\":\(lease)}"),
            ("extra field", status().dropLast() + ",\"extra\":1}"),
            ("duplicate key", "{\"online\":true,\"online\":false,\"expiresAt\":\(lease),\"call\":null}"),
            ("expiresAt as string", "{\"online\":true,\"expiresAt\":\"\(lease)\",\"call\":null}"),
            ("expiresAt as fraction", "{\"online\":true,\"expiresAt\":\(lease).5,\"call\":null}"),
            ("expiresAt as exponent", "{\"online\":true,\"expiresAt\":1e3,\"call\":null}"),
            ("expiresAt leading zero", "{\"online\":true,\"expiresAt\":0\(lease),\"call\":null}"),
            ("expiresAt out of range", "{\"online\":true,\"expiresAt\":99999999999999999999,\"call\":null}"),
            ("online as number", "{\"online\":1,\"expiresAt\":\(lease),\"call\":null}"),
            ("call as string", "{\"online\":true,\"expiresAt\":\(lease),\"call\":\"none\"}"),
            ("online with expired lease", status(lease: now)),
            ("offline with lease", status(online: false, lease: 1)),
            ("offline with call", status(online: false, lease: 0, call: "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"packet\":null}")),
            ("call missing packet", status(call: "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs)}")),
            ("call extra field", status(call: "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"packet\":null,\"x\":1}")),
            ("call session not hex", status(call: "{\"session\":\"zz\",\"expiresAt\":\(call.expiresAtMs),\"packet\":null}")),
            ("call session uppercase", status(call: "{\"session\":\"\(call.session.uppercased())\",\"expiresAt\":\(call.expiresAtMs),\"packet\":null}")),
            ("packet own role", status(call: callWith(packetJSON(role: .phone, session: call.session, expiresAt: call.expiresAtMs)))),
            ("packet unknown role", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs).replacingOccurrences(of: "\"role\":\"mac\"", with: "\"role\":\"tablet\"")))),
            ("packet protocol", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, protocolID: "vcdirect/2")))),
            ("packet session", status(call: callWith(packetJSON(role: .mac, session: hexSession(3), expiresAt: call.expiresAtMs)))),
            ("packet expiresAt", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs + 1)))),
            ("packet extra field", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs).dropLast() + ",\"x\":1}"))),
            ("packet signature too long", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, signature: Data(repeating: 1, count: 73))))),
            ("packet signature too short", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, signature: Data(repeating: 1, count: 7))))),
            ("packet message empty", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, message: Data())))),
            ("packet message too large", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, message: Data(repeating: 9, count: 131_073))))),
            ("packet signature not base64", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs).replacingOccurrences(of: "\"signature\":\"", with: "\"signature\":\"*")))),
            ("packet message not canonical base64", status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs, message: Data([0])).replacingOccurrences(of: "\"message\":\"AA==\"", with: "\"message\":\"AB==\"")))),
            ("packet missing field", status(call: callWith("{\"protocol\":\"vcdirect/1\",\"role\":\"mac\",\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs),\"signature\":\"AQID\"}"))),
        ]
        for (label, body) in malformed {
            let stub = StubTransport([ticket(.lookup), body])
            let client = try? stubClient(phone, stub)
            await expectError(.malformedResponse, "malformed: \(label)") { _ = try await client!.lookup() }
            check(stub.requests.count == 2, "malformed: \(label) used two requests")
        }
        let responses: [(String, RendezvousHTTPResponse)] = [
            ("status 201", StubTransport.reply(201, "application/json", status())),
            ("status 500", StubTransport.reply(500, "application/json", status())),
            ("status 302", StubTransport.reply(302, "application/json", status())),
            ("text/html", StubTransport.reply(200, "text/html", status())),
            ("missing content type", StubTransport.reply(200, nil, status())),
            ("content type with charset", StubTransport.reply(200, "Application/JSON; charset=utf-8", status())),
            ("invalid utf-8", RendezvousHTTPResponse(status: 200, contentType: "application/json", body: Data([0x7B, 0xFF, 0x7D]))),
        ]
        do {
            // Mac 收到自己角色的 packet：不是对端描述。
            let own = StubTransport([ticket(.register), status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs)))])
            let client = try? stubClient(mac, own)
            await expectError(.malformedResponse, "malformed: mac receives its own role") { _ = try await client!.register() }
        }
        for (label, response) in responses {
            let stub = StubTransport([StubTransport.reply(200, "application/json", ticket(.lookup)), response])
            let client = try? stubClient(phone, stub)
            if label == "content type with charset" {
                let result = await outcome(label, { try await client!.lookup() })
                check(result == .online(leaseExpiresAtMs: lease), "content type with charset accepted")
            } else {
                await expectError(.malformedResponse, "response: \(label)") { _ = try await client!.lookup() }
            }
        }

        // 服务端 400 的固定错误。
        for (code, expected) in [("busy", RendezvousError.busy), ("offline", .peerOffline),
                                 ("too-many-challenges", .tooManyChallenges), ("rejected", .rejected)] {
            let stub = StubTransport([StubTransport.reply(200, "application/json", ticket(.dial)),
                                         StubTransport.reply(400, "application/json", "{\"error\":\"\(code)\"}")])
            let client = try? stubClient(phone, stub)
            await expectError(expected, "server error: \(code)") { _ = try await client!.dial() }
        }
        for (label, body) in [("unknown code", "{\"error\":\"teapot\"}"), ("not json", "busy"),
                              ("duplicate code", "{\"error\":\"busy\",\"error\":\"offline\"}"),
                              ("extra field", "{\"error\":\"busy\",\"x\":1}"), ("empty", "")] {
            let stub = StubTransport([StubTransport.reply(200, "application/json", ticket(.dial)),
                                         StubTransport.reply(400, "application/json", body)])
            let client = try? stubClient(phone, stub)
            await expectError(.malformedResponse, "server error: \(label)") { _ = try await client!.dial() }
        }
        let transportFailure = StubTransport([StubTransport.reply(200, "application/json", ticket(.lookup))])
        let transportClient = try? stubClient(phone, transportFailure)
        await expectError(.transport, "transport failure") { _ = try await transportClient!.lookup() }

        // 挑战：角色、操作、格式、时限。
        for (label, text, expected) in [
            ("role mismatch", ticket(.lookup, role: .mac), RendezvousError.challengeMismatch),
            ("action mismatch", ticket(.lookup).replacingOccurrences(of: "\"action\":\"lookup\"", with: "\"action\":\"dial\""), .challengeMismatch),
            ("unknown role", ticket(.lookup).replacingOccurrences(of: "\"role\":\"phone\"", with: "\"role\":\"tablet\""), .malformedResponse),
            ("unknown action", ticket(.lookup).replacingOccurrences(of: "\"action\":\"lookup\"", with: "\"action\":\"poll\""), .malformedResponse),
            ("session short", ticket(.lookup, session: String(hexSession().dropLast())), .malformedResponse),
            ("session uppercase", ticket(.lookup, session: hexSession().uppercased()), .malformedResponse),
            ("missing action", ticket(.lookup).replacingOccurrences(of: ",\"action\":\"lookup\"", with: ""), .malformedResponse),
            ("extra field", ticket(.lookup).dropLast() + ",\"x\":1}", .malformedResponse),
            ("expiresAt as string", ticket(.lookup).replacingOccurrences(of: "\"expiresAt\":\(now + 15_000)", with: "\"expiresAt\":\"1\""), .malformedResponse),
            ("expires at now", ticket(.lookup, expiresAt: now), .challengeExpired),
            ("already expired", ticket(.lookup, expiresAt: now - 1), .challengeExpired),
            ("beyond lifetime", ticket(.lookup, expiresAt: now + PresenceRules.challengeLifetimeMs + 1), .clockAnomaly),
        ] {
            let stub = StubTransport([text])
            let client = try? stubClient(phone, stub)
            await expectError(expected, "challenge: \(label)") { _ = try await client!.lookup() }
            check(stub.requests.count == 1, "challenge: \(label) signs nothing")
        }
        for (role, operation, label) in [(PresenceRole.mac, PresenceOperation.register, "mac register"),
                                         (PresenceRole.mac, PresenceOperation.offline, "mac offline"),
                                         (PresenceRole.phone, PresenceOperation.lookup, "phone lookup"),
                                         (PresenceRole.phone, PresenceOperation.dial, "phone dial")] {
            let reply = operation == .dial ? "{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAtMs)}" : status()
            let stub = StubTransport([ticket(operation), reply])
            let client = try? stubClient(role == .mac ? mac : phone, stub)
            _ = await outcome(label, { try await (operation == .register ? client!.register()
                                                     : operation == .offline ? client!.goOffline()
                                                     : operation == .lookup ? client!.lookup() : client!.dial()) })
            check(stub.requests.count == 2, "\(label) accepted by the server role")
        }
        do {
            let stub = StubTransport([ticket(.lookup), status()])
            let client = try? stubClient(phone, stub, nowMs: -1)
            await expectError(.clockAnomaly, "invalid clock") { _ = try await client!.lookup() }
            check(stub.requests.isEmpty, "invalid clock sends nothing")
        }

        // 身份不匹配：现有签名入口拒绝，且不发送任何签名请求。
        func identity(_ label: String, side: Side, target: RendezvousTarget, expected: PresenceError) async {
            let stub = StubTransport([ticket(.lookup), status()])
            let client = try? RendezvousClient(endpoint: endpoint, routeID: route, signer: side.signer, target: target,
                                               nowMs: { now }, testLoopbackPort: 54321, transport: stub)
            await expectError(.presence(expected), "identity: \(label)") { _ = try await client!.lookup() }
            check(stub.requests.count == 1, "identity: \(label) sends no signed request")
        }
        await identity("mac performs lookup", side: mac, target: mac.target, expected: .operationNotAllowed)
        await identity("unknown peer", side: phone, target: RendezvousTarget(peerID: "mac-2", peerFingerprint: phone.peerKey.fingerprint,
                                                                            pairedAtMs: pairedAt), expected: .peerNotFound)
        await identity("fingerprint mismatch", side: phone, target: RendezvousTarget(peerID: "mac-1", peerFingerprint: Data(repeating: 3, count: 32),
                                                                                    pairedAtMs: pairedAt), expected: .peerKeyChanged)
        await identity("pairing time mismatch", side: phone, target: RendezvousTarget(peerID: "mac-1", peerFingerprint: phone.peerKey.fingerprint,
                                                                                      pairedAtMs: pairedAt + 1), expected: .pairingChanged)
        do {
            let revoked = try makeSide(role: .phone, key: phone.key, peerID: "mac-1", peerKey: mac.publicKey)
            try revoked.peers.revoke(peerID: "mac-1", atMs: now)
            await identity("revoked peer", side: revoked, target: revoked.target, expected: .peerRevoked)
            let store = MemoryKeyStore(P256.Signing.PrivateKey())
            let other = try DeviceKey(label: label, store: store)
            let changed = Side(role: .phone, key: phone.key, publicKey: phone.publicKey, deviceKey: other, peers: revoked.peers,
                               signer: PresenceSigner(role: .phone, localKey: phone.publicKey, key: other, peers: revoked.peers),
                               peerID: "mac-1", peerKey: mac.publicKey, pairedAtMs: pairedAt)
            await identity("local key changed", side: changed, target: changed.target, expected: .localKeyChanged)
        } catch {
            check(false, "identity: revoked setup")
        }

        // 呼叫期限与等待的呼叫。
        do {
            let snapshotReply = status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs)))
            let stub = StubTransport([ticket(.lookup), snapshotReply, ticket(.lookup), snapshotReply, ticket(.lookup), snapshotReply])
            let client = try? stubClient(phone, stub)
            await expectError(.callMismatch, "expecting another session") {
                _ = try await client!.lookup(expecting: RendezvousCall(session: hexSession(4), expiresAtMs: call.expiresAtMs))
            }
            await expectError(.callMismatch, "expecting another expiry") {
                _ = try await client!.lookup(expecting: RendezvousCall(session: call.session, expiresAtMs: call.expiresAtMs + 1))
            }
            let result = await outcome("expecting the same call", { try await client!.lookup(expecting: call) })
            if case .snapshot(let seen, _)? = result { check(seen == call, "expecting the same call returns it") }
            else { check(false, "expecting the same call returns it") }
        }
        do {
            let stub = StubTransport([ticket(.dial), "{\"session\":\"\(call.session)\",\"expiresAt\":\(now)}"])
            let client = try? stubClient(phone, stub)
            await expectError(.callExpired, "dial already expired") { _ = try await client!.dial() }
        }
        do {
            let stub = StubTransport([ticket(.lookup), status(call: callWith(packetJSON(role: .mac, session: call.session, expiresAt: call.expiresAtMs)))])
            let client = try? stubClient(phone, stub)
            await expectError(.invalidRequest, "expecting an invalid call") {
                _ = try await client!.lookup(expecting: RendezvousCall(session: "x", expiresAtMs: call.expiresAtMs))
            }
            check(stub.requests.isEmpty, "invalid expectation sends nothing")
        }

        // 提交本端已签名描述。
        let body = Data("{\"sdp\":\"v=0\"}".utf8), own = Data(repeating: 5, count: 64)
        do {
            let stub = StubTransport(["{\"accepted\":true}"])
            let client = try stubClient(mac, stub)
            let packet = SignedDescription.Packet(message: body, signature: own)
            await expectError(.callExpired, "submit expired call") {
                try await client.submit(packet, call: RendezvousCall(session: call.session, expiresAtMs: now))
            }
            do {
                try await client.submit(packet, call: call)
                check(stub.requests.count == 1, "submit accepted")
                if let fields = object(RendezvousJSONParser.parse(stub.requests[0].httpBody ?? Data())),
                   case .string(let action)? = fields["action"], let sent = object(fields["packet"]) {
                    check(fields.count == 3 && action == "signal", "submit action")
                    check(string(sent["protocol"]) == PresenceRules.protocolID && string(sent["role"]) == "mac" &&
                          string(sent["session"]) == call.session && integer(sent["expiresAt"]) == call.expiresAtMs,
                          "submit binding")
                    check(string(sent["message"]).flatMap { Data(base64Encoded: $0) } == body &&
                          string(sent["signature"]).flatMap { Data(base64Encoded: $0) } == own, "submit sends the signed bytes unchanged")
                } else {
                    check(false, "submit body parses")
                }
            } catch {
                check(false, "submit: unexpected error")
            }
        } catch {
            check(false, "submit setup: unexpected error")
        }
        for (label, text) in [("false", "{\"accepted\":false}"), ("missing", "{}"), ("number", "{\"accepted\":1}"),
                              ("extra", "{\"accepted\":true,\"x\":1}"), ("string", "{\"accepted\":\"true\"}")] {
            let stub = StubTransport([text])
            let client = try? stubClient(mac, stub)
            await expectError(.notAccepted, "submit: \(label)") {
                try await client!.submit(SignedDescription.Packet(message: body, signature: own), call: call)
            }
        }
        for (label, packet) in [
            ("empty message", SignedDescription.Packet(message: Data(), signature: own)),
            ("message too large", SignedDescription.Packet(message: Data(repeating: 1, count: 131_073), signature: own)),
            ("signature too long", SignedDescription.Packet(message: body, signature: Data(repeating: 1, count: 73))),
            ("signature too short", SignedDescription.Packet(message: body, signature: Data(repeating: 1, count: 7))),
        ] {
            let stub = StubTransport(["{\"accepted\":true}"])
            let client = try? stubClient(mac, stub)
            await expectError(.invalidRequest, "submit: \(label)") { try await client!.submit(packet, call: call) }
            check(stub.requests.isEmpty, "submit: \(label) sends nothing")
        }
        do {
            let stub = StubTransport(["{\"accepted\":true}"])
            let client = try? stubClient(mac, stub)
            await expectError(.invalidRequest, "submit: invalid call") {
                try await client!.submit(SignedDescription.Packet(message: body, signature: own),
                                         call: RendezvousCall(session: "short", expiresAtMs: call.expiresAtMs))
            }
        }
        do {
            // 上限边界：最大的 message 仍不超过服务端请求上限。
            let stub = StubTransport(["{\"accepted\":true}"])
            let client = try? stubClient(mac, stub)
            let largest = SignedDescription.Packet(message: Data(repeating: 1, count: 131_072), signature: own)
            do {
                try await client!.submit(largest, call: call)
                let size = stub.requests.first?.httpBody?.count ?? 0
                check(size > 174_000 && size <= RendezvousRules.maxRequestBytes, "largest description fits the request limit")
            } catch {
                check(false, "largest description: unexpected error")
            }
        }
    }

    static func callWith(_ packet: String) -> String {
        "{\"session\":\"\(hexSession(9))\",\"expiresAt\":\(now + 30_000),\"packet\":\(packet)}"
    }

    // MARK: 三、回环 URLSession

    /// 本机回环 HTTP 替身：随机端口，按完整请求返回固定响应。返回 nil 表示不响应。
    final class LoopbackStub: @unchecked Sendable {
        private let listener: NWListener
        private let queue = DispatchQueue(label: "rendezvous-client-check.loopback")
        private let lock = NSLock()
        private let reply: @Sendable (Data) -> Data?
        private var seen: [Data] = []
        private var connections: [NWConnection] = []
        private var portValue: UInt16 = 0
        var port: UInt16 { lock.lock(); defer { lock.unlock() }; return portValue }
        var requests: [Data] { lock.lock(); defer { lock.unlock() }; return seen }
        var count: Int { requests.count }

        init(_ reply: @escaping @Sendable (Data) -> Data?) throws {
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
            listener = try NWListener(using: parameters)
            self.reply = reply
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready, .failed, .cancelled: ready.signal()
                default: break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                guard let self else { connection.cancel(); return }
                self.lock.lock()
                self.connections.append(connection)
                self.lock.unlock()
                self.serve(connection)
            }
            listener.start(queue: queue)
            guard ready.wait(timeout: .now() + 5) == .success, let bound = listener.port?.rawValue, bound != 0 else {
                listener.cancel()
                throw Failure.setup
            }
            lock.lock()
            portValue = bound
            lock.unlock()
        }

        func stop() {
            listener.cancel()
            lock.lock()
            let open = connections
            connections = []
            lock.unlock()
            for connection in open { connection.cancel() }
        }

        static func response(_ status: Int = 200, _ type: String = "application/json", _ body: Data,
                             extra: String = "") -> Data {
            let head = "HTTP/1.1 \(status) X\r\nContent-Type: \(type)\r\nContent-Length: \(body.count)\r\n" +
                "Connection: close\r\n\(extra)\r\n"
            return Data(head.utf8) + body
        }

        /// 读满请求头和 Content-Length 指定的正文后返回整个请求。
        static func complete(_ buffer: Data) -> Data? {
            guard let headerEnd = buffer.range(of: Data("\r\n\r\n".utf8)) else { return nil }
            let head = String(decoding: buffer[buffer.startIndex..<headerEnd.lowerBound], as: UTF8.self).lowercased()
            var length = 0
            for line in head.split(separator: "\r\n") where line.hasPrefix("content-length:") {
                length = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
            }
            guard buffer.count >= headerEnd.upperBound - buffer.startIndex + length else { return nil }
            return buffer
        }

        private func serve(_ connection: NWConnection) {
            connection.start(queue: queue)
            var buffer = Data()
            func receive() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
                    guard let self, error == nil else { connection.cancel(); return }
                    buffer.append(data ?? Data())
                    guard let request = LoopbackStub.complete(buffer) else {
                        if isComplete { connection.cancel() } else { receive() }
                        return
                    }
                    self.lock.lock()
                    self.seen.append(request)
                    self.lock.unlock()
                    if let response = self.reply(request) {
                        connection.send(content: response, completion: .contentProcessed { _ in connection.cancel() })
                    } else if isComplete {
                        connection.cancel()
                    }
                }
            }
            receive()
        }
    }

    /// 按请求里的 action 返回挑战或在线状态。
    static func responder() -> @Sendable (Data) -> Data? {
        let session = hexSession(5)
        return { request in
            let text = String(decoding: request, as: UTF8.self)
            let body = text.contains("\"action\":\"challenge\"")
                ? "{\"session\":\"\(session)\",\"role\":\"mac\",\"action\":\"register\",\"expiresAt\":\(now + 15_000)}"
                : RendezvousClientCheck.status()
            return LoopbackStub.response(200, "application/json", Data(body.utf8))
        }
    }

    static func loopbackChecks() async {
        guard let pair = ok("pair", { try makePair() }) else { return }
        func client(_ stub: LoopbackStub, timeout: TimeInterval = 5) throws -> RendezvousClient {
            try RendezvousClient(endpoint: URL(string: "http://127.0.0.1:\(stub.port)/v1")!, routeID: route,
                                 signer: pair.mac.signer, target: pair.mac.target, nowMs: { now },
                                 timeoutSeconds: timeout, testLoopbackPort: stub.port)
        }
        func sanitize(_ label: String, _ error: RendezvousError, _ stub: LoopbackStub) {
            let text = "\(error)"
            check(!text.contains("127.0.0.1") && !text.contains("\(stub.port)") && !text.contains(route) &&
                  !text.contains("http"), "\(label): error carries no endpoint or route")
        }

        // 正常往返：真实 URLSession，核对线上请求。
        do {
            let stub = try LoopbackStub(responder())
            defer { stub.stop() }
            let result = await outcome("loopback register", { try await client(stub).register() })
            check(result == .registered(leaseExpiresAtMs: lease), "loopback register")
            check(stub.count == 2, "loopback register used two requests")
            if let request = stub.requests.first {
                let text = String(decoding: request, as: UTF8.self)
                check(text.hasPrefix("POST /v1 HTTP/1.1\r\n"), "loopback request line")
                check(text.lowercased().contains("\r\nhost: 127.0.0.1:\(stub.port)\r\n"), "loopback host header")
                check(text.lowercased().contains("\r\ncontent-type: application/json\r\n"), "loopback content type")
                check(!text.lowercased().contains("\r\norigin:"), "loopback sends no origin")
                check(!text.lowercased().contains("\r\ncontent-encoding:"), "loopback sends no content encoding")
            }
        } catch {
            check(false, "loopback register: setup")
        }

        // 重定向不跟随：目标替身收不到任何连接。
        do {
            let target = try LoopbackStub(responder())
            defer { target.stop() }
            let source = try LoopbackStub { _ in
                LoopbackStub.response(302, "text/html", Data(), extra: "Location: http://127.0.0.1:\(target.port)/v1\r\n")
            }
            defer { source.stop() }
            do {
                _ = try await client(source).register()
                check(false, "redirect: expected failure")
            } catch let error as RendezvousError {
                check(error == .malformedResponse, "redirect rejected")
                sanitize("redirect", error, source)
            } catch {
                check(false, "redirect: unexpected error")
            }
            check(source.count == 1, "redirect request reached the source")
            check(target.count == 0, "redirect was not followed")
        } catch {
            check(false, "redirect: setup")
        }

        // 超长响应：读到上限立即停止。
        do {
            let stub = try LoopbackStub { _ in
                let body = Data("{\"error\":\"\(String(repeating: "a", count: 200_000))\"}".utf8)
                return LoopbackStub.response(200, "application/json", body)
            }
            defer { stub.stop() }
            await expectError(.responseTooLarge, "oversized response") { _ = try await client(stub).register() }
        } catch {
            check(false, "oversized response: setup")
        }

        // 超时：服务端接受连接后不响应。
        do {
            let stub = try LoopbackStub { _ in nil }
            defer { stub.stop() }
            let started = Date()
            await expectError(.transport, "timeout") { _ = try await client(stub, timeout: 1).register() }
            let elapsed = Date().timeIntervalSince(started)
            check(elapsed >= 0.9 && elapsed < 15, "timeout bounded")
        } catch {
            check(false, "timeout: setup")
        }

        // 连接被直接断开。
        do {
            let stub = try LoopbackStub { _ in Data() }
            defer { stub.stop() }
            await expectError(.transport, "connection closed") { _ = try await client(stub).register() }
        } catch {
            check(false, "connection closed: setup")
        }

        // 响应类型不符。
        do {
            let stub = try LoopbackStub { _ in
                LoopbackStub.response(200, "text/html", Data("<html></html>".utf8))
            }
            defer { stub.stop() }
            await expectError(.malformedResponse, "html response") { _ = try await client(stub).register() }
        } catch {
            check(false, "html response: setup")
        }
    }

    // MARK: 四、与真实 /v1 联调

    /// 通过管道启动 test/rtc-service.js（只给它两个合成公钥），不落盘、不打印任何管道内容。
    final class NodeService {
        private let process = Process()
        private let input = Pipe()
        private let output = Pipe()
        let url: URL
        let routeID: String

        init(mac: DeviceKeyPublic, phone: DeviceKeyPublic) throws {
            guard FileManager.default.fileExists(atPath: "test/rtc-service.js") else { throw Failure.setup }
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["node", "test/rtc-service.js"]
            process.standardInput = input
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            try input.fileHandleForWriting.write(contentsOf: mac.x963 + phone.x963)
            let pipe = output.fileHandleForReading
            var data = Data()
            while data.count < 200 {
                guard let byte = pipe.readData(ofLength: 1).first else { throw Failure.server }
                if byte == 10 { break }
                data.append(byte)
            }
            let parts = String(decoding: data, as: UTF8.self).split(separator: " ")
            guard parts.count == 2, let url = URL(string: String(parts[0])), let port = url.port,
                  RendezvousClient.isValidEndpoint(url, testLoopbackPort: UInt16(port))
            else { throw Failure.server }
            self.url = url
            routeID = String(parts[1])
        }

        func stop() {
            try? input.fileHandleForWriting.close()
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
        }
    }

    static func syntheticSDP(_ fingerprint: String, setup: String, port: Int) -> String {
        [
            "v=0",
            "o=- 1 1 IN IP4 127.0.0.1",
            "s=-",
            "t=0 0",
            "a=group:BUNDLE 0",
            "a=msid-semantic: WMS",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
            "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:abcd",
            "a=ice-pwd:abcdefghijklmnopqrstuv",
            "a=ice-options:trickle",
            "a=fingerprint:sha-256 " + fingerprint,
            "a=setup:" + setup,
            "a=mid:0",
            "a=sctp-port:5000",
            "a=max-message-size:262144",
            "a=candidate:1 1 udp 2130706431 127.0.0.1 \(port) typ host",
            "a=end-of-candidates",
            "",
        ].joined(separator: "\r\n")
    }

    @MainActor static func serviceChecks() async {
        let realNow: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
        // 联调用真实时间，配对时间取一天前：签名入口要求当前时间不早于配对时间。
        guard let pair = ok("pair", { try makePair(pairedAtMs: realNow() - 86_400_000) }) else { return }
        let mac = pair.mac, phone = pair.phone
        let service: NodeService
        do {
            service = try NodeService(mac: mac.publicKey, phone: phone.publicKey)
        } catch {
            check(false, "service: could not start test/rtc-service.js from the project root")
            return
        }
        defer { service.stop() }
        func make(_ side: Side) throws -> RendezvousClient {
            try RendezvousClient(endpoint: service.url, routeID: service.routeID, signer: side.signer,
                                 target: side.target, nowMs: realNow, timeoutSeconds: 5,
                                 testLoopbackPort: UInt16(service.url.port!))
        }
        do {
            let macClient = try make(mac), phoneClient = try make(phone)

            // Mac 登记，手机查询在线。
            let registered = await outcome("service register", { try await macClient.register() })
            guard case .registered(let lease)? = registered else {
                check(false, "service: mac registered")
                return
            }
            check(lease > realNow() && lease <= realNow() + 90_000, "service: lease within 90 seconds")
            let online = await outcome("service lookup", { try await phoneClient.lookup() })
            if case .online(let seen)? = online { check(seen == lease, "service: phone sees the same lease") }
            else { check(false, "service: phone sees mac online") }

            // 手机拨号；再次拨号得到忙线。
            let dialed = await outcome("service dial", { try await phoneClient.dial() })
            guard case .dialed(let call)? = dialed else {
                check(false, "service: phone dialed")
                return
            }
            check(PresenceRules.isValidSession(call.session) && call.expiresAtMs > realNow() &&
                  call.expiresAtMs <= realNow() + 30_000, "service: dial deadline within 30 seconds")
            await expectError(.busy, "service: second dial") { _ = try await phoneClient.dial() }

            // Mac 轮询到待接来电。
            let incoming = await outcome("service incoming", { try await macClient.register() })
            check(incoming == .incoming(call), "service: mac sees the pending call")

            // Mac 提交已由 SignedDescription 签名的 offer。
            let nowMs = UInt64(max(0, realNow()))
            let macSigned = try SignedDescription(role: .mac, mac: mac.publicKey, phone: phone.publicKey,
                                                 session: call.session, expiresAt: UInt64(call.expiresAtMs),
                                                 now: { nowMs }, signer: mac.sign)
            let phoneSigned = try SignedDescription(role: .phone, mac: mac.publicKey, phone: phone.publicKey,
                                                    session: call.session, expiresAt: UInt64(call.expiresAtMs),
                                                    now: { nowMs }, signer: phone.sign)
            let offer = syntheticSDP(String(repeating: "11:", count: 31) + "11", setup: "actpass", port: 50001)
            let offerPacket = try macSigned.send(offer)
            do { try await macClient.submit(offerPacket, call: call) }
            catch { check(false, "service: mac offer accepted") }

            // 手机轮询到带 offer 的快照；未验签的描述必须由 SignedDescription 验签。
            let phoneSnapshot = await outcome("service phone snapshot", { try await phoneClient.lookup(expecting: call) })
            guard case .snapshot(let seenCall, let offerDescription)? = phoneSnapshot else {
                check(false, "service: phone received the offer snapshot")
                return
            }
            check(seenCall == call, "service: snapshot call matches the dial")
            check(offerDescription.role == .mac && offerDescription.message == offerPacket.message &&
                  offerDescription.signature == offerPacket.signature, "service: offer bytes preserved")
            check((try? phoneSigned.receive(offerDescription.packet)) == offer, "service: offer verifies")
            let tampered = SignedDescription.Packet(message: Data(offerDescription.message.dropLast()) + Data([0x20]),
                                                    signature: offerDescription.signature)
            let tamperCheck = try SignedDescription(role: .phone, mac: mac.publicKey, phone: phone.publicKey,
                                                    session: call.session, expiresAt: UInt64(call.expiresAtMs),
                                                    now: { nowMs }, signer: phone.sign)
            do {
                _ = try tamperCheck.receive(tampered)
                check(false, "service: tampered offer rejected")
            } catch let error as SignedDescription.Failure {
                check(error == .authentication, "service: tampered offer rejected")
            } catch {
                check(false, "service: tampered offer rejected")
            }
            do {
                _ = try phoneSigned.receive(offerDescription.packet)
                check(false, "service: repeated offer rejected")
            } catch let error as SignedDescription.Failure {
                check(error == .wrongStep, "service: repeated offer rejected")
            } catch {
                check(false, "service: repeated offer rejected")
            }
            check((try? SignedDescription(role: .phone, mac: mac.publicKey, phone: phone.publicKey,
                                          session: hexSession(6), expiresAt: UInt64(call.expiresAtMs),
                                          now: { nowMs }, signer: phone.sign).receive(offerDescription.packet)) == nil,
                  "service: offer is bound to its session")

            // 手机提交 answer；Mac 轮询到带 answer 的快照。
            let answer = syntheticSDP(String(repeating: "22:", count: 31) + "22", setup: "active", port: 50002)
            let answerPacket = try phoneSigned.send(answer)
            do { try await phoneClient.submit(answerPacket, call: call) }
            catch { check(false, "service: phone answer accepted") }
            let macSnapshot = await outcome("service mac snapshot", { try await macClient.register(expecting: call) })
            guard case .snapshot(_, let answerDescription)? = macSnapshot else {
                check(false, "service: mac received the answer snapshot")
                return
            }
            check(answerDescription.role == .phone && (try? macSigned.receive(answerDescription.packet)) == answer,
                  "service: answer verifies")
            // 同一份 answer 重放提交：服务端按签名会话拒绝。
            await expectError(.rejected, "service: replayed answer") { try await macClient.submit(answerPacket, call: call) }

            // 下线后手机查到离线，拨号得到 offline。
            let offline = await outcome("service offline", { try await macClient.goOffline() })
            check(offline == .offline, "service: mac offline")
            check(await outcome("service lookup offline", { try await phoneClient.lookup() }) == .offline,
                  "service: phone sees mac offline")
            await expectError(.peerOffline, "service: dial while offline") { _ = try await phoneClient.dial() }

            let host = RendezvousFlow(macClient), caller = RendezvousFlow(phoneClient)
            let available = try await host.poll()
            check(available == .available, "flow register")
            let first = try await caller.dial()
            let ring = try await host.poll(), repeatRing = try await host.poll()
            check(ring == .incoming(first) && repeatRing == .waiting, "ring once")
            // Deliver the offer only after the phone has observed the pending slot.
            let other = RendezvousFlow(phoneClient)
            let unsolicited = try await other.poll()
            check(unsolicited == .waiting && other.call == nil, "never adopt someone else's dial")
            var waits = 0
            let verified = try await caller.waitForDescription(first) { duration in
                waits += 1
                check(duration == .milliseconds(250),"waiting for offer")
                try await host.submit(offer,for:first)
            }
            let unsolicitedOffer = try await other.poll()
            check(unsolicitedOffer == .waiting && other.call == nil, "never adopt someone else's offer")
            let repeated = try await caller.poll()
            check(waits == 1 && verified == offer && repeated == .waiting, "offer verified once")
            try await caller.submit(answer,for:first)
            let verifiedAnswer = try await host.poll()
            check(verifiedAnswer == .verified(first,answer), "answer verified")
            try await host.claim(first)
            try await caller.claim(first)
            check(host.isCurrent(first) && caller.isCurrent(first), "claimed")
            try await caller.stop()
            check(!caller.isCurrent(first), "local stop is immediate")
            await expectError(.callMismatch, "missing call after hangup") {
                _ = try await macClient.register(expecting:first)
            }
            host.invalidate()
            let cancelledID = try await caller.dial()
            let pendingAnswer = Task { @MainActor in
                try await caller.waitForDescription(cancelledID) { _ in
                    withUnsafeCurrentTask { $0?.cancel() }
                    try Task.checkCancellation()
                }
            }
            do {
                _ = try await pendingAnswer.value
                check(false,"cancelled answer wait succeeded")
            } catch is CancellationError {
                let afterCancel = try await host.poll()
                check(afterCancel == .available && caller.call == nil,"cancelled wait releases remote slot")
            }
            let interrupted = try await caller.dial()
            _ = try await host.waitForIncoming()
            try await host.submit(offer,for:interrupted)
            await expectError(.invalidRequest,"abort Mac answer wait") {
                _ = try await host.waitForDescription(interrupted) { _ in throw RendezvousError.invalidRequest }
            }
            caller.invalidate()
            let cleared = try await host.poll()
            check(cleared == .available,"failed answer wait releases offer")
            let second = try await caller.dial()
            let next = try await host.poll()
            check(next == .incoming(second) && first != second, "redial has fresh identity")
            host.invalidate()
            let stale = try await host.poll()
            check(stale == .waiting && host.call == nil, "local rejection suppresses old ring")
            try await caller.stop()
            let third = try await caller.dial()
            _ = try await host.poll()
            try await host.submit(offer,for:third)
            _ = try await caller.poll()
            try await caller.submit(answer,for:third)
            _ = try await host.poll()
            try await host.stop()
            await expectError(.callMismatch, "hangup before channel handoff") {
                try await caller.claim(third)
            }
            check(!caller.isCurrent(third), "stale channel rejected")
            let fourth = try await caller.dial()
            _ = try await host.poll()
            try await host.submit(offer,for:fourth)
            _ = try await caller.poll()
            try await caller.submit(answer,for:fourth)
            _ = try await host.poll()
            try await host.claim(fourth)
            _ = try mac.peers.revoke(peerID:mac.peerID,atMs:realNow())
            check(!host.isCurrent(fourth) && host.call == nil, "revocation invalidates active grant")
        } catch {
            check(false, "service: unexpected failure")
        }
    }
}
