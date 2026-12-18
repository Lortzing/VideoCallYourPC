import Foundation
import CryptoKit

// RouteEnrollment 的合成检查：内存登记服务替身、内存软件密钥、临时目录。
// 不联网、不用真机、不读真实钥匙串、不打印挑战、路由、端点、指纹或密钥；失败只报固定阶段名。
// 编译（-DLOOPBACK 只是让 Link.swift 不引用界面文件里的地址筛选；本检查不创建任何配对通道）：
// swiftc -DLOOPBACK -parse-as-library native/{Link,DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,PairingWire,PairingHandshake,PairingRegistration,PairingTransport,PairingSession,PairedRouteStore,RouteEnrollment}.swift \
//   test/RouteEnrollmentCheck.swift -o .local/route-apple/route-enrollment-check

@main
struct RouteEnrollmentCheck {
    enum Failure: Error { case mismatch, setup }

    static let now: Int64 = 1_800_000_000_000
    static let pairedAt: Int64 = now - 1_000_000
    static let endpoint = URL(string: "https://signal.test/v1")!
    static let label = "route-enrollment-check.synthetic"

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

    final class Box<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value

        init(_ value: Value) { stored = value }

        var value: Value {
            get { lock.withLock { stored } }
            set { lock.withLock { stored = newValue } }
        }
    }

    /// 手动放行的门：让一次响应在测试希望的时刻才返回。
    final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private var opened = false
        private var waiter: CheckedContinuation<Void, Never>?

        func open() {
            lock.lock()
            opened = true
            let waiter = self.waiter
            self.waiter = nil
            lock.unlock()
            waiter?.resume()
        }

        func wait() async {
            await withCheckedContinuation { continuation in
                lock.lock()
                if opened {
                    lock.unlock()
                    continuation.resume()
                } else {
                    waiter = continuation
                    lock.unlock()
                }
            }
        }
    }

    /// 内存软件密钥，可换钥。
    final class MemoryKeyStore: DeviceKeyStore, @unchecked Sendable {
        private let lock = NSLock()
        private var key: P256.Signing.PrivateKey

        init(_ key: P256.Signing.PrivateKey) { self.key = key }

        func replace(with key: P256.Signing.PrivateKey) { lock.withLock { self.key = key } }

        func create(label: String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }
        func load(label: String) throws -> DeviceKeyPublic {
            DeviceKeyPublic(x963: lock.withLock { key }.publicKey.x963Representation)!
        }
        func sign(label: String, data: Data) throws -> Data {
            try lock.withLock { key }.signature(for: data).derRepresentation
        }
    }

    /// direct/enrollment.js 的内存替身：同样的签名核对、挑战、同意、轮询和路由分配规则。
    /// 只接受 {"op":"enroll-challenge","phoneKey":...} 和 {"op":"enroll-agree|enroll-poll","packet":...}。
    final class Service: RendezvousTransport, @unchecked Sendable {
        struct Rejected: Error { let code: String }
        struct Round {
            let phone: DeviceKeyPublic
            let expiresAt: Int64
            var agreed: Set<PresenceRole> = []
            var route: String?
        }

        let mac: DeviceKeyPublic
        let now: @Sendable () -> Int64
        /// 每次查询之前调用，参数是查询序号。
        let beforePoll = Box<(@Sendable (Int) async -> Void)?>(nil)
        /// 查询结果算出之后、返回之前调用。
        let pollDelay = Box<(@Sendable (Int) async -> Void)?>(nil)
        /// 让 Mac 同意时手机已经同意过。
        let phoneAgreesFirst = Box(false)
        /// 让 Mac 的查询之前手机已经同意。
        let phoneAgreesBeforePoll = Box(false)
        let refuse = Box(false)

        private let lock = NSLock()
        private var rounds: [String: Round] = [:]
        private var seed: UInt64 = 0
        private var challengeCount = 0
        private var agreeCount = 0
        private var pollCount = 0

        init(mac: DeviceKeyPublic, now: @escaping @Sendable () -> Int64) {
            self.mac = mac
            self.now = now
        }

        var challenges: Int { lock.withLock { challengeCount } }
        var agrees: Int { lock.withLock { agreeCount } }
        var polls: Int { lock.withLock { pollCount } }
        var agreed: Set<PresenceRole> {
            lock.withLock { rounds.values.reduce(into: Set<PresenceRole>()) { $0.formUnion($1.agreed) } }
        }

        func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
            let body = request.httpBody ?? Data()
            let isPoll = object(RendezvousJSONParser.parse(body))?["op"].flatMap { string($0) }
                == "enroll-poll"
            let index = lock.withLock { isPoll ? pollCount : 0 }
            if isPoll, let hook = beforePoll.value { await hook(index) }
            let reply: Result<Data, Rejected> = lock.withLock {
                if refuse.value { return .failure(Rejected(code: "rejected")) }
                do { return .success(try dispatch(body)) }
                catch let error as Rejected { return .failure(error) }
                catch { return .failure(Rejected(code: "rejected")) }
            }
            if isPoll, let hook = pollDelay.value { await hook(index) }
            switch reply {
            case .success(let data):
                return RendezvousHTTPResponse(status: 200, contentType: "application/json", body: data)
            case .failure(let error):
                let code = error.code == "too-many-challenges" ? error.code : "rejected"
                return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                              body: Data("{\"error\":\"\(code)\"}".utf8))
            }
        }

        private func token() -> String {
            seed += 1
            return String(format: "%064x", seed)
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
                challengeCount += 1
                return Data("{\"session\":\"\(session)\",\"expiresAt\":\(expiresAt)}".utf8)
            case "enroll-agree", "enroll-poll":
                guard fields.count == 2, let packet = object(fields["packet"]), packet.count == 6,
                      string(packet["protocol"]) == "vcdirect/1",
                      let roleText = string(packet["role"]),
                      let role = PresenceRole(rawValue: roleText),
                      let session = string(packet["session"]),
                      PresenceRules.isValidSession(session),
                      let expiresAt = integer(packet["expiresAt"]), expiresAt >= 0,
                      let signatureText = string(packet["signature"]),
                      let signature = Data(base64Encoded: signatureText),
                      signature.base64EncodedString() == signatureText, (8...72).contains(signature.count),
                      let messageText = string(packet["message"]),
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
                    pollCount += 1
                    if role == .mac, phoneAgreesBeforePoll.value { round.agreed.insert(.phone) }
                    guard round.agreed.contains(role) else { throw Rejected(code: "not-agreed") }
                    if round.agreed.count == 2, round.route == nil {
                        // 两端都已同意：本轮完成，分配路由。
                        round.route = token()
                        rounds = rounds.filter { $0.value.phone != round.phone }
                    }
                    rounds[session] = round
                    guard let route = round.route else { return Data("{\"pending\":true}".utf8) }
                    return Data("{\"route\":\"\(route)\"}".utf8)
                }
                agreeCount += 1
                if role == .mac, phoneAgreesFirst.value { round.agreed.insert(.phone) }
                guard !round.agreed.contains(role) else { throw Rejected(code: "replay") }
                round.agreed.insert(role)
                guard round.agreed.count == 2 else {
                    rounds[session] = round
                    return Data("{\"agreed\":true,\"complete\":false}".utf8)
                }
                let route = token()
                round.route = route
                rounds = rounds.filter { $0.value.phone != round.phone }
                rounds[session] = round
                return Data("{\"agreed\":true,\"complete\":true}".utf8)
            default:
                throw Rejected(code: "rejected")
            }
        }
    }

    // MARK: 两端

    struct Rig: Sendable {
        let root: URL
        let macDirectory: URL
        let phoneDirectory: URL
        let macKeys: MemoryKeyStore
        let phoneKeys: MemoryKeyStore
        let macPeers: TrustedPeerStore
        let phonePeers: TrustedPeerStore
        let macSigner: PresenceSigner
        let phoneSigner: PresenceSigner
        let macKey: DeviceKeyPublic
        let phoneKey: DeviceKeyPublic
        let macPeer: TrustedPeer
        let phonePeer: TrustedPeer
        let clock: Box<Int64>
        let service: Service
        let mac: RouteEnrollment
        let phone: RouteEnrollment
    }

    static let schedule = RouteEnrollment.Schedule(attempts: 4, initialDelayMs: 5, maximumDelayMs: 20)

    @MainActor
    static func makeEnrollment(_ role: PresenceRole, directory: URL, keys: MemoryKeyStore,
                               localKey: DeviceKeyPublic, peers: TrustedPeerStore, clock: Box<Int64>,
                               service: Service, requestTimeout: TimeInterval = 1,
                               schedule: RouteEnrollment.Schedule = RouteEnrollmentCheck.schedule)
        throws -> RouteEnrollment {
        try RouteEnrollment(role: role, endpoint: endpoint, directory: directory,
                            key: try DeviceKey(label: label, store: keys), localKey: localKey, peers: peers,
                            nowMs: { clock.value }, requestTimeout: requestTimeout, schedule: schedule,
                            transport: service)
    }

    @MainActor
    static func rig(requestTimeout: TimeInterval = 1) throws -> Rig {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("route-enrollment-" + UUID().uuidString, isDirectory: true)
        let macDirectory = root.appendingPathComponent("mac", isDirectory: true)
        let phoneDirectory = root.appendingPathComponent("phone", isDirectory: true)
        let macKeys = MemoryKeyStore(P256.Signing.PrivateKey())
        let phoneKeys = MemoryKeyStore(P256.Signing.PrivateKey())
        let macKey = try DeviceKey(label: label, store: macKeys).load()
        let phoneKey = try DeviceKey(label: label, store: phoneKeys).load()
        let macPeers = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: macDirectory))
        let phonePeers = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: phoneDirectory))
        let macPeer = try macPeers.trust(peerID: "phone-1", name: "Phone", key: phoneKey, pairedAtMs: pairedAt)
        let phonePeer = try phonePeers.trust(peerID: "mac-1", name: "Mac", key: macKey, pairedAtMs: pairedAt)
        let macSigner = PresenceSigner(role: .mac, localKey: macKey,
                                       key: try DeviceKey(label: label, store: macKeys), peers: macPeers)
        let phoneSigner = PresenceSigner(role: .phone, localKey: phoneKey,
                                         key: try DeviceKey(label: label, store: phoneKeys), peers: phonePeers)
        let clock = Box(now)
        let service = Service(mac: macKey, now: { clock.value })
        return Rig(root: root, macDirectory: macDirectory, phoneDirectory: phoneDirectory,
                   macKeys: macKeys, phoneKeys: phoneKeys, macPeers: macPeers, phonePeers: phonePeers,
                   macSigner: macSigner, phoneSigner: phoneSigner, macKey: macKey, phoneKey: phoneKey,
                   macPeer: macPeer, phonePeer: phonePeer, clock: clock, service: service,
                   mac: try makeEnrollment(.mac, directory: macDirectory, keys: macKeys, localKey: macKey,
                                           peers: macPeers, clock: clock, service: service,
                                           requestTimeout: requestTimeout),
                   phone: try makeEnrollment(.phone, directory: phoneDirectory, keys: phoneKeys, localKey: phoneKey,
                                             peers: phonePeers, clock: clock, service: service,
                                             requestTimeout: requestTimeout))
    }

    /// 只描述状态，不打印挑战、路由或任何输入。
    static func describe(_ outcome: RouteEnrollment.Outcome) -> String {
        switch outcome {
        case .route: return "route"
        case .unavailable(let reason): return "unavailable(\(reason.rawValue))"
        }
    }

    static func delivered(_ peer: TrustedPeer, _ ticket: PairingSession.Ticket) -> PairingSession.Enrollment {
        PairingSession.Enrollment(peer: peer, handoff: .delivered(ticket))
    }

    /// 重新打开路由记录读到的路由；没有记录时为空。
    /// 身份或可信记录已失效时读取会抛身份错误，这里同样按"没有路由"处理。
    static func stored(_ rig: Rig, _ role: PresenceRole) throws -> String? {
        let directory = role == .mac ? rig.macDirectory : rig.phoneDirectory
        let peer = role == .mac ? rig.macPeer : rig.phonePeer
        let signer = role == .mac ? rig.macSigner : rig.phoneSigner
        do {
            return try PairedRouteStore(directory: directory, signer: signer, nowMs: { rig.clock.value })
                .route(peerID: peer.peerID, peerFingerprint: peer.fingerprint, pairedAtMs: peer.pairedAtMs,
                       endpoint: endpoint)
        } catch let error as PairedRouteError {
            if case .identity = error { return nil }
            throw error
        }
    }

    // MARK: 入口

    @MainActor
    static func main() async {
        let stages: [(String, @MainActor () async throws -> Void)] = [
            ("provider", macProvider),
            ("both", bothSides),
            ("ticket", ticketIsNotRoute),
            ("expired", expired),
            ("identity", identity),
            ("cancelled", cancelled),
            ("superseded", superseded),
            ("late", lateResponse),
            ("rejected", rejected),
            ("not-saved", notSaved),
            ("configuration", configuration),
        ]
        for (name, stage) in stages {
            do {
                try await stage()
                print("RouteEnrollment \(name) passed")
            } catch {
                print("RouteEnrollment \(name) failed: \(type(of: error))")
                exit(1)
            }
        }
        print("RouteEnrollment synthetic checks passed")
    }

    /// 每个场景独立创建一份环境，结束后删除临时目录。
    @MainActor
    static func withRig(requestTimeout: TimeInterval = 1,
                        _ body: @MainActor (Rig) async throws -> Void) async throws {
        let rig = try rig(requestTimeout: requestTimeout)
        defer { try? FileManager.default.removeItem(at: rig.root) }
        try await body(rig)
    }

    /// 不经业务层的登记客户端，只在测试里用来单独申请挑战。
    static func rawClient(_ rig: Rig, _ role: PresenceRole) -> EnrollmentClient {
        let peer = role == .mac ? rig.macPeer : rig.phonePeer
        return EnrollmentClient(endpoint: endpoint, signer: role == .mac ? rig.macSigner : rig.phoneSigner,
                                    target: RendezvousTarget(peerID: peer.peerID, peerFingerprint: peer.fingerprint,
                                                             pairedAtMs: peer.pairedAtMs),
                                    nowMs: { rig.clock.value }, timeoutSeconds: 1, transport: rig.service)
    }

    // MARK: Mac 的 provider

    @MainActor
    static func macProvider() async throws {
        try await withRig { rig in
            // provider 的类型就是 runWithEnrollment 要的那个。
            let provider: @Sendable (TrustedPeer) async throws -> PairingSession.Ticket = rig.mac.provider
            let ticket = try await provider(rig.macPeer)
            guard PairingSession.isValidSession(ticket.session), ticket.expiresAtMs == now + 15_000,
                  rig.service.challenges == 1, rig.service.agrees == 1, rig.service.polls == 1,
                  rig.service.agreed == [.mac], try stored(rig, .mac) == nil
            else { throw Failure.mismatch }

            // 手机已经同意：Mac 再 agree 时本轮已完成，provider 拒绝，不交接。
            rig.service.phoneAgreesFirst.value = true
            do {
                _ = try await rig.mac.provider(rig.macPeer)
                throw Failure.mismatch
            } catch RouteEnrollment.Failure.unexpected {}
            rig.service.phoneAgreesFirst.value = false

            // Mac 查询时本轮已经完成：provider 拒绝，不交接。
            rig.service.phoneAgreesBeforePoll.value = true
            do {
                _ = try await rig.mac.provider(rig.macPeer)
                throw Failure.mismatch
            } catch RouteEnrollment.Failure.unexpected {}
            rig.service.phoneAgreesBeforePoll.value = false

            // 服务端拒绝：provider 抛错。
            rig.service.refuse.value = true
            do {
                _ = try await rig.mac.provider(rig.macPeer)
                throw Failure.mismatch
            } catch is RendezvousError {}
        }
        // 挑战只由 Mac 的 provider 申请；手机在自己的 complete 里同意，不申请挑战。
        try await withRig { rig in
            let challenge = try await rawClient(rig, .mac).challenge()
            let ticket = PairingSession.Ticket(session: challenge.session, expiresAtMs: challenge.expiresAtMs)
            _ = await rig.phone.complete(delivered(rig.phonePeer, ticket))
            guard rig.service.challenges == 1, rig.service.agreed == [.phone] else { throw Failure.mismatch }
        }
    }

    // MARK: 两端都保存同一条路由

    @MainActor
    static func bothSides() async throws {
        for phoneFirst in [true, false] {
            try await withRig { rig in
                let ticket = try await rig.mac.provider(rig.macPeer)
                // 两端各完成一次；Mac 先时手机稍后再同意。
                let macTask = Task { await rig.mac.complete(delivered(rig.macPeer, ticket)) }
                let phoneTask = Task { () -> RouteEnrollment.Outcome in
                    if !phoneFirst { try? await Task.sleep(for: .milliseconds(10)) }
                    return await rig.phone.complete(delivered(rig.phonePeer, ticket))
                }
                let macOutcome = await macTask.value
                let phoneOutcome = await phoneTask.value
                guard case .route(let viaMac) = macOutcome, case .route(let viaPhone) = phoneOutcome,
                      viaMac == viaPhone, rig.service.agreed == [.mac, .phone],
                      try stored(rig, .mac) == viaMac, try stored(rig, .phone) == viaPhone
                else { throw Failure.mismatch }
                // 记录里存的是规范化后的端点和精确配对时间。
                let file = try Data(contentsOf: rig.macDirectory
                    .appendingPathComponent(PairedRouteStore.defaultFileName))
                guard let records = try? PairedRouteCodec.decode(file), records.count == 1,
                      records[0].endpoint == "https://signal.test/v1", records[0].route == viaMac,
                      records[0].peerID == "phone-1", records[0].pairedAtMs == pairedAt
                else { throw Failure.mismatch }
            }
        }
    }

    // MARK: 拿到挑战不等于路由可用

    @MainActor
    static func ticketIsNotRoute() async throws {
        try await withRig { rig in
            // 只有挑战，Mac 还没有同意。
            let challenge = try await rawClient(rig, .mac).challenge()
            let ticket = PairingSession.Ticket(session: challenge.session, expiresAtMs: challenge.expiresAtMs)
            let started = Date()
            let phone = await rig.phone.complete(delivered(rig.phonePeer, ticket))
            let elapsed = Date().timeIntervalSince(started)
            guard phone == .unavailable(.timedOut), elapsed < 3, rig.service.polls == schedule.attempts,
                  try stored(rig, .phone) == nil
            else { throw Failure.mismatch }

            // Mac 侧没有拿到挑战：直接是路由不可用，不发任何请求。
            let polls = rig.service.polls
            let mac = await rig.mac.complete(PairingSession.Enrollment(
                peer: rig.macPeer, handoff: .unavailable(.providerFailed)))
            guard mac == .unavailable(.noTicket), rig.service.polls == polls, try stored(rig, .mac) == nil
            else { throw Failure.mismatch }
        }
        try await withRig { rig in
            // Mac 已同意、手机未同意：Mac 的查询同样有界地结束。
            let ticket = try await rig.mac.provider(rig.macPeer)
            let macPending = await rig.mac.complete(delivered(rig.macPeer, ticket))
            guard macPending == .unavailable(.timedOut), try stored(rig, .mac) == nil else { throw Failure.mismatch }
        }
    }

    // MARK: 挑战过期

    @MainActor
    static func expired() async throws {
        try await withRig { rig in
            // 到期时刻已到：一次请求都不发。
            let ticket = try await rig.mac.provider(rig.macPeer)
            rig.clock.value = ticket.expiresAtMs
            let polls = rig.service.polls
            guard await rig.phone.complete(delivered(rig.phonePeer, ticket)) == .unavailable(.expired),
                  rig.service.polls == polls, try stored(rig, .phone) == nil
            else { throw Failure.mismatch }
        }
        try await withRig { rig in
            // 只有挑战、Mac 尚未同意：第一次查询仍是等待，之后到期，下一轮之前停下。
            let challenge = try await rawClient(rig, .mac).challenge()
            let ticket = PairingSession.Ticket(session: challenge.session, expiresAtMs: challenge.expiresAtMs)
            rig.service.pollDelay.value = { index in
                if index == 0 { rig.clock.value = ticket.expiresAtMs + 1 }
            }
            guard await rig.phone.complete(delivered(rig.phonePeer, ticket)) == .unavailable(.expired),
                  rig.service.polls == 1, try stored(rig, .phone) == nil
            else { throw Failure.mismatch }
        }
    }

    // MARK: 换钥、撤销、重配

    @MainActor
    static func identity() async throws {
        try await withRig { rig in
            // 撤销：路由不可用；配对记录本身保留。
            let ticket = try await rig.mac.provider(rig.macPeer)
            try rig.macPeers.revoke(peerID: "phone-1", atMs: now - 1)
            guard await rig.mac.complete(delivered(rig.macPeer, ticket)) == .unavailable(.identityChanged),
                  try rig.macPeers.all().count == 1, try rig.macPeers.all()[0].isRevoked,
                  rig.phonePeers.isTrusted(peerID: "mac-1", key: rig.macKey), try stored(rig, .mac) == nil
            else { throw Failure.mismatch }
        }
        try await withRig { rig in
            // 本机换钥：读到的密钥与已固定公钥不符。
            let ticket = try await rig.mac.provider(rig.macPeer)
            rig.macKeys.replace(with: P256.Signing.PrivateKey())
            guard await rig.mac.complete(delivered(rig.macPeer, ticket)) == .unavailable(.identityChanged),
                  try rig.macPeers.trustedPeers().count == 1, try stored(rig, .mac) == nil
            else { throw Failure.mismatch }
        }
        try await withRig { rig in
            // 重配后代次变化：旧一轮不能保存。
            let ticket = try await rig.mac.provider(rig.macPeer)
            try rig.macPeers.revoke(peerID: "phone-1", atMs: now - 2)
            _ = try rig.macPeers.repair(peerID: "phone-1", name: "Phone", key: rig.phoneKey, pairedAtMs: now - 1)
            guard await rig.mac.complete(delivered(rig.macPeer, ticket)) == .unavailable(.identityChanged),
                  try stored(rig, .mac) == nil
            else { throw Failure.mismatch }
        }
        try await withRig { rig in
            // 查询途中被撤销：下一轮之前停下。provider 自己的查询不算，钩子在它返回之后才生效。
            let ticket = try await rig.mac.provider(rig.macPeer)
            let armed = Box(false)
            rig.service.pollDelay.value = { _ in
                if armed.value {
                    armed.value = false
                    _ = try? rig.macPeers.revoke(peerID: "phone-1", atMs: now)
                }
            }
            armed.value = true
            // provider 查询一次，complete 查询一次，在下一次查询之前停下。
            guard await rig.mac.complete(delivered(rig.macPeer, ticket)) == .unavailable(.identityChanged),
                  rig.service.polls == 2, try stored(rig, .mac) == nil
            else { throw Failure.mismatch }
        }
    }

    // MARK: 取消

    @MainActor
    static func cancelled() async throws {
        try await withRig { rig in
            let ticket = try await rig.mac.provider(rig.macPeer)
            let task = Task { await rig.phone.complete(delivered(rig.phonePeer, ticket)) }
            rig.service.beforePoll.value = { _ in task.cancel() }
            guard await task.value == .unavailable(.cancelled), try stored(rig, .phone) == nil,
                  rig.phonePeers.isTrusted(peerID: "mac-1", key: rig.macKey)
            else { throw Failure.mismatch }
        }
    }

    // MARK: 新一轮让旧一轮作废

    @MainActor
    static func superseded() async throws {
        try await withRig { rig in
            let first = try await rig.mac.provider(rig.macPeer)
            // 第一轮在 complete 里的那次查询被拖住；第二轮先完成并保存。
            let armed = Box(false)
            rig.service.pollDelay.value = { _ in
                if armed.value {
                    armed.value = false
                    try? await Task.sleep(for: .milliseconds(300))
                }
            }
            armed.value = true
            let slow = Task { await rig.phone.complete(delivered(rig.phonePeer, first)) }
            try await Task.sleep(for: .milliseconds(50))
            let second = try await rig.mac.provider(rig.macPeer)
            let fast = await rig.phone.complete(delivered(rig.phonePeer, second))
            let slowOutcome = await slow.value
            guard case .route(let current) = fast, slowOutcome == .unavailable(.superseded),
                  try stored(rig, .phone) == current
            else { throw Failure.mismatch }
        }
    }

    // MARK: 迟到的响应不覆盖新路由

    @MainActor
    static func lateResponse() async throws {
        try await withRig { rig in
            let first = try await rig.mac.provider(rig.macPeer)
            // 第一轮的路由响应比请求时限晚到：这一轮以传输失败结束。
            let gate = Gate()
            let armed = Box(false)
            rig.service.pollDelay.value = { _ in
                if armed.value {
                    armed.value = false
                    await gate.wait()
                }
            }
            armed.value = true
            let started = Date()
            let outcome = await rig.phone.complete(delivered(rig.phonePeer, first))
            guard outcome == .unavailable(.unreachable), Date().timeIntervalSince(started) < 2,
                  try stored(rig, .phone) == nil
            else { throw Failure.mismatch }
            // 第二轮完成并保存；之后第一轮迟到的响应才到，存储里仍是第二轮的路由。
            rig.service.pollDelay.value = nil
            let second = try await rig.mac.provider(rig.macPeer)
            guard case .route(let current) = await rig.phone.complete(delivered(rig.phonePeer, second)),
                  try stored(rig, .phone) == current
            else { throw Failure.mismatch }
            gate.open()
            try await Task.sleep(for: .milliseconds(100))
            guard try stored(rig, .phone) == current else { throw Failure.mismatch }
        }
    }

    // MARK: 服务端拒绝

    @MainActor
    static func rejected() async throws {
        try await withRig { rig in
            let ticket = try await rig.mac.provider(rig.macPeer)
            rig.service.refuse.value = true
            guard await rig.phone.complete(delivered(rig.phonePeer, ticket)) == .unavailable(.rejected),
                  await rig.mac.complete(delivered(rig.macPeer, ticket)) == .unavailable(.rejected),
                  try stored(rig, .phone) == nil, try stored(rig, .mac) == nil,
                  rig.phonePeers.isTrusted(peerID: "mac-1", key: rig.macKey)
            else { throw Failure.mismatch }
        }
    }

    // MARK: 路由没有保存成功

    @MainActor
    static func notSaved() async throws {
        try await withRig { rig in
            let ticket = try await rig.mac.provider(rig.macPeer)
            // 路由文件对同组用户可读：后端拒绝读写，保存失败。
            let file = rig.phoneDirectory.appendingPathComponent(PairedRouteStore.defaultFileName)
            guard FileManager.default.createFile(atPath: file.path, contents: Data(),
                                                 attributes: [.posixPermissions: NSNumber(value: 0o644)])
            else { throw Failure.setup }
            guard await rig.phone.complete(delivered(rig.phonePeer, ticket)) == .unavailable(.notSaved),
                  rig.phonePeers.isTrusted(peerID: "mac-1", key: rig.macKey)
            else { throw Failure.mismatch }
        }
    }

    // MARK: 配置

    @MainActor
    static func configuration() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("route-enrollment-config-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = root.appendingPathComponent("mac", isDirectory: true)
        let keys = MemoryKeyStore(P256.Signing.PrivateKey())
        let key = try DeviceKey(label: label, store: keys)
        let localKey = try key.load()
        let peers = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
        let peerKey = DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
        _ = try peers.trust(peerID: "phone-1", name: "Phone", key: peerKey, pairedAtMs: pairedAt)
        let clock = Box(now)
        let service = Service(mac: localKey, now: { clock.value })

        func accepts(_ text: String, _ timeout: TimeInterval = 1,
                     _ schedule: RouteEnrollment.Schedule = schedule) -> Bool {
            guard let url = URL(string: text) else { return false }
            return (try? RouteEnrollment(role: .mac, endpoint: url, directory: directory, key: key,
                                         localKey: localKey, peers: peers, nowMs: { clock.value },
                                         requestTimeout: timeout, schedule: schedule, transport: service)) != nil
        }
        // 只接受 HTTPS /v1：明文 HTTP（含回环）、其他路径、查询、用户信息、其他协议都拒绝。
        guard accepts("https://signal.test/v1"), accepts("https://signal.test:8443/v1"),
              accepts("HTTPS://SIGNAL.TEST/v1")
        else { throw Failure.mismatch }
        for bad in ["http://signal.test/v1", "http://127.0.0.1:54321/v1", "http://localhost:8080/v1",
                    "https://signal.test/v2", "https://signal.test/v1?x=1", "https://signal.test/v1#f",
                    "https://user@signal.test/v1", "ftp://signal.test/v1", "https:///v1", "signal.test/v1"] {
            guard !accepts(bad) else { throw Failure.mismatch }
        }
        for bad in [0.0, -1.0, 31.0, Double.nan, Double.infinity] as [TimeInterval] {
            guard !accepts("https://signal.test/v1", bad) else { throw Failure.mismatch }
        }
        let schedules = [RouteEnrollment.Schedule(attempts: 0, initialDelayMs: 5, maximumDelayMs: 20),
                         RouteEnrollment.Schedule(attempts: 33, initialDelayMs: 5, maximumDelayMs: 20),
                         RouteEnrollment.Schedule(attempts: 4, initialDelayMs: -1, maximumDelayMs: 20),
                         RouteEnrollment.Schedule(attempts: 4, initialDelayMs: 50, maximumDelayMs: 20),
                         RouteEnrollment.Schedule(attempts: 4, initialDelayMs: 5, maximumDelayMs: 5_001)]
        for bad in schedules {
            guard !accepts("https://signal.test/v1", 1, bad) else { throw Failure.mismatch }
        }
        // 传输替身之外没有别的网络出口：构造和 provider 都不创建任何连接。
        let enrollment = try RouteEnrollment(role: .mac, endpoint: endpoint, directory: directory, key: key,
                                             localKey: localKey, peers: peers, nowMs: { clock.value },
                                             requestTimeout: 1, schedule: schedule, transport: service)
        _ = try await enrollment.provider(peers.trustedPeers()[0])
        guard service.challenges == 1 else { throw Failure.mismatch }
    }
}
