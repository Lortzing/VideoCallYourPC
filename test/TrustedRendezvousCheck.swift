import Foundation
import CryptoKit

// TrustedRendezvous 的合成回归：内存软件密钥、临时目录里的可信记录/路由记录/本机标记、内存信令服务。
// 不访问外网、真实设备、真实钥匙串或 UI，不录屏、不取音频；失败只报固定阶段名，不打印密钥、挑战、会话、签名、
// SDP、路由、指纹或地址。信令服务按 direct/rendezvous.js 的规则核对路由、签名、挑战、期限和描述形状，
// 并在每次应答之前回调 hook，用来在"来电已到、尚未交付"的那一刻改变本机状态。
// 编译与运行（项目根目录）：
//   mkdir -p .local/phase4/apple
//   swiftc -parse-as-library -DLOOPBACK -D RTC_LOOP \
//     native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow,PairedRouteStore,RouteEnrollment,Link,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift \
//     native/PairingController.swift native/TrustedRendezvous.swift \
//     test/RendezvousClientCheck.swift test/TrustedRendezvousCheck.swift -o .local/phase4/apple/check
//   .local/phase4/apple/check
// 运行数据放在系统临时目录下自动创建的唯一子目录里，结束时只删除这个子目录。
// -D RTC_LOOP 只让 RendezvousClientCheck 不带入口；-DLOOPBACK 只为 Link.swift 在本机可编译。

#if !RTC_PEER_LOOP
@main
#endif
struct TrustedRendezvousCheck {
    enum Failure: Error { case setup, timeout }

    static let label = "trusted-rendezvous-check.synthetic"
    static let endpoint = URL(string: "https://signal.example/v1")!
    static let otherEndpoint = URL(string: "https://other.example/v1")!
    static let pairedAt: Int64 = 1_799_000_000_000
    static let now: Int64 = 1_800_000_000_000
    static let route = String(repeating: "ab", count: 32)
    static let nextRoute = String(repeating: "cd", count: 32)
    static let fast: RendezvousFlow.Pause = { _ in try await Task.sleep(for: .milliseconds(2)) }

    // MARK: 计数

    final class Tally: @unchecked Sendable {
        private let lock = NSLock()
        private var passed = 0
        private var failed = 0
        func pass() { lock.withLock { passed += 1 } }
        func fail(_ label: String) {
            lock.withLock { failed += 1 }
            print("FAIL: \(label)")
        }
        var counts: (Int, Int) { lock.withLock { (passed, failed) } }
    }
    static let tally = Tally()

    /// 固定阶段名和已用时间；不含路由、凭据或地址。
    static func stage(_ name: String) {
        let elapsed = Int((Date().timeIntervalSince1970 - started) * 1000)
        print("stage: \(name) (\(elapsed) ms)")
        fflush(stdout)
    }
    nonisolated(unsafe) static var started = Date().timeIntervalSince1970
    /// 本次运行自己创建的唯一子目录；任何退出路径都只清理它。
    nonisolated(unsafe) static var runRoot: URL?

    static func removeRunDirectory() {
        if let runRoot { try? FileManager.default.removeItem(at: runRoot) }
    }

    static func check(_ condition: Bool, _ label: String) {
        condition ? tally.pass() : tally.fail(label)
    }

    static func ok<T>(_ label: String, _ body: () throws -> T) -> T? {
        do { return try body() } catch { check(false, "\(label): unexpected error"); return nil }
    }

    static func expect(_ expected: TrustedRendezvousError, _ label: String,
                       _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as TrustedRendezvousError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
    }

    static func expectFlow(_ expected: RendezvousError, _ label: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as RendezvousError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
    }

    static func expectRelease(_ expected: TrustedRendezvousRelease, _ got: TrustedRendezvousRelease, _ label: String) {
        check(got == expected, "\(label): expected \(expected.rawValue), got \(got.rawValue)")
    }

    static func waitUntil(_ label: String, _ condition: @Sendable () -> Bool) async {
        for _ in 0..<2500 {
            if condition() { return }
            try? await Task.sleep(for: .milliseconds(2))
        }
        check(false, "\(label): timed out")
    }

    // MARK: 替身

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var value: Int64
        init(_ value: Int64) { self.value = value }
        var now: Int64 { lock.withLock { value } }
        func set(_ value: Int64) { lock.withLock { self.value = value } }
    }

    /// 异步闸门：arrive() 挂起直到 release()。
    final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private var arrived = false
        private var open = false
        private var arrivalWaiters: [CheckedContinuation<Void, Never>] = []
        private var releaseWaiters: [CheckedContinuation<Void, Never>] = []

        func arrive() async {
            let waiters: [CheckedContinuation<Void, Never>] = lock.withLock {
                arrived = true
                let pending = arrivalWaiters
                arrivalWaiters = []
                return pending
            }
            for waiter in waiters { waiter.resume() }
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resume = lock.withLock { () -> Bool in
                    if open { return true }
                    releaseWaiters.append(continuation)
                    return false
                }
                if resume { continuation.resume() }
            }
        }

        func waitArrived() async {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resume = lock.withLock { () -> Bool in
                    if arrived { return true }
                    arrivalWaiters.append(continuation)
                    return false
                }
                if resume { continuation.resume() }
            }
        }

        func release() {
            let waiters: [CheckedContinuation<Void, Never>] = lock.withLock {
                open = true
                let pending = releaseWaiters
                releaseWaiters = []
                return pending
            }
            for waiter in waiters { waiter.resume() }
        }
    }

    /// 同步阻塞器：证明被阻塞的调用不在主线程上。只在没有其他等待者时使用。
    final class Blocker: @unchecked Sendable {
        private let condition = NSCondition()
        private var arrived = false
        private var open = false
        private var onMain = 0

        var blockedOnMainThread: Bool { condition.withLock { onMain > 0 } }

        func block() {
            condition.withLock {
                if Thread.isMainThread { onMain += 1 }
                arrived = true
                condition.broadcast()
                while !open { condition.wait() }
            }
        }

        func waitArrived() async {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                Task.detached {
                    self.condition.withLock {
                        while !self.arrived { self.condition.wait() }
                    }
                    continuation.resume()
                }
            }
        }

        func release() {
            condition.withLock {
                open = true
                condition.broadcast()
            }
        }
    }

    /// 内存软件密钥：可丢失、可换钥、可让读取失败、可阻塞。
    final class MutableKeyStore: DeviceKeyStore, @unchecked Sendable {
        private let lock = NSLock()
        private var secret: P256.Signing.PrivateKey?
        private var loadError: DeviceKeyError?
        private var blocker: Blocker?
        private var loadCount = 0
        private var signCount = 0

        init(_ secret: P256.Signing.PrivateKey) { self.secret = secret }

        var loads: Int { lock.withLock { loadCount } }
        var signs: Int { lock.withLock { signCount } }

        func replace(with secret: P256.Signing.PrivateKey) { lock.withLock { self.secret = secret } }
        func lose() { lock.withLock { secret = nil } }
        func failLoad(with error: DeviceKeyError) { lock.withLock { loadError = error } }
        func block(_ blocker: Blocker) { lock.withLock { self.blocker = blocker } }

        func create(label: String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }

        func load(label: String) throws -> DeviceKeyPublic {
            let (secret, error, blocker) = lock.withLock { () -> (P256.Signing.PrivateKey?, DeviceKeyError?, Blocker?) in
                loadCount += 1
                return (self.secret, loadError, self.blocker)
            }
            blocker?.block()
            if let error { throw error }
            guard let secret else { throw DeviceKeyError.notFound }
            return DeviceKeyPublic(x963: secret.publicKey.x963Representation)!
        }

        func sign(label: String, data: Data) throws -> Data {
            let (secret, blocker) = lock.withLock { () -> (P256.Signing.PrivateKey?, Blocker?) in
                signCount += 1
                return (self.secret, self.blocker)
            }
            blocker?.block()
            guard let secret else { throw DeviceKeyError.notFound }
            return try secret.signature(for: data).derRepresentation
        }
    }

    /// 存储工厂包装：在工厂里（取存储门之前）阻塞一次，不占用任何存储门。
    /// 存储门是进程级的，在门内阻塞会卡住同进程的其他文件后端。
    final class BlockingFactory: @unchecked Sendable {
        private let inner: any TrustedPeerStorage
        private let blocker: Blocker
        private let target: Int?
        private let lock = NSLock()
        private var callCount = 0
        private var armed: Bool

        /// nth 非空：第 nth 次调用时阻塞；否则在 arm() 之后的第一次调用时阻塞。
        init(_ inner: any TrustedPeerStorage, _ blocker: Blocker, nth: Int? = nil) {
            self.inner = inner
            self.blocker = blocker
            self.target = nth
            self.armed = nth != nil
        }

        func arm() { lock.withLock { armed = true; return () } }
        var calls: Int { lock.withLock { callCount } }

        func make() -> any TrustedPeerStorage {
            let hit = lock.withLock { () -> Bool in
                callCount += 1
                if let target { return callCount == target }
                if !armed { return false }
                armed = false
                return true
            }
            if hit { blocker.block() }
            return inner
        }
    }

    /// 内存信令服务：按路由保存一对已配对公钥，照 direct/rendezvous.js 的规则核对挑战、签名、期限和描述。
    final class Service: RendezvousTransport, @unchecked Sendable {
        struct Entry: Sendable {
            let label: String
            let route: String
            /// 这一步之后对端会看到一通尚未处理的来电（或手机刚拿到的呼叫）。
            let incoming: Bool
        }
        struct Pair { let mac: DeviceKeyPublic; let phone: DeviceKeyPublic }
        struct Ticket { let role: PresenceRole; let action: String; let expiresAt: Int64 }
        struct Packet { let role: PresenceRole; let session: String; let expiresAt: Int64; let signature: String; let message: String }
        struct Call { let session: String; let expiresAt: Int64; var mac: Packet?; var phone: Packet? }
        struct Slot { var until: Int64 = 0; var current: Call? }
        struct Envelope {
            let role: PresenceRole
            let session: String
            let expiresAt: Int64
            let message: Data
            let signature: String
            let text: String
        }
        struct Rejected: Error { let code: String; let label: String; let route: String }
        struct Unreachable: Error { let label: String; let route: String }

        static let roles: [String: PresenceRole] = ["register": .mac, "offline": .mac, "lookup": .phone, "dial": .phone]

        let now: @Sendable () -> Int64
        private let lock = NSLock()
        private var pairs: [String: Pair] = [:]
        private var pending: [String: Ticket] = [:]
        private var slots: [String: Slot] = [:]
        private var counter: UInt64 = 0
        private var recorded: [Entry] = []
        private var hangupCount = 0
        private var failing: Set<String> = []
        private var currentHook: (@Sendable (Entry) async -> Void)?
        private var lifetimeMs: Int64 = 30_000
        private var leaseMs: Int64 = 90_000

        init(now: @escaping @Sendable () -> Int64) { self.now = now }

        func add(route: String, mac: DeviceKeyPublic, phone: DeviceKeyPublic) {
            lock.withLock { pairs[route] = Pair(mac: mac, phone: phone) }
        }

        func setHook(_ hook: (@Sendable (Entry) async -> Void)?) { lock.withLock { currentHook = hook; return () } }

        /// 让下一次这个标签的请求以传输失败结束。
        func failOnce(_ label: String) { lock.withLock { failing.insert(label); return () } }

        var entries: [Entry] { lock.withLock { recorded } }
        var hangups: Int { lock.withLock { hangupCount } }
        func count(_ label: String) -> Int { lock.withLock { recorded.filter { $0.label == label }.count } }
        func isOnline(_ route: String) -> Bool { lock.withLock { (slots[route]?.until ?? 0) > now() } }
        func hasCall(_ route: String) -> Bool { lock.withLock { slots[route]?.current != nil } }

        func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
            // 像 URLSession 一样：已取消的任务发不出请求。
            try Task.checkCancellation()
            let body = request.httpBody ?? Data()
            let outcome: (Entry, Result<Data, Error>) = lock.withLock {
                do {
                    let (entry, data) = try dispatch(body)
                    recorded.append(entry)
                    return (entry, .success(data))
                } catch let error as Unreachable {
                    let entry = Entry(label: error.label, route: error.route, incoming: false)
                    recorded.append(entry)
                    return (entry, .failure(RendezvousError.transport))
                } catch let error as Rejected {
                    let entry = Entry(label: error.label, route: error.route, incoming: false)
                    recorded.append(entry)
                    return (entry, .failure(error))
                } catch {
                    let entry = Entry(label: "rejected", route: "", incoming: false)
                    recorded.append(entry)
                    return (entry, .failure(Rejected(code: "rejected", label: "rejected", route: "")))
                }
            }
            let entry = outcome.0
            let response: RendezvousHTTPResponse
            switch outcome.1 {
            case .success(let data):
                response = RendezvousHTTPResponse(status: 200, contentType: "application/json", body: data)
            case .failure(let error):
                if error is RendezvousError { throw error }
                let rejected = (error as? Rejected)?.code ?? "rejected"
                let code = ["busy", "offline", "too-many-challenges"].contains(rejected) ? rejected : "rejected"
                response = RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                                  body: Data("{\"error\":\"\(code)\"}".utf8))
            }
            let hook = lock.withLock { currentHook }
            if let hook { await hook(entry) }
            return response
        }

        // MARK: 规则

        private func reject(_ label: String, _ route: String, _ code: String = "rejected") -> Rejected {
            Rejected(code: code, label: label, route: route)
        }

        private func token() -> String {
            counter += 1
            var bytes = [UInt8](repeating: 0, count: 32)
            withUnsafeBytes(of: counter.bigEndian) { raw in
                for index in 0..<8 { bytes[31 - index] = raw[index] }
            }
            return bytes.map { String(format: "%02x", $0) }.joined()
        }

        private func tick() throws -> Int64 {
            let time = now()
            guard time >= 0, time <= 9_007_199_254_740_991 - 90_000 else {
                pending.removeAll()
                slots = [:]
                throw reject("clock", "")
            }
            pending = pending.filter { $0.value.expiresAt > time }
            for (route, var slot) in slots {
                if slot.until > 0, time >= slot.until {
                    slot.until = 0
                    slot.current = nil
                }
                if let call = slot.current, time >= call.expiresAt { slot.current = nil }
                slots[route] = slot
            }
            return time
        }

        private func dispatch(_ body: Data) throws -> (Entry, Data) {
            guard case .object(let fields)? = RendezvousJSONParser.parse(body),
                  case .string(let id)? = fields["id"], PresenceRules.isValidSession(id),
                  case .string(let action)? = fields["action"] else { throw reject("malformed", "") }
            switch action {
            case "challenge":
                guard fields.count == 3, case .string(let operation)? = fields["operation"],
                      let role = Self.roles[operation] else { throw reject("challenge", id) }
                let label = "challenge:\(operation)"
                if failing.remove(label) != nil { throw Unreachable(label: label, route: id) }
                let time = try tick()
                guard pending.count < 32 else { throw reject(label, id, "too-many-challenges") }
                let session = token()
                let expiresAt = time + 15_000
                pending[session] = Ticket(role: role, action: operation, expiresAt: expiresAt)
                let data = Data(("{\"session\":\"\(session)\",\"role\":\"\(role.rawValue)\","
                                 + "\"action\":\"\(operation)\",\"expiresAt\":\(expiresAt)}").utf8)
                return (Entry(label: label, route: id, incoming: false), data)
            case "presence":
                guard fields.count == 3, let packet = fields["packet"] else { throw reject("presence", id) }
                return try presence(try unpack(packet, id, "presence"), id)
            case "signal":
                guard fields.count == 3, let packet = fields["packet"] else { throw reject("signal", id) }
                return try signal(try unpack(packet, id, "signal"), id)
            default:
                throw reject("unknown", id)
            }
        }

        private func unpack(_ value: RendezvousJSON, _ route: String, _ label: String) throws -> Envelope {
            guard let pair = pairs[route] else { throw reject(label, route) }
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
                  let input = try? SignalInput.encode(role: role.signalRole, mac: pair.mac, phone: pair.phone,
                                                      session: session, expiresAt: UInt64(expiresAt), message: message),
                  (role == .mac ? pair.mac : pair.phone).verify(signature, for: input)
            else { throw reject(label, route) }
            return Envelope(role: role, session: session, expiresAt: expiresAt, message: message,
                            signature: signatureText, text: messageText)
        }

        private func presence(_ envelope: Envelope, _ route: String) throws -> (Entry, Data) {
            let time = try tick()
            guard envelope.expiresAt > time, let ticket = pending[envelope.session] else {
                throw reject("presence:unknown", route)
            }
            let label = "presence:\(ticket.action)"
            guard ticket.role == envelope.role, ticket.expiresAt == envelope.expiresAt,
                  envelope.message == Data(("vcdirect-presence/1/" + ticket.action).utf8) else {
                throw reject(label, route)
            }
            if failing.remove(label) != nil { throw Unreachable(label: label, route: route) }
            pending[envelope.session] = nil
            var slot = slots[route] ?? Slot()
            switch ticket.action {
            case "register":
                slot.until = time + leaseMs
            case "offline":
                pending.removeAll()
                slot = Slot()
            case "dial":
                guard slot.until > time else { throw reject(label, route, "offline") }
                guard slot.current == nil else { throw reject(label, route, "busy") }
                let call = Call(session: token(), expiresAt: min(slot.until, time + lifetimeMs), mac: nil, phone: nil)
                slot.current = call
                slots[route] = slot
                let data = Data("{\"session\":\"\(call.session)\",\"expiresAt\":\(call.expiresAt)}".utf8)
                return (Entry(label: label, route: route, incoming: true), data)
            default:
                break
            }
            let online = slot.until > time
            if !online { slot.current = nil }
            slots[route] = slot
            let call = slot.current
            let packet = envelope.role == .mac ? call?.phone : call?.mac
            let callJSON = call.map { value in
                "{\"session\":\"\(value.session)\",\"expiresAt\":\(value.expiresAt),"
                    + "\"packet\":\(packet.map(Self.packetJSON) ?? "null")}"
            } ?? "null"
            let incoming = call != nil && packet == nil
            let data = Data("{\"online\":\(online),\"expiresAt\":\(online ? slot.until : 0),\"call\":\(callJSON)}".utf8)
            return (Entry(label: label, route: route, incoming: incoming), data)
        }

        private static func packetJSON(_ packet: Packet) -> String {
            "{\"protocol\":\"\(PresenceRules.protocolID)\",\"role\":\"\(packet.role.rawValue)\","
                + "\"session\":\"\(packet.session)\",\"expiresAt\":\(packet.expiresAt),"
                + "\"signature\":\"\(packet.signature)\",\"message\":\"\(packet.message)\"}"
        }

        private func signal(_ envelope: Envelope, _ route: String) throws -> (Entry, Data) {
            _ = try tick()
            guard var slot = slots[route], var call = slot.current, envelope.session == call.session,
                  envelope.expiresAt == call.expiresAt else { throw reject("signal:unknown", route) }
            let accepted = Data("{\"accepted\":true}".utf8)
            if envelope.message == Data("{\"seq\":2,\"session\":\"\(call.session)\",\"type\":\"hangup\"}".utf8) {
                slot.current = nil
                slots[route] = slot
                hangupCount += 1
                return (Entry(label: "signal:hangup", route: route, incoming: false), accepted)
            }
            let label = "signal:description"
            let already = envelope.role == .mac ? call.mac != nil : call.phone != nil
            guard !already, envelope.role == .mac || call.mac != nil else { throw reject(label, route) }
            guard case .object(let fields)? = RendezvousJSONParser.parse(envelope.message), fields.count == 4,
                  case .string(let sdp)? = fields["sdp"], case .integer(let seq)? = fields["seq"], seq == 1,
                  case .string(let bound)? = fields["session"], bound == call.session,
                  case .string(let type)? = fields["type"], type == "description",
                  (try? DirectICE.assertDirectSDP(sdp)) != nil,
                  let canonical = try? JSONSerialization.data(
                      withJSONObject: ["sdp": sdp, "seq": 1, "session": call.session, "type": "description"],
                      options: [.sortedKeys, .withoutEscapingSlashes]),
                  canonical == envelope.message
            else { throw reject(label, route) }
            let packet = Packet(role: envelope.role, session: call.session, expiresAt: call.expiresAt,
                                signature: envelope.signature, message: envelope.text)
            if envelope.role == .mac { call.mac = packet } else { call.phone = packet }
            slot.current = call
            slots[route] = slot
            return (Entry(label: label, route: route, incoming: false), accepted)
        }
    }

    // MARK: 一端与一对

    final class Side {
        let role: PresenceRole
        let directory: URL
        let keyStore: MutableKeyStore
        let key: DeviceKey
        let local: DeviceKeyPublic
        let peerID: String
        let peerKey: DeviceKeyPublic
        let pairedAtMs: Int64
        let signer: PresenceSigner
        var target: RendezvousTarget {
            RendezvousTarget(peerID: peerID, peerFingerprint: peerKey.fingerprint, pairedAtMs: pairedAtMs)
        }
        init(role: PresenceRole, directory: URL, keyStore: MutableKeyStore, key: DeviceKey, local: DeviceKeyPublic,
             peerID: String, peerKey: DeviceKeyPublic, pairedAtMs: Int64, signer: PresenceSigner) {
            self.role = role
            self.directory = directory
            self.keyStore = keyStore
            self.key = key
            self.local = local
            self.peerID = peerID
            self.peerKey = peerKey
            self.pairedAtMs = pairedAtMs
            self.signer = signer
        }
    }

    final class Rig: @unchecked Sendable {
        let root: URL
        let clock: Clock
        let service: Service
        let mac: Side
        let phone: Side

        init(root: URL) throws {
            self.root = root
            let clock = Clock(now)
            self.clock = clock
            service = Service(now: { clock.now })
            let macSecret = P256.Signing.PrivateKey(), phoneSecret = P256.Signing.PrivateKey()
            let macPublic = DeviceKeyPublic(x963: macSecret.publicKey.x963Representation)!
            let phonePublic = DeviceKeyPublic(x963: phoneSecret.publicKey.x963Representation)!
            mac = try Rig.side(role: .mac, directory: root.appendingPathComponent("mac", isDirectory: true),
                               secret: macSecret, peerID: "phone-1", peerKey: phonePublic)
            phone = try Rig.side(role: .phone, directory: root.appendingPathComponent("phone", isDirectory: true),
                                 secret: phoneSecret, peerID: "mac-1", peerKey: macPublic)
            service.add(route: TrustedRendezvousCheck.route, mac: mac.local, phone: phone.local)
        }

        static func side(role: PresenceRole, directory: URL, secret: P256.Signing.PrivateKey,
                         peerID: String, peerKey: DeviceKeyPublic) throws -> Side {
            let keyStore = MutableKeyStore(secret)
            let key = try DeviceKey(label: label, store: keyStore)
            let local = try key.load()
            let peers = try TrustedPeerStore(storage: PrivateFileTrustedPeerStorage(directory: directory))
            try peers.trust(peerID: peerID, name: peerID, key: peerKey, pairedAtMs: pairedAt)
            let marker = try PrivateFileTrustedPeerStorage(directory: directory,
                                                           fileName: PairingController.markerFileName)
            try marker.save(PairingController.encodeMarker(local.fingerprint))
            let signer = PresenceSigner(role: role, localKey: local, key: key, peers: peers)
            let routes = try PairedRouteStore(directory: directory, signer: signer, nowMs: { now })
            try routes.save(peerID: peerID, peerFingerprint: peerKey.fingerprint, pairedAtMs: pairedAt,
                            endpoint: endpoint, route: route)
            return Side(role: role, directory: directory, keyStore: keyStore, key: key, local: local,
                        peerID: peerID, peerKey: peerKey, pairedAtMs: pairedAt, signer: signer)
        }

        func peers(_ side: Side) throws -> TrustedPeerStore {
            try TrustedPeerStore(storage: PrivateFileTrustedPeerStorage(directory: side.directory))
        }

        /// 新建的路由记录实例：与入口每一轮读取时一样，从文件重新读。
        func routes(_ side: Side) throws -> PairedRouteStore {
            let local = (try? side.key.load()) ?? side.local
            return try PairedRouteStore(directory: side.directory,
                                        signer: PresenceSigner(role: side.role, localKey: local, key: side.key,
                                                               peers: try peers(side)),
                                        nowMs: { now })
        }

        func factory(_ side: Side, _ name: String, _ blocker: Blocker, nth: Int? = nil) throws -> BlockingFactory {
            BlockingFactory(try PrivateFileTrustedPeerStorage(directory: side.directory, fileName: name), blocker,
                            nth: nth)
        }

        /// 重配之后把同一条路由文本按新的指纹和配对时间重新保存。
        func repairKeepingRoute(_ side: Side, key: DeviceKeyPublic? = nil, pairedAtMs: Int64 = now - 1_000) throws {
            try revoke(side)
            let next = key ?? side.peerKey
            try repair(side, key: next, pairedAtMs: pairedAtMs)
            try routes(side).save(peerID: side.peerID, peerFingerprint: next.fingerprint, pairedAtMs: pairedAtMs,
                                  endpoint: endpoint, route: route)
        }

        /// 换掉本机密钥，把标记改写成新指纹，并按新指纹重新保存同一条路由文本：对端记录不变。
        func replaceLocalKey(_ side: Side) throws {
            side.keyStore.replace(with: P256.Signing.PrivateKey())
            let local = try side.key.load()
            try write(side, PairingController.markerFileName, PairingController.encodeMarker(local.fingerprint))
            try routes(side).save(peerID: side.peerID, peerFingerprint: side.peerKey.fingerprint, pairedAtMs: pairedAt,
                                  endpoint: endpoint, route: route)
        }

        func saveRoute(_ side: Side, _ value: String) throws {
            try routes(side).save(peerID: side.peerID, peerFingerprint: side.peerKey.fingerprint,
                                  pairedAtMs: pairedAt, endpoint: endpoint, route: value)
        }

        func write(_ side: Side, _ name: String, _ data: Data) throws {
            try data.write(to: side.directory.appendingPathComponent(name, isDirectory: false))
        }

        func remove(_ side: Side, _ name: String) throws {
            try FileManager.default.removeItem(at: side.directory.appendingPathComponent(name, isDirectory: false))
        }

        func revoke(_ side: Side) throws {
            try peers(side).revoke(peerID: side.peerID, atMs: now - 2_000)
        }

        /// 撤销后的显式重配：可以换钥、换配对时间。
        func repair(_ side: Side, key: DeviceKeyPublic? = nil, pairedAtMs: Int64 = now - 1_000) throws {
            try peers(side).repair(peerID: side.peerID, name: side.peerID, key: key ?? side.peerKey,
                                   pairedAtMs: pairedAtMs)
        }

        func owner(_ side: Side, endpoint: URL = TrustedRendezvousCheck.endpoint, peerID: String? = nil,
                   directory: URL? = nil, timeout: TimeInterval = 5,
                   trustStorage: TrustedRendezvous.Configuration.StorageFactory? = nil,
                   routeStorage: TrustedRendezvous.Configuration.StorageFactory? = nil,
                   markerStorage: TrustedRendezvous.Configuration.StorageFactory? = nil) throws -> TrustedRendezvous {
            try TrustedRendezvous(configuration: .init(
                role: side.role, peerID: peerID ?? side.peerID, endpoint: endpoint,
                directory: directory ?? side.directory, key: side.key, requestTimeout: timeout,
                nowMs: { [clock] in clock.now }, transport: service,
                trustStorage: trustStorage, routeStorage: routeStorage, markerStorage: markerStorage))
        }

        /// 绕过入口的普通信令流程：测试里充当对端。
        @MainActor func rawFlow(_ side: Side, _ value: String = TrustedRendezvousCheck.route) throws -> RendezvousFlow {
            RendezvousFlow(try RendezvousClient(endpoint: endpoint, routeID: value, signer: side.signer,
                                                target: side.target, nowMs: { [clock] in clock.now },
                                                transport: service))
        }
    }

    /// 每个用例一个独立的子目录，互不共用记录文件。
    static func rig(_ root: URL, _ name: String) -> Rig? {
        ok("\(name): rig", {
            try Rig(root: root.appendingPathComponent(name + "-" + UUID().uuidString, isDirectory: true))
        })
    }

    /// Mac 待机到交付；手机由普通流程拨号。
    @MainActor static func ringing(_ rig: Rig, _ mac: TrustedRendezvous,
                                   _ value: String = TrustedRendezvousCheck.route) async -> TrustedRendezvousSession? {
        guard let phone = ok("raw phone flow", { try rig.rawFlow(rig.phone, value) }) else { return nil }
        let task = Task.detached { try await mac.standby(pause: fast) }
        await waitUntil("standby online") { rig.service.isOnline(value) }
        do {
            let call = try await phone.dial()
            let session = try await task.value
            check(session.call == call, "standby delivered the dialed call")
            return session
        } catch {
            task.cancel()
            check(false, "ringing: unexpected error")
            return nil
        }
    }

    // MARK: 入口

    @MainActor static func main() async {
        // 只在系统临时目录里创建并清理自己创建的唯一子目录；不接受也不删除调用方传入的路径。
        let parent = FileManager.default.temporaryDirectory
        let root = parent.appendingPathComponent("trusted-rendezvous-check-" + UUID().uuidString, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        } catch {
            print("FAIL: could not create a private run directory")
            exit(1)
        }
        runRoot = root
        atexit { TrustedRendezvousCheck.removeRunDirectory() }
        stage("start")
        Task.detached {
            try? await Task.sleep(nanoseconds: 120_000_000_000)
            FileHandle.standardError.write(Data("trusted rendezvous check timed out\n".utf8))
            exit(2)
        }
        for (name, body) in [("configuration", configurationChecks), ("refused", refusedChecks),
                             ("lookup", lookupChecks), ("success", successChecks), ("cancel", cancelChecks), ("recheck", recheckChecks),
                             ("before-delivery", preDeliveryChecks), ("race", raceChecks),
                             ("main-actor", mainActorChecks), ("leak", leakChecks)] {
            stage(name)
            await body(root)
        }
        stage("done")
        let (passed, failed) = tally.counts
        removeRunDirectory()
        print("trusted rendezvous checks: \(passed) passed, \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: 一、启动参数与角色

    @MainActor static func configurationChecks(_ root: URL) async {
        guard let rig = rig(root, "configuration"),
              let mac = ok("mac owner", { try rig.owner(rig.mac) }),
              let phone = ok("phone owner", { try rig.owner(rig.phone) }) else { return }
        let loads = rig.mac.keyStore.loads + rig.phone.keyStore.loads
        await expect(.wrongRole, "mac cannot dial") { _ = try await mac.dial() }
        await expect(.wrongRole, "phone cannot standby") { _ = try await phone.standby(pause: fast) }
        check(rig.service.entries.isEmpty, "role checks send nothing")
        check(rig.mac.keyStore.loads + rig.phone.keyStore.loads == loads, "role checks read no key")
        check(mac.state == .idle && phone.state == .idle, "role checks leave both idle")

        func accepts(_ text: String, _ id: String = "phone-1", _ timeout: TimeInterval = 5) -> Bool {
            guard let url = URL(string: text) else { return false }
            return (try? rig.owner(rig.mac, endpoint: url, peerID: id, timeout: timeout)) != nil
        }
        let rejected = ["http://signal.example/v1", "https://signal.example/v2", "https://signal.example/v1/",
                        "https://signal.example/v1?x=1", "https://signal.example/v1#f",
                        "https://user:pw@signal.example/v1", "https:///v1", "ftp://signal.example/v1",
                        "signal.example/v1", "https://signal.example:0/v1", "https://127.1/v1", "https://[::1/v1"]
        for (index, text) in rejected.enumerated() {
            check(!accepts(text), "endpoint \(index) rejected")
        }
        check(accepts("https://signal.example/v1") && accepts("https://signal.example:8443/v1")
                && accepts("https://SIGNAL.Example/v1"), "configured HTTPS /v1 endpoints accepted")
        check(!accepts("https://signal.example/v1", ""), "empty device id rejected")
        check(!accepts("https://signal.example/v1", "phone 1"), "device id with a space rejected")
        check(!accepts("https://signal.example/v1", String(repeating: "a", count: 129)), "long device id rejected")
        check(!accepts("https://signal.example/v1", "phone-1", 0)
                && !accepts("https://signal.example/v1", "phone-1", 31)
                && !accepts("https://signal.example/v1", "phone-1", .nan), "timeout out of range rejected")
        check(accepts("https://signal.example/v1", "phone-1", 1)
                && accepts("https://signal.example/v1", "phone-1", 30), "timeout bounds accepted")

        // 构造入口不碰密钥、文件或网络。
        let empty = root.appendingPathComponent("configuration/empty", isDirectory: true)
        _ = try? rig.owner(rig.mac, directory: empty)
        check(!FileManager.default.fileExists(atPath: empty.path), "init creates nothing")
        check(rig.mac.keyStore.loads + rig.phone.keyStore.loads == loads, "init reads no key")

        // 启动参数里没有路由、挑战或凭据字段。
        let names = Mirror(reflecting: mac.configuration).children.compactMap(\.label)
        let forbidden = ["route", "routeID", "challenge", "secret", "token", "code", "signature", "invitation"]
        check(!names.contains { forbidden.contains($0) }, "startup parameters carry no route or credential")
    }

    // MARK: 二、身份、标记、可信记录与路由的每一项拒绝

    @MainActor static func refused(_ root: URL, _ label: String, _ expected: TrustedRendezvousError,
                                   role: PresenceRole = .mac, endpoint: URL = TrustedRendezvousCheck.endpoint,
                                   peerID: String? = nil,
                                   trustStorage: TrustedRendezvous.Configuration.StorageFactory? = nil,
                                   routeStorage: TrustedRendezvous.Configuration.StorageFactory? = nil,
                                   markerStorage: TrustedRendezvous.Configuration.StorageFactory? = nil,
                                   mutate: (Rig, Side) throws -> Void = { _, _ in }) async {
        guard let rig = rig(root, "refused") else { return }
        let side = role == .mac ? rig.mac : rig.phone
        do { try mutate(rig, side) } catch { check(false, "\(label): mutation"); return }
        guard let owner = ok("\(label): owner", {
            try rig.owner(side, endpoint: endpoint, peerID: peerID, trustStorage: trustStorage,
                          routeStorage: routeStorage, markerStorage: markerStorage)
        }) else { return }
        await expect(expected, label) {
            if role == .mac { _ = try await owner.standby(pause: fast) } else { _ = try await owner.dial() }
        }
        check(rig.service.entries.isEmpty, "\(label): nothing sent")
        check(owner.state == .idle, "\(label): round released")
    }

    @MainActor static func refusedChecks(_ root: URL) async {
        let markerName = PairingController.markerFileName
        let routeName = PairedRouteStore.defaultFileName
        let failing: TrustedRendezvous.Configuration.StorageFactory = { throw TrustedPeerError.storageFailure(5) }
        await refused(root, "missing local key", .identityMissing, mutate: { rig, side in side.keyStore.lose() })
        await refused(root, "unreadable local key", .identityUnreadable, mutate: { _, side in
            side.keyStore.failLoad(with: .permissionDenied)
        })
        await refused(root, "missing identity marker", .markerMissing, mutate: { rig, side in
            try rig.remove(side, markerName)
        })
        await refused(root, "unreadable identity marker", .markerUnreadable, markerStorage: failing)
        await refused(root, "corrupt identity marker", .markerCorrupt, mutate: { rig, side in
            try rig.write(side, markerName, Data("vcypc-identity/1\nnot-hex\n".utf8))
        })
        await refused(root, "local key differs from marker", .markerMismatch, mutate: { _, side in
            side.keyStore.replace(with: P256.Signing.PrivateKey())
        })
        await refused(root, "unreadable trust store", .trustStoreUnreadable, trustStorage: failing)
        await refused(root, "corrupt trust store", .trustStoreUnreadable, mutate: { rig, side in
            try rig.write(side, PrivateFileTrustedPeerStorage.defaultFileName, Data("garbage".utf8))
        })
        await refused(root, "unknown device", .peerNotFound, peerID: "unknown-device")
        await refused(root, "revoked device", .peerRevoked, mutate: { rig, side in try rig.revoke(side) })
        await refused(root, "no saved route", .routeMissing, mutate: { rig, side in
            try rig.routes(side).clear(peerID: side.peerID)
        })
        await refused(root, "route saved for another endpoint", .routeMissing, endpoint: otherEndpoint)
        await refused(root, "corrupt route file", .routeStore(.storage(.corruptStore)), mutate: { rig, side in
            try rig.write(side, routeName, Data("garbage".utf8))
        })
        await refused(root, "repaired pairing has no route", .routeMissing, mutate: { rig, side in
            try rig.revoke(side)
            try rig.repair(side)
        })
        await refused(root, "repaired peer key has no route", .routeMissing, mutate: { rig, side in
            try rig.revoke(side)
            try rig.repair(side, key: DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!)
        })
        await refused(root, "clock before pairing", .routeStore(.identity(.clockAnomaly)), mutate: { rig, _ in
            rig.clock.set(pairedAt - 1)
        })
        // 手机一侧同样拒绝。
        await refused(root, "phone: missing local key", .identityMissing, role: .phone, mutate: { _, side in
            side.keyStore.lose()
        })
        await refused(root, "phone: missing marker", .markerMissing, role: .phone, mutate: { rig, side in
            try rig.remove(side, markerName)
        })
        await refused(root, "phone: revoked device", .peerRevoked, role: .phone, mutate: { rig, side in try rig.revoke(side) })
        await refused(root, "phone: no saved route", .routeMissing, role: .phone, mutate: { rig, side in
            try rig.routes(side).clear(peerID: side.peerID)
        })
        await refused(root, "phone: corrupt route file", .routeStore(.storage(.corruptStore)), role: .phone, mutate: { rig, side in
            try rig.write(side, routeName, Data("garbage".utf8))
        })

        // 服务端不认识这条路由：请求被拒绝，本轮释放。
        guard let rig = rig(root, "unknown-route"), let mac = ok("owner", { try rig.owner(rig.mac) }) else { return }
        _ = try? rig.routes(rig.mac).clear(peerID: rig.mac.peerID)
        try? rig.saveRoute(rig.mac, nextRoute)
        await expect(.signaling(.rejected), "route unknown to the service") { _ = try await mac.standby(pause: fast) }
        check(rig.service.entries.allSatisfy { $0.route == nextRoute }, "only the saved route was used")
        check(mac.state == .idle, "rejected round released")
    }

    // MARK: 三、合成成功：两端交付、签名描述交换、交接、关闭、再来一轮

    @MainActor static func lookupChecks(_ root: URL) async {
        guard let rig = rig(root, "lookup") else { return }
        do {
            let phone = try rig.owner(rig.phone).configuration
            let mac = try rig.rawFlow(rig.mac)
            let offline = try await TrustedRendezvous.lookup(phone, pairedAtMs: pairedAt)
            check(offline == .offline, "not registered")
            _ = try await mac.poll()
            let online = try await TrustedRendezvous.lookup(phone, pairedAtMs: pairedAt)
            if case .online(let end) = online { check(end > now, "registered and current") }
            else { check(false, "no valid lookup") }
            check(rig.service.count("presence:lookup") == 2 && rig.service.count("presence:dial") == 0
                  && !rig.service.hasCall(route), "lookup cannot dial")
            do {
                _ = try await TrustedRendezvous.lookup(phone, pairedAtMs: pairedAt + 1)
                check(false, "wrong generation")
            } catch TrustedRendezvousError.pairingChanged {
                check(rig.service.count("presence:lookup") == 2, "stale generation blocked before request")
            }
            rig.service.setHook { entry in
                if entry.label == "presence:lookup" { try? rig.repairKeepingRoute(rig.phone) }
            }
            defer { rig.service.setHook(nil) }
            do {
                _ = try await TrustedRendezvous.lookup(phone, pairedAtMs: pairedAt)
                check(false, "repaired while looking up")
            } catch TrustedRendezvousError.pairingChanged {
                check(!rig.service.hasCall(route), "rechecked pairing after response")
            }
        } catch { check(false, "presence lookup failed") }
    }

    @MainActor static func successChecks(_ root: URL) async {
        guard let rig = rig(root, "success"),
              let mac = ok("mac owner", { try rig.owner(rig.mac) }),
              let phone = ok("phone owner", { try rig.owner(rig.phone) }) else { return }
        let ringing = Task.detached { try await mac.standby(pause: fast) }
        await waitUntil("standby online") { rig.service.isOnline(route) }
        check(mac.state == .standby, "standby state")
        do {
            let phoneSession = try await phone.dial()
            let macSession = try await ringing.value
            check(phone.state == .ready && mac.state == .ready, "both rounds delivered")
            check(macSession.call == phoneSession.call, "both sides hold the same call")
            check(macSession.pin.route == route && phoneSession.pin.route == route, "both rounds pinned the saved route")
            for _ in 0..<3 {
                try await macSession.recheck()
                try await phoneSession.recheck()
            }
            check(!macSession.isHandedOff && !phoneSession.isHandedOff, "nothing is handed off before the host claims")
            await expect(.closed, "media requires claim") { try await macSession.recheckMedia() }
            await expect(.busy, "no second dial while delivered") { _ = try await phone.dial() }
            await expect(.busy, "no second standby while delivered") { _ = try await mac.standby(pause: fast) }

            let offer = RendezvousClientCheck.syntheticSDP(String(repeating: "11:", count: 31) + "11",
                                                           setup: "actpass", port: 50001)
            let answer = RendezvousClientCheck.syntheticSDP(String(repeating: "22:", count: 31) + "22",
                                                            setup: "active", port: 50002)
            try await macSession.flow.submit(offer, for: macSession.call)
            let seenOffer = try await phoneSession.flow.waitForDescription(phoneSession.call)
            try await phoneSession.flow.submit(answer, for: phoneSession.call)
            let seenAnswer = try await macSession.flow.waitForDescription(macSession.call)
            check(seenOffer == offer && seenAnswer == answer, "signed descriptions round-trip through the service")
            try await macSession.flow.claim(macSession.call)
            try await phoneSession.flow.claim(phoneSession.call)
            check(macSession.isHandedOff && phoneSession.isHandedOff, "both sides handed off")
            try await macSession.recheckMedia()
            try await phoneSession.recheckMedia()
            try rig.saveRoute(rig.mac, nextRoute)
            await expect(.routeChanged, "changed route blocks answer") { try await macSession.recheckMedia() }
            try rig.saveRoute(rig.mac, route)

            let macRelease = await macSession.close()
            let phoneRelease = await phoneSession.close()
            check(macRelease == .released && phoneRelease == .released, "both rounds released")
            check(rig.service.hangups == 1, "the call was hung up exactly once")
            check(!rig.service.isOnline(route) && !rig.service.hasCall(route), "no registration or call left")
            check(mac.state == .idle && phone.state == .idle, "both entries idle after close")
            await expect(.closed, "recheck after close") { try await macSession.recheck() }
            let closed = await macSession.close()
            expectRelease(.released, closed, "close is repeatable")
            check(rig.service.hangups == 1 && rig.service.count("presence:offline") == 1, "repeat close sends nothing")
        } catch {
            ringing.cancel()
            check(false, "success: unexpected error")
            return
        }

        // 重新登记了一条新路由：下一轮重新从文件读取，旧路由不再使用。
        guard let replaced = ok("replace route", { try rig.saveRoute(rig.mac, nextRoute) }),
              let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone, nextRoute) }) else { return }
        _ = replaced
        rig.service.add(route: nextRoute, mac: rig.mac.local, phone: rig.phone.local)
        let second = Task.detached { try await mac.standby(pause: fast) }
        await waitUntil("second standby online") { rig.service.isOnline(nextRoute) }
        do {
            let call = try await raw.dial()
            let session = try await second.value
            check(session.call == call && session.pin.route == nextRoute, "new round uses the route read from the file")
            check(rig.service.entries.last?.route == nextRoute, "the request carried the new route")
            let closed = await session.close()
            expectRelease(.released, closed, "second round released")
            let entries = rig.service.entries
            let firstOffline = entries.firstIndex { $0.label == "presence:offline" } ?? entries.count
            check(rig.service.count("presence:offline") == 2
                    && entries[firstOffline...].dropFirst().filter { $0.label.hasPrefix("presence:") }
                        .allSatisfy { $0.route == nextRoute },
                  "one withdrawal per round, and nothing after the first one used the old route")
        } catch {
            second.cancel()
            check(false, "second round: unexpected error")
        }
    }

    // MARK: 四、取消

    @MainActor static func cancelChecks(_ root: URL) async {
        // 待机中取消：任务退出后签名下线，没有挂断，没有会话。
        stage("cancel-standby")
        if let rig = rig(root, "cancel-standby"), let mac = ok("owner", { try rig.owner(rig.mac) }) {
            let gate = Gate()
            let task = Task.detached { try await mac.standby { _ in await gate.arrive() } }
            await gate.waitArrived()
            check(rig.service.isOnline(route) && mac.state == .standby, "standby registered before cancel")
            mac.cancel()
            check(mac.state == .releasing, "cancel is immediate")
            gate.release()
            await expect(.cancelled, "standby cancelled while waiting") { _ = try await task.value }
            check(rig.service.count("presence:offline") == 1 && !rig.service.isOnline(route),
                  "cancelled standby went offline once")
            check(rig.service.hangups == 0, "cancelled standby had no call to hang up")
            check(mac.state == .idle && mac.lastRelease == .released, "cancelled standby released")
        }

        // 待机中取消，下线被拒：取消照常生效，结果保留为下线未确认。
        stage("cancel-standby-unconfirmed")
        if let rig = rig(root, "cancel-standby-unconfirmed"), let mac = ok("owner", { try rig.owner(rig.mac) }) {
            let gate = Gate()
            let task = Task.detached { try await mac.standby { _ in await gate.arrive() } }
            await gate.waitArrived()
            rig.service.failOnce("presence:offline")
            mac.cancel()
            gate.release()
            await expect(.cancelled, "standby cancelled with a refused withdrawal") { _ = try await task.value }
            check(mac.state == .idle && mac.lastRelease == .offlineUnconfirmed,
                  "refused withdrawal after cancel stays inspectable")
            check(rig.service.isOnline(route), "the lease is still there and is not reported as released")
        }

        // 来电已到、尚未被 flow 接下时取消：不交付；随下线一起清掉服务端的待接来电。
        stage("cancel-incoming")
        if let rig = rig(root, "cancel-incoming"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }) {
            rig.service.setHook { entry in
                if entry.incoming, entry.label == "presence:register" { mac.cancel() }
            }
            let task = Task.detached { try await mac.standby(pause: fast) }
            await waitUntil("standby online") { rig.service.isOnline(route) }
            _ = try? await raw.dial()
            await expect(.cancelled, "standby cancelled after the call arrived") { _ = try await task.value }
            check(rig.service.count("presence:offline") == 1 && !rig.service.isOnline(route), "and went offline")
            check(!rig.service.hasCall(route), "the pending call is gone with the registration")
            check(mac.state == .idle && mac.lastRelease == .released, "late incoming delivered nothing")
        }

        // flow 已接下这通来电、交付前复核途中取消：对这通呼叫签名挂断，再下线。
        // 分别取消入口（cancel）和取消调用方的任务（外层 Task.cancel）。
        for parent in [false, true] {
            let name = parent ? "cancel-adopted-parent" : "cancel-adopted"
            stage(name)
            guard let rig = rig(root, name), let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }) else {
                return
            }
            let blocker = Blocker()
            guard let factory = ok("marker storage", {
                try rig.factory(rig.mac, PairingController.markerFileName, blocker, nth: 2)
            }), let mac = ok("owner", { try rig.owner(rig.mac, markerStorage: { factory.make() }) }) else { return }
            let task = Task.detached { try await mac.standby(pause: fast) }
            await waitUntil("standby online") { rig.service.isOnline(route) }
            _ = try? await raw.dial()
            await blocker.waitArrived()
            check(rig.service.hasCall(route) && mac.state == .standby, "\(name): call adopted, not delivered yet")
            if parent { task.cancel() } else { mac.cancel() }
            blocker.release()
            await expect(.cancelled, "\(name): standby cancelled before delivery") { _ = try await task.value }
            check(rig.service.hangups == 1, "\(name): adopted call was hung up by signature")
            check(rig.service.count("presence:offline") == 1 && !rig.service.isOnline(route)
                    && !rig.service.hasCall(route), "\(name): and went offline")
            check(mac.state == .idle && mac.lastRelease == .released, "\(name): cancelled round delivered nothing")
        }

        // 拨号已发出、尚未交付时取消：签名挂断（任务已取消，传输会拒绝请求）。
        stage("cancel-dial")
        if let rig = rig(root, "cancel-dial"), let phone = ok("owner", { try rig.owner(rig.phone) }),
           let raw = ok("raw mac flow", { try rig.rawFlow(rig.mac) }) {
            _ = try? await raw.poll()
            rig.service.setHook { entry in
                if entry.label == "presence:dial" { phone.cancel() }
            }
            await expect(.cancelled, "dial cancelled before delivery") { _ = try await phone.dial() }
            check(rig.service.hangups == 1 && !rig.service.hasCall(route), "cancelled dial hung up its call")
            check(phone.state == .idle && phone.lastRelease == .released, "cancelled dial released")
            rig.service.setHook(nil)
            try? await raw.stop()
            try? await raw.withdraw()
        }

        // 核对身份途中取消：没有任何请求。
        stage("cancel-preparing")
        if let rig = rig(root, "cancel-preparing"), let mac = ok("owner", { try rig.owner(rig.mac) }) {
            let blocker = Blocker()
            rig.mac.keyStore.block(blocker)
            let task = Task.detached { try await mac.standby(pause: fast) }
            await blocker.waitArrived()
            mac.cancel()
            blocker.release()
            await expect(.cancelled, "standby cancelled while preparing") { _ = try await task.value }
            check(rig.service.entries.isEmpty, "cancelled preparation sent nothing")
            check(mac.state == .idle, "cancelled preparation released")
        }

        // 交付之后、交接之前关闭：签名挂断并下线；可重复关闭。
        stage("close-before-handoff")
        if let rig = rig(root, "close-before-handoff"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let session = await ringing(rig, mac) {
            check(!session.isHandedOff, "not handed off")
            let closed = await session.close()
            expectRelease(.released, closed, "close before handoff")
            check(rig.service.hangups == 1 && !rig.service.isOnline(route) && !rig.service.hasCall(route),
                  "close before handoff hung up and went offline")
            check(mac.state == .idle && mac.lastRelease == .released, "entry idle after close")
            let again = await session.close()
            expectRelease(.released, again, "close again")
            check(rig.service.hangups == 1 && rig.service.count("presence:offline") == 1, "repeat close sends nothing")
            await expect(.closed, "recheck after close") { try await session.recheck() }
        }

        // 宿主正在等对端描述时关闭：等待可能停在轮询间隙、请求途中或登记的两次请求之间。
        // 关闭先作废在途操作并等它退出，再挂断、下线；旧 flow 之后不能再登记。
        for variant in ["paused", "in-flight", "before-registration"] {
            stage("close-negotiating-\(variant)")
            guard let rig = rig(root, "close-" + variant), let mac = ok("owner", { try rig.owner(rig.mac) }),
                  let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }),
                  let session = await ringing(rig, mac) else { return }
            let offer = RendezvousClientCheck.syntheticSDP(String(repeating: "11:", count: 31) + "11",
                                                           setup: "actpass", port: 50001)
            let gate = Gate()
            do {
                try await session.flow.submit(offer, for: session.call)
                switch variant {
                case "in-flight":
                    rig.service.setHook { entry in
                        if entry.label == "presence:register" { await gate.arrive() }
                    }
                case "before-registration":
                    rig.service.setHook { entry in
                        if entry.label == "challenge:register" { await gate.arrive() }
                    }
                default:
                    break
                }
                let waiting = Task { @MainActor in try await session.flow.waitForDescription(session.call) }
                if variant == "paused" {
                    try await Task.sleep(for: .milliseconds(20))
                } else {
                    await gate.waitArrived()
                }
                let closing = Task { await session.close() }
                try await Task.sleep(for: .milliseconds(20))
                check(rig.service.count("presence:offline") == 0, "\(variant): close waits for the parked operation")
                gate.release()
                let closed = await closing.value
                expectRelease(.released, closed, "\(variant): close during negotiation")
                do {
                    _ = try await waiting.value
                    check(false, "\(variant): waiting for a description survived the close")
                } catch RendezvousError.callMismatch {
                    check(true, "\(variant): waiting for a description ended with the close")
                } catch {
                    check(false, "\(variant): waiting for a description ended unexpectedly")
                }
                rig.service.setHook(nil)
                check(rig.service.hangups == 1, "\(variant): negotiation close hung up exactly once")
                check(rig.service.count("presence:offline") == 1 && !rig.service.isOnline(route)
                        && !rig.service.hasCall(route) && mac.state == .idle && mac.lastRelease == .released,
                      "\(variant): negotiation close left nothing")
                await expectFlow(.invalidRequest, "\(variant): closed flow cannot register") {
                    _ = try await session.flow.poll()
                }
                await expectFlow(.invalidRequest, "\(variant): closed flow cannot withdraw") {
                    try await session.flow.withdraw()
                }
                await expectFlow(.invalidRequest, "\(variant): closed flow cannot wait for a call") {
                    _ = try await session.flow.waitForIncoming(pause: fast)
                }
                await expectFlow(.callMismatch, "\(variant): closed flow cannot wait for a description") {
                    _ = try await session.flow.waitForDescription(session.call)
                }
                await expectFlow(.callMismatch, "\(variant): closed flow cannot submit") {
                    try await session.flow.submit(offer, for: session.call)
                }
                await expectFlow(.callMismatch, "\(variant): closed flow cannot claim") {
                    try await session.flow.claim(session.call)
                }
                check(!session.isHandedOff, "\(variant): closed flow holds no call")
                let registrations = rig.service.count("presence:register")
                await expectFlow(.invalidRequest, "\(variant): closed flow stays closed") {
                    _ = try await session.flow.poll()
                }
                check(rig.service.count("presence:register") == registrations,
                      "\(variant): no registration after the close")
            } catch {
                rig.service.setHook(nil)
                check(false, "\(variant): unexpected error")
            }
            _ = raw
        }

        // 下线请求被拒：不能显示为已下线。
        stage("offline-unconfirmed")
        if let rig = rig(root, "offline-unconfirmed"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let session = await ringing(rig, mac) {
            rig.service.failOnce("presence:offline")
            let closed = await session.close()
            expectRelease(.offlineUnconfirmed, closed, "refused withdrawal")
            check(mac.lastRelease == .offlineUnconfirmed, "refused withdrawal stays inspectable on the entry")
            check(rig.service.hangups == 1 && rig.service.isOnline(route), "the call is gone, the lease is not")
            check(mac.state == .idle, "entry idle after an unconfirmed withdrawal")
        }

        // 已撤销：不能再签名挂断或下线，登记等租约到期。
        stage("close-revoked")
        if let rig = rig(root, "close-revoked"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let session = await ringing(rig, mac) {
            do { try rig.revoke(rig.mac) } catch { check(false, "revoke"); return }
            let closed = await session.close()
            expectRelease(.offlineUnconfirmed, closed, "revoked device")
            check(rig.service.hangups == 0 && rig.service.isOnline(route), "nothing was signed after revocation")
            check(mac.state == .idle && mac.lastRelease == .offlineUnconfirmed, "entry idle after a revoked close")
        }
    }

    // MARK: 五、交付后复核

    @MainActor static func rechecked(_ root: URL, _ label: String, _ expected: TrustedRendezvousError,
                                     _ release: TrustedRendezvousRelease,
                                     mutate: @escaping @Sendable (Rig, Side) throws -> Void) async {
        guard let rig = rig(root, "recheck"), let mac = ok("\(label): owner", { try rig.owner(rig.mac) }),
              let session = await ringing(rig, mac) else { return }
        do {
            try await session.recheck()
            try await session.recheck()
        } catch {
            check(false, "\(label): recheck before the change")
            return
        }
        do { try mutate(rig, rig.mac) } catch { check(false, "\(label): mutation"); return }
        await expect(expected, label) { try await session.recheck() }
        check(mac.state == .ready, "\(label): the session stays with its holder until close")
        let closed = await session.close()
        expectRelease(release, closed, "\(label): release result")
        check(mac.state == .idle && mac.lastRelease == release, "\(label): released")
    }

    @MainActor static func recheckChecks(_ root: URL) async {
        let markerName = PairingController.markerFileName
        let routeName = PairedRouteStore.defaultFileName
        await rechecked(root, "route replaced on disk", .routeChanged, .released, mutate: { rig, side in
            try rig.saveRoute(side, nextRoute)
        })
        await rechecked(root, "route removed on disk", .routeMissing, .released, mutate: { rig, side in
            try rig.routes(side).clear(peerID: side.peerID)
        })
        await rechecked(root, "route file corrupt", .routeStore(.storage(.corruptStore)), .released, mutate: { rig, side in
            try rig.write(side, routeName, Data("garbage".utf8))
        })
        await rechecked(root, "device revoked", .peerRevoked, .offlineUnconfirmed, mutate: { rig, side in
            try rig.revoke(side)
        })
        await rechecked(root, "device repaired", .routeMissing, .offlineUnconfirmed, mutate: { rig, side in
            try rig.revoke(side)
            try rig.repair(side)
        })
        await rechecked(root, "repaired with the same route text", .pairingChanged, .offlineUnconfirmed, mutate: { rig, side in
            try rig.repairKeepingRoute(side)
        })
        await rechecked(root, "peer key replaced with the same route text", .pairingChanged, .offlineUnconfirmed, mutate: { rig, side in
            try rig.repairKeepingRoute(side, key: DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!)
        })
        await rechecked(root, "local key replaced with the same route text", .pairingChanged, .offlineUnconfirmed, mutate: { rig, side in
            try rig.replaceLocalKey(side)
        })
        await rechecked(root, "local key lost", .identityMissing, .offlineUnconfirmed, mutate: { _, side in
            side.keyStore.lose()
        })
        await rechecked(root, "marker corrupt", .markerCorrupt, .released, mutate: { rig, side in
            try rig.write(side, markerName, Data("garbage".utf8))
        })
        await rechecked(root, "marker removed", .markerMissing, .released, mutate: { rig, side in
            try rig.remove(side, markerName)
        })
    }

    // MARK: 六、来电或拨号已到、尚未交付时状态变化

    @MainActor static func beforeDelivery(_ root: URL, _ label: String, _ expected: TrustedRendezvousError,
                                          _ hangups: Int, role: PresenceRole = .mac,
                                          mutate: @escaping @Sendable (Rig, Side) throws -> Void) async {
        guard let rig = rig(root, "before-delivery") else { return }
        let side = role == .mac ? rig.mac : rig.phone
        guard let owner = ok("\(label): owner", { try rig.owner(side) }) else { return }
        let box = MutationBox(rig: rig, side: side, body: mutate)
        rig.service.setHook { entry in
            guard entry.incoming, entry.label == (role == .mac ? "presence:register" : "presence:dial") else { return }
            box.run()
        }
        if role == .mac {
            guard let raw = ok("\(label): raw phone", { try rig.rawFlow(rig.phone) }) else { return }
            let task = Task.detached { try await owner.standby(pause: fast) }
            await waitUntil("\(label): standby online") { rig.service.isOnline(route) }
            _ = try? await raw.dial()
            await expect(expected, label) { _ = try await task.value }
        } else {
            guard let raw = ok("\(label): raw mac", { try rig.rawFlow(rig.mac) }) else { return }
            _ = try? await raw.poll()
            await expect(expected, label) { _ = try await owner.dial() }
            rig.service.setHook(nil)
            try? await raw.stop()
            try? await raw.withdraw()
        }
        check(owner.state == .idle, "\(label): nothing delivered, round released")
        check(rig.service.hangups == hangups, "\(label): hangups")
        check(box.ran, "\(label): mutation ran")
    }

    /// flow 的最后一次核对已经通过、交付前复核读到一半时改变本机状态：复核必须拒绝，round 必须释放。
    @MainActor static func duringDelivery(_ root: URL, _ label: String, _ blocked: String,
                                          _ expected: TrustedRendezvousError,
                                          mutate: (Rig, Side) throws -> Void) async {
        guard let rig = rig(root, "during-delivery"), let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }),
              let blocker = Optional(Blocker()),
              let factory = ok("blocked storage", { try rig.factory(rig.mac, blocked, blocker, nth: 2) })
        else { return }
        var trustStorage: TrustedRendezvous.Configuration.StorageFactory?
        var routeStorage: TrustedRendezvous.Configuration.StorageFactory?
        if blocked == PrivateFileTrustedPeerStorage.defaultFileName { trustStorage = { factory.make() } }
        if blocked == PairedRouteStore.defaultFileName { routeStorage = { factory.make() } }
        guard let mac = ok("owner", { try rig.owner(rig.mac, trustStorage: trustStorage, routeStorage: routeStorage) })
        else { return }
        let task = Task.detached { try await mac.standby(pause: fast) }
        await waitUntil("\(label): standby online") { rig.service.isOnline(route) }
        _ = try? await raw.dial()
        await blocker.waitArrived()
        check(rig.service.hasCall(route) && factory.calls == 2 && mac.state == .standby,
              "\(label): call adopted, delivery recheck in progress")
        do { try mutate(rig, rig.mac) } catch { check(false, "\(label): mutation") }
        blocker.release()
        await expect(expected, label) { _ = try await task.value }
        check(mac.state == .idle && mac.lastRelease == .offlineUnconfirmed, "\(label): nothing delivered, round released")
        check(rig.service.hangups == 0 && rig.service.count("presence:offline") == 0 && rig.service.hasCall(route),
              "\(label): nothing could be signed under the old pairing; the call lapses at its deadline")
    }

    final class MutationBox: @unchecked Sendable {
        private let lock = NSLock()
        private let rig: Rig
        private let side: Side
        private let body: @Sendable (Rig, Side) throws -> Void
        private var count = 0
        init(rig: Rig, side: Side, body: @escaping @Sendable (Rig, Side) throws -> Void) {
            self.rig = rig
            self.side = side
            self.body = body
        }
        var ran: Bool { lock.withLock { count > 0 } }
        func run() {
            lock.withLock { count += 1 }
            try? body(rig, side)
        }
    }

    @MainActor static func preDeliveryChecks(_ root: URL) async {
        let markerName = PairingController.markerFileName
        let routeName = PairedRouteStore.defaultFileName
        await beforeDelivery(root, "route replaced before delivery", .routeChanged, 1, mutate: { rig, side in
            try rig.saveRoute(side, nextRoute)
        })
        await beforeDelivery(root, "route file corrupt before delivery", .routeStore(.storage(.corruptStore)), 1, mutate: { rig, side in
            try rig.write(side, routeName, Data("garbage".utf8))
        })
        await beforeDelivery(root, "device revoked before delivery", .signaling(.presence(.peerRevoked)), 0, mutate: { rig, side in
            try rig.revoke(side)
        })
        await beforeDelivery(root, "local key lost before delivery", .signaling(.presence(.localKeyMissing)), 0, mutate: { _, side in
            side.keyStore.lose()
        })
        await beforeDelivery(root, "marker corrupt before delivery", .markerCorrupt, 1, mutate: { rig, side in
            try rig.write(side, markerName, Data("garbage".utf8))
        })
        await beforeDelivery(root, "repaired with the same route text before delivery",
                             .signaling(.presence(.pairingChanged)), 0, mutate: { rig, side in
            try rig.repairKeepingRoute(side)
        })
        await beforeDelivery(root, "local key replaced before delivery",
                             .signaling(.presence(.localKeyChanged)), 0, mutate: { rig, side in
            try rig.replaceLocalKey(side)
        })
        await beforeDelivery(root, "phone: repaired with the same route text before delivery",
                             .signaling(.presence(.pairingChanged)), 0, role: .phone, mutate: { rig, side in
            try rig.repairKeepingRoute(side)
        })
        await beforeDelivery(root, "phone: route replaced before delivery", .routeChanged, 1, role: .phone, mutate: { rig, side in
            try rig.saveRoute(side, nextRoute)
        })
        await beforeDelivery(root, "phone: marker corrupt before delivery", .markerCorrupt, 1, role: .phone, mutate: { rig, side in
            try rig.write(side, markerName, Data("garbage".utf8))
        })
        // flow 已放行、交付前复核途中才发生的变化。
        await duringDelivery(root, "repaired with the same route text during the delivery recheck",
                             PrivateFileTrustedPeerStorage.defaultFileName, .pairingChanged, mutate: { rig, side in
            try rig.repairKeepingRoute(side)
        })
        await duringDelivery(root, "local key replaced during the delivery recheck",
                             PairedRouteStore.defaultFileName, .routeStore(.identity(.localKeyChanged)), mutate: { rig, side in
            try rig.replaceLocalKey(side)
        })
    }

    // MARK: 七、竞态

    @MainActor static func raceChecks(_ root: URL) async {
        // 同一对端只允许一轮。
        stage("race-busy")
        if let rig = rig(root, "race-busy"), let mac = ok("owner", { try rig.owner(rig.mac) }) {
            let gate = Gate()
            let first = Task.detached { try await mac.standby { _ in await gate.arrive() } }
            await gate.waitArrived()
            await expect(.busy, "second standby") { _ = try await mac.standby(pause: fast) }
            check(mac.state == .standby, "state unchanged by a refused start")
            mac.cancel()
            mac.cancel()
            gate.release()
            await expect(.cancelled, "first standby cancelled") { _ = try await first.value }
            check(mac.state == .idle && rig.service.count("presence:offline") == 1, "one withdrawal after two cancels")
        }

        // 手机拨号途中再拨一次：只有一轮。
        stage("race-busy-dial")
        if let rig = rig(root, "race-busy-dial"), let phone = ok("owner", { try rig.owner(rig.phone) }),
           let raw = ok("raw mac flow", { try rig.rawFlow(rig.mac) }) {
            _ = try? await raw.poll()
            let gate = Gate()
            rig.service.setHook { entry in
                if entry.label == "presence:dial" { await gate.arrive() }
            }
            let first = Task.detached { try await phone.dial() }
            await gate.waitArrived()
            await expect(.busy, "second dial") { _ = try await phone.dial() }
            check(phone.state == .dialing, "state unchanged by a refused start")
            gate.release()
            do {
                let session = try await first.value
                check(phone.state == .ready, "first dial delivered")
                let closed = await session.close()
                expectRelease(.released, closed, "first dial released")
                check(rig.service.hangups == 1 && phone.state == .idle, "one hangup, then idle")
            } catch {
                check(false, "first dial: unexpected error")
            }
            rig.service.setHook(nil)
            try? await raw.stop()
            try? await raw.withdraw()
        }

        // 旧一轮还在下线时，新一轮不能开始；旧一轮的下线也不会落在新一轮的登记之后。
        stage("race-release")
        if let rig = rig(root, "race-release"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }) {
            let gate = Gate()
            rig.service.setHook { entry in
                if entry.label == "presence:offline" { await gate.arrive() }
            }
            let first = Task.detached { try await mac.standby(pause: fast) }
            await waitUntil("first standby online") { rig.service.isOnline(route) }
            mac.cancel()
            await gate.waitArrived()
            check(mac.state == .releasing, "releasing while the withdrawal is outstanding")
            await expect(.busy, "no new round while the old one is releasing") { _ = try await mac.standby(pause: fast) }
            gate.release()
            await expect(.cancelled, "old round cancelled") { _ = try await first.value }
            rig.service.setHook(nil)
            let second = Task.detached { try await mac.standby(pause: fast) }
            await waitUntil("second standby online") { rig.service.isOnline(route) }
            do {
                let call = try await raw.dial()
                let session = try await second.value
                check(session.call == call, "new round received its call")
                check(rig.service.count("presence:offline") == 1 && rig.service.isOnline(route),
                      "the old withdrawal did not follow the new registration")
                let closed = await session.close()
                expectRelease(.released, closed, "new round released")
            } catch {
                second.cancel()
                check(false, "new round: unexpected error")
            }
        }

        // 传输失败后的退避中取消：不再续约，只下线一次。
        stage("race-backoff")
        if let rig = rig(root, "race-backoff"), let mac = ok("owner", { try rig.owner(rig.mac) }) {
            rig.service.failOnce("presence:register")
            let gate = Gate()
            let task = Task.detached { try await mac.standby { _ in await gate.arrive() } }
            await gate.waitArrived()
            check(rig.service.count("presence:register") == 1 && !rig.service.isOnline(route), "first registration failed")
            mac.cancel()
            gate.release()
            await expect(.cancelled, "standby cancelled during backoff") { _ = try await task.value }
            check(rig.service.count("presence:register") == 1, "cancelled backoff did not renew")
            check(rig.service.count("presence:offline") == 1 && mac.state == .idle, "cancelled backoff released")
        }

        // 交付之后再取消入口：会话仍归持有方，直到它自己关闭。
        stage("race-late-cancel")
        if let rig = rig(root, "race-late-cancel"), let mac = ok("owner", { try rig.owner(rig.mac) }),
           let session = await ringing(rig, mac) {
            mac.cancel()
            do {
                try await session.recheck()
                check(mac.state == .ready, "a delivered session survives a late cancel")
            } catch {
                check(false, "recheck after a late cancel")
            }
            check(rig.service.hangups == 0 && rig.service.isOnline(route), "late cancel closed nothing")
            let closed = await session.close()
            expectRelease(.released, closed, "holder closes the delivered session")
        }

        // 复核读到一半时开始关闭：复核拒绝，关闭只执行一次。
        stage("race-recheck-close")
        if let rig = rig(root, "race-recheck-close"), let raw = ok("raw phone flow", { try rig.rawFlow(rig.phone) }) {
            let blocker = Blocker()
            guard let factory = ok("route storage", {
                try rig.factory(rig.mac, PairedRouteStore.defaultFileName, blocker)
            }), let mac = ok("owner", { try rig.owner(rig.mac, routeStorage: { factory.make() }) }) else { return }
            let task = Task.detached { try await mac.standby(pause: fast) }
            await waitUntil("standby online") { rig.service.isOnline(route) }
            _ = try? await raw.dial()
            guard let session = try? await task.value else { check(false, "race-recheck-close: delivered"); return }
            factory.arm()
            let rechecking = Task.detached { try await session.recheck() }
            await blocker.waitArrived()
            let closing = Task { await session.close() }
            blocker.release()
            let closed = await closing.value
            expectRelease(.released, closed, "recheck close")
            await expect(.closed, "recheck refused once close has started") { try await rechecking.value }
            check(rig.service.hangups == 1 && mac.state == .idle && mac.lastRelease == .released,
                  "recheck close: closed exactly once")
        }

        // 复核与关闭同时发生：要么通过要么已关闭，关闭只执行一次。
        for index in 0..<6 {
            stage("race-recheck-\(index)")
            guard let rig = rig(root, "race-recheck-\(index)"), let mac = ok("owner", { try rig.owner(rig.mac) }),
                  let session = await ringing(rig, mac) else { return }
            async let recheck: Void = session.recheck()
            let release = await session.close()
            do {
                try await recheck
            } catch TrustedRendezvousError.closed {
            } catch {
                check(false, "recheck racing with close: unexpected error")
            }
            expectRelease(.released, release, "recheck racing with close")
            check(rig.service.hangups == 1 && mac.state == .idle, "recheck racing with close: closed exactly once")
        }
    }

    // MARK: 八、文件与密钥操作不占用 MainActor

    @MainActor final class Ticker {
        var count = 0
    }

    @MainActor static func mainActorRunsWhileBlocked(_ blocker: Blocker, _ label: String) async {
        let ticker = Ticker()
        let finished = await withTaskGroup(of: Bool.self) { group -> Bool in
            group.addTask { @MainActor in
                for _ in 0..<40 {
                    ticker.count += 1
                    try? await Task.sleep(for: .milliseconds(1))
                }
                return true
            }
            group.addTask {
                try? await Task.sleep(for: .seconds(3))
                return false
            }
            let first = await group.next()!
            group.cancelAll()
            return first
        }
        check(finished && ticker.count == 40, "\(label): main actor keeps running while the operation is blocked")
        check(!blocker.blockedOnMainThread, "\(label): operation runs off the main thread")
    }

    @MainActor static func mainActorChecks(_ root: URL) async {
        for kind in ["key", "marker", "trust", "route", "recheck"] {
            stage("main-actor-\(kind)")
            guard let rig = rig(root, "main-actor-\(kind)") else { continue }
            let blocker = Blocker()
            var owner: TrustedRendezvous?
            switch kind {
            case "key":
                rig.mac.keyStore.block(blocker)
                owner = ok("owner", { try rig.owner(rig.mac) })
            case "marker", "trust", "route":
                let name = kind == "marker" ? PairingController.markerFileName
                    : (kind == "trust" ? PrivateFileTrustedPeerStorage.defaultFileName : PairedRouteStore.defaultFileName)
                guard let factory = ok("storage", { try rig.factory(rig.mac, name, blocker, nth: 1) }) else { continue }
                let storage: TrustedRendezvous.Configuration.StorageFactory = { factory.make() }
                owner = ok("owner", {
                    try rig.owner(rig.mac, trustStorage: kind == "trust" ? storage : nil,
                                  routeStorage: kind == "route" ? storage : nil,
                                  markerStorage: kind == "marker" ? storage : nil)
                })
            default:
                break
            }
            if kind == "recheck" {
                guard let factory = ok("route storage", {
                    try rig.factory(rig.mac, PairedRouteStore.defaultFileName, blocker)
                }), let owner = ok("owner", { try rig.owner(rig.mac, routeStorage: { factory.make() }) }),
                      let session = await ringing(rig, owner) else { continue }
                factory.arm()
                let task = Task.detached { try await session.recheck() }
                await blocker.waitArrived()
                await mainActorRunsWhileBlocked(blocker, "recheck")
                blocker.release()
                do {
                    try await task.value
                    check(true, "recheck completes after the file is released")
                } catch {
                    check(false, "recheck after release")
                }
                let closed = await session.close()
                expectRelease(.released, closed, "recheck round released")
                continue
            }
            guard let owner else { continue }
            let task = Task.detached { try await owner.standby(pause: fast) }
            await blocker.waitArrived()
            await mainActorRunsWhileBlocked(blocker, kind)
            blocker.release()
            owner.cancel()
            await expect(.cancelled, "\(kind): cancelled after release") { _ = try await task.value }
        }
    }

    // MARK: 九、状态与错误不含路由、凭据或地址

    @MainActor static func leakChecks(_ root: URL) async {
        guard let rig = rig(root, "leak") else { return }
        let hex = { (data: Data) in data.map { String(format: "%02x", $0) }.joined() }
        let signature = try? rig.mac.key.sign(Data("probe".utf8))
        let secrets = [route, nextRoute, "signal.example", "other.example", "phone-1", "mac-1",
                       hex(rig.mac.local.fingerprint), hex(rig.phone.local.fingerprint),
                       rig.mac.local.x963.base64EncodedString(), RendezvousClientCheck.hexSession(3),
                       signature?.base64EncodedString() ?? "signature"]
        let errors: [TrustedRendezvousError] = [
            .invalidConfiguration, .wrongRole, .busy, .closed, .cancelled, .identityMissing, .identityUnreadable,
            .markerMissing, .markerUnreadable, .markerCorrupt, .markerMismatch, .trustStoreUnreadable,
            .peerNotFound, .peerRevoked, .routeMissing, .routeChanged, .pairingChanged,
            .routeStore(.identity(.peerRevoked)),
            .routeStore(.identity(.pairingChanged)), .routeStore(.storage(.corruptStore)), .routeStore(.tooLarge),
            .signaling(.rejected), .signaling(.transport), .signaling(.presence(.peerRevoked)),
        ]
        for error in errors {
            for text in [String(describing: error), String(reflecting: error)] {
                check(!secrets.contains { text.contains($0) }, "error text carries no route, credential or address")
            }
        }
        for state in TrustedRendezvousState.allCases {
            check(!state.status.isEmpty && !secrets.contains { state.status.contains($0) },
                  "state text carries no route, credential or address")
        }
        for release in [TrustedRendezvousRelease.released, .offlineUnconfirmed] {
            check(!secrets.contains { release.rawValue.contains($0) }, "release text carries nothing sensitive")
        }
    }
}
