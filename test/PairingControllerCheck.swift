import Foundation
import CryptoKit
import Network
import Combine

// PairingController 的合成检查：内存密钥、临时目录、隔离回环、随机端口。
// 不访问真实钥匙串，不联网，不打印邀请、核对码、密钥或设备标识；失败只报固定阶段名。
// -DLOOPBACK 构建运行全部流程；不带该标志的构建只检查正式地址规则和信令端点配置规则。
// 带登记的用例：信令端点由依赖注入（安装包字段的替身），登记服务是内存替身，不联网；地址只用合成域名。

enum CheckFailure: Error { case failed(String) }

@MainActor
func expect(_ condition: Bool, _ stage: String) throws {
    guard condition else { throw CheckFailure.failed(stage) }
}

@MainActor
func waitUntil(_ stage: String, timeout: TimeInterval = 8, _ condition: () -> Bool) async throws {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() >= deadline { throw CheckFailure.failed(stage) }
        try await Task.sleep(nanoseconds: 2_000_000)
    }
}

/// 同样的等待，但只给两秒：用于"对端拒绝或断开后本端立即结束"。
@MainActor
func waitWithin(_ stage: String, _ condition: () -> Bool) async throws {
    let deadline = Date().addingTimeInterval(2)
    while !condition() {
        if Date() >= deadline { throw CheckFailure.failed(stage) }
        try await Task.sleep(nanoseconds: 2_000_000)
    }
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// 按私有后端的要求写文件：只属主可读写。
func writePrivate(_ data: Data, to url: URL) throws {
    try? FileManager.default.removeItem(at: url)
    guard FileManager.default.createFile(atPath: url.path, contents: data,
                                          attributes: [.posixPermissions: NSNumber(value: 0o600)]) else {
        throw CheckFailure.failed("write-private")
    }
}

func makeRoot() -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("pairing-controller-" + UUID().uuidString)
}

// MARK: - 替身

/// 内存里的设备密钥：创建、读取、签名分开计数，可模拟丢钥、换钥和读取失败。
final class MemoryKeyStore: DeviceKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var key: P256.Signing.PrivateKey?
    private var failure: DeviceKeyError?
    private var mismatchAfter: Int?
    private var creates = 0
    private var loads = 0
    private var signs = 0

    init(key: P256.Signing.PrivateKey?) {
        self.key = key
    }

    var createCount: Int { lock.withLock { creates } }
    var loadCount: Int { lock.withLock { loads } }
    var signCount: Int { lock.withLock { signs } }
    var current: P256.Signing.PrivateKey? { lock.withLock { key } }

    func lose() { lock.withLock { key = nil } }
    func restore(_ key: P256.Signing.PrivateKey) { lock.withLock { self.key = key } }
    func replace(with key: P256.Signing.PrivateKey) { lock.withLock { self.key = key } }
    func fail(_ error: DeviceKeyError?) { lock.withLock { failure = error } }
    /// 全部签名改用另一把钥。
    func signWithOtherKey(_ on: Bool) { lock.withLock { mismatchAfter = on ? 0 : nil } }
    /// 前 signs 次签名用原钥，之后改用另一把钥。
    func signWithOtherKey(after signs: Int) { lock.withLock { mismatchAfter = signs } }

    func create(label: String) throws -> DeviceKeyPublic {
        try lock.withLock {
            creates += 1
            guard failure == nil else { throw failure! }
            guard key == nil else { throw DeviceKeyError.alreadyExists }
            let created = P256.Signing.PrivateKey()
            key = created
            return DeviceKeyPublic(x963: created.publicKey.x963Representation)!
        }
    }

    func load(label: String) throws -> DeviceKeyPublic {
        try lock.withLock {
            loads += 1
            if let failure { throw failure }
            guard let key else { throw DeviceKeyError.notFound }
            return DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }
    }

    func sign(label: String, data: Data) throws -> Data {
        try lock.withLock {
            signs += 1
            if let failure { throw failure }
            guard let key else { throw DeviceKeyError.notFound }
            let swapped = mismatchAfter.map { signs > $0 } ?? false
            let signer = swapped ? P256.Signing.PrivateKey() : key
            return try signer.signature(for: data).derRepresentation
        }
    }
}

/// 内存里的身份标记，可注入读写失败。
final class MemoryMarkerStorage: TrustedPeerStorage, @unchecked Sendable {
    let gate: any TrustedPeerSerialGate = LocalTrustedPeerGate()
    let pendingRevocationScope = "memory-marker/" + UUID().uuidString
    private let lock = NSLock()
    private var data: Data?
    private let loadFailure: Error?
    private let saveFailure: Error?
    private var saves = 0

    init(data: Data? = nil, loadFailure: Error? = nil, saveFailure: Error? = nil) {
        self.data = data
        self.loadFailure = loadFailure
        self.saveFailure = saveFailure
    }

    var saveCount: Int { lock.withLock { saves } }
    var stored: Data? { lock.withLock { data } }

    func load() throws -> Data? {
        try lock.withLock {
            if let loadFailure { throw loadFailure }
            return data
        }
    }

    func save(_ value: Data) throws {
        try lock.withLock {
            if let saveFailure { throw saveFailure }
            saves += 1
            data = value
        }
    }
}

/// 文件后端外面的一层，可让写入失败，用来检查撤销未保存。
final class ToggleStorage: TrustedPeerStorage, @unchecked Sendable {
    private let inner: PrivateFileTrustedPeerStorage
    private let lock = NSLock()
    private var failing = false

    init(_ inner: PrivateFileTrustedPeerStorage) {
        self.inner = inner
    }

    var gate: any TrustedPeerSerialGate { inner.gate }
    var pendingRevocationScope: String { inner.pendingRevocationScope }

    func failSaves(_ on: Bool) { lock.withLock { failing = on } }

    func load() throws -> Data? { try inner.load() }

    func save(_ data: Data) throws {
        if lock.withLock({ failing }) { throw TrustedPeerError.storageFailure(28) }
        try inner.save(data)
    }
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    var count: Int { lock.withLock { value } }

    func bump() {
        lock.withLock { value += 1 }
    }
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

/// 手动放行的门：请求停在门上，测试放行后才继续。只允许一个等待者。
/// 等待期间任务被取消时立即返回 false，对应真实传输在取消时中止在途请求。
final class Hold: @unchecked Sendable {
    private let lock = NSLock()
    private var opened = false
    private var cancelled = false
    private var waiter: CheckedContinuation<Void, Never>?
    private var entered = 0

    var entries: Int { lock.withLock { entered } }

    /// 放行返回 true；等待期间被取消返回 false。
    func enter() async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                lock.lock()
                entered += 1
                if opened || cancelled {
                    lock.unlock()
                    continuation.resume()
                } else {
                    waiter = continuation
                    lock.unlock()
                }
            }
            return !lock.withLock { cancelled }
        } onCancel: {
            cancel()
        }
    }

    func open() { release { $0.opened = true } }

    private func cancel() { release { $0.cancelled = true } }

    private func release(_ change: (Hold) -> Void) {
        lock.lock()
        change(self)
        let waiter = self.waiter
        self.waiter = nil
        lock.unlock()
        waiter?.resume()
    }
}

/// direct/enrollment.js 的内存替身：同样的签名核对、挑战、同意、轮询和路由分配规则。
/// 只接受 enroll-challenge、enroll-agree、enroll-poll；不打印挑战、路由或任何请求内容。
final class EnrollmentService: RendezvousTransport, @unchecked Sendable {
    struct Rejected: Error { let code: String }
    struct Round {
        let phone: DeviceKeyPublic
        let expiresAt: Int64
        var agreed: Set<PresenceRole> = []
        var route: String?
    }

    let mac: DeviceKeyPublic
    let now: @Sendable () -> Int64
    /// 每次请求处理之前调用，参数是操作名和签名角色（挑战请求没有角色）。
    /// 返回 false 表示等待期间任务被取消，这次请求不再处理。
    let hold = Box<(@Sendable (String, PresenceRole?) async -> Bool)?>(nil)
    /// 全部请求都拒绝。
    let refuse = Box(false)
    /// 手机的同意被拒绝：Mac 永远等不到对端同意。
    let dropPhoneAgree = Box(false)

    private let lock = NSLock()
    private var rounds: [String: Round] = [:]
    private var seed: UInt64 = 0
    private var requests = 0
    private var inFlight = 0
    private var challenges = 0
    private var agrees = 0
    private var polls = 0

    init(mac: DeviceKeyPublic, now: @escaping @Sendable () -> Int64 = { Int64(PairingHandshake.systemTime()) }) {
        self.mac = mac
        self.now = now
    }

    var requestCount: Int { lock.withLock { requests } }
    /// 已进入、尚未返回的请求数。
    var inFlightCount: Int { lock.withLock { inFlight } }
    var challengeCount: Int { lock.withLock { challenges } }
    var agreeCount: Int { lock.withLock { agrees } }
    var pollCount: Int { lock.withLock { polls } }

    private static func object(_ value: RendezvousJSON?) -> [String: RendezvousJSON]? {
        guard case .object(let fields)? = value else { return nil }
        return fields
    }

    private static func string(_ value: RendezvousJSON?) -> String? {
        guard case .string(let text)? = value else { return nil }
        return text
    }

    private static func integer(_ value: RendezvousJSON?) -> Int64? {
        guard case .integer(let number)? = value else { return nil }
        return number
    }

    func send(_ request: URLRequest) async throws -> RendezvousHTTPResponse {
        try Task.checkCancellation()
        let body = request.httpBody ?? Data()
        let fields = Self.object(RendezvousJSONParser.parse(body))
        let op = fields?["op"].flatMap { Self.string($0) } ?? ""
        let role = fields?["packet"].flatMap { Self.object($0) }?["role"].flatMap { Self.string($0) }
            .flatMap { PresenceRole(rawValue: $0) }
        lock.withLock { requests += 1; inFlight += 1 }
        defer { lock.withLock { inFlight -= 1 } }
        if let hook = hold.value, await !hook(op, role) { throw CancellationError() }
        // 放行之前已被取消的请求不再处理，对应真实传输在取消后不会完成。
        try Task.checkCancellation()
        let reply: Result<Data, Rejected> = lock.withLock {
            if refuse.value { return .failure(Rejected(code: "rejected")) }
            do { return .success(try dispatch(body)) }
            catch let error as Rejected { return .failure(error) }
            catch { return .failure(Rejected(code: "rejected")) }
        }
        switch reply {
        case .success(let data):
            return RendezvousHTTPResponse(status: 200, contentType: "application/json", body: data)
        case .failure(let error):
            return RendezvousHTTPResponse(status: 400, contentType: "application/json",
                                          body: Data("{\"error\":\"\(error.code)\"}".utf8))
        }
    }

    private func token() -> String {
        seed += 1
        return String(format: "%064x", seed)
    }

    private func dispatch(_ body: Data) throws -> Data {
        guard let fields = Self.object(RendezvousJSONParser.parse(body)),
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
            challenges += 1
            return Data("{\"session\":\"\(session)\",\"expiresAt\":\(expiresAt)}".utf8)
        case "enroll-agree", "enroll-poll":
            guard fields.count == 2, let packet = Self.object(fields["packet"]), packet.count == 6,
                  Self.string(packet["protocol"]) == "vcdirect/1",
                  let roleText = Self.string(packet["role"]), let role = PresenceRole(rawValue: roleText),
                  let session = Self.string(packet["session"]), PresenceRules.isValidSession(session),
                  let expiresAt = Self.integer(packet["expiresAt"]), expiresAt >= 0,
                  let signatureText = Self.string(packet["signature"]),
                  let signature = Data(base64Encoded: signatureText),
                  signature.base64EncodedString() == signatureText, (8...72).contains(signature.count),
                  let messageText = Self.string(packet["message"]),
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
                polls += 1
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
            if role == .phone, dropPhoneAgree.value { throw Rejected(code: "rejected") }
            agrees += 1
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

/// 手动推进的期限时钟：到期任务停在时钟上，测试推进后才结束。
final class ManualClock: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false

    var sleeper: PairingController.Dependencies.Sleeper {
        { [self] _ in
            while !isFired {
                try await Task.sleep(nanoseconds: 1_000_000)
            }
        }
    }

    private var isFired: Bool { lock.withLock { fired } }

    func fire() { lock.withLock { fired = true } }
}

// MARK: - 一端

@MainActor
final class Side {
    let directory: URL
    let keys: MemoryKeyStore
    let channels = Counter()
    var markerOverride: (@Sendable () throws -> any TrustedPeerStorage)?
    var storeOverride: (@Sendable () throws -> TrustedPeerStore)?
    /// 本地路由记录后端的替身；只影响 remove 的清理，不影响登记时的保存。
    var routeStorageOverride: (@Sendable () throws -> any TrustedPeerStorage)?

    init(root: URL, name: String, key: P256.Signing.PrivateKey?) {
        directory = root.appendingPathComponent(name, isDirectory: true)
        keys = MemoryKeyStore(key: key)
    }

    var markerURL: URL { directory.appendingPathComponent(PairingController.markerFileName) }

    nonisolated static let fastSchedule = RouteEnrollment.Schedule(attempts: 8, initialDelayMs: 100,
                                                                    maximumDelayMs: 200)
    nonisolated static let slowSchedule = RouteEnrollment.Schedule(attempts: 8, initialDelayMs: 500,
                                                                    maximumDelayMs: 1_000)

    func controller(port: NWEndpoint.Port = .any, limit: TimeInterval = 120,
                    sleep: @escaping PairingController.Dependencies.Sleeper = PairingController.defaultSleep,
                    signal: PairingController.PackagedEndpoint = .absent,
                    service: (any RendezvousTransport)? = nil,
                    schedule: RouteEnrollment.Schedule = Side.fastSchedule) -> PairingController {
        let keys = self.keys
        let directory = self.directory
        let channels = self.channels
        let marker = markerOverride
        let store = storeOverride
        let routes = routeStorageOverride
        return PairingController(dependencies: PairingController.Dependencies(
            deviceKey: { try DeviceKey(label: "synthetic", store: keys) },
            trustedStore: {
                if let store { return try store() }
                return try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
            },
            identityMarker: {
                if let marker { return try marker() }
                return try PrivateFileTrustedPeerStorage(directory: directory,
                                                        fileName: PairingController.markerFileName)
            },
            channel: { invite, role in
                channels.bump()
                return PairingTransport(invite, role: role)
            },
            port: port, limit: limit, sleep: sleep,
            signalEndpoint: { signal },
            directory: { directory },
            enrollmentTransport: service,
            routeStorage: {
                if let routes { return try routes() }
                return try PrivateFileTrustedPeerStorage(directory: directory,
                                                         fileName: PairedRouteStore.defaultFileName)
            }))
    }

    /// 独立于控制器的路由记录读取者。
    func routeReader() throws -> PairedRouteStore {
        let key = try DeviceKey(label: "synthetic", store: keys)
        let signer = PresenceSigner(role: .mac, localKey: try key.load(), key: key, peers: try reader())
        return try PairedRouteStore(directory: directory, signer: signer)
    }

    /// 独立于控制器的读取者。
    func reader() throws -> TrustedPeerStore {
        try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
    }

    func publicKey() -> DeviceKeyPublic {
        DeviceKeyPublic(x963: keys.current!.publicKey.x963Representation)!
    }
}

// MARK: - 检查

@main
struct PairingControllerCheck {
    @MainActor
    static func main() async {
        #if LOOPBACK
        let stages: [(String, @MainActor () async throws -> Void)] = [
            ("init", initTouchesNothing),
            ("marker", markerFormat),
            ("address", addressRule),
            ("input", invalidInput),
            ("pair", { try await pairAndList("127.0.0.1") }),
            ("pair6", { try await pairAndList("::1") }),
            ("ready", readinessAndBusy),
            ("cancel", cancelPaths),
            ("order", confirmOrder),
            ("session", sessionRace),
            ("limit", timeLimit),
            ("revoke", restartAndRevoke),
            ("unsaved", revocationNotSaved),
            ("replay", replayDoesNotDuplicate),
            ("identity", identityGuard),
            ("config", signalConfig),
            ("idle", idleNoNetwork),
            ("plain", plainPairing),
            ("enroll", enrollmentSuccess),
            ("enroll-fail", enrollmentFailure),
            ("enroll-cancel", enrollmentCancel),
            ("enroll-timeout", enrollmentTimeout),
            ("enroll-remove", enrollmentRemove),
            ("routes", routeCleanup),
        ]
        #else
        let stages: [(String, @MainActor () async throws -> Void)] = [("address", addressRule), ("config", signalConfig)]
        #endif
        for (name, stage) in stages {
            do {
                try await stage()
                print("PairingController \(name) passed")
            } catch CheckFailure.failed(let detail) {
                print("PairingController \(name) failed: \(detail)")
                exit(1)
            } catch {
                print("PairingController \(name) failed: \(type(of: error))")
                exit(1)
            }
        }
        print("PairingController synthetic checks passed")
    }

    // 无参数初始化、refresh、空闲时的各方法都不触碰密钥。
    @MainActor
    static func initTouchesNothing() async throws {
        let keys = MemoryKeyStore(key: P256.Signing.PrivateKey())
        let previous = PairingController.live
        PairingController.live = {
            PairingController.Dependencies(
                deviceKey: { try DeviceKey(label: "synthetic", store: keys) },
                trustedStore: { throw TrustedPeerError.corruptStore },
                identityMarker: { throw TrustedPeerError.corruptStore },
                channel: { _, _ in fatalError() },
                port: .any, limit: 120, sleep: PairingController.defaultSleep)
        }
        defer { PairingController.live = previous }
        let controller = PairingController()
        try expect(controller.peers.isEmpty && !controller.busy && controller.invitation.isEmpty
                    && controller.code.isEmpty && controller.status.isEmpty, "initial-state")
        try expect(keys.createCount == 0 && keys.loadCount == 0 && keys.signCount == 0, "init-keys")
        controller.refresh()
        try expect(keys.createCount == 0 && keys.loadCount == 0 && keys.signCount == 0, "refresh-keys")
        try expect(controller.status == "设备记录无法读取", "refresh-unreadable")
        controller.listen(address: "127.0.0.1", name: "")
        controller.join(invitation: "VCP2|127.0.0.1|AA==", name: "")
        controller.confirm()
        controller.cancel()
        controller.remove(id: "00")
        try expect(keys.createCount == 0 && keys.loadCount == 0 && keys.signCount == 0, "idle-keys")
        try expect(!controller.busy && controller.status == "设备记录无法读写，撤销未完成", "idle-state")
    }

    // 身份标记的编码：只接受完整的小写十六进制指纹，其余一律视为损坏。
    @MainActor
    static func markerFormat() async throws {
        for byte in UInt8.min...UInt8.max {
            let fingerprint = Data(repeating: byte, count: DeviceKeyPublic.fingerprintLength)
            let encoded = PairingController.encodeMarker(fingerprint)
            try expect(PairingController.decodeMarker(encoded) == fingerprint, "marker-roundtrip")
            let mixed = Data((0..<DeviceKeyPublic.fingerprintLength).map { UInt8(($0 * 37 + Int(byte)) % 256) })
            try expect(PairingController.decodeMarker(PairingController.encodeMarker(mixed)) == mixed,
                       "marker-roundtrip-mixed")
        }
        let fingerprint = Data(repeating: 0xab, count: DeviceKeyPublic.fingerprintLength)
        let encoded = PairingController.encodeMarker(fingerprint)
        try expect(PairingController.decodeMarker(encoded + Data([0x0a])) == nil, "marker-trailing")
        try expect(PairingController.decodeMarker(encoded.dropLast()) == nil, "marker-truncated")
        try expect(PairingController.decodeMarker(Data()) == nil, "marker-empty")
        try expect(PairingController.decodeMarker(Data(("vcypc-identity/1\n" + String(repeating: "AB", count: 32) + "\n").utf8)) == nil, "marker-uppercase")
        try expect(PairingController.decodeMarker(Data(("vcypc-identity/2\n" + String(repeating: "ab", count: 32) + "\n").utf8)) == nil, "marker-version")
        try expect(PairingController.decodeMarker(Data(("vcypc-identity/1\n" + String(repeating: "ab", count: 31) + "\n").utf8)) == nil, "marker-short")
    }

    // 正式构建拒绝回环、链路本地和格式不合法的地址；任何一种都在读取密钥之前结束。
    @MainActor
    static func addressRule() async throws {
        let keys = MemoryKeyStore(key: P256.Signing.PrivateKey())
        let previous = PairingController.live
        PairingController.live = {
            PairingController.Dependencies(
                deviceKey: { try DeviceKey(label: "synthetic", store: keys) },
                trustedStore: { throw TrustedPeerError.corruptStore },
                identityMarker: { throw TrustedPeerError.corruptStore },
                channel: { _, _ in fatalError() },
                port: .any, limit: 120, sleep: PairingController.defaultSleep)
        }
        defer { PairingController.live = previous }
        let controller = PairingController()
        #if LOOPBACK
        let rejected = ["224.0.0.1", "0.0.0.0", "::", "localhost", "999.1.1.1", "192.168.1.5%en0", ""]
        #else
        let rejected = ["127.0.0.1", "::1", "169.254.1.1", "fe80::1", "224.0.0.1", "0.0.0.0", "::",
                        "localhost", "999.1.1.1", "192.168.1.5%en0", ""]
        #endif
        for address in rejected {
            controller.listen(address: address, name: "手机")
            try expect(controller.status == "地址不可用，请选择本机私网或全局单播地址", "listen-rejected")
            try expect(!controller.busy && controller.invitation.isEmpty, "listen-rejected-state")
        }
        #if !LOOPBACK
        let secret = Data(repeating: 7, count: 32).base64EncodedString()
        controller.join(invitation: "VCP2|127.0.0.1|\(secret)", name: "电脑")
        try expect(controller.status == "邀请格式不正确" && !controller.busy, "join-loopback-rejected")
        #endif
        try expect(keys.createCount == 0 && keys.loadCount == 0 && keys.signCount == 0, "address-keys")
    }

    // 临时 VC1 邀请、损坏的邀请和不合法的备注都在启动服务之前结束。
    @MainActor
    static func invalidInput() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let side = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        let phone = side.controller()
        let secret = Data(repeating: 7, count: 32).base64EncodedString()
        phone.join(invitation: "VC1|127.0.0.1|\(secret)", name: "电脑")
        try expect(phone.status == "这是临时通话邀请，不能用于配对" && !phone.busy, "vc1-rejected")
        phone.join(invitation: "VCP2|127.0.0.1|short", name: "电脑")
        try expect(phone.status == "邀请格式不正确" && !phone.busy, "damaged-rejected")
        phone.join(invitation: "VCP3|127.0.0.1|\(secret)", name: "电脑")
        try expect(phone.status == "邀请格式不正确" && !phone.busy, "version-rejected")
        phone.join(invitation: "VCP2|127.0.0.1|\(secret)", name: " ")
        try expect(phone.status == "请填写有效的备注名称" && !phone.busy, "blank-name-rejected")
        phone.join(invitation: "VCP2|127.0.0.1|\(secret)", name: String(repeating: "名", count: 65))
        try expect(phone.status == "请填写有效的备注名称" && !phone.busy, "long-name-rejected")
        phone.join(invitation: "VCP2|127.0.0.1|\(secret)", name: "电脑\n")
        try expect(phone.status == "请填写有效的备注名称" && !phone.busy, "control-name-rejected")
        try expect(side.keys.createCount == 0 && side.keys.loadCount == 0 && side.keys.signCount == 0,
                   "input-keys")
        try expect(side.channels.count == 0, "input-no-service")
    }

    // 双角色完整流程：监听就绪、号码一致、双方确认后才入库，重启后仍在。
    @MainActor
    static func pairAndList(_ address: String) async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        let mac = macSide.controller()
        mac.listen(address: address, name: "我的手机")
        try expect(mac.busy && mac.invitation.isEmpty && mac.code.isEmpty, "listen-start")
        try await waitUntil("listen-ready") { !mac.invitation.isEmpty }
        try expect(mac.status == "等待手机扫码或粘贴邀请" && mac.listeningPort != nil, "listen-ready-state")
        let invite = try PairingInvite(text: mac.invitation)
        try expect(invite.address == address && invite.key.count == 32, "invite-shape")

        let phone = phoneSide.controller(port: mac.listeningPort!)
        phone.join(invitation: mac.invitation, name: "我的电脑")
        try await waitUntil("confirming") { !mac.code.isEmpty && !phone.code.isEmpty }
        let digits = mac.code
        try expect(phone.code == digits && digits.count == 6
                    && digits.allSatisfy { $0.isASCII && $0.isNumber }, "code-match")
        try expect(mac.busy && phone.busy && mac.peers.isEmpty && phone.peers.isEmpty, "unconfirmed-list")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "unconfirmed-store")

        mac.confirm()
        phone.confirm()
        try await waitUntil("paired") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对完成，已加入设备列表" && phone.status == "配对完成，已加入设备列表",
                   "paired-status")
        try expect(mac.invitation.isEmpty && mac.code.isEmpty && phone.code.isEmpty
                    && mac.listeningPort == nil && phone.invitation.isEmpty, "paired-cleared")
        let phoneID = hex(phoneSide.publicKey().fingerprint)
        let macID = hex(macSide.publicKey().fingerprint)
        try expect(phoneID.count == 64 && macID.count == 64, "id-length")
        try expect(mac.peers.map(\.id) == [phoneID] && mac.peers.first?.name == "我的手机", "mac-list")
        try expect(phone.peers.map(\.id) == [macID] && phone.peers.first?.name == "我的电脑", "phone-list")

        let macStore = try macSide.reader()
        let phoneStore = try phoneSide.reader()
        try expect(try macStore.trustedPeers().count == 1 && phoneStore.trustedPeers().count == 1,
                   "stored-both")
        try expect(try macStore.trustedPeers()[0].answerMode == .manual
                    && phoneStore.trustedPeers()[0].answerMode == .manual, "manual-answer")
        try expect(macStore.isTrusted(peerID: phoneID, key: phoneSide.publicKey())
                    && phoneStore.isTrusted(peerID: macID, key: macSide.publicKey()), "mutual-trust")

        let macAgain = macSide.controller()
        let phoneAgain = phoneSide.controller()
        macAgain.refresh()
        phoneAgain.refresh()
        try expect(macAgain.peers == mac.peers && phoneAgain.peers == phone.peers, "restart-list")
    }

    // 邀请只在监听就绪后出现；进行中不接受第二个开始；取消后迟到的就绪回调无效。
    @MainActor
    static func readinessAndBusy() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        let mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try expect(mac.status == "正在准备配对…" && mac.invitation.isEmpty, "preparing")
        mac.listen(address: "127.0.0.1", name: "另一台")
        mac.join(invitation: "VCP2|127.0.0.1|AA==", name: "另一台")
        try expect(macSide.channels.count == 0, "busy-ignored")
        try await waitUntil("ready") { !mac.invitation.isEmpty }
        try expect(mac.status == "等待手机扫码或粘贴邀请", "ready-status")
        mac.confirm()
        try expect(mac.status == "等待手机扫码或粘贴邀请" && mac.busy && mac.code.isEmpty, "confirm-ignored")

        let invitation = mac.invitation
        let port = mac.listeningPort!
        mac.cancel()
        try expect(!mac.busy && mac.invitation.isEmpty && mac.listeningPort == nil
                    && mac.status == "已取消配对，未登记设备", "cancel-listening")
        mac.deliverLateListenerReady(.any)
        try expect(mac.invitation.isEmpty && !mac.busy && mac.listeningPort == nil, "late-ready-ignored")
        try expect(try macSide.reader().count() == 0, "cancel-listening-store")

        // 监听已释放：同一邀请和端口上的连接立即失败。
        let phone = phoneSide.controller(port: port)
        phone.join(invitation: invitation, name: "电脑")
        try await waitUntil("dead-port") { !phone.busy }
        try expect(phone.status == "连接中断，未登记设备" || phone.status == "配对超时，未登记设备",
                   "dead-port-status")
        try expect(phone.peers.isEmpty && phoneSide.reader().count() == 0, "dead-port-store")
    }

    // 取消：监听中、确认前、确认后；本端不操作时对端的拒绝或断开两秒内结束本轮；迟到点击无效；
    // 旧轮次的收尾不覆盖新轮次。
    @MainActor
    static func cancelPaths() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())

        // 手机在确认前取消：手机签发拒绝；Mac 没有操作，也在两秒内结束。
        var mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        var phone = try await reachConfirming(mac, phoneSide)
        phone.cancel()
        try expect(phone.code.isEmpty, "phone-code-cleared")
        try await waitWithin("phone-cancel-ended") { !mac.busy && !phone.busy }
        try expect(phone.status == "已取消配对，未登记设备", "phone-cancelled")
        try expect(mac.status == "对方已拒绝，未登记设备" || mac.status == "连接中断，未登记设备",
                   "mac-refused")
        try expect(mac.code.isEmpty && mac.invitation.isEmpty, "mac-refused-cleared")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "phone-cancel-store")
        let afterRefusal = mac.status
        mac.confirm()
        mac.cancel()
        try expect(mac.status == afterRefusal && !mac.busy && mac.code.isEmpty, "late-click-ignored")

        // Mac 在确认前取消：手机没有操作，也在两秒内结束。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.cancel()
        try expect(mac.code.isEmpty, "mac-code-cleared")
        try await waitWithin("mac-cancel-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == "已取消配对，未登记设备", "mac-cancelled")
        try expect(phone.status == "对方已拒绝，未登记设备" || phone.status == "连接中断，未登记设备",
                   "phone-refused")
        try expect(phone.code.isEmpty, "phone-refused-cleared")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "mac-cancel-store")

        // Mac 已确认、手机在确认前取消：Mac 正在读通道，立即结束。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.cancel()
        try await waitWithin("refusal-read") { !mac.busy && !phone.busy }
        // 拒绝发出后连接立即关闭，Mac 可能读到拒绝，也可能只看到连接中断；两种都不登记。
        try expect(mac.status == "对方已拒绝，未登记设备" || mac.status == "连接中断，未登记设备",
                   "refusal-read-status")
        try expect(phone.status == "已取消配对，未登记设备", "refusal-read-phone")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "refusal-read-store")

        // 手机已确认后取消：不发拒绝，直接断开；Mac 没有操作，也在两秒内结束；迟到点击无效。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        phone.confirm()
        try expect(phone.status == "已确认，等待对方确认" && phone.code.isEmpty, "phone-confirmed")
        phone.cancel()
        try expect(!phone.busy && phone.status == "已取消配对，未登记设备", "phone-cancelled-after-confirm")
        try await waitWithin("mac-disconnect-ended") { !mac.busy }
        try expect(mac.status == "连接中断，未登记设备" && mac.code.isEmpty, "mac-disconnected")
        let afterDisconnect = mac.status
        mac.confirm()
        mac.cancel()
        try expect(mac.status == afterDisconnect && !mac.busy && mac.code.isEmpty,
                   "late-click-after-disconnect")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "disconnect-store")

        // Mac 已确认后取消：手机没有操作，也在两秒内结束。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        mac.confirm()
        mac.cancel()
        try expect(!mac.busy && mac.status == "已取消配对，未登记设备", "after-confirm-cancelled")
        try await waitWithin("phone-disconnect-ended") { !phone.busy }
        try expect(phone.status == "连接中断，未登记设备" && phone.code.isEmpty, "phone-disconnected")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "after-confirm-store")

        // 取消后立刻重新开始：旧轮次的收尾不能清掉新轮次。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("first-ready") { !mac.invitation.isEmpty }
        mac.cancel()
        mac.listen(address: "127.0.0.1", name: "手机")
        try expect(mac.busy, "second-busy")
        try await waitUntil("second-ready") { !mac.invitation.isEmpty }
        try await Task.sleep(nanoseconds: 100_000_000)
        try expect(mac.busy && !mac.invitation.isEmpty && mac.status == "等待手机扫码或粘贴邀请",
                   "stale-cleanup-ignored")
        phone = phoneSide.controller(port: mac.listeningPort!)
        phone.join(invitation: mac.invitation, name: "电脑")
        try await waitUntil("second-confirming") { !mac.code.isEmpty && !phone.code.isEmpty }
        mac.confirm()
        phone.confirm()
        try await waitUntil("second-paired") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对完成，已加入设备列表" && mac.peers.count == 1, "second-paired-state")

        // 身份核对完成之前取消：不创建通道，不读取密钥。
        let freshSide = Side(root: root, name: "fresh", key: nil)
        let fresh = freshSide.controller()
        fresh.listen(address: "127.0.0.1", name: "手机")
        fresh.cancel()
        try expect(!fresh.busy && fresh.status == "已取消配对，未登记设备", "early-cancel")
        try await Task.sleep(nanoseconds: 100_000_000)
        try expect(freshSide.channels.count == 0 && freshSide.keys.loadCount == 0
                    && freshSide.keys.createCount == 0, "early-cancel-no-service")
    }

    // 确认顺序：先确认、后确认都成功；对端先接受时本端提示保留到本端明确确认。
    @MainActor
    static func confirmOrder() async throws {
        try await orderedPair(macFirst: true)
        try await orderedPair(macFirst: false)
    }

    @MainActor
    static func orderedPair(macFirst: Bool) async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        let mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        let phone = try await reachConfirming(mac, phoneSide)
        let first = macFirst ? mac : phone
        let second = macFirst ? phone : mac
        first.confirm()
        try await Task.sleep(nanoseconds: 200_000_000)
        try expect(first.busy && first.status == "已确认，等待对方确认", "first-held")
        try expect(second.busy && !second.code.isEmpty
                    && second.status == "请核对号码，双方一致后确认", "second-prompt-kept")
        second.confirm()
        try await waitUntil("ordered-paired") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对完成，已加入设备列表" && phone.status == "配对完成，已加入设备列表",
                   "ordered-paired-status")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "ordered-paired-list")
        try expect(try macSide.reader().count() == 1 && phoneSide.reader().count() == 1, "ordered-paired-store")
    }

    // 直接驱动 PairingSession：确认阶段的拒绝、断开、取消、先后确认和撤销后重配。
    // 每个用例各用一份独立的记录，互不影响。
    @MainActor
    static func sessionRace() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macKey = P256.Signing.PrivateKey()
        let phoneKey = P256.Signing.PrivateKey()
        let macPub = DeviceKeyPublic(x963: macKey.publicKey.x963Representation)!
        let phonePub = DeviceKeyPublic(x963: phoneKey.publicKey.x963Representation)!
        func stores(_ label: String) throws -> (TrustedPeerStore, TrustedPeerStore) {
            let base = root.appendingPathComponent(label, isDirectory: true)
            return (try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(
                        directory: base.appendingPathComponent("mac"))),
                    try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(
                        directory: base.appendingPathComponent("phone"))))
        }

        // 对端拒绝：本端回调没有操作，被取消后在两秒内结束，双方不入库。
        var (macStore, phoneStore) = try stores("reject")
        var channels = try await sessionChannels()
        var cancelled = Counter()
        var macTask = sessionExchange(channels.server, key: macKey, store: macStore,
                                      confirm: hold(cancelled: cancelled))
        var phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore, confirm: { _ in nil })
        let phoneRefusal = try await failureWithin(5, phoneTask, "reject-phone")
        try expect((phoneRefusal as? PairingSession.Failure) == .refused, "reject-phone-refused")
        var started = Date()
        let macRefusal = try await failureWithin(5, macTask, "reject-mac")
        try expect((macRefusal as? PairingSession.Failure) == .refused, "reject-mac-refused")
        try expect(Date().timeIntervalSince(started) < 2, "reject-within-2s")
        try expect(cancelled.count == 1, "reject-callback-cancelled")
        try expect(try macStore.count() == 0 && phoneStore.count() == 0, "reject-store")

        // 对端断开：两端回调都没有操作；对端任务被取消后本端在两秒内结束，双方不入库。
        (macStore, phoneStore) = try stores("disconnect")
        channels = try await sessionChannels()
        let macEntered = Counter()
        let phoneEntered = Counter()
        let phoneCancelled = Counter()
        cancelled = Counter()
        macTask = sessionExchange(channels.server, key: macKey, store: macStore,
                                  confirm: hold(entered: macEntered, cancelled: cancelled))
        phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore,
                                    confirm: hold(entered: phoneEntered, cancelled: phoneCancelled))
        try await waitUntil("disconnect-entered") { macEntered.count == 1 && phoneEntered.count == 1 }
        phoneTask.cancel()
        started = Date()
        let macDrop = try await failureWithin(5, macTask, "disconnect-mac")
        try expect(macDrop is PairingTransportError, "disconnect-mac-error")
        try expect(Date().timeIntervalSince(started) < 2, "disconnect-within-2s")
        try expect(cancelled.count == 1, "disconnect-callback-cancelled")
        _ = try await failureWithin(5, phoneTask, "disconnect-phone")
        try expect(phoneCancelled.count == 1, "disconnect-phone-callback-cancelled")
        try expect(try macStore.count() == 0 && phoneStore.count() == 0, "disconnect-store")

        // 本端任务被取消：立即退出，两端回调都被取消，双方不入库。
        (macStore, phoneStore) = try stores("cancel")
        channels = try await sessionChannels()
        let macEnteredAgain = Counter()
        let phoneEnteredAgain = Counter()
        let phoneCancelledAgain = Counter()
        cancelled = Counter()
        macTask = sessionExchange(channels.server, key: macKey, store: macStore,
                                  confirm: hold(entered: macEnteredAgain, cancelled: cancelled))
        phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore,
                                    confirm: hold(entered: phoneEnteredAgain, cancelled: phoneCancelledAgain))
        try await waitUntil("cancel-entered") { macEnteredAgain.count == 1 && phoneEnteredAgain.count == 1 }
        macTask.cancel()
        started = Date()
        let macCancel = try await failureWithin(5, macTask, "cancel-mac")
        try expect(macCancel is CancellationError || macCancel is PairingTransportError, "cancel-mac-error")
        try expect(Date().timeIntervalSince(started) < 2, "cancel-within-2s")
        try expect(cancelled.count == 1, "cancel-callback-cancelled")
        _ = try await failureWithin(5, phoneTask, "cancel-phone")
        try expect(phoneCancelledAgain.count == 1, "cancel-phone-callback-cancelled")
        try expect(try macStore.count() == 0 && phoneStore.count() == 0, "cancel-store")

        // 对端先接受：本端稍后才确认，仍然成功，accept 只读一次。
        (macStore, phoneStore) = try stores("accept-first")
        channels = try await sessionChannels()
        macTask = sessionExchange(channels.server, key: macKey, store: macStore) { code in
            try await Task.sleep(nanoseconds: 300_000_000)
            return code
        }
        phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore) { code in code }
        let macPeer = try await valueWithin(5, macTask, "accept-first-mac")
        let phonePeer = try await valueWithin(5, phoneTask, "accept-first-phone")
        try expect(macPeer.key == phonePub && phonePeer.key == macPub, "accept-first-peers")
        try expect(try macStore.count() == 1 && phoneStore.count() == 1, "accept-first-store")

        // 本端先确认：对端稍后才确认，仍然成功。
        (macStore, phoneStore) = try stores("confirm-first")
        channels = try await sessionChannels()
        macTask = sessionExchange(channels.server, key: macKey, store: macStore) { code in code }
        phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore) { code in
            try await Task.sleep(nanoseconds: 300_000_000)
            return code
        }
        _ = try await valueWithin(5, macTask, "confirm-first-mac")
        _ = try await valueWithin(5, phoneTask, "confirm-first-phone")
        try expect(try macStore.count() == 1 && phoneStore.count() == 1, "confirm-first-store")

        // 撤销后按原公钥显式重配：原有调用方式不变。
        let now = Int64(PairingHandshake.systemTime())
        try macStore.revoke(peerID: macPeer.peerID, atMs: now)
        try phoneStore.revoke(peerID: phonePeer.peerID, atMs: now)
        try await Task.sleep(nanoseconds: 5_000_000)
        channels = try await sessionChannels()
        macTask = sessionExchange(channels.server, key: macKey, store: macStore, repairing: phonePub) { code in code }
        phoneTask = sessionExchange(channels.client, key: phoneKey, store: phoneStore, repairing: macPub) { code in code }
        let repairedMac = try await valueWithin(5, macTask, "repair-mac")
        let repairedPhone = try await valueWithin(5, phoneTask, "repair-phone")
        try expect(macStore.isTrusted(peerID: repairedMac.peerID, key: phonePub)
                    && phoneStore.isTrusted(peerID: repairedPhone.peerID, key: macPub), "repair-trusted")
        try expect(try macStore.count() == 1 && phoneStore.count() == 1, "repair-store")
    }

    struct SessionChannels {
        let server: PairingTransport
        let client: PairingTransport
    }

    /// 回环随机端口上的一对配对通道：Mac 监听，手机连接。
    @MainActor
    static func sessionChannels() async throws -> SessionChannels {
        let invite = try PairingInvite(address: "127.0.0.1")
        let server = PairingTransport(invite, role: .mac)
        let client = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
        let (ports, ready) = AsyncStream<NWEndpoint.Port>.makeStream()
        let host = Task {
            defer { ready.finish() }
            try await server.listen(on: .any, timeout: 6) { port in ready.yield(port) }
        }
        var iterator = ports.makeAsyncIterator()
        guard let port = await iterator.next() else {
            host.cancel()
            server.close()
            client.close()
            throw CheckFailure.failed("session-listen")
        }
        do {
            // 监听要等首个连接接好才返回；配对握手必须在此之后开始。
            try client.connect(port: port)
            try await host.value
        } catch {
            host.cancel()
            server.close()
            client.close()
            throw error
        }
        return SessionChannels(server: server, client: client)
    }

    static func sessionExchange(_ channel: PairingTransport, key: P256.Signing.PrivateKey,
                                store: TrustedPeerStore, repairing: DeviceKeyPublic? = nil,
                                confirm: @escaping @Sendable (String) async throws -> String?)
        -> Task<TrustedPeer, Error> {
        let pub = DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        return Task {
            try await PairingSession.exchange(channel, key: pub,
                                              signer: { try key.signature(for: $0).derRepresentation },
                                              store: store, name: "Peer", repairing: repairing, confirm: confirm)
        }
    }

    /// 回调一直等到被取消；进入时和被取消时各记一次。回调自身有上限，不会无限等待。
    static func hold(entered: Counter? = nil, cancelled: Counter) -> @Sendable (String) async throws -> String? {
        { _ in
            entered?.bump()
            do { try await Task.sleep(nanoseconds: 10_000_000_000) }
            catch { cancelled.bump(); throw error }
            throw CheckFailure.failed("callback-not-cancelled")
        }
    }

    /// 任务必须在 seconds 内以错误结束；正常结束或超时都判失败。
    static func failureWithin(_ seconds: TimeInterval, _ task: Task<TrustedPeer, Error>,
                              _ stage: String) async throws -> Error {
        do {
            _ = try await valueWithin(seconds, task, stage)
            throw CheckFailure.failed(stage + "-registered")
        } catch let error as CheckFailure {
            throw error
        } catch {
            return error
        }
    }

    /// 等任务结束；超过 seconds 仍未结束就取消它并判失败。
    static func valueWithin<T: Sendable>(_ seconds: TimeInterval, _ task: Task<T, Error>,
                                         _ stage: String) async throws -> T {
        let timer = Task {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            task.cancel()
            throw CheckFailure.failed(stage)
        }
        defer { timer.cancel() }
        do {
            let value = try await task.value
            timer.cancel()
            return value
        } catch {
            timer.cancel()
            throw error
        }
    }

    // 两分钟总期限：包含人工核对。手动时钟覆盖核对阶段和监听阶段，另有一个真实的短期限。
    @MainActor
    static func timeLimit() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())

        let clock = ManualClock()
        var mac = macSide.controller(sleep: clock.sleeper)
        mac.listen(address: "127.0.0.1", name: "手机")
        let phone = try await reachConfirming(mac, phoneSide, sleep: clock.sleeper)
        try await Task.sleep(nanoseconds: 50_000_000)
        try expect(mac.busy && phone.busy && !mac.code.isEmpty && !phone.code.isEmpty, "confirming-held")
        clock.fire()
        try await waitUntil("confirm-timeout") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对超时，未登记设备" && phone.status == "配对超时，未登记设备",
                   "confirm-timeout-status")
        try expect(mac.code.isEmpty && phone.code.isEmpty && mac.invitation.isEmpty, "confirm-timeout-cleared")
        try expect(try macSide.reader().count() == 0 && phoneSide.reader().count() == 0, "confirm-timeout-store")

        let listening = ManualClock()
        mac = macSide.controller(sleep: listening.sleeper)
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("listening-held") { !mac.invitation.isEmpty }
        try await Task.sleep(nanoseconds: 50_000_000)
        try expect(mac.busy, "listening-held-busy")
        listening.fire()
        try await waitUntil("listen-timeout") { !mac.busy }
        try expect(mac.status == "配对超时，未登记设备" && mac.invitation.isEmpty, "listen-timeout-status")
        try expect(try macSide.reader().count() == 0, "listen-timeout-store")

        let started = Date()
        mac = macSide.controller(limit: 0.3)
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("real-timeout") { !mac.busy }
        let elapsed = Date().timeIntervalSince(started)
        try expect(mac.status == "配对超时，未登记设备" && mac.invitation.isEmpty, "real-timeout-status")
        try expect(elapsed >= 0.25 && elapsed < 5, "real-timeout-window")
        try expect(try macSide.reader().count() == 0, "real-timeout-store")
    }

    // 重启后列出、撤销后隐藏、普通配对不能复活撤销记录、撤销不动身份标记。
    @MainActor
    static func restartAndRevoke() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        var mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        var phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("paired") { !mac.busy && !phone.busy }
        let phoneID = hex(phoneSide.publicKey().fingerprint)

        mac = macSide.controller()
        mac.refresh()
        try expect(mac.peers.map(\.id) == [phoneID], "restart-listed")
        let markerBefore = try Data(contentsOf: macSide.markerURL)
        mac.remove(id: phoneID)
        try expect(mac.peers.isEmpty && mac.status == "已撤销该设备", "removed")
        let reader = try macSide.reader()
        try expect(try reader.all().count == 1 && reader.all()[0].isRevoked
                    && reader.trustedPeers().isEmpty, "tombstone")
        try expect(!reader.isTrusted(peerID: phoneID, key: phoneSide.publicKey()), "revoked-untrusted")
        mac.remove(id: phoneID)
        try expect(mac.status == "设备不存在或已撤销" && mac.peers.isEmpty, "remove-twice")
        mac.remove(id: "00")
        try expect(mac.status == "设备不存在或已撤销", "remove-unknown")

        // 普通配对不复活撤销记录。
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("repair-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == "该设备已撤销，普通配对不能恢复" && mac.peers.isEmpty, "no-revive")
        let after = try macSide.reader()
        try expect(try after.all().count == 1 && after.all()[0].isRevoked
                    && after.trustedPeers().isEmpty, "no-revive-store")
        try expect(phone.status == "该设备已在列表中" && phone.peers.count == 1, "phone-keeps-own-record")
        try expect(try Data(contentsOf: macSide.markerURL) == markerBefore, "marker-untouched")

        let original = phone.peers[0]
        guard let former = phone.toolScope(original.id) else { throw CheckFailure.failed("missing-scope") }
        try expect(original.lastConnectedAtMs == nil, "no-pair-time-as-call")
        phone.recordSuccess(id: original.id, scope: "stale")
        try expect(phone.peers[0].lastConnectedAtMs == nil, "stale-call")
        phone.recordSuccess(id: original.id, scope: former)
        phone.rename(original, to: "  重命名  ")
        phone.refresh()
        try expect(phone.peers[0].lastConnectedAtMs != nil && phone.peers[0].name == "重命名", "rename-success")
        phone.removeAll()
        try expect(phone.peers.isEmpty && phone.removed.count == 1 && mac.removed.count == 1, "all-removed")
        try await Task.sleep(nanoseconds: 10_000_000)
        mac.listen(address: "127.0.0.1", name: "手机", repairing: mac.removed[0])
        try await waitUntil("repair-invite") { !mac.invitation.isEmpty }
        phone = phoneSide.controller(port: mac.listeningPort!)
        phone.refresh()
        phone.join(invitation: mac.invitation, name: "电脑", repairing: phone.removed[0])
        try await waitUntil("repair-ready") { !mac.code.isEmpty && !phone.code.isEmpty }
        try expect(mac.code == phone.code, "repair-confirm")
        mac.confirm()
        phone.confirm()
        try await waitUntil("repair-done") { !mac.busy && !phone.busy }
        try expect(mac.peers.count == 1 && phone.peers.count == 1 && phone.removed.isEmpty, "repair-ok")
        phone.recordSuccess(id: original.id, scope: former)
        phone.rename(original, to: "旧设备")
        try expect(phone.toolScope(original.id) != former && phone.peers[0].lastConnectedAtMs == nil
                   && phone.peers[0].name == "电脑", "delayed-call-after-repair")
    }

    // 撤销写入失败：不能显示撤销完成；存储恢复后 refresh 补写。
    @MainActor
    static func revocationNotSaved() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        var mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        let phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("paired") { !mac.busy && !phone.busy }

        let storage = ToggleStorage(try PrivateFileTrustedPeerStorage(directory: macSide.directory))
        macSide.storeOverride = { try TrustedPeerStore(storage: storage) }
        mac = macSide.controller()
        mac.refresh()
        let id = mac.peers[0].id
        try expect(mac.callDependencies(for: id) != nil, "call-ready-before-revoke")
        storage.failSaves(true)
        mac.remove(id: id)
        try expect(!mac.permitsCall(to: id) && mac.callDependencies(for: id) == nil, "blocked-on-unsaved-revoke")
        try expect(mac.status == "撤销未能保存，重启后可能恢复，请重试", "not-saved-status")
        try expect(mac.peers.isEmpty, "not-saved-hidden")
        mac.refresh()
        try expect(mac.status == "有撤销尚未保存，重启后可能恢复，请重试", "not-saved-refresh")
        storage.failSaves(false)
        mac.refresh()
        try expect(mac.status != "有撤销尚未保存，重启后可能恢复，请重试", "flushed-status")
        let reader = try macSide.reader()
        try expect(try reader.all().count == 1 && reader.all()[0].isRevoked
                    && reader.trustedPeers().isEmpty, "flushed-store")
        macSide.storeOverride = nil
    }

    // 已配对的设备再次走完整流程不会重复入库。
    @MainActor
    static func replayDoesNotDuplicate() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())
        var mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        var phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("paired") { !mac.busy && !phone.busy }

        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("replay-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == "该设备已在列表中" && phone.status == "该设备已在列表中", "replay-status")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "replay-list")
        try expect(try macSide.reader().count() == 1 && phoneSide.reader().count() == 1, "replay-store")
    }

    // 身份保护：首次创建、取消后丢钥、重启、空列表下换钥、读取异常、标记损坏和写入失败。
    @MainActor
    static func identityGuard() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: nil)
        let phoneSide = Side(root: root, name: "phone", key: P256.Signing.PrivateKey())

        // 首次安装：没有密钥、没有标记、没有记录；配对取消后不登记。
        var mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("first-ready") { !mac.invitation.isEmpty }
        try expect(macSide.keys.createCount == 1, "first-create")
        let created = macSide.keys.current!
        try expect(FileManager.default.fileExists(atPath: macSide.markerURL.path), "first-marker")
        let markerBefore = try Data(contentsOf: macSide.markerURL)
        var phone = try await reachConfirming(mac, phoneSide)
        phone.cancel()
        try await waitWithin("first-cancelled") { !mac.busy && !phone.busy }
        try expect(phone.status == "已取消配对，未登记设备", "first-cancel-phone")
        try expect(mac.status == "对方已拒绝，未登记设备" || mac.status == "连接中断，未登记设备",
                   "first-cancel-mac")
        try expect(mac.code.isEmpty && macSide.reader().count() == 0, "first-cancel")

        // 取消后丢钥：阻断，不创建新钥。
        macSide.keys.lose()
        let loadsBefore = macSide.keys.loadCount
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份缺失，已阻止配对，请恢复原密钥", "lost-blocked")
        try expect(macSide.keys.createCount == 1 && macSide.keys.loadCount == loadsBefore + 1
                    && macSide.channels.count == 1, "lost-no-create")
        mac.refresh()
        try expect(macSide.keys.createCount == 1 && macSide.keys.loadCount == loadsBefore + 1,
                   "refresh-no-create")

        // 重启：原钥与标记一致，可以配对。
        macSide.keys.restore(created)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("restart-ready") { !mac.invitation.isEmpty }
        try expect(macSide.keys.createCount == 1, "restart-no-create")
        mac.cancel()
        try await waitUntil("restart-cancelled") { !mac.busy }

        // 空列表下换钥：阻断，不覆盖标记。
        macSide.keys.replace(with: P256.Signing.PrivateKey())
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份与登记不一致，已阻止配对", "swap-blocked")
        try expect(mac.peers.isEmpty, "swap-empty")
        try expect(macSide.keys.createCount == 1, "swap-no-create")
        try expect(try Data(contentsOf: macSide.markerURL) == markerBefore, "swap-marker-kept")

        // 密钥读不出：阻断。
        macSide.keys.fail(.permissionDenied)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份无法读取，已阻止配对", "unreadable-blocked")
        try expect(macSide.keys.createCount == 1, "unreadable-no-create")
        macSide.keys.fail(nil)

        // 标记损坏：阻断，不改写。
        try writePrivate(Data("garbage".utf8), to: macSide.markerURL)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份登记损坏，已阻止配对", "corrupt-blocked")
        try expect(try Data(contentsOf: macSide.markerURL) == Data("garbage".utf8), "corrupt-kept")

        // 标记读不出、写不进：阻断。
        macSide.markerOverride = { MemoryMarkerStorage(loadFailure: TrustedPeerError.storageFailure(5)) }
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份登记无法读取，已阻止配对", "marker-read-blocked")
        let unwritable = MemoryMarkerStorage(saveFailure: TrustedPeerError.storageFailure(28))
        macSide.markerOverride = { unwritable }
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "无法登记本机身份，已阻止配对", "marker-write-blocked")
        try expect(unwritable.saveCount == 0 && unwritable.stored == nil, "marker-write-nothing-stored")
        macSide.markerOverride = nil

        // 密钥缺失、标记缺失、记录读不出：阻断，不创建。
        macSide.keys.lose()
        try FileManager.default.removeItem(at: macSide.markerURL)
        macSide.storeOverride = { throw TrustedPeerError.corruptStore }
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "设备记录无法读取，已阻止配对", "store-blocked")
        try expect(macSide.keys.createCount == 1, "store-no-create")
        macSide.storeOverride = nil

        // 密钥缺失但留有墓碑：阻断。
        macSide.keys.restore(created)
        try writePrivate(PairingController.encodeMarker(macSide.publicKey().fingerprint), to: macSide.markerURL)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        phone = try await reachConfirming(mac, phoneSide)
        mac.confirm()
        phone.confirm()
        try await waitUntil("paired") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对完成，已加入设备列表" && mac.peers.count == 1, "tombstone-paired")
        mac.remove(id: mac.peers[0].id)
        macSide.keys.lose()
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await expectBlocked(mac, "本机身份缺失，已阻止配对，请恢复原密钥", "tombstone-blocked")
        try expect(macSide.keys.createCount == 1, "tombstone-no-create")

        // 已有合法密钥、标记缺失、列表为空：首次登记标记，可以配对。
        macSide.keys.restore(created)
        try FileManager.default.removeItem(at: macSide.markerURL)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("reregister-ready") { !mac.invitation.isEmpty }
        try expect(try Data(contentsOf: macSide.markerURL) == markerBefore, "reregister-marker")
        mac.cancel()
        try await waitUntil("reregister-cancelled") { !mac.busy }

        // 握手中途换钥：邀请发出后签名来自另一把钥，握手拒绝，不登记。
        macSide.keys.signWithOtherKey(after: 1)
        mac = macSide.controller()
        mac.listen(address: "127.0.0.1", name: "手机")
        try await waitUntil("swap-mid-ready") { !mac.invitation.isEmpty }
        phone = phoneSide.controller(port: mac.listeningPort!)
        phone.join(invitation: mac.invitation, name: "电脑")
        try await waitUntil("swap-mid-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == "本机身份校验失败，未登记设备", "signer-mismatch")
        try expect(phone.status.hasSuffix("未登记设备"), "signer-mismatch-phone")
        try expect(mac.peers.isEmpty && macSide.reader().trustedPeers().isEmpty, "signer-mismatch-store")
        macSide.keys.signWithOtherKey(false)
    }

    /// 身份核对在后台进行：等这一轮结束后再核对提示和已清空的状态。
    @MainActor
    static func expectBlocked(_ controller: PairingController, _ message: String, _ stage: String) async throws {
        try await waitUntil(stage) { !controller.busy }
        try expect(controller.status == message && controller.invitation.isEmpty && controller.code.isEmpty
                    && controller.listeningPort == nil, stage)
    }

    // MARK: 带登记的配对

    nonisolated static let signalText = "https://Signal.test:443/v1"
    nonisolated static let signalURL = URL(string: "https://signal.test/v1")!
    nonisolated static let savedPrefix = "配对已保存，路由不可用"
    nonisolated static let invalidConfig = "安装包内的信令地址配置无效，无法配对"

    /// 等登记服务没有在途请求。不计时，只看状态。
    @MainActor
    static func waitQuiet(_ stage: String, _ service: EnrollmentService) async throws {
        try await waitUntil(stage) { service.inFlightCount == 0 }
    }

    /// 信令端点只认安装包里的 HTTPS /v1：缺省或空字符串不配置，其余不合规的一律算配置损坏。
    /// 判定与 Android 端一致：含空白或控制字符、超长、协议名不是小写 https:// 都算损坏。
    @MainActor
    static func signalConfig() async throws {
        try expect(PairingController.configuredEndpoint(.absent) == .none, "config-absent")
        try expect(PairingController.configuredEndpoint(.text("")) == .none, "config-empty")
        try expect(PairingController.configuredEndpoint(.invalid) == .invalid, "config-type")
        let accepted = [
            "https://signal.test/v1": "https://signal.test/v1",
            "https://Signal.test:443/v1": "https://signal.test/v1",
            "https://SIGNAL.test:8443/v1": "https://signal.test:8443/v1",
            "https://signal.test./v1": "https://signal.test./v1",
            "https://[2001:DB8::2]:443/v1": "https://[2001:db8::2]/v1",
            "https://192.0.2.1/v1": "https://192.0.2.1/v1",
        ]
        for (raw, canonical) in accepted {
            try expect(PairingController.configuredEndpoint(.text(raw)) == .endpoint(URL(string: canonical)!),
                       "config-accepted")
        }
        let rejected = [
            "http://127.0.0.1:1234/v1", "ftp://signal.test/v1", "HTTPS://signal.test/v1", "signal.test/v1",
            "https:/signal.test/v1", "//signal.test/v1", "https://signal.test/v1/", "https://signal.test/v1?a=1",
            "https://signal.test/v1#fragment", "https://name@signal.test/v1", "https://signal.test/v2",
            "https://signal.test", "https://signal.test/v1/v1", "https://signal.test/v1/../v1",
            " https://signal.test/v1", "https://signal.test/v1 ", "https://signal.test/v1\n",
            "https://signal.test/v1\0", "https://signal.test:0/v1", "https://signal.test:65536/v1",
            "https://signal.test:99999/v1", "https://%73ignal.test/v1", "https://signal.test%2f/v1",
            "https://127.1/v1", "https://[::1/v1", "https://信号.test/v1",
            "https://" + String(repeating: "a", count: 2100) + ".test/v1",
        ]
        for raw in rejected {
            try expect(PairingController.configuredEndpoint(.text(raw)) == .invalid, "config-rejected")
        }
    }

    /// 独立读出路由记录文件；没有文件时为空。
    static func routeRecords(_ side: Side) throws -> [PairedRoute] {
        let url = side.directory.appendingPathComponent(PairedRouteStore.defaultFileName)
        guard let data = try? Data(contentsOf: url) else { return [] }
        return try PairedRouteCodec.decode(data)
    }

    @MainActor
    static func newSides(_ root: URL) -> (Side, Side) {
        (Side(root: root, name: "mac", key: P256.Signing.PrivateKey()),
         Side(root: root, name: "phone", key: P256.Signing.PrivateKey()))
    }

    /// 监听、连接并等到双方核对码都出现；此时还没有任何登记请求。
    @MainActor
    static func startRound(_ macSide: Side, _ phoneSide: Side, service: EnrollmentService?,
                           signal: PairingController.PackagedEndpoint = .text(signalText),
                           schedule: RouteEnrollment.Schedule = Side.fastSchedule)
        async throws -> (PairingController, PairingController) {
        let mac = macSide.controller(signal: signal, service: service, schedule: schedule)
        mac.listen(address: "127.0.0.1", name: "手机")
        let phone = try await reachConfirming(mac, phoneSide, signal: signal, service: service, schedule: schedule)
        try expect(service?.requestCount == 0, "no-request-before-confirm")
        return (mac, phone)
    }

    /// 初始化、刷新和空闲时的各方法：有配置也不创建身份、不读密钥、不发登记请求。
    @MainActor
    static func idleNoNetwork() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let side = Side(root: root, name: "mac", key: nil)
        let service = EnrollmentService(mac: DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!)
        let controller = side.controller(signal: .text(signalText), service: service)
        controller.refresh()
        controller.confirm()
        controller.cancel()
        controller.listen(address: "", name: "手机")
        controller.join(invitation: "VCP2|127.0.0.1|AA==", name: "电脑")
        controller.remove(id: "00")
        try expect(!controller.busy && controller.peers.isEmpty, "idle-state")
        try expect(side.keys.createCount == 0 && side.keys.loadCount == 0 && side.keys.signCount == 0, "idle-keys")
        try expect(side.channels.count == 0 && service.requestCount == 0, "idle-no-network")
    }

    // 没有配置或空配置：普通配对，不发起任何登记请求，也不写路由。
    // 配置损坏：Mac 和手机都在建钥和建连之前被拒绝，提示固定，不碰密钥、不建连、不入库、不联网。
    @MainActor
    static func plainPairing() async throws {
        for signal in [PairingController.PackagedEndpoint.absent, .text("")] {
            let root = makeRoot()
            defer { try? FileManager.default.removeItem(at: root) }
            let (macSide, phoneSide) = newSides(root)
            let service = EnrollmentService(mac: macSide.publicKey())
            let (mac, phone) = try await startRound(macSide, phoneSide, service: service, signal: signal)
            mac.confirm()
            phone.confirm()
            try await waitUntil("plain-paired") { !mac.busy && !phone.busy }
            try expect(mac.status == "配对完成，已加入设备列表" && phone.status == "配对完成，已加入设备列表",
                       "plain-status")
            try expect(mac.peers.count == 1 && phone.peers.count == 1, "plain-list")
            try expect(service.requestCount == 0, "plain-no-network")
            try expect(try routeRecords(macSide).isEmpty && routeRecords(phoneSide).isEmpty, "plain-no-route")
        }

        let damaged: [(String, PairingController.PackagedEndpoint)] = [
            ("type", .invalid),
            ("http", .text("http://127.0.0.1:9/v1")),
            ("scheme-case", .text("HTTPS://signal.test/v1")),
            ("query", .text("https://signal.test/v1?token=x")),
            ("leading-space", .text(" https://signal.test/v1")),
            ("trailing-space", .text("https://signal.test/v1 ")),
            ("newline", .text("https://signal.test/v1\n")),
            ("oversized", .text("https://" + String(repeating: "a", count: 2100) + ".test/v1")),
        ]
        for (label, signal) in damaged {
            let root = makeRoot()
            defer { try? FileManager.default.removeItem(at: root) }
            let (macSide, phoneSide) = newSides(root)
            let service = EnrollmentService(mac: macSide.publicKey())
            let mac = macSide.controller(signal: signal, service: service)
            let phone = phoneSide.controller(signal: signal, service: service)
            mac.listen(address: "127.0.0.1", name: "手机")
            phone.join(invitation: "VCP2|127.0.0.1|" + Data(repeating: 7, count: 32).base64EncodedString(),
                       name: "电脑")
            for (side, controller) in [(macSide, mac), (phoneSide, phone)] {
                try expect(controller.status == invalidConfig && !controller.busy && controller.invitation.isEmpty
                            && controller.code.isEmpty && controller.peers.isEmpty, label + "-refused")
                try expect(side.keys.createCount == 0 && side.keys.loadCount == 0 && side.keys.signCount == 0,
                           label + "-keys")
                try expect(side.channels.count == 0, label + "-no-channel")
                try expect(try side.reader().all().isEmpty, label + "-no-record")
                try expect(!FileManager.default.fileExists(atPath: side.markerURL.path), label + "-no-marker")
                try expect(!FileManager.default.fileExists(
                    atPath: side.directory.appendingPathComponent(PairedRouteStore.defaultFileName).path),
                           label + "-no-route")
            }
            try expect(service.requestCount == 0, label + "-no-network")
            // 迟到的操作不改变提示，也不启动任何东西。
            mac.confirm()
            mac.cancel()
            phone.confirm()
            phone.cancel()
            try expect(mac.status == invalidConfig && phone.status == invalidConfig && !mac.busy && !phone.busy,
                       label + "-late")
        }
    }

    // 配置有效：双方确认并入库后经配对通道交接挑战、双签登记，两端保存同一条路由。
    @MainActor
    static func enrollmentSuccess() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let (macSide, phoneSide) = newSides(root)
        let service = EnrollmentService(mac: macSide.publicKey())
        let (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("enrolled") { !mac.busy && !phone.busy }
        try expect(mac.status == "配对完成，路由已保存" && phone.status == "配对完成，路由已保存", "enrolled-status")
        try expect(!mac.status.contains("在线") && !mac.status.contains("signal"), "enrolled-status-plain")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "enrolled-list")
        #if os(macOS)
        let exported = try Data(contentsOf: macSide.directory.appendingPathComponent("signal-owner.pub"))
        try expect(exported.count == 65 && exported == macSide.publicKey().x963, "owner-public-only")
        try expect(!FileManager.default.fileExists(atPath:
            phoneSide.directory.appendingPathComponent("signal-owner.pub").path), "no-phone-export")
        #endif
        try expect(mac.invitation.isEmpty && mac.code.isEmpty && phone.code.isEmpty, "enrolled-cleared")
        try expect(service.challengeCount == 1 && service.agreeCount == 2 && service.pollCount >= 3,
                   "enrolled-service")
        let macRoutes = try routeRecords(macSide)
        let phoneRoutes = try routeRecords(phoneSide)
        try expect(macRoutes.count == 1 && phoneRoutes.count == 1, "enrolled-routes")
        let macRoute = macRoutes[0], phoneRoute = phoneRoutes[0]
        try expect(macRoute.route == phoneRoute.route && PresenceRules.isValidSession(macRoute.route),
                   "enrolled-same-route")
        try expect(macRoute.endpoint == "https://signal.test/v1" && phoneRoute.endpoint == "https://signal.test/v1",
                   "enrolled-endpoint")
        try expect(macRoute.peerID == hex(phoneSide.publicKey().fingerprint)
                    && macRoute.peerFingerprint == phoneSide.publicKey().fingerprint
                    && macRoute.localFingerprint == macSide.publicKey().fingerprint, "enrolled-binding-mac")
        try expect(phoneRoute.peerID == hex(macSide.publicKey().fingerprint)
                    && phoneRoute.localFingerprint == phoneSide.publicKey().fingerprint, "enrolled-binding-phone")
        // 独立读回：与当前身份、可信记录和端点一致才算数。
        let macPeer = try macSide.reader().trustedPeers()[0]
        let stored = try macSide.routeReader().route(peerID: macPeer.peerID, peerFingerprint: macPeer.fingerprint,
                                                     pairedAtMs: macPeer.pairedAtMs, endpoint: signalURL)
        try expect(stored == macRoute.route, "enrolled-readback")
        // 路由不授予接听：新设备仍是手动接听。
        try expect(macPeer.answerMode == .manual, "enrolled-manual")
        let again = macSide.controller(signal: .text(signalText), service: service)
        again.refresh()
        try expect(again.peers == mac.peers && service.requestCount == service.requestCount, "enrolled-restart")
    }

    // 登记失败：配对已保存，提示区分路由不可用，不出现"未登记设备"，不写路由。
    @MainActor
    static func enrollmentFailure() async throws {
        // 服务拒绝：Mac 拿不到挑战，无法交接。
        var root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        var (macSide, phoneSide) = newSides(root)
        var service = EnrollmentService(mac: macSide.publicKey())
        service.refuse.value = true
        var (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("refused-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == savedPrefix + "（登记挑战获取失败）", "refused-mac")
        try expect(phone.status.hasPrefix(savedPrefix) && phone.peers.count == 1, "refused-phone")
        try expect(!phone.status.contains("未登记设备") && !mac.status.contains("未登记设备"), "refused-no-false")
        try expect(try macSide.reader().trustedPeers().count == 1 && phoneSide.reader().trustedPeers().count == 1,
                   "refused-kept")
        try expect(try routeRecords(macSide).isEmpty && routeRecords(phoneSide).isEmpty, "refused-no-route")

        // 手机没有同意：Mac 的挑战送达并轮询到上限，仍保留配对。
        root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        (macSide, phoneSide) = newSides(root)
        service = EnrollmentService(mac: macSide.publicKey())
        service.dropPhoneAgree.value = true
        (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("pending-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == savedPrefix + "（对方尚未同意登记）", "pending-mac")
        try expect(phone.status == savedPrefix + "（登记服务拒绝）", "pending-phone")
        try expect(service.challengeCount == 1 && service.agreeCount == 1, "pending-service")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "pending-kept")
        try expect(try routeRecords(macSide).isEmpty && routeRecords(phoneSide).isEmpty, "pending-no-route")

        // 路由文件损坏：手机无法保存路由，Mac 的登记不受影响。
        root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        (macSide, phoneSide) = newSides(root)
        service = EnrollmentService(mac: macSide.publicKey())
        try FileManager.default.createDirectory(at: phoneSide.directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: NSNumber(value: 0o700)])
        let damaged = phoneSide.directory.appendingPathComponent(PairedRouteStore.defaultFileName)
        try writePrivate(Data("garbage".utf8), to: damaged)
        (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("unsaved-ended") { !mac.busy && !phone.busy }
        try expect(phone.status == savedPrefix + "（路由未能保存）", "unsaved-phone")
        try expect(mac.status == "配对完成，路由已保存", "unsaved-mac")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "unsaved-kept")
        try expect(try routeRecords(macSide).count == 1, "unsaved-mac-route")
        try expect(try Data(contentsOf: damaged) == Data("garbage".utf8), "unsaved-file-untouched")
    }

    // 取消：入库之后取消只结束登记，设备保留；旧轮次的收尾不覆盖新轮次，也不写旧路由。
    // 每次都在取消之后立刻放行挂起的响应，不等时间：迟到的响应可能仍被服务处理，但取消方不会再写任何记录。
    @MainActor
    static func enrollmentCancel() async throws {
        // Mac 在取挑战时取消（对端已入库）：如实提示已保存；随后重新开始一轮，旧轮次不干扰。
        var root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        var (macSide, phoneSide) = newSides(root)
        var service = EnrollmentService(mac: macSide.publicKey())
        let challengeHold = Hold()
        service.hold.value = { op, _ in
            guard op == "enroll-challenge" else { return true }
            return await challengeHold.enter()
        }
        var (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("challenge-held") { challengeHold.entries == 1 }
        try expect(mac.busy && phone.busy, "handoff-busy")
        mac.cancel()
        try expect(!mac.busy && mac.status == "已取消登记，设备已保存，路由不可用", "handoff-cancel")
        try expect(mac.peers.count == 1 && mac.code.isEmpty && mac.invitation.isEmpty, "handoff-cancel-list")
        challengeHold.open()
        try await waitUntil("handoff-phone-ended") { !phone.busy }
        try await waitQuiet("handoff-quiet", service)
        try expect(phone.status.hasPrefix(savedPrefix) && phone.peers.count == 1, "handoff-phone")
        try expect(!mac.busy && mac.status == "已取消登记，设备已保存，路由不可用" && mac.peers.count == 1,
                   "handoff-stable")
        try expect(try routeRecords(macSide).isEmpty && routeRecords(phoneSide).isEmpty, "handoff-no-route")

        // 重入：同一控制器立刻开始新一轮，旧轮次的迟到结果不能改变新轮次。
        service.hold.value = nil
        let secondSide = Side(root: root, name: "phone2", key: P256.Signing.PrivateKey())
        mac.listen(address: "127.0.0.1", name: "第二台")
        try await waitUntil("second-ready") { !mac.invitation.isEmpty }
        try expect(mac.status == "等待手机扫码或粘贴邀请" && mac.busy, "second-ready")
        let second = try await reachConfirming(mac, secondSide, signal: .text(signalText), service: service)
        mac.confirm()
        second.confirm()
        try await waitUntil("second-enrolled") { !mac.busy && !second.busy }
        try expect(mac.status == "配对完成，路由已保存" && second.status == "配对完成，路由已保存", "second-status")
        try expect(mac.peers.count == 2, "second-list")
        let routes = try routeRecords(macSide)
        try expect(routes.count == 1 && routes[0].peerID == hex(secondSide.publicKey().fingerprint),
                   "second-route-only")
        try expect(phone.status.hasPrefix(savedPrefix) && phone.peers.count == 1, "second-old-quiet")
        try expect(try routeRecords(phoneSide).isEmpty, "second-old-no-route")

        // 手机在登记途中取消：手机保留配对、不写路由。Mac 是否登记成功取决于放行时手机的同意是否已到服务：
        // 到了，Mac 按双签结果保存路由；没到，Mac 轮询到上限。两种都如实提示。
        root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        (macSide, phoneSide) = newSides(root)
        service = EnrollmentService(mac: macSide.publicKey())
        let agreeHold = Hold()
        service.hold.value = { op, role in
            guard op == "enroll-agree", role == .phone else { return true }
            return await agreeHold.enter()
        }
        (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("agree-held") { agreeHold.entries == 1 }
        try expect(mac.status == "配对已保存，正在登记路由…" && mac.busy && phone.busy, "complete-busy")
        phone.cancel()
        try expect(!phone.busy && phone.status == "已取消登记，设备已保存，路由不可用", "complete-cancel")
        try expect(phone.peers.count == 1 && phone.code.isEmpty, "complete-cancel-list")
        agreeHold.open()
        try await waitUntil("complete-mac-ended") { !mac.busy }
        try await waitQuiet("complete-quiet", service)
        let macRoutes = try routeRecords(macSide)
        let macEnrolled = mac.status == "配对完成，路由已保存"
        try expect(macEnrolled || mac.status == savedPrefix + "（对方尚未同意登记）", "complete-mac-status")
        try expect(macEnrolled == (macRoutes.count == 1) && mac.peers.count == 1, "complete-mac-route")
        try expect(!phone.busy && phone.status == "已取消登记，设备已保存，路由不可用" && phone.peers.count == 1,
                   "complete-phone-stable")
        try expect(try routeRecords(phoneSide).isEmpty, "complete-no-route")

        // Mac 在登记查询途中取消：放行的查询即使返回路由，取消方也不写；手机未取消，照常完成。
        root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        (macSide, phoneSide) = newSides(root)
        service = EnrollmentService(mac: macSide.publicKey())
        let polls = Box(0)
        let pollHold = Hold()
        service.hold.value = { op, role in
            guard op == "enroll-poll", role == .mac else { return true }
            polls.value += 1
            // 第一次是取挑战时的查询；第二次是入库之后的登记查询。
            guard polls.value == 2 else { return true }
            return await pollHold.enter()
        }
        (mac, phone) = try await startRound(macSide, phoneSide, service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("poll-held") { pollHold.entries == 1 && mac.status == "配对已保存，正在登记路由…" }
        mac.cancel()
        try expect(!mac.busy && mac.status == "已取消登记，设备已保存，路由不可用", "poll-cancel")
        try expect(mac.peers.count == 1 && mac.code.isEmpty, "poll-cancel-list")
        pollHold.open()
        try await waitUntil("poll-phone-ended") { !phone.busy }
        try await waitQuiet("poll-quiet", service)
        try expect(!mac.busy && mac.status == "已取消登记，设备已保存，路由不可用" && mac.peers.count == 1,
                   "poll-stable")
        try expect(try routeRecords(macSide).isEmpty, "poll-no-route")
        try expect(phone.status == "配对完成，路由已保存" && phone.peers.count == 1, "poll-phone")
        try expect(try routeRecords(phoneSide).count == 1, "poll-phone-route")
    }

    // 总期限在登记途中到期：已保存的配对不显示为未登记。到期后立刻放行挂起的响应，取消方不再写任何记录。
    @MainActor
    static func enrollmentTimeout() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let (macSide, phoneSide) = newSides(root)
        let service = EnrollmentService(mac: macSide.publicKey())
        let hold = Hold()
        service.hold.value = { op, _ in
            guard op == "enroll-challenge" else { return true }
            return await hold.enter()
        }
        let clock = ManualClock()
        let mac = macSide.controller(sleep: clock.sleeper, signal: .text(signalText), service: service)
        mac.listen(address: "127.0.0.1", name: "手机")
        let phone = try await reachConfirming(mac, phoneSide, sleep: clock.sleeper, signal: .text(signalText),
                                              service: service)
        mac.confirm()
        phone.confirm()
        try await waitUntil("timeout-challenge-held") { hold.entries == 1 }
        try expect(mac.busy && phone.busy && mac.code.isEmpty, "timeout-held")
        clock.fire()
        try await waitUntil("timeout-ended") { !mac.busy && !phone.busy }
        try expect(mac.status == "登记超时，设备已保存，路由不可用", "timeout-mac")
        try expect(phone.status == "登记超时，设备已保存，路由不可用", "timeout-phone")
        try expect(mac.peers.count == 1 && phone.peers.count == 1, "timeout-kept")
        hold.open()
        try await waitQuiet("timeout-quiet", service)
        try expect(!mac.busy && !phone.busy, "timeout-stable")
        try expect(mac.status == "登记超时，设备已保存，路由不可用"
                    && phone.status == "登记超时，设备已保存，路由不可用", "timeout-status-stable")
        try expect(try routeRecords(macSide).isEmpty && routeRecords(phoneSide).isEmpty, "timeout-no-route")
    }

    // 登记途中移除这台设备：撤销立即生效，本轮不能再为它保存路由；手机保留自己的记录。
    @MainActor
    static func enrollmentRemove() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let (macSide, phoneSide) = newSides(root)
        let service = EnrollmentService(mac: macSide.publicKey())
        let hold = Hold()
        service.hold.value = { op, role in
            guard op == "enroll-agree", role == .phone else { return true }
            return await hold.enter()
        }
        let (mac, phone) = try await startRound(macSide, phoneSide, service: service, schedule: Side.slowSchedule)
        mac.confirm()
        phone.confirm()
        try await waitUntil("remove-agree-held") { hold.entries == 1 && mac.status == "配对已保存，正在登记路由…" }
        let phoneID = hex(phoneSide.publicKey().fingerprint)
        mac.remove(id: phoneID)
        try expect(mac.status == "已撤销该设备" && mac.peers.isEmpty, "remove-status")
        hold.open()
        try await waitUntil("remove-mac-ended") { !mac.busy }
        try expect(mac.status == "设备记录已变更，路由不可用" && mac.peers.isEmpty, "remove-mac")
        try expect(try macSide.reader().trustedPeers().isEmpty, "remove-untrusted")
        try expect(try routeRecords(macSide).isEmpty, "remove-no-route")
        // 手机不知道 Mac 已撤销它：按自己的可信记录完成本轮，不显示"未登记设备"。
        // 手机即使存下路由也不代表能接通：Mac 已不信任它，路由不授予接听。
        try await waitUntil("remove-phone-ended") { !phone.busy }
        try expect(phone.peers.count == 1 && !phone.status.contains("未登记设备"), "remove-phone")
        try expect(phone.status == "配对完成，路由已保存" || phone.status.hasPrefix(savedPrefix), "remove-phone-status")
    }

    // 移除后清理本地路由：只清这台设备；清理失败不恢复信任，重试后清掉。
    @MainActor
    static func routeCleanup() async throws {
        let root = makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let macSide = Side(root: root, name: "mac", key: P256.Signing.PrivateKey())
        let firstSide = Side(root: root, name: "phone1", key: P256.Signing.PrivateKey())
        let secondSide = Side(root: root, name: "phone2", key: P256.Signing.PrivateKey())
        let service = EnrollmentService(mac: macSide.publicKey())
        let (mac, first) = try await startRound(macSide, firstSide, service: service)
        mac.confirm()
        first.confirm()
        try await waitUntil("first-enrolled") { !mac.busy && !first.busy }
        try expect(mac.status == "配对完成，路由已保存" && first.status == "配对完成，路由已保存", "first-status")
        mac.listen(address: "127.0.0.1", name: "第二台")
        let second = try await reachConfirming(mac, secondSide, signal: .text(signalText), service: service)
        mac.confirm()
        second.confirm()
        try await waitUntil("second-enrolled") { !mac.busy && !second.busy }
        try expect(mac.status == "配对完成，路由已保存" && mac.peers.count == 2, "cleanup-paired")
        try expect(try routeRecords(macSide).count == 2, "cleanup-two-routes")
        let firstID = hex(firstSide.publicKey().fingerprint)
        let secondID = hex(secondSide.publicKey().fingerprint)

        // 移除第一台：只清它的路由，第二台的不动；手机自己的记录不受影响。
        mac.remove(id: firstID)
        try expect(mac.status == "已撤销该设备" && mac.peers.map(\.id) == [secondID], "cleanup-removed")
        let remaining = try routeRecords(macSide)
        try expect(remaining.count == 1 && remaining[0].peerID == secondID, "cleanup-other-kept")
        try expect(try routeRecords(firstSide).count == 1, "cleanup-phone-own")

        // 第二台：清理写入失败。撤销照常生效，不恢复信任，不显示清理完成。
        let failing = ToggleStorage(try PrivateFileTrustedPeerStorage(directory: macSide.directory,
                                                                     fileName: PairedRouteStore.defaultFileName))
        macSide.routeStorageOverride = { failing }
        let retry = macSide.controller(signal: .text(signalText), service: service)
        retry.refresh()
        try expect(retry.peers.map(\.id) == [secondID], "cleanup-retry-list")
        failing.failSaves(true)
        retry.remove(id: secondID)
        try expect(retry.status == "已撤销该设备，路由清理失败，请重试", "cleanup-failed-status")
        try expect(retry.peers.isEmpty, "cleanup-failed-hidden")
        let reader = try macSide.reader()
        try expect(try reader.trustedPeers().isEmpty && reader.all().count == 2 && reader.all().allSatisfy(\.isRevoked),
                   "cleanup-failed-revoked")
        try expect(try routeRecords(macSide).map(\.peerID) == [secondID], "cleanup-failed-route-kept")
        retry.refresh()
        try expect(retry.peers.isEmpty && retry.status == "已撤销该设备，路由清理失败，请重试", "cleanup-failed-stable")

        // 存储恢复后用户重试：路由清掉，撤销状态不变。
        failing.failSaves(false)
        retry.remove(id: secondID)
        try expect(retry.status == "设备不存在或已撤销" && retry.peers.isEmpty, "cleanup-retried")
        try expect(try routeRecords(macSide).isEmpty, "cleanup-retried-empty")
        try expect(try macSide.reader().trustedPeers().isEmpty, "cleanup-retried-revoked")
        macSide.routeStorageOverride = nil

        // 路由文件损坏：不能报告清理完成，撤销仍然生效。
        let otherRoot = makeRoot()
        defer { try? FileManager.default.removeItem(at: otherRoot) }
        let (otherMacSide, otherPhoneSide) = newSides(otherRoot)
        let otherService = EnrollmentService(mac: otherMacSide.publicKey())
        let (otherMac, otherPhone) = try await startRound(otherMacSide, otherPhoneSide, service: otherService)
        otherMac.confirm()
        otherPhone.confirm()
        try await waitUntil("damaged-enrolled") { !otherMac.busy && !otherPhone.busy }
        try expect(otherMac.status == "配对完成，路由已保存", "damaged-paired")
        let routeFile = otherMacSide.directory.appendingPathComponent(PairedRouteStore.defaultFileName)
        try writePrivate(Data("garbage".utf8), to: routeFile)
        otherMac.remove(id: otherMac.peers[0].id)
        try expect(otherMac.status == "已撤销该设备，路由清理失败，请重试", "damaged-status")
        try expect(otherMac.peers.isEmpty && otherMacSide.reader().trustedPeers().isEmpty, "damaged-revoked")
        try expect(try Data(contentsOf: routeFile) == Data("garbage".utf8), "damaged-untouched")
        try expect(otherMac.canCleanOrphanRoutes, "explicit-retry-available")
        otherMac.refresh()
        try expect(otherMac.canCleanOrphanRoutes, "explicit-retry-after-refresh")
        otherMac.cleanOrphanRoutes()
        try expect(!otherMac.canCleanOrphanRoutes, "explicit-retry-cleared")
        try expect(try routeRecords(otherMacSide).isEmpty, "explicit-retry-cleans-damaged-routes")

        // Revoke both enrolled pairings in one transaction; never touch the phones' ledgers.
        let bulkRoot = makeRoot()
        defer { try? FileManager.default.removeItem(at: bulkRoot) }
        let (host, phoneA) = newSides(bulkRoot)
        let phoneB = Side(root: bulkRoot, name: "second", key: P256.Signing.PrivateKey())
        let bulkService = EnrollmentService(mac: host.publicKey())
        let (controller, a) = try await startRound(host, phoneA, service: bulkService)
        controller.confirm()
        a.confirm()
        try await waitUntil("bulk-first") { !controller.busy && !a.busy }
        try expect(controller.peers.count == 1, "bulk-first-peer")
        controller.listen(address: "127.0.0.1", name: controller.peers[0].name)
        let b = try await reachConfirming(controller, phoneB, signal: .text(signalText), service: bulkService)
        controller.confirm()
        b.confirm()
        try await waitUntil("bulk-second") { !controller.busy && !b.busy }
        try expect(try routeRecords(host).count == 2 && controller.peers.count == 2, "bulk-separate-routes")
        let firstRow = controller.peers[0]
        let secondRow = controller.peers[1]
        try expect(firstRow.name == secondRow.name && firstRow.id != secondRow.id, "bulk-duplicate-names")
        controller.rename(firstRow, to: "只改一台")
        try expect(controller.peers[1] == secondRow, "bulk-rename-isolated")
        let blocked = ToggleStorage(try PrivateFileTrustedPeerStorage(directory: host.directory))
        host.storeOverride = { try TrustedPeerStore(storage: blocked) }
        let pending = host.controller()
        pending.refresh()
        blocked.failSaves(true)
        pending.removeAll()
        try expect(pending.status.contains("尚未保存") && !pending.toolRecordsReady
                   && !pending.permitsCall(to: firstRow.id) && !pending.permitsCall(to: secondRow.id), "bulk-failed-closed")
        blocked.failSaves(false)
        pending.refresh()
        try expect(try pending.peers.isEmpty && pending.removed.count == 2 && routeRecords(host).isEmpty, "bulk-removed")
        try expect(try routeRecords(phoneA).count == 1 && routeRecords(phoneB).count == 1, "bulk-local-only")
    }

    // MARK: 流程辅助

    @MainActor
    static func reachConfirming(_ mac: PairingController, _ phoneSide: Side,
                                sleep: @escaping PairingController.Dependencies.Sleeper
                                    = PairingController.defaultSleep,
                                signal: PairingController.PackagedEndpoint = .absent,
                                service: (any RendezvousTransport)? = nil,
                                schedule: RouteEnrollment.Schedule = Side.fastSchedule) async throws -> PairingController {
        try await waitUntil("mac-ready") { !mac.invitation.isEmpty }
        let phone = phoneSide.controller(port: mac.listeningPort!, sleep: sleep, signal: signal,
                                         service: service, schedule: schedule)
        phone.join(invitation: mac.invitation, name: "电脑")
        try await waitUntil("both-confirming") { !mac.code.isEmpty && !phone.code.isEmpty }
        try expect(mac.code == phone.code, "codes-equal")
        return phone
    }
}
