import Foundation
import CryptoKit
import Network
import Combine

// PairingController 的合成检查：内存密钥、临时目录、隔离回环、随机端口。
// 不访问真实钥匙串，不联网，不打印邀请、核对码、密钥或设备标识；失败只报固定阶段名。
// -DLOOPBACK 构建运行全部流程；不带该标志的构建只检查正式地址规则。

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

    init(root: URL, name: String, key: P256.Signing.PrivateKey?) {
        directory = root.appendingPathComponent(name, isDirectory: true)
        keys = MemoryKeyStore(key: key)
    }

    var markerURL: URL { directory.appendingPathComponent(PairingController.markerFileName) }

    func controller(port: NWEndpoint.Port = .any, limit: TimeInterval = 120,
                    sleep: @escaping PairingController.Dependencies.Sleeper = PairingController.defaultSleep)
        -> PairingController {
        let keys = self.keys
        let directory = self.directory
        let channels = self.channels
        let marker = markerOverride
        let store = storeOverride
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
            port: port, limit: limit, sleep: sleep))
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
        ]
        #else
        let stages: [(String, @MainActor () async throws -> Void)] = [("address", addressRule)]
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
        try expect(mac.peers == [PairingController.Peer(id: phoneID, name: "我的手机")], "mac-list")
        try expect(phone.peers == [PairingController.Peer(id: macID, name: "我的电脑")], "phone-list")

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
        storage.failSaves(true)
        mac.remove(id: id)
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

    // MARK: 流程辅助

    @MainActor
    static func reachConfirming(_ mac: PairingController, _ phoneSide: Side,
                                sleep: @escaping PairingController.Dependencies.Sleeper
                                    = PairingController.defaultSleep) async throws -> PairingController {
        try await waitUntil("mac-ready") { !mac.invitation.isEmpty }
        let phone = phoneSide.controller(port: mac.listeningPort!, sleep: sleep)
        phone.join(invitation: mac.invitation, name: "电脑")
        try await waitUntil("both-confirming") { !mac.code.isEmpty && !phone.code.isEmpty }
        try expect(mac.code == phone.code, "codes-equal")
        return phone
    }
}
