import Foundation
import CryptoKit

// PairedRouteStore 的合成检查：临时目录、内存软件密钥、合成指纹和假端点。
// 不访问网络、真实设备、真实钥匙串或 UI；失败只报固定阶段名，不输出路由、端点、指纹或密钥。
// 编译：swiftc -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,PairedRouteStore}.swift \
//   test/PairedRouteStoreCheck.swift -o .local/route-apple/check

@main
struct PairedRouteStoreCheck {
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
    static let label = "paired-route-store-check.synthetic"
    static let now: Int64 = 1_800_000_000_000
    static let pairedAt: Int64 = 1_799_000_000_000
    static let endpoint = URL(string: "https://signal.example/v1")!
    static let other = URL(string: "https://other.example/v1")!
    static let route1 = String(repeating: "ab", count: 32)
    static let route2 = String(repeating: "cd", count: 32)

    // MARK: 工具

    static func check(_ condition: Bool, _ label: String) {
        condition ? tally.pass() : tally.fail(label)
    }

    static func expectError<T>(_ expected: PairedRouteError, _ label: String, _ body: () throws -> T) {
        do {
            _ = try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as PairedRouteError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected error")
        }
    }

    static func randomKey() -> DeviceKeyPublic {
        DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
    }

    static func hex(_ value: Int) -> String { String(format: "%064x", value) }

    // MARK: 替身

    /// 内存软件密钥，可换钥、可丢失。
    final class MemoryKeyStore: DeviceKeyStore, @unchecked Sendable {
        private let lock = NSLock()
        private var key: P256.Signing.PrivateKey?

        init(_ key: P256.Signing.PrivateKey) { self.key = key }

        func replace(with key: P256.Signing.PrivateKey) { lock.withLock { self.key = key } }
        func lose() { lock.withLock { key = nil } }

        func create(label: String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }

        func load(label: String) throws -> DeviceKeyPublic {
            guard let key = lock.withLock({ key }) else { throw DeviceKeyError.notFound }
            return DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }

        func sign(label: String, data: Data) throws -> Data {
            guard let key = lock.withLock({ key }) else { throw DeviceKeyError.notFound }
            return try key.signature(for: data).derRepresentation
        }
    }

    /// 写入失败的私有文件后端。
    final class FailingSaveStorage: TrustedPeerStorage, @unchecked Sendable {
        private var inner: PrivateFileTrustedPeerStorage?
        var failSaves = false

        func attach(_ directory: URL) throws -> FailingSaveStorage {
            inner = try PrivateFileTrustedPeerStorage(directory: directory,
                                                      fileName: PairedRouteStore.defaultFileName)
            return self
        }

        var gate: any TrustedPeerSerialGate { inner!.gate }
        var pendingRevocationScope: String { inner!.pendingRevocationScope }
        func load() throws -> Data? { try inner!.load() }
        func save(_ data: Data) throws {
            if failSaves { throw TrustedPeerError.storageFailure(28) }
            try inner!.save(data)
        }
    }

    /// 写入之后的复读看到别的内容，模拟另一个写入者抢先。
    final class RacingStorage: TrustedPeerStorage, @unchecked Sendable {
        private var inner: PrivateFileTrustedPeerStorage?
        private var justSaved = false
        var raced = false

        func attach(_ directory: URL) throws -> RacingStorage {
            inner = try PrivateFileTrustedPeerStorage(directory: directory,
                                                      fileName: PairedRouteStore.defaultFileName)
            return self
        }

        var gate: any TrustedPeerSerialGate { inner!.gate }
        var pendingRevocationScope: String { inner!.pendingRevocationScope }
        func load() throws -> Data? {
            // 写入之后的第一次读取（写完复读）看到别的内容。
            defer { justSaved = false }
            if raced, justSaved { return Data("other".utf8) }
            return try inner!.load()
        }
        func save(_ data: Data) throws {
            try inner!.save(data)
            justSaved = true
        }
    }

    // MARK: 一端

    struct Rig {
        let root: URL
        let directory: URL
        let macSecret: P256.Signing.PrivateKey
        let backend: MemoryKeyStore
        let peers: TrustedPeerStore
        let signer: PresenceSigner
        let store: PairedRouteStore
        let macKey: DeviceKeyPublic
        let phoneKey: DeviceKeyPublic
        let pairedAtMs: Int64
    }

    static func rig(pairedAtMs: Int64 = pairedAt, nowMs: Int64 = now,
                    routeStorage: (URL) throws -> any TrustedPeerStorage = { directory in
                        try PrivateFileTrustedPeerStorage(directory: directory,
                                                          fileName: PairedRouteStore.defaultFileName)
                    }) throws -> Rig {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("paired-route-check-" + UUID().uuidString, isDirectory: true)
        let directory = root.appendingPathComponent("store", isDirectory: true)
        let mac = P256.Signing.PrivateKey()
        let phone = P256.Signing.PrivateKey()
        let macKey = DeviceKeyPublic(x963: mac.publicKey.x963Representation)!
        let phoneKey = DeviceKeyPublic(x963: phone.publicKey.x963Representation)!
        let backend = MemoryKeyStore(mac)
        let peers = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
        try peers.trust(peerID: "phone-1", name: "Phone", key: phoneKey, pairedAtMs: pairedAtMs)
        let signer = PresenceSigner(role: .mac, localKey: macKey,
                                    key: try DeviceKey(label: label, store: backend), peers: peers)
        let store = PairedRouteStore(storage: try routeStorage(directory), signer: signer, nowMs: { nowMs })
        return Rig(root: root, directory: directory, macSecret: mac, backend: backend, peers: peers,
                   signer: signer, store: store, macKey: macKey, phoneKey: phoneKey, pairedAtMs: pairedAtMs)
    }

    static func route(_ rig: Rig, _ store: PairedRouteStore? = nil, endpoint: URL = endpoint) throws -> String? {
        try (store ?? rig.store).route(peerID: "phone-1", peerFingerprint: rig.phoneKey.fingerprint,
                                       pairedAtMs: rig.pairedAtMs, endpoint: endpoint)
    }

    /// labels 为 32 时端点正好 2048 字节；33 时超过上限。
    static func longEndpoint(labels: Int) -> URL {
        let last = labels == 32 ? 53 : 63
        let host = Array(repeating: String(repeating: "a", count: 63), count: labels - 1).joined(separator: ".")
            + "." + String(repeating: "a", count: last)
        return URL(string: "https://\(host)/v1")!
    }

    @discardableResult
    static func save(_ rig: Rig, route: String = route1, endpoint: URL = endpoint,
                     _ store: PairedRouteStore? = nil) throws -> PairedRoute {
        try (store ?? rig.store).save(peerID: "phone-1", peerFingerprint: rig.phoneKey.fingerprint,
                                      pairedAtMs: rig.pairedAtMs, endpoint: endpoint, route: route)
    }

    static func fileURL(_ rig: Rig) -> URL {
        rig.directory.appendingPathComponent(PairedRouteStore.defaultFileName)
    }

    static func fileBytes(_ rig: Rig) throws -> Data { try Data(contentsOf: fileURL(rig)) }

    static func entries(_ rig: Rig) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: rig.directory.path)) ?? []).sorted()
    }

    static func record(_ rig: Rig, peerID: String = "phone-1", fingerprint: Data? = nil,
                       pairedAtMs: Int64? = nil, endpoint: String = "https://signal.example/v1",
                       route: String = route1) -> PairedRoute {
        PairedRoute(localFingerprint: rig.macKey.fingerprint, peerID: peerID,
                    peerFingerprint: fingerprint ?? rig.phoneKey.fingerprint,
                    pairedAtMs: pairedAtMs ?? rig.pairedAtMs, endpoint: endpoint, route: route)
    }

    // MARK: 入口

    static func main() {
        run("round trip") { try roundTrip() }
        run("bindings") { try bindings() }
        run("identity") { try identityFailures() }
        run("corruption") { try corruption() }
        run("clearing") { try clearing() }
        run("instances") { try instances() }
        run("atomicity") { try atomicity() }
        run("input") { try inputValidation() }
        run("ipv6") { try ipv6() }
        run("limits") { try limits() }
        run("size limit") { try sizeLimit() }
        let (passed, failed) = tally.counts
        print("PairedRouteStore checks: \(passed) passed, \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }

    static func run(_ label: String, _ body: () throws -> Void) {
        do { try body() }
        catch { check(false, "\(label): unexpected \(type(of: error))") }
    }

    // MARK: 保存、读取、重启

    static func roundTrip() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        check(try route(rig) == nil, "round trip: empty store has no route")
        let saved = try save(rig)
        check(saved == record(rig), "round trip: saved record carries every binding")
        check(try route(rig) == route1, "round trip: route read back")

        // 重启：同一目录上的新实例读到同一条路由；路由与可信记录是两份文件。
        let restarted = PairedRouteStore(
            storage: try PrivateFileTrustedPeerStorage(directory: rig.directory,
                                                       fileName: PairedRouteStore.defaultFileName),
            signer: rig.signer, nowMs: { now })
        check(try route(rig, restarted) == route1, "round trip: new instance reads the route")
        check(entries(rig) == [".paired-routes.bin.lock", ".trusted-peers.bin.lock",
                               "paired-routes.bin", "trusted-peers.bin"], "round trip: separate files")
        let file = try FileManager.default.attributesOfItem(atPath: fileURL(rig).path)
        check((file[.posixPermissions] as? NSNumber)?.uint16Value == 0o600, "round trip: file is owner only")
        let directory = try FileManager.default.attributesOfItem(atPath: rig.directory.path)
        check(((directory[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o077) & 0o077 == 0,
              "round trip: directory is private")

        let bytes = try fileBytes(rig)
        check(try PairedRouteCodec.decode(bytes) == [saved], "round trip: file holds exactly the index")
        check(bytes.range(of: rig.macKey.x963) == nil && bytes.range(of: rig.phoneKey.x963) == nil,
              "round trip: no key material on disk")
        check(bytes.count < 256, "round trip: index only")

        // 同一记录再存一次不重写文件；重新登记用新路由替换旧路由。
        _ = try save(rig)
        check(try fileBytes(rig) == bytes, "round trip: unchanged record is not rewritten")
        _ = try save(rig, route: route2)
        let replaced = try route(rig) == route2 && PairedRouteCodec.decode(fileBytes(rig)).count == 1
        check(replaced, "round trip: re-enrollment replaces the route")
    }

    // MARK: 端点、对端和代次

    static func bindings() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        _ = try save(rig)
        let before = try fileBytes(rig)
        func read(_ endpoint: URL) throws -> String? {
            try rig.store.route(peerID: "phone-1", peerFingerprint: rig.phoneKey.fingerprint,
                                pairedAtMs: pairedAt, endpoint: endpoint)
        }
        check(try read(URL(string: "https://signal.example:443/v1")!) == route1,
              "bindings: default port is the same endpoint")
        check(try read(URL(string: "https://SIGNAL.EXAMPLE/v1")!) == route1,
              "bindings: host case is the same endpoint")
        check(try read(other) == nil, "bindings: another endpoint has no route")
        check(try read(URL(string: "https://signal.example:8443/v1")!) == nil,
              "bindings: another port has no route")
        expectError(.identity(.pairingChanged), "bindings: another pairing time") {
            try rig.store.route(peerID: "phone-1", peerFingerprint: rig.phoneKey.fingerprint,
                                pairedAtMs: pairedAt + 1, endpoint: endpoint)
        }
        expectError(.identity(.peerKeyChanged), "bindings: another fingerprint") {
            try rig.store.route(peerID: "phone-1", peerFingerprint: randomKey().fingerprint,
                                pairedAtMs: pairedAt, endpoint: endpoint)
        }
        expectError(.identity(.peerNotFound), "bindings: unknown peer") {
            try rig.store.route(peerID: "phone-2", peerFingerprint: rig.phoneKey.fingerprint,
                                pairedAtMs: pairedAt, endpoint: endpoint)
        }
        check(try fileBytes(rig) == before, "bindings: failed reads leave the file alone")

        // 在另一个端口上重新登记后，旧端点下不再返回。
        let moved = URL(string: "https://signal.example:8443/v1")!
        _ = try save(rig, endpoint: moved)
        check(try route(rig) == nil, "bindings: route moved to another port is not returned for the old endpoint")
        check(try read(moved) == route1, "bindings: route returned for the enrolled port")
    }

    // MARK: 换钥、重配、撤销、忘记

    static func identityFailures() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        _ = try save(rig)
        let before = try fileBytes(rig)

        // 本机换钥或丢钥：读取和保存都拒绝。
        rig.backend.replace(with: P256.Signing.PrivateKey())
        expectError(.identity(.localKeyChanged), "identity: local key changed read") { try route(rig) }
        expectError(.identity(.localKeyChanged), "identity: local key changed save") { try save(rig, route: route2) }
        rig.backend.lose()
        expectError(.identity(.localKeyMissing), "identity: local key missing read") { try route(rig) }
        expectError(.identity(.localKeyMissing), "identity: local key missing save") { try save(rig) }
        check(try fileBytes(rig) == before, "identity: local key failures leave the file alone")
        rig.backend.replace(with: rig.macSecret)

        // 撤销：旧路由不再返回；按对端清除不要求可信记录仍然有效。
        try rig.peers.revoke(peerID: "phone-1", atMs: now - 10)
        expectError(.identity(.peerRevoked), "identity: revoked read") { try route(rig) }
        expectError(.identity(.peerRevoked), "identity: revoked save") { try save(rig) }
        check(try rig.store.clear(peerID: "phone-1"), "identity: cleared after revoke")
        expectError(.identity(.peerRevoked), "identity: still revoked after clear") { try route(rig) }

        // 重配换钥：旧指纹、旧代次都读不到旧路由；新代次要先登记才有路由。
        let rotated = randomKey()
        let repairedAt = now - 5
        try rig.peers.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: repairedAt)
        expectError(.identity(.peerKeyChanged), "identity: old fingerprint after repair") { try route(rig) }
        expectError(.identity(.pairingChanged), "identity: new fingerprint with old pairing time") {
            try rig.store.route(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                                pairedAtMs: pairedAt, endpoint: endpoint)
        }
        check(try rig.store.route(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                                  pairedAtMs: repairedAt, endpoint: endpoint) == nil,
              "identity: new generation has no old route")
        _ = try rig.store.save(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                               pairedAtMs: repairedAt, endpoint: endpoint, route: route2)
        check(try rig.store.route(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                                  pairedAtMs: repairedAt, endpoint: endpoint) == route2,
              "identity: new generation reads the new route")
        expectError(.identity(.peerKeyChanged), "identity: old generation cannot read the new route") {
            try route(rig)
        }

        // 同一把钥重配：指纹没变，代次变了。
        try rig.peers.revoke(peerID: "phone-1", atMs: now - 2)
        try rig.peers.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: now - 1)
        expectError(.identity(.pairingChanged), "identity: same key previous generation") {
            try rig.store.route(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                                pairedAtMs: repairedAt, endpoint: endpoint)
        }
        check(try rig.store.route(peerID: "phone-1", peerFingerprint: rotated.fingerprint,
                                  pairedAtMs: now - 1, endpoint: endpoint) == nil,
              "identity: same key new generation has no old route")

        // 时钟早于配对时间或无效。
        let early = try Self.rig(nowMs: pairedAt - 1)
        defer { try? FileManager.default.removeItem(at: early.root) }
        expectError(.identity(.clockAnomaly), "identity: clock before pairing read") { try route(early) }
        expectError(.identity(.clockAnomaly), "identity: clock before pairing save") { try save(early) }
        let invalid = try Self.rig(nowMs: -1)
        defer { try? FileManager.default.removeItem(at: invalid.root) }
        expectError(.identity(.clockAnomaly), "identity: invalid clock") { try route(invalid) }
    }

    // MARK: 损坏

    static func corruption() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        _ = try save(rig)
        let good = try fileBytes(rig)

        func expectCorrupt(_ label: String, _ bytes: Data) {
            try? bytes.write(to: fileURL(rig))
            expectError(.storage(.corruptStore), "\(label): read") { try route(rig) }
            expectError(.storage(.corruptStore), "\(label): save") { try save(rig, route: route2) }
            expectError(.storage(.corruptStore), "\(label): clear") { try rig.store.clear(peerID: "phone-1") }
        }
        var flipped = good
        flipped[flipped.count / 2] ^= 0x01
        expectCorrupt("corruption: flipped byte", flipped)
        expectCorrupt("corruption: truncated", Data(good.prefix(good.count - 1)))
        expectCorrupt("corruption: trailing byte", good + Data([0]))
        expectCorrupt("corruption: garbage", Data("paired-routes".utf8))
        expectCorrupt("corruption: empty", Data())
        var magic = good
        magic[0] = 0x58
        expectCorrupt("corruption: magic", magic)
        // 校验和正确但字段不合法：同样算损坏。
        expectCorrupt("corruption: invalid route",
                      try PairedRouteCodec.encode([record(rig, route: route1.uppercased())]))
        expectCorrupt("corruption: duplicate peer", try PairedRouteCodec.encode([record(rig), record(rig)]))
        expectCorrupt("corruption: invalid peer id", try PairedRouteCodec.encode([record(rig, peerID: "phone 1")]))

        // 端点不是规范形式的记录：文件照常打开，这条记录读不出来，也不影响同文件的其他记录。
        let second = randomKey()
        try rig.peers.trust(peerID: "phone-2", name: "Second", key: second, pairedAtMs: pairedAt)
        let foreign = [record(rig, endpoint: "https://[[2001:db8::1]]/v1"),
                       record(rig, peerID: "phone-2", fingerprint: second.fingerprint, route: route2)]
        try PairedRouteCodec.encode(foreign).write(to: fileURL(rig))
        check(try route(rig) == nil, "corruption: non-canonical endpoint is never returned")
        check(try rig.store.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                                  endpoint: endpoint) == route2,
              "corruption: other peer unaffected by a non-canonical endpoint")
        check(try PairedRouteCodec.decode(fileBytes(rig)).count == 2, "corruption: file still opens")
        check(try rig.store.clear(peerID: "phone-1"), "corruption: non-canonical record can be cleared")
        _ = try save(rig)
        check(try route(rig) == route1, "corruption: usable again")

        // 全部清除可以清掉损坏的文件，之后恢复正常。
        try? Data("garbage".utf8).write(to: fileURL(rig))
        try rig.store.clearAll()
        check(try PairedRouteCodec.decode(fileBytes(rig)).isEmpty, "corruption: clear all empties a corrupt file")
        check(try route(rig) == nil, "corruption: no route after clear all")
        _ = try save(rig)
        check(try route(rig) == route1, "corruption: usable again")

        // 文件权限过宽：拒绝，不当作空表。
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: fileURL(rig).path)
        expectError(.storage(.insecureFile), "corruption: readable by others") { try route(rig) }
        expectError(.storage(.insecureFile), "corruption: readable by others save") { try save(rig, route: route2) }
    }

    // MARK: 清除

    static func clearing() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let second = randomKey()
        try rig.peers.trust(peerID: "phone-2", name: "Second", key: second, pairedAtMs: pairedAt)
        _ = try save(rig)
        _ = try rig.store.save(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                               endpoint: endpoint, route: route2)
        check(try rig.store.clear(peerID: "phone-2"), "clearing: removed the second peer")
        check(try rig.store.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                                  endpoint: endpoint) == nil, "clearing: second peer has no route")
        check(try route(rig) == route1, "clearing: first peer kept")
        check(try rig.store.clear(peerID: "phone-2") == false, "clearing: nothing left to remove")
        let before = try fileBytes(rig)
        let unknown = try rig.store.clear(peerID: "phone-9") == false && fileBytes(rig) == before
        check(unknown, "clearing: unknown peer does not rewrite")
        expectError(.invalidInput, "clearing: malformed peer id") { try rig.store.clear(peerID: "phone 1") }
        try rig.store.clearAll()
        check(try route(rig) == nil, "clearing: all cleared")
        let empty = try fileBytes(rig)
        check(try PairedRouteCodec.decode(empty).isEmpty, "clearing: empty file decodes")
        try rig.store.clearAll()
        check(try fileBytes(rig) == empty, "clearing: empty store is not rewritten")
    }

    // MARK: 多个实例

    static func instances() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let storage = try PrivateFileTrustedPeerStorage(directory: rig.directory,
                                                        fileName: PairedRouteStore.defaultFileName)
        let second = randomKey()
        try rig.peers.trust(peerID: "phone-2", name: "Second", key: second, pairedAtMs: pairedAt)
        // 两个实例先建好，之后各自写入；谁也没读过对方的记录。
        let a = PairedRouteStore(storage: storage, signer: rig.signer, nowMs: { now })
        let b = PairedRouteStore(storage: storage, signer: rig.signer, nowMs: { now })
        _ = try save(rig, route: route1, endpoint: endpoint, a)
        _ = try b.save(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                       endpoint: endpoint, route: route2)
        let firstVisible = try route(rig, a) == route1 && route(rig, b) == route1
        check(firstVisible, "instances: first record visible to both")
        check(try a.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                          endpoint: endpoint) == route2, "instances: second record visible to the first")
        check(try b.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                          endpoint: endpoint) == route2, "instances: second record visible to the second")
        // 旧实例重存自己的记录，不会抹掉别的实例写下的新记录。
        _ = try save(rig, route: route1, endpoint: endpoint, a)
        check(try b.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                          endpoint: endpoint) == route2, "instances: stale save keeps newer records")
        check(try PairedRouteCodec.decode(fileBytes(rig)).count == 2, "instances: both records on disk")
    }

    // MARK: 原子写入

    static func atomicity() throws {
        let failing = FailingSaveStorage()
        let rig = try rig(routeStorage: { try failing.attach($0) })
        defer { try? FileManager.default.removeItem(at: rig.root) }
        _ = try save(rig)
        let before = try fileBytes(rig)
        let files = entries(rig)
        failing.failSaves = true
        expectError(.storage(.storageFailure(28)), "atomicity: failed write") { try save(rig, route: route2) }
        check(try fileBytes(rig) == before, "atomicity: old file intact")
        check(entries(rig) == files, "atomicity: no temporary file left")
        failing.failSaves = false
        check(try route(rig) == route1, "atomicity: old route still readable")
        _ = try save(rig, route: route2)
        check(try route(rig) == route2, "atomicity: write works again")

        let racing = RacingStorage()
        let contested = try Self.rig(routeStorage: { try racing.attach($0) })
        defer { try? FileManager.default.removeItem(at: contested.root) }
        _ = try save(contested)
        racing.raced = true
        expectError(.storage(.concurrentModification), "atomicity: another writer won") {
            try save(contested, route: route2)
        }
    }

    // MARK: 输入校验

    static func inputValidation() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        for bad in [route1.uppercased(), String(route1.dropLast()), "", " " + route1] {
            expectError(.invalidInput, "input: bad route") { try save(rig, route: bad) }
        }
        func saveAs(_ peerID: String, _ fingerprint: Data, _ pairedAtMs: Int64) throws -> PairedRoute {
            try rig.store.save(peerID: peerID, peerFingerprint: fingerprint, pairedAtMs: pairedAtMs,
                               endpoint: endpoint, route: route1)
        }
        expectError(.invalidInput, "input: empty peer id") { try saveAs("", rig.phoneKey.fingerprint, pairedAt) }
        expectError(.invalidInput, "input: peer id with space") { try saveAs("phone 1", rig.phoneKey.fingerprint, pairedAt) }
        expectError(.invalidInput, "input: short fingerprint") { try saveAs("phone-1", Data(repeating: 1, count: 31), pairedAt) }
        expectError(.invalidInput, "input: negative pairing time") { try saveAs("phone-1", rig.phoneKey.fingerprint, -1) }
        expectError(.invalidInput, "input: pairing time beyond the limit") {
            try saveAs("phone-1", rig.phoneKey.fingerprint, TrustedPeerRules.maxTimeMs + 1)
        }
        let endpoints = ["http://127.0.0.1:54321/v1", "http://signal.example/v1", "https://signal.example/v2",
                         "https://signal.example/v1?x=1", "https://signal.example/v1#f",
                         "https://user@signal.example/v1", "ftp://signal.example/v1", "https:///v1",
                         "signal.example/v1"]
        for (index, bad) in endpoints.enumerated() {
            let url = URL(string: bad)!
            expectError(.invalidEndpoint, "input: endpoint \(index) save") { try save(rig, endpoint: url) }
            expectError(.invalidEndpoint, "input: endpoint \(index) read") {
                try rig.store.route(peerID: "phone-1", peerFingerprint: rig.phoneKey.fingerprint,
                                    pairedAtMs: pairedAt, endpoint: url)
            }
        }
        // 主机：只做小写，其余保留。含百分号、非 ASCII、歧义写法拒绝。
        let hosts = ["https://sig%6eal.example/v1", "https://[fe80::1%25en0]/v1",
                     "https://127.1/v1", "https://2130706433/v1", "https://192.0.2.01/v1",
                     "https://[2001:db8::1/v1", "https://2001:db8::1/v1", "https://signal.example:/v1",
                     "https://signal.example:0/v1", "https://signal.example:65536/v1",
                     "https://[2001:db8::1]:0/v1", "https://例え.example/v1"]
        for (index, bad) in hosts.enumerated() {
            guard let url = URL(string: bad) else { continue }
            expectError(.invalidEndpoint, "input: host \(index) save") { try save(rig, endpoint: url) }
            expectError(.invalidEndpoint, "input: host \(index) read") { try route(rig, endpoint: url) }
        }
        // 末尾点、单个标签、下划线、数字顶级域都不是新增限制：原样保留。
        for (index, kept) in ["https://signal.example./v1", "https://localhost/v1", "https://sig_nal.example/v1",
                              "https://signal.123/v1", "https://SIGNAL.Example/v1"].enumerated() {
            let url = URL(string: kept)!
            check(try PairedRouteStore.canonicalEndpoint(url) == kept.lowercased(),
                  "input: host \(index) kept as written")
        }
        // 端点最长 2048 字节：正好 2048 可以，更长不行。
        let longest = longEndpoint(labels: 32)
        check(try PairedRouteStore.canonicalEndpoint(longest).utf8.count == 2048, "input: longest endpoint")
        expectError(.invalidEndpoint, "input: endpoint beyond 2048 bytes") {
            try PairedRouteStore.canonicalEndpoint(longEndpoint(labels: 33))
        }
        expectError(.invalidEndpoint, "input: endpoint beyond 2048 bytes save") {
            try save(rig, endpoint: longEndpoint(labels: 33))
        }
        check(!entries(rig).contains(PairedRouteStore.defaultFileName), "input: nothing written")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://SIGNAL.Example:443/v1")!)
                == "https://signal.example/v1", "input: canonical default port")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://signal.example:8443/v1")!)
                == "https://signal.example:8443/v1", "input: canonical explicit port")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://192.0.2.1/v1")!)
                == "https://192.0.2.1/v1", "input: canonical IPv4")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://192.0.2.1:8443/v1")!)
                == "https://192.0.2.1:8443/v1", "input: canonical IPv4 with port")
    }

    // MARK: IPv6 端点

    static func ipv6() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let second = randomKey()
        try rig.peers.trust(peerID: "phone-2", name: "Second", key: second, pairedAtMs: pairedAt)
        func readSecond(_ store: PairedRouteStore) throws -> String? {
            try store.route(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                            endpoint: endpoint)
        }
        func reopened() throws -> PairedRouteStore {
            PairedRouteStore(storage: try PrivateFileTrustedPeerStorage(
                directory: rig.directory, fileName: PairedRouteStore.defaultFileName),
                signer: rig.signer, nowMs: { now })
        }

        // 规范形式：方括号只加一对，十六进制小写，原分组保留，默认端口省略。
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[2001:db8::1]/v1")!)
                == "https://[2001:db8::1]/v1", "ipv6: default port")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[2001:0DB8:0:0:0:0:0:1]:443/v1")!)
                == "https://[2001:0db8:0:0:0:0:0:1]/v1", "ipv6: lowercased, grouping kept, default port omitted")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[2001:db8::1]:8443/v1")!)
                == "https://[2001:db8::1]:8443/v1", "ipv6: explicit port")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[::1]/v1")!) == "https://[::1]/v1",
              "ipv6: loopback")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[::]/v1")!) == "https://[::]/v1",
              "ipv6: unspecified")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[::FFFF:192.0.2.1]/v1")!)
                == "https://[::ffff:192.0.2.1]/v1", "ipv6: mapped")
        check(try PairedRouteStore.canonicalEndpoint(URL(string: "https://[2001:DB8:0:1:1:1:1:1]/v1")!)
                == "https://[2001:db8:0:1:1:1:1:1]/v1", "ipv6: grouping is not rewritten")

        // 默认端口：保存、重启读取；同文件的另一个对端不受影响。
        let v6 = URL(string: "https://[2001:db8::1]/v1")!
        let v6port = URL(string: "https://[2001:db8::1]:8443/v1")!
        let saved = try save(rig, endpoint: v6)
        check(saved.endpoint == "https://[2001:db8::1]/v1", "ipv6: saved in canonical form")
        _ = try rig.store.save(peerID: "phone-2", peerFingerprint: second.fingerprint, pairedAtMs: pairedAt,
                               endpoint: endpoint, route: route2)
        let restarted = try reopened()
        check(try route(rig, restarted, endpoint: v6) == route1, "ipv6: default port route after restart")
        check(try readSecond(restarted) == route2, "ipv6: other peer unaffected")
        check(try route(rig, restarted, endpoint: URL(string: "https://[2001:DB8::1]:443/v1")!) == route1,
              "ipv6: same grouping in upper case with the default port reads the same route")
        check(try route(rig, restarted, endpoint: URL(string: "https://[2001:0db8:0:0:0:0:0:1]/v1")!) == nil,
              "ipv6: another grouping is another endpoint")
        check(try route(rig, restarted, endpoint: v6port) == nil, "ipv6: another port has no route")

        // 非默认端口：旧端点下不再返回，新端点下可读；另一个对端仍不受影响。
        _ = try save(rig, route: route2, endpoint: v6port, restarted)
        check(try route(rig, restarted, endpoint: v6) == nil, "ipv6: old endpoint no longer returns")
        check(try route(rig, restarted, endpoint: v6port) == route2, "ipv6: explicit port route")
        check(try readSecond(restarted) == route2, "ipv6: other peer still unaffected")
        let records = try PairedRouteCodec.decode(fileBytes(rig))
        check(records.count == 2
                && records.first(where: { $0.peerID == "phone-1" })?.endpoint == "https://[2001:db8::1]:8443/v1",
              "ipv6: stored in canonical form")
        let again = try reopened()
        check(try route(rig, again, endpoint: v6port) == route2 && (try readSecond(again)) == route2,
              "ipv6: both peers after a second restart")

        // 早期版本可能写入的重复括号记录：永远读不出来，同文件的其他对端照常读取，可以按对端清除。
        let legacy = [record(rig, endpoint: "https://[[2001:db8::1]]/v1"),
                      record(rig, peerID: "phone-2", fingerprint: second.fingerprint, route: route2)]
        try PairedRouteCodec.encode(legacy).write(to: fileURL(rig))
        check(try route(rig) == nil && (try route(rig, endpoint: v6)) == nil,
              "ipv6: legacy record is never returned")
        check(try readSecond(rig.store) == route2, "ipv6: other peer survives a legacy record")
        check(try rig.store.clear(peerID: "phone-1"), "ipv6: legacy record can be cleared")
        check(try route(rig) == nil && (try readSecond(rig.store)) == route2, "ipv6: file consistent after clear")
    }

    // MARK: 条数上限

    static func limits() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        var records = [record(rig)]
        _ = try save(rig)
        for index in 2...PairedRouteStore.maxRecords {
            let key = randomKey()
            try rig.peers.trust(peerID: "phone-\(index)", name: "Peer", key: key, pairedAtMs: pairedAt)
            _ = try rig.store.save(peerID: "phone-\(index)", peerFingerprint: key.fingerprint,
                                   pairedAtMs: pairedAt, endpoint: endpoint, route: hex(index))
            records.append(record(rig, peerID: "phone-\(index)", fingerprint: key.fingerprint, route: hex(index)))
        }
        check(try PairedRouteCodec.decode(fileBytes(rig)).count == PairedRouteStore.maxRecords, "limits: full index")
        let reopened = PairedRouteStore(
            storage: try PrivateFileTrustedPeerStorage(directory: rig.directory,
                                                       fileName: PairedRouteStore.defaultFileName),
            signer: rig.signer, nowMs: { now })
        check(try route(rig, reopened) == route1, "limits: full index reopens")
        check(try fileBytes(rig).count <= PairedRouteCodec.maxBytes, "limits: within the file limit")
        // 再多一条放不下：文件里已经有一条不属于任何可信对端的记录。
        let ghost = record(rig, peerID: "phone-ghost", fingerprint: randomKey().fingerprint, route: hex(999))
        try PairedRouteCodec.encode(records.dropFirst() + [ghost]).write(to: fileURL(rig))
        expectError(.storage(.peerLimitReached), "limits: one more peer refused") { try save(rig, route: route2) }
        check(try rig.store.clear(peerID: "phone-ghost"), "limits: cleared one")
        _ = try save(rig, route: route2)
        check(try route(rig) == route2, "limits: fits after clearing")
    }

    // MARK: 文件上限

    // 编码超过 64 KiB 时在写盘之前拒绝，旧文件不变，已写入的记录仍可读取；常规记录放得下时照常保存。
    static func sizeLimit() throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let longest = longEndpoint(labels: 32)
        check(try PairedRouteCodec.encode(Array(repeating: record(rig), count: PairedRouteStore.maxRecords)).count
                <= PairedRouteCodec.maxBytes, "size limit: 64 regular records fit")
        expectError(.tooLarge, "size limit: 64 longest endpoints do not fit") {
            try PairedRouteCodec.encode(Array(repeating: record(rig, endpoint: "https://" + longest.host()! + "/v1"),
                                              count: PairedRouteStore.maxRecords))
        }
        expectError(.tooLarge, "size limit: field wider than its slot") {
            try PairedRouteCodec.encode([record(rig, route: String(repeating: "a", count: 300))])
        }

        var saved = 0
        var before = Data()
        var refusedKey = randomKey()
        var refusedPeer = ""
        for index in 2...40 {
            let key = randomKey()
            try rig.peers.trust(peerID: "phone-\(index)", name: "Peer", key: key, pairedAtMs: pairedAt)
            do {
                _ = try rig.store.save(peerID: "phone-\(index)", peerFingerprint: key.fingerprint,
                                       pairedAtMs: pairedAt, endpoint: longest, route: hex(index))
                saved += 1
                before = try fileBytes(rig)
            } catch PairedRouteError.tooLarge {
                refusedKey = key
                refusedPeer = "phone-\(index)"
                break
            }
        }
        check(saved > 0 && saved < PairedRouteStore.maxRecords, "size limit: refused before the record limit")
        check(try fileBytes(rig) == before, "size limit: old file intact")
        let reopened = try before.count <= PairedRouteCodec.maxBytes
            && PairedRouteCodec.decode(before).count == saved
        check(reopened, "size limit: file still opens with the saved records")
        check(try rig.store.route(peerID: refusedPeer, peerFingerprint: refusedKey.fingerprint,
                                  pairedAtMs: pairedAt, endpoint: longest) == nil,
              "size limit: refused record was not stored")
        _ = try save(rig)
        check(try route(rig) == route1, "size limit: regular record still fits")
        check(try rig.store.clear(peerID: refusedPeer) == false, "size limit: nothing to clear for the refused peer")
    }
}
