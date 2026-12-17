import Foundation
import CryptoKit

// 合成单元测试：只用临时目录、临时软件密钥和假数据，不接触真实设备、真实钥匙串、网络或 UI。
// 待补写撤销只在同一进程的同一后端内共享；存储完全不可写时其他进程和重启后的实例仍按旧快照判定，
// crossProcessBoundary 把这一边界固定下来，由宿主处理。
// 编译：swiftc -parse-as-library native/DeviceKey.swift native/TrustedPeers.swift test/TrustedPeersCheck.swift -o .local/trust-apple/trusted-peers-check

@main
struct TrustedPeersCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    static let tally = Tally()
    static let t0: Int64 = 1_800_000_000_000
    static let fileName = PrivateFileTrustedPeerStorage.defaultFileName
    static let lockName = PrivateFileTrustedPeerStorage.lockFileName(for: fileName)
    static let directoryEntries = [".\(fileName).lock", fileName]

    static func run(_ label: String, _ body: () throws -> Void) {
        do {
            try body()
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            tally.passed += 1
        } else {
            tally.failed += 1
            print("FAIL: \(label)")
        }
    }

    static func expectError(_ expected: TrustedPeerError, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as TrustedPeerError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    /// 被拒绝的操作既抛指定错误，也不改动已落盘的内容。
    static func expectRejected(_ expected: TrustedPeerError, _ label: String, storage: MemoryStorage,
                               _ body: () throws -> Void) {
        let before = storage.data
        let saves = storage.saveCount
        expectError(expected, label, body)
        check(storage.data == before, "\(label): stored bytes changed")
        check(storage.saveCount == saves, "\(label): unexpected write")
    }

    @discardableResult
    static func ok<T>(_ label: String, _ body: () throws -> T) -> T? {
        do {
            return try body()
        } catch {
            check(false, "\(label): unexpected \(error)")
            return nil
        }
    }

    static func key() -> DeviceKeyPublic {
        DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
    }

    static func keys(_ count: Int) -> [DeviceKeyPublic] { (0..<count).map { _ in key() } }

    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// 显式线程并发，不依赖全局队列的线程池宽度；超时直接失败，不挂住测试进程。
    static func race(_ count: Int, _ body: @escaping @Sendable (Int) -> Void) {
        let gate = DispatchSemaphore(value: 0)
        let group = DispatchGroup()
        for index in 0..<count {
            group.enter()
            let thread = Thread {
                gate.wait()
                body(index)
                group.leave()
            }
            thread.stackSize = 512 * 1024
            thread.start()
        }
        for _ in 0..<count { gate.signal() }
        if group.wait(timeout: .now() + 60) == .timedOut {
            check(false, "concurrent section did not finish")
            print("TrustedPeers checks: \(tally.passed) passed, \(tally.failed) failed")
            exit(1)
        }
    }

    static func permissions(_ url: URL) -> UInt16? {
        let attributes = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attributes?[.posixPermissions] as? NSNumber)?.uint16Value
    }

    static func entries(_ url: URL) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []).sorted()
    }

    // MARK: 内存存储替身

    final class MemoryStorage: TrustedPeerStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Data?
        private var saves = 0
        let gate: any TrustedPeerSerialGate
        let pendingRevocationScope: String
        var failSave = false
        var failLoad = false

        init(_ data: Data? = nil, gate: any TrustedPeerSerialGate = LocalTrustedPeerGate()) {
            stored = data
            self.gate = gate
            pendingRevocationScope = "memory:" + UUID().uuidString
        }

        var data: Data? {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }

        var saveCount: Int {
            lock.lock()
            defer { lock.unlock() }
            return saves
        }

        func load() throws -> Data? {
            lock.lock()
            defer { lock.unlock() }
            if failLoad { throw TrustedPeerError.storageFailure(5) }
            return stored
        }

        func save(_ data: Data) throws {
            lock.lock()
            defer { lock.unlock() }
            if failSave { throw TrustedPeerError.storageFailure(28) }
            stored = data
            saves += 1
        }
    }

    // MARK: 共用存储替身

    final class SharedBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Data?
        private var history: [(before: Data?, after: Data)] = []
        var failSave = false

        init(_ data: Data? = nil) { stored = data }

        var data: Data? {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }

        var saves: [(before: Data?, after: Data)] {
            lock.lock()
            defer { lock.unlock() }
            return history
        }

        func load() -> Data? {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }

        @discardableResult
        func save(_ data: Data) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if failSave { return false }
            history.append((before: stored, after: data))
            stored = data
            return true
        }

        /// 模拟别的实例直接写入。
        func replace(_ data: Data) {
            lock.lock()
            defer { lock.unlock() }
            stored = data
        }
    }

    final class BoxStorage: TrustedPeerStorage, @unchecked Sendable {
        let box: SharedBox
        let gate: any TrustedPeerSerialGate
        let pendingRevocationScope: String
        /// 非 nil 时 save 改为写入这份内容，模拟没有共用存储门的竞争者。
        var rival: Data?

        init(box: SharedBox, gate: any TrustedPeerSerialGate = LocalTrustedPeerGate()) {
            self.box = box
            self.gate = gate
            pendingRevocationScope = "box:" + String(UInt(bitPattern: ObjectIdentifier(box)))
        }

        func load() throws -> Data? { box.load() }

        func save(_ data: Data) throws {
            guard box.save(rival ?? data) else { throw TrustedPeerError.storageFailure(28) }
        }
    }

    static func hexData(_ text: String) -> Data? {
        guard text.count % 2 == 0 else { return nil }
        var bytes = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            guard let byte = UInt8(text[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    static func hexText(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    // MARK: 手工线格式（只用于构造非法内容）

    struct RawRecord {
        var fingerprint: Data
        var key: Data
        var peerID: String
        var name: String
        var pairedAtMs: Int64
        var lastConnectedAtMs: Int64?
        var revokedAtMs: Int64?
        var lastFlag: UInt8?
        var revokedFlag: UInt8?
        var nameLength: Int?

        init(_ peer: TrustedPeer) {
            fingerprint = peer.fingerprint
            key = peer.key.x963
            peerID = peer.peerID
            name = peer.name
            pairedAtMs = peer.pairedAtMs
            lastConnectedAtMs = peer.lastConnectedAtMs
            revokedAtMs = peer.revokedAtMs
        }
    }

    static func be16(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 0xff), UInt8(value & 0xff)] }

    static func be32(_ value: Int) -> [UInt8] {
        [UInt8(value >> 24 & 0xff), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)]
    }

    static func be64(_ value: Int64) -> [UInt8] {
        let raw = UInt64(bitPattern: value)
        return (0..<8).map { UInt8(truncatingIfNeeded: raw >> UInt64(56 - 8 * $0)) }
    }

    static func wireString(_ value: String) -> [UInt8] {
        let utf8 = Array(value.utf8)
        return be16(utf8.count) + utf8
    }

    static func wireOptional(_ value: Int64?, flag: UInt8?) -> [UInt8] {
        let flag = flag ?? (value == nil ? 0 : 1)
        return flag == 0 ? [flag] : [flag] + be64(value ?? 0)
    }

    static func wireRecord(_ record: RawRecord) -> [UInt8] {
        let nameBytes = Array(record.name.utf8)
        let name = be16(record.nameLength ?? nameBytes.count) + nameBytes
        return Array(record.fingerprint) + Array(record.key) + wireString(record.peerID) + name
            + be64(record.pairedAtMs) + wireOptional(record.lastConnectedAtMs, flag: record.lastFlag)
            + wireOptional(record.revokedAtMs, flag: record.revokedFlag)
    }

    static func envelope(_ records: [RawRecord], count: Int? = nil, version: Int = 1,
                         trailing: [UInt8] = [], checksum: Data? = nil,
                         magic: String = "VCYPTRST", length: Int? = nil) -> Data {
        let body = be32(count ?? records.count) + records.map(wireRecord).flatMap { $0 } + trailing
        var out = Array(magic.utf8) + be16(version) + be32(length ?? body.count) + body
        out += Array(checksum ?? sha256(Data(body)))
        return Data(out)
    }

    static func peer(_ peerID: String, _ name: String, _ key: DeviceKeyPublic, pairedAtMs: Int64,
                     lastConnectedAtMs: Int64? = nil, revokedAtMs: Int64? = nil) -> TrustedPeer {
        TrustedPeer(peerID: peerID, key: key, name: name, pairedAtMs: pairedAtMs,
                    lastConnectedAtMs: lastConnectedAtMs, isRevoked: revokedAtMs != nil,
                    revokedAtMs: revokedAtMs)
    }

    static func sortedByFingerprint(_ peers: [TrustedPeer]) -> [TrustedPeer] {
        peers.sorted { $0.fingerprint.lexicographicallyPrecedes($1.fingerprint) }
    }

    static func main() {
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--child" {
            childMain(CommandLine.arguments)
        }
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--child-read" {
            childReadMain(CommandLine.arguments)
        }
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("vcypc-trust-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        run("valueTypes") { try valueTypes() }
        run("trustAndRestart") { try trustAndRestart() }
        run("duplicateNames") { try duplicateNames() }
        run("keyChange") { try keyChange() }
        run("connectionTimes") { try connectionTimes() }
        run("rename") { try rename() }
        run("revocation") { try revocation() }
        run("revokeAll") { try revokeAll() }
        run("repair") { try repair() }
        run("limits") { try limits() }
        run("readValidation") { try readValidation() }
        run("fileStorage") { try fileStorage(root) }
        run("persistenceFailures") { try persistenceFailures() }
        run("secrecy") { try secrecy() }
        run("concurrency") { try concurrency() }
        run("crossInstanceMemory") { try crossInstanceMemory() }
        run("crossInstance") { try crossInstance(root) }
        run("crossProcess") { try crossProcess(root) }
        run("pendingRevocation") { try pendingRevocation(root) }
        run("crossProcessBoundary") { try crossProcessBoundary(root) }

        try? FileManager.default.removeItem(at: root)
        check(!FileManager.default.fileExists(atPath: root.path), "temporary root removed after cleanup")

        print("TrustedPeers checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    // MARK: 值与规则

    static func valueTypes() throws {
        for valid in ["phone-a", "a", String(repeating: "p", count: 128), "设备-1"] {
            check(TrustedPeerRules.isValidPeerID(valid), "accept peer id")
        }
        for invalid in ["", " ", "a b", "a\n", "a\tb", "a\u{0}", String(repeating: "p", count: 129),
                        "\u{2028}"] {
            check(!TrustedPeerRules.isValidPeerID(invalid), "reject peer id")
        }
        for valid in ["iPhone", "我的 iPhone", "a", String(repeating: "x", count: 64),
                      String(repeating: "📱", count: 64), "iPhone (2)"] {
            check(TrustedPeerRules.isValidName(valid), "accept name")
        }
        for invalid in ["", " ", " a", "a ", "a\nb", "a\u{0}", "a\u{2028}b", "a\u{7f}",
                        String(repeating: "x", count: 65), String(repeating: "📱", count: 65),
                        "a" + String(repeating: "\u{0301}", count: 300)] {
            check(!TrustedPeerRules.isValidName(invalid), "reject name")
        }
        check(TrustedPeerRules.isValidTimeMs(0) && TrustedPeerRules.isValidTimeMs(TrustedPeerRules.maxTimeMs),
              "accept time bounds")
        check(!TrustedPeerRules.isValidTimeMs(-1) && !TrustedPeerRules.isValidTimeMs(TrustedPeerRules.maxTimeMs + 1),
              "reject time out of range")

        let synthetic = key()
        check(synthetic.fingerprint == sha256(synthetic.x963), "fingerprint is SHA256 of the public key")
        check(synthetic.fingerprint.count == 32, "fingerprint length")
        let record = peer("phone-a", "iPhone", synthetic, pairedAtMs: t0)
        check(record.fingerprint == synthetic.fingerprint, "record index is the key fingerprint")
        check(record.answerMode == .manual, "remembered device answers manually by default")

        // 错误文案是固定的，不带任何记录内容。
        for error in [TrustedPeerError.invalidName, .revoked, .keyMismatch, .corruptStore,
                      .storageFailure(13), .revocationNotSaved, .unsupportedVersion(7)] {
            let text = String(describing: error)
            check(!text.contains("iPhone") && !text.contains("phone-a") && !text.contains(synthetic.fingerprint.trustedPeerHexPrefix(4)),
                  "error text carries no record content: \(error)")
        }
    }

    // MARK: 配对、重启与索引

    static func trustAndRestart() throws {
        let storage = MemoryStorage()
        guard let store = ok("open empty", { try TrustedPeerStore(storage: storage) }) else { return }
        check(try store.count() == 0 && store.all().isEmpty && store.trustedPeers().isEmpty, "empty store")
        check(storage.saveCount == 0, "opening an empty store writes nothing")

        let keyA = key()
        let keyB = key()
        guard let a = ok("trust a", {
            try store.trust(peerID: "phone-a", name: "我的 iPhone", key: keyA, pairedAtMs: t0)
        }) else { return }
        check(a.peerID == "phone-a" && a.name == "我的 iPhone" && a.key == keyA, "record fields")
        check(a.pairedAtMs == t0 && a.lastConnectedAtMs == nil, "pairing time recorded, no connection yet")
        check(!a.isRevoked && a.revokedAtMs == nil, "new record is not revoked")
        check(a.answerMode == .manual, "trust does not grant auto answer")
        check(try store.count() == 1 && storage.saveCount == 1, "trust persists once")
        check(store.isTrusted(peerID: "phone-a", key: keyA), "trusted by id and key")
        check(!store.isTrusted(peerID: "phone-a", key: keyB), "other key is not trusted")
        check(!store.isTrusted(peerID: "phone-b", key: keyA), "other id is not trusted")
        check(try store.status(peerID: "phone-a", key: keyA) == .trusted, "status trusted")
        check(try store.status(peerID: "phone-b", key: keyB) == .unknown, "status unknown")
        check(try store.status(peerID: "phone-b", key: keyA) == .keyMismatch, "status key mismatch across ids")
        check(try store.peer(peerID: "phone-a") == a, "lookup by peer id")
        check(try store.peer(fingerprint: keyA.fingerprint) == a, "lookup by fingerprint index")
        check(try store.peer(fingerprint: keyB.fingerprint) == nil, "unknown fingerprint")
        check(try store.peer(peerID: "nobody") == nil, "unknown peer id")

        guard ok("trust b", {
            try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 1)
        }) != nil else { return }
        check(try store.count() == 2 && store.trustedPeers().count == 2, "two trusted peers")
        check(try store.all() == sortedByFingerprint(try store.all()), "all() is sorted by fingerprint")

        // 重启：同一份存储重新打开，身份、索引和字节都一致。
        guard let restarted = ok("restart", { try TrustedPeerStore(storage: storage) }) else { return }
        check(try restarted.all() == store.all(), "records survive restart")
        check(restarted.isTrusted(peerID: "phone-a", key: keyA), "trust survives restart")
        check(try restarted.peer(fingerprint: keyA.fingerprint) == a, "fingerprint index rebuilt after restart")
        check(try restarted.status(peerID: "phone-a", key: keyB) == .keyMismatch, "key binding survives restart")
        check(ok("canonical", { try TrustedPeerCodec.encode(try store.all()) }) == storage.data,
              "stored bytes are canonical")

        expectRejected(.alreadyTrusted, "trust again", storage: storage) {
            try restarted.trust(peerID: "phone-a", name: "别的名字", key: keyA, pairedAtMs: t0 + 5)
        }
        check(try restarted.peer(peerID: "phone-a") == a, "duplicate trust leaves the record untouched")
        expectRejected(.invalidPeerID, "trust invalid id", storage: storage) {
            try restarted.trust(peerID: "bad id", name: "x", key: key(), pairedAtMs: t0)
        }
        expectRejected(.invalidName, "trust invalid name", storage: storage) {
            try restarted.trust(peerID: "phone-c", name: " x", key: key(), pairedAtMs: t0)
        }
        expectRejected(.invalidTime, "trust invalid time", storage: storage) {
            try restarted.trust(peerID: "phone-c", name: "x", key: key(), pairedAtMs: -1)
        }
        expectRejected(.invalidTime, "trust time beyond range", storage: storage) {
            try restarted.trust(peerID: "phone-c", name: "x", key: key(),
                                pairedAtMs: TrustedPeerRules.maxTimeMs + 1)
        }
        check(try restarted.count() == 2, "rejected trust adds nothing")
    }

    // MARK: 重名

    static func duplicateNames() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()
        let keyC = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        ok("trust b", { try store.trust(peerID: "phone-b", name: "iPhone", key: keyB, pairedAtMs: t0 + 1) })
        check(try store.trustedPeers().count == 2, "same name on two devices keeps both")
        check(try store.peer(peerID: "phone-a")?.key == keyA, "first device keeps its key")
        check(try store.peer(peerID: "phone-b")?.key == keyB, "second device keeps its key")
        check(store.isTrusted(peerID: "phone-a", key: keyA) && store.isTrusted(peerID: "phone-b", key: keyB),
              "both devices trusted by their own keys")
        check(!store.isTrusted(peerID: "phone-a", key: keyB) && !store.isTrusted(peerID: "phone-b", key: keyA),
              "names never decide identity")
        ok("rename c to duplicate", { try store.trust(peerID: "phone-c", name: "Pixel", key: keyC, pairedAtMs: t0 + 2) })
        ok("rename to existing name", { try store.rename(peerID: "phone-c", to: "iPhone") })
        check(try store.trustedPeers().filter { $0.name == "iPhone" }.count == 3, "rename may duplicate a name")
        check(try store.peer(peerID: "phone-c")?.key == keyC, "renamed device keeps its identity")

        // 撤销其中一台，同名的另一台不受影响。
        ok("revoke a", { try store.revoke(peerID: "phone-a", atMs: t0 + 10) })
        check(!store.isTrusted(peerID: "phone-a", key: keyA), "revoked device is not trusted")
        check(store.isTrusted(peerID: "phone-b", key: keyB) && store.isTrusted(peerID: "phone-c", key: keyC),
              "same-named devices are revoked individually")
    }

    // MARK: 换钥

    static func keyChange() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()
        let keyC = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        let original = try store.peer(peerID: "phone-a")

        expectRejected(.keyMismatch, "same id new key", storage: storage) {
            try store.trust(peerID: "phone-a", name: "iPhone", key: keyB, pairedAtMs: t0 + 1)
        }
        expectRejected(.keyMismatch, "same id new key new name", storage: storage) {
            try store.trust(peerID: "phone-a", name: "别的", key: keyC, pairedAtMs: t0 + 1)
        }
        expectRejected(.keyMismatch, "known key new id", storage: storage) {
            try store.trust(peerID: "phone-b", name: "iPhone", key: keyA, pairedAtMs: t0 + 1)
        }
        check(try store.peer(peerID: "phone-a") == original, "key change leaves the record untouched")
        check(try store.count() == 1, "key change adds no record")
        check(try store.status(peerID: "phone-a", key: keyB) == .keyMismatch, "changed key is reported as mismatch")
        check(!store.isTrusted(peerID: "phone-a", key: keyB), "changed key is not trusted")
        expectRejected(.keyMismatch, "connect with changed key", storage: storage) {
            try store.noteConnected(peerID: "phone-a", key: keyB, atMs: t0 + 5)
        }
        expectRejected(.keyMismatch, "connect with known key wrong id", storage: storage) {
            try store.noteConnected(peerID: "phone-b", key: keyA, atMs: t0 + 5)
        }

        // 换一个 peerID 可以登记新设备，但不能沿用旧 peerID。
        ok("trust b", { try store.trust(peerID: "phone-b", name: "iPhone", key: keyB, pairedAtMs: t0 + 2) })
        expectRejected(.keyMismatch, "second device cannot claim first key", storage: storage) {
            try store.trust(peerID: "phone-c", name: "iPhone", key: keyB, pairedAtMs: t0 + 3)
        }
        check(try store.status(peerID: "phone-c", key: keyB) == .keyMismatch, "one key belongs to one peer id")
    }

    // MARK: 最近连接时间

    static func connectionTimes() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })

        check(ok("connect 1", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 1) })?
            .lastConnectedAtMs == t0 + 1, "connection time recorded")
        check(ok("connect same", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 1) })?
            .lastConnectedAtMs == t0 + 1, "equal time accepted")
        expectRejected(.invalidTime, "time before pairing", storage: storage) {
            try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 - 1)
        }
        expectRejected(.invalidTime, "negative time", storage: storage) {
            try store.noteConnected(peerID: "phone-a", key: keyA, atMs: -1)
        }
        expectRejected(.invalidTime, "time beyond range", storage: storage) {
            try store.noteConnected(peerID: "phone-a", key: keyA, atMs: TrustedPeerRules.maxTimeMs + 1)
        }
        expectRejected(.notFound, "unknown peer", storage: storage) {
            try store.noteConnected(peerID: "nobody", key: key(), atMs: t0 + 5)
        }
        expectRejected(.keyMismatch, "known key under an unknown id", storage: storage) {
            try store.noteConnected(peerID: "nobody", key: keyA, atMs: t0 + 5)
        }
        check(ok("connect 2", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 5) })?
            .lastConnectedAtMs == t0 + 5, "connection time updated")
        expectRejected(.invalidTime, "time goes backwards", storage: storage) {
            try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 4)
        }
        check(try store.peer(peerID: "phone-a")?.lastConnectedAtMs == t0 + 5, "rejected update keeps last time")
        check(try ok("restart", { try TrustedPeerStore(storage: storage) })?
            .peer(peerID: "phone-a")?.lastConnectedAtMs == t0 + 5, "connection time survives restart")
        check(try store.peer(peerID: "phone-a")?.pairedAtMs == t0, "pairing time unchanged")
    }

    // MARK: 改名

    static func rename() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "旧名字", key: keyA, pairedAtMs: t0) })
        ok("connect", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 3) })

        let renamed = ok("rename", { try store.rename(peerID: "phone-a", to: "新名字") })
        check(renamed?.name == "新名字", "rename updates the name")
        check(renamed?.key == keyA && renamed?.pairedAtMs == t0 && renamed?.lastConnectedAtMs == t0 + 3,
              "rename keeps identity and times")
        check(try ok("restart", { try TrustedPeerStore(storage: storage) })?
            .peer(peerID: "phone-a")?.name == "新名字", "rename survives restart")

        let saves = storage.saveCount
        check(ok("rename to same", { try store.rename(peerID: "phone-a", to: "新名字") })?.name == "新名字",
              "same name returns the record")
        check(storage.saveCount == saves, "same name does not write")
        for invalid in ["", " x", "x\n", String(repeating: "x", count: 65)] {
            expectRejected(.invalidName, "rename invalid", storage: storage) {
                try store.rename(peerID: "phone-a", to: invalid)
            }
        }
        expectRejected(.notFound, "rename unknown", storage: storage) {
            try store.rename(peerID: "nobody", to: "x")
        }
        check(try store.peer(peerID: "phone-a")?.name == "新名字", "rejected rename keeps the name")
    }

    // MARK: 单设备撤销

    static func revocation() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        ok("trust b", { try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 1) })
        ok("connect a", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 10) })

        guard let revoked = ok("revoke a", { try store.revoke(peerID: "phone-a", atMs: t0 + 20) }) else { return }
        check(revoked.isRevoked && revoked.revokedAtMs == t0 + 20, "revocation time recorded")
        check(revoked.key == keyA && revoked.name == "iPhone" && revoked.pairedAtMs == t0
            && revoked.lastConnectedAtMs == t0 + 10, "revocation keeps the record as a tombstone")
        check(!store.isTrusted(peerID: "phone-a", key: keyA), "revoked device is not trusted")
        check(try store.status(peerID: "phone-a", key: keyA) == .revoked, "revoked status")
        check(try store.trustedPeers().map(\.peerID) == ["phone-b"], "only the other device stays trusted")
        check(try store.count() == 2 && store.all().count == 2, "tombstone is kept")
        check(store.isTrusted(peerID: "phone-b", key: keyB), "other device unaffected")
        let afterRevoke = storage.data

        // 重启后仍是撤销。
        guard let restarted = ok("restart", { try TrustedPeerStore(storage: storage) }) else { return }
        check(try restarted.peer(peerID: "phone-a") == revoked, "revocation survives restart")
        check(!restarted.isTrusted(peerID: "phone-a", key: keyA), "revoked device stays untrusted after restart")

        // 旧记录不能重新获得信任。
        expectRejected(.revoked, "re-trust with old record", storage: storage) {
            try restarted.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        }
        expectRejected(.revoked, "re-trust with later pairing time", storage: storage) {
            try restarted.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 1000)
        }
        expectRejected(.revoked, "re-trust revoked id with another key", storage: storage) {
            try restarted.trust(peerID: "phone-a", name: "iPhone", key: key(), pairedAtMs: t0 + 1000)
        }
        expectRejected(.revoked, "connect after revocation", storage: storage) {
            try restarted.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 1000)
        }
        expectRejected(.revoked, "rename after revocation", storage: storage) {
            try restarted.rename(peerID: "phone-a", to: "新名字")
        }
        check(storage.data == afterRevoke, "rejected operations do not rewrite the store")
        check(try restarted.peer(peerID: "phone-a") == revoked, "tombstone unchanged by rejected operations")

        // 重复撤销不重写；未知设备没有可撤销的记录。
        let saves = storage.saveCount
        check(ok("revoke again", { try restarted.revoke(peerID: "phone-a", atMs: t0 + 30) }) == revoked,
              "second revoke returns the same tombstone")
        check(storage.saveCount == saves, "second revoke does not write")
        expectRejected(.notFound, "revoke unknown", storage: storage) {
            try restarted.revoke(peerID: "nobody", atMs: t0 + 30)
        }

        // 撤销时间早于配对时间时夹到配对时间，撤销不因时钟异常被阻止。
        let keyC = key()
        ok("trust c", { try restarted.trust(peerID: "phone-c", name: "iPhone", key: keyC, pairedAtMs: t0 + 100) })
        let skewed = ok("revoke c with early clock", { try restarted.revoke(peerID: "phone-c", atMs: t0 + 50) })
        check(skewed?.isRevoked == true && skewed?.revokedAtMs == t0 + 100, "revocation time clamped to pairing time")
        let far = ok("trust d", { try restarted.trust(peerID: "phone-d", name: "iPhone", key: key(),
                                                      pairedAtMs: t0 + 200) })
        check(far != nil, "trust d")
        let late = ok("revoke d with late clock", { try restarted.revoke(peerID: "phone-d", atMs: Int64.max) })
        check(late?.isRevoked == true && late?.revokedAtMs == TrustedPeerRules.maxTimeMs,
              "revocation time clamped to the range")
    }

    // MARK: 全部撤销

    static func revokeAll() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let all = keys(3)
        for (index, key) in all.enumerated() {
            ok("trust", { try store.trust(peerID: "phone-\(index)", name: "iPhone", key: key, pairedAtMs: t0 + Int64(index)) })
        }
        ok("connect", { try store.noteConnected(peerID: "phone-1", key: all[1], atMs: t0 + 10) })

        guard let revoked = ok("revoke all", { try store.revokeAll(atMs: t0 + 100) }) else { return }
        check(revoked.count == 3, "revoke all returns every revoked record")
        check(revoked == sortedByFingerprint(revoked), "revoke all result is sorted")
        check(revoked.allSatisfy { $0.isRevoked && $0.revokedAtMs == t0 + 100 }, "all records carry the revocation time")
        check(try store.trustedPeers().isEmpty && store.count() == 3, "nothing trusted, tombstones kept")
        for (index, key) in all.enumerated() {
            check(try store.status(peerID: "phone-\(index)", key: key) == .revoked, "device \(index) revoked")
        }

        guard let restarted = ok("restart", { try TrustedPeerStore(storage: storage) }) else { return }
        check(try restarted.all() == store.all(), "revoke all survives restart")
        check(try restarted.trustedPeers().isEmpty, "no device trusted after restart")

        let saves = storage.saveCount
        check(ok("revoke all again", { try restarted.revokeAll(atMs: t0 + 200) })?.isEmpty == true,
              "second revoke all returns nothing")
        check(storage.saveCount == saves, "second revoke all does not write")

        // 全部撤销不妨碍之后的新配对；旧设备仍须重新配对。
        let keyD = key()
        ok("trust d", { try restarted.trust(peerID: "phone-d", name: "iPhone", key: keyD, pairedAtMs: t0 + 300) })
        check(try restarted.trustedPeers().map(\.peerID) == ["phone-d"], "new pairing works after revoke all")
        expectRejected(.revoked, "old device after revoke all", storage: storage) {
            try restarted.trust(peerID: "phone-0", name: "iPhone", key: all[0], pairedAtMs: t0 + 300)
        }

        // 只有已撤销的记录被再次撤销时，结果只含新撤销的那一台。
        check(ok("revoke d", { try restarted.revokeAll(atMs: t0 + 400) })?.map(\.peerID) == ["phone-d"],
              "revoke all only reports newly revoked records")
    }

    // MARK: 重新配对

    static func repair() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        ok("connect a", { try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 5) })
        ok("revoke a", { try store.revoke(peerID: "phone-a", atMs: t0 + 10) })

        for start in [t0 + 9,t0 + 10,t0 + 21] {
            expectRejected(.stalePairing, "repair started before revoke or after completion", storage: storage) {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA,
                                 pairedAtMs: t0 + 20, startedAtMs: start)
            }
        }
        expectRejected(.stalePairing, "repair with the old record", storage: storage) {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        }
        expectRejected(.stalePairing, "repair at the revocation time", storage: storage) {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10)
        }
        expectRejected(.stalePairing, "repair before the revocation time", storage: storage) {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 9)
        }
        expectRejected(.notFound, "repair unknown", storage: storage) {
            try store.repair(peerID: "nobody", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        }
        expectRejected(.invalidName, "repair invalid name", storage: storage) {
            try store.repair(peerID: "phone-a", name: "", key: keyA, pairedAtMs: t0 + 11)
        }
        check(!store.isTrusted(peerID: "phone-a", key: keyA), "stale repair does not restore trust")

        // 旧配对记录在重启后同样不能用。
        guard let restarted = ok("restart", { try TrustedPeerStore(storage: storage) }) else { return }
        expectRejected(.stalePairing, "repair with the old record after restart", storage: storage) {
            try restarted.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        }

        guard let repaired = ok("repair", {
            try restarted.repair(peerID: "phone-a", name: "新名字", key: keyA, pairedAtMs: t0 + 11)
        }) else { return }
        check(!repaired.isRevoked && repaired.revokedAtMs == nil, "repair clears the revocation")
        check(repaired.pairedAtMs == t0 + 11 && repaired.lastConnectedAtMs == nil && repaired.name == "新名字",
              "repair records the new pairing only")
        check(restarted.isTrusted(peerID: "phone-a", key: keyA), "repair restores trust")
        check(try restarted.count() == 1, "repair keeps one record")
        check(ok("restart 2", { try TrustedPeerStore(storage: storage) })?
            .isTrusted(peerID: "phone-a", key: keyA) == true, "repair survives restart")

        expectRejected(.alreadyTrusted, "repair an active record", storage: storage) {
            try restarted.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 12)
        }

        // 重装后的设备换了钥：仍须先撤销、再用晚于撤销的配对重新登记。
        ok("revoke again", { try restarted.revoke(peerID: "phone-a", atMs: t0 + 20) })
        expectRejected(.stalePairing, "re-keyed repair with stale time", storage: storage) {
            try restarted.repair(peerID: "phone-a", name: "iPhone", key: keyB, pairedAtMs: t0 + 20)
        }
        ok("repair with new key", { try restarted.repair(peerID: "phone-a", name: "iPhone", key: keyB, pairedAtMs: t0 + 21) })
        check(restarted.isTrusted(peerID: "phone-a", key: keyB), "new key trusted after re-pairing")
        check(try restarted.status(peerID: "phone-a", key: keyA) == .keyMismatch, "old key is no longer accepted")
        check(try restarted.peer(fingerprint: keyA.fingerprint) == nil, "old fingerprint left the index")
        check(try restarted.peer(fingerprint: keyB.fingerprint)?.peerID == "phone-a", "new fingerprint indexed")
        check(try restarted.count() == 1, "re-keyed repair keeps one record")

        // 重新配对不能借用别的设备的公钥。
        let keyC = key()
        ok("trust c", { try restarted.trust(peerID: "phone-c", name: "Pixel", key: keyC, pairedAtMs: t0 + 30) })
        ok("revoke c", { try restarted.revoke(peerID: "phone-c", atMs: t0 + 31) })
        expectRejected(.keyMismatch, "repair with another device key", storage: storage) {
            try restarted.repair(peerID: "phone-c", name: "Pixel", key: keyB, pairedAtMs: t0 + 32)
        }
        check(try restarted.status(peerID: "phone-c", key: keyC) == .revoked, "borrowed key does not restore trust")
        check(restarted.isTrusted(peerID: "phone-a", key: keyB), "key owner unaffected")
    }

    // MARK: 数量上限

    static func limits() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let all = keys(TrustedPeerStore.maxPeers)
        for (index, key) in all.enumerated() {
            ok("trust \(index)", { try store.trust(peerID: "phone-\(index)", name: "n\(index)", key: key, pairedAtMs: t0) })
        }
        check(try store.count() == TrustedPeerStore.maxPeers, "store holds the maximum")
        expectRejected(.peerLimitReached, "one beyond the maximum", storage: storage) {
            try store.trust(peerID: "phone-extra", name: "x", key: key(), pairedAtMs: t0)
        }
        // 撤销后名额不释放：墓碑仍占一条记录。
        ok("revoke", { try store.revoke(peerID: "phone-0", atMs: t0 + 1) })
        expectRejected(.peerLimitReached, "tombstone still counts", storage: storage) {
            try store.trust(peerID: "phone-extra", name: "x", key: key(), pairedAtMs: t0 + 2)
        }
        check(try store.count() == TrustedPeerStore.maxPeers, "count unchanged")
    }

    // MARK: 严格读取校验

    static func readValidation() throws {
        let all = keys(3)
        let a = peer("phone-a", "iPhone", all[0], pairedAtMs: t0, lastConnectedAtMs: t0 + 10)
        let b = peer("phone-b", "我的 📱", all[1], pairedAtMs: t0 + 1, revokedAtMs: t0 + 20)
        let c = peer("phone-c", "Pixel", all[2], pairedAtMs: t0 + 2)
        let sorted = sortedByFingerprint([a, b, c])
        let valid = ok("encode", { try TrustedPeerCodec.encode([c, a, b]) })
        check(valid == envelope(sorted.map(RawRecord.init)), "raw wire builder matches the codec")
        check(ok("decode", { try TrustedPeerCodec.decode(valid!) }) == sorted, "valid store decodes")

        func expectCorrupt(_ label: String, _ data: Data, _ expected: TrustedPeerError = .corruptStore) {
            expectError(expected, "decode: \(label)") { _ = try TrustedPeerCodec.decode(data) }
            let storage = MemoryStorage(data)
            expectError(expected, "open: \(label)") { _ = try TrustedPeerStore(storage: storage) }
            check(storage.saveCount == 0, "open: \(label): failed open writes nothing")
        }

        expectCorrupt("empty", Data())
        expectCorrupt("wrong magic", envelope(sorted.map(RawRecord.init), magic: "VCYPTRUS1"))
        expectCorrupt("short magic", Data("VCYP".utf8))
        expectCorrupt("future version", envelope(sorted.map(RawRecord.init), version: 2), .unsupportedVersion(2))
        expectCorrupt("version zero", envelope(sorted.map(RawRecord.init), version: 0), .unsupportedVersion(0))
        expectCorrupt("length too large", envelope(sorted.map(RawRecord.init), length: 10_000))
        expectCorrupt("length too small", envelope(sorted.map(RawRecord.init), length: 3))
        expectCorrupt("checksum wrong", envelope(sorted.map(RawRecord.init), checksum: Data(repeating: 0, count: 32)))
        expectCorrupt("trailing bytes in body", envelope(sorted.map(RawRecord.init), trailing: [0]))
        expectCorrupt("count larger than records", envelope([RawRecord(a)], count: 2))
        expectCorrupt("count smaller than records", envelope(sorted.map(RawRecord.init), count: 2))
        expectCorrupt("duplicate fingerprint", envelope([RawRecord(sorted[0]), RawRecord(sorted[0])]))
        expectCorrupt("unsorted", envelope([RawRecord(sorted[1]), RawRecord(sorted[0])]))
        expectCorrupt("no records but count one", envelope([], count: 1))
        expectCorrupt("beyond size limit", Data(repeating: 0, count: TrustedPeerCodec.maxBytes + 1))

        var duplicateID = RawRecord(sorted[1])
        duplicateID.peerID = sorted[0].peerID
        expectCorrupt("duplicate peer id", envelope([RawRecord(sorted[0]), duplicateID]))

        var offCurve = RawRecord(a)
        offCurve.key = Data([0x04]) + Data(repeating: 0x01, count: 64)
        offCurve.fingerprint = sha256(offCurve.key)
        check(DeviceKeyPublic(x963: offCurve.key) == nil, "crafted key is off the curve")
        expectCorrupt("off-curve key", envelope([offCurve]))

        var zeroKey = RawRecord(a)
        zeroKey.key = Data(repeating: 0, count: 65)
        zeroKey.fingerprint = sha256(zeroKey.key)
        expectCorrupt("zero key", envelope([zeroKey]))

        var wrongFingerprint = RawRecord(a)
        wrongFingerprint.fingerprint = sha256(Data([1]))
        expectCorrupt("fingerprint not derived from key", envelope([wrongFingerprint]))

        var swappedKey = RawRecord(a)
        swappedKey.key = sorted.first { $0.fingerprint != a.fingerprint }!.key.x963
        expectCorrupt("key of another record", envelope([swappedKey]))

        var shortKey = RawRecord(a)
        shortKey.key = all[0].x963.dropLast()
        expectCorrupt("short key", envelope([shortKey]))

        var badLastFlag = RawRecord(a)
        badLastFlag.lastFlag = 2
        expectCorrupt("last-connected flag out of range", envelope([badLastFlag]))

        var badRevokedFlag = RawRecord(a)
        badRevokedFlag.revokedFlag = 2
        expectCorrupt("revoked flag out of range", envelope([badRevokedFlag]))

        var earlyLast = RawRecord(a)
        earlyLast.lastConnectedAtMs = t0 - 1
        expectCorrupt("last connection before pairing", envelope([earlyLast]))

        var earlyRevoke = RawRecord(b)
        earlyRevoke.revokedAtMs = t0
        expectCorrupt("revocation before pairing", envelope([earlyRevoke]))

        var negativeTime = RawRecord(a)
        negativeTime.pairedAtMs = -1
        expectCorrupt("negative pairing time", envelope([negativeTime]))

        var lateTime = RawRecord(a)
        lateTime.pairedAtMs = TrustedPeerRules.maxTimeMs + 1
        expectCorrupt("pairing time beyond range", envelope([lateTime]))

        var badName = RawRecord(a)
        badName.name = "iPhone\n"
        expectCorrupt("control character in name", envelope([badName]))

        var paddedName = RawRecord(a)
        paddedName.name = " iPhone"
        expectCorrupt("padded name", envelope([paddedName]))

        var longName = RawRecord(a)
        longName.name = String(repeating: "x", count: 65)
        expectCorrupt("long name", envelope([longName]))

        var emptyName = RawRecord(a)
        emptyName.name = ""
        expectCorrupt("empty name", envelope([emptyName]))

        var badID = RawRecord(a)
        badID.peerID = "phone a"
        expectCorrupt("space in peer id", envelope([badID]))

        var emptyID = RawRecord(a)
        emptyID.peerID = ""
        expectCorrupt("empty peer id", envelope([emptyID]))

        var longID = RawRecord(a)
        longID.peerID = String(repeating: "p", count: 129)
        expectCorrupt("long peer id", envelope([longID]))

        var longLength = RawRecord(a)
        longLength.nameLength = 0xffff
        expectCorrupt("string length beyond body", envelope([longLength]))

        var overlongLength = RawRecord(a)
        overlongLength.nameLength = TrustedPeerCodec.maxNameBytes + 1
        expectCorrupt("name length beyond the limit", envelope([overlongLength]))

        let tooMany = keys(TrustedPeerCodec.maxPeers + 1).enumerated().map {
            peer("phone-\($0.offset)", "n", $0.element, pairedAtMs: t0)
        }
        expectCorrupt("more records than the limit", envelope(tooMany.map(RawRecord.init)))

        // 任何一位翻转、任何一处截断都不能解码成另一份合法内容。
        let source = [UInt8](valid!)
        var accepted = 0
        for index in 0..<source.count {
            for bit in 0..<8 {
                var flipped = source
                flipped[index] ^= UInt8(1 << bit)
                if (try? TrustedPeerCodec.decode(Data(flipped))) != nil { accepted += 1 }
            }
        }
        check(accepted == 0, "every single-bit change is rejected (\(accepted) accepted)")
        var truncatedAccepted = 0
        for length in 0..<source.count {
            if (try? TrustedPeerCodec.decode(Data(source[0..<length]))) != nil { truncatedAccepted += 1 }
        }
        check(truncatedAccepted == 0, "every truncation is rejected (\(truncatedAccepted) accepted)")
        var appendedAccepted = 0
        for extra in 1...8 {
            if (try? TrustedPeerCodec.decode(Data(source + [UInt8](repeating: 0, count: extra)))) != nil {
                appendedAccepted += 1
            }
        }
        check(appendedAccepted == 0, "trailing bytes are rejected")

        let storage = MemoryStorage(valid)
        guard let store = ok("open valid", { try TrustedPeerStore(storage: storage) }) else { return }
        check(try store.all() == sorted, "store opens a valid file")
        check(try store.status(peerID: "phone-a", key: all[0]) == .trusted, "trusted after open")
        check(try store.status(peerID: "phone-b", key: all[1]) == .revoked, "tombstone after open")
        check(try store.peer(fingerprint: all[1].fingerprint)?.name == "我的 📱", "unicode name after open")
    }

    // MARK: 私有目录与原子写入

    static func fileStorage(_ root: URL) throws {
        let manager = FileManager.default
        let isRoot = geteuid() == 0

        // 新建目录：0700，文件 0600，目录里只有数据文件。
        let state = root.appendingPathComponent("state", isDirectory: true)
        guard let storage = ok("file storage", { try PrivateFileTrustedPeerStorage(directory: state) }) else { return }
        check(permissions(state) == 0o700, "directory created with 0700")
        check(entries(state).isEmpty, "no file before the first write")
        let missing = ok("load missing", { try storage.load() })
        check(missing != nil && missing! == nil, "missing file loads as nil")
        guard let store = ok("open file store", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        let file = state.appendingPathComponent(fileName)
        check(entries(state) == directoryEntries, "only the data file and the lock file are in the directory")
        check(permissions(file) == 0o600, "data file is 0600")
        check(permissions(state.appendingPathComponent(lockName)) == 0o600, "lock file is 0600")
        let firstBytes = ok("read file", { try Data(contentsOf: file) })
        check(firstBytes?.isEmpty == false, "data file has content")
        check(try ok("file decodes", { try TrustedPeerCodec.decode(firstBytes!) }) == store.all(),
              "file content is valid")

        // 重启：同一目录重新打开。
        guard let restartedStorage = ok("reopen storage", { try PrivateFileTrustedPeerStorage(directory: state) }),
              let restarted = ok("reopen store", { try TrustedPeerStore(storage: restartedStorage) }) else { return }
        check(try restarted.all() == store.all(), "file store survives restart")
        check(restarted.isTrusted(peerID: "phone-a", key: keyA), "trust survives restart on disk")

        // 再次写入：同一文件名，内容整体替换，目录里不留临时文件。
        ok("trust b", { try restarted.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 1) })
        let secondBytes = ok("read file again", { try Data(contentsOf: file) })
        check(secondBytes != firstBytes, "second write replaces the content")
        check(entries(state) == directoryEntries, "no temporary files remain")
        check(permissions(file) == 0o600, "replaced file stays 0600")
        check(ok("replaced decodes", { try TrustedPeerCodec.decode(secondBytes!) })?.count == 2, "replaced file is valid")

        // 损坏的文件：拒绝打开，不覆盖，不当作空表。
        var damaged = [UInt8](secondBytes!)
        damaged[damaged.count - 1] ^= 0xff
        manager.createFile(atPath: file.path, contents: Data(damaged), attributes: [.posixPermissions: NSNumber(value: 0o600)])
        expectError(.corruptStore, "open damaged file") { _ = try TrustedPeerStore(storage: restartedStorage) }
        check(ok("damaged file intact", { try Data(contentsOf: file) }) == Data(damaged), "failed open does not rewrite the file")

        // 多级目录一并创建，全部 0700。
        let nested = root.appendingPathComponent("a/b/c", isDirectory: true)
        check(ok("nested storage", { try PrivateFileTrustedPeerStorage(directory: nested) }) != nil, "nested directory created")
        for directory in [root.appendingPathComponent("a"), root.appendingPathComponent("a/b"), nested] {
            check(permissions(directory) == 0o700, "intermediate directory is 0700")
        }

        // 已有的 0700 目录可以直接使用。
        let existing = root.appendingPathComponent("existing", isDirectory: true)
        try? manager.createDirectory(at: existing, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: existing.path)
        check(ok("existing private directory", { try PrivateFileTrustedPeerStorage(directory: existing) }) != nil,
              "existing 0700 directory accepted")

        // 权限过宽的目录拒绝，不自动收紧。
        for mode in [0o755, 0o711, 0o701, 0o770] {
            let wide = root.appendingPathComponent("wide-\(mode)", isDirectory: true)
            try? manager.createDirectory(at: wide, withIntermediateDirectories: true)
            try? manager.setAttributes([.posixPermissions: NSNumber(value: mode)], ofItemAtPath: wide.path)
            expectError(.insecureDirectory, "directory with mode \(String(mode, radix: 8))") {
                _ = try PrivateFileTrustedPeerStorage(directory: wide)
            }
            check(permissions(wide) == UInt16(mode), "rejected directory is not modified")
        }

        // 目录位置是普通文件或链接：拒绝。
        let plain = root.appendingPathComponent("plain-file")
        manager.createFile(atPath: plain.path, contents: Data([1]))
        expectError(.insecureDirectory, "directory path is a file") {
            _ = try PrivateFileTrustedPeerStorage(directory: plain)
        }
        let target = root.appendingPathComponent("link-target", isDirectory: true)
        try? manager.createDirectory(at: target, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: target.path)
        let link = root.appendingPathComponent("link")
        try? manager.createSymbolicLink(at: link, withDestinationURL: target)
        expectError(.insecureDirectory, "directory path is a symlink") {
            _ = try PrivateFileTrustedPeerStorage(directory: link)
        }
        let dangling = root.appendingPathComponent("dangling")
        try? manager.createSymbolicLink(at: dangling, withDestinationURL: root.appendingPathComponent("absent"))
        expectError(.insecureDirectory, "directory path is a dangling symlink") {
            _ = try PrivateFileTrustedPeerStorage(directory: dangling)
        }

        // 文件名只允许目录内的普通名字。
        for invalid in ["", ".", "..", "a/b", "../escape", "a\u{0}", String(repeating: "f", count: 129)] {
            expectError(.insecureFile, "invalid file name") {
                _ = try PrivateFileTrustedPeerStorage(directory: existing, fileName: invalid)
            }
        }
        check(entries(existing).isEmpty, "rejected file names create nothing")

        // 数据文件是链接、权限过宽或过大：读取一律拒绝。
        let validBytes = secondBytes!
        let holder = root.appendingPathComponent("holder")
        manager.createFile(atPath: holder.path, contents: validBytes,
                           attributes: [.posixPermissions: NSNumber(value: 0o600)])
        let linked = root.appendingPathComponent("linked", isDirectory: true)
        try? manager.createDirectory(at: linked, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: linked.path)
        try? manager.createSymbolicLink(at: linked.appendingPathComponent(fileName), withDestinationURL: holder)
        guard let linkedStorage = ok("linked storage", { try PrivateFileTrustedPeerStorage(directory: linked) }) else { return }
        expectError(.insecureFile, "data file is a symlink") { _ = try linkedStorage.load() }
        expectError(.insecureFile, "open with symlinked data file") { _ = try TrustedPeerStore(storage: linkedStorage) }

        let wideFile = root.appendingPathComponent("wide-file", isDirectory: true)
        try? manager.createDirectory(at: wideFile, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: wideFile.path)
        manager.createFile(atPath: wideFile.appendingPathComponent(fileName).path, contents: validBytes,
                           attributes: [.posixPermissions: NSNumber(value: 0o644)])
        guard let wideStorage = ok("wide storage", { try PrivateFileTrustedPeerStorage(directory: wideFile) }) else { return }
        expectError(.insecureFile, "data file is group-readable") { _ = try wideStorage.load() }
        check(permissions(wideFile.appendingPathComponent(fileName)) == 0o644, "rejected file is not modified")

        let oversized = root.appendingPathComponent("oversized", isDirectory: true)
        try? manager.createDirectory(at: oversized, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: oversized.path)
        manager.createFile(atPath: oversized.appendingPathComponent(fileName).path,
                           contents: Data(repeating: 0, count: TrustedPeerCodec.maxBytes + 1),
                           attributes: [.posixPermissions: NSNumber(value: 0o600)])
        guard let oversizedStorage = ok("oversized storage", { try PrivateFileTrustedPeerStorage(directory: oversized) }) else { return }
        expectError(.corruptStore, "data file beyond size limit") { _ = try oversizedStorage.load() }

        // 目录里是子目录而不是文件：拒绝。
        let directoryEntry = root.appendingPathComponent("directory-entry", isDirectory: true)
        try? manager.createDirectory(at: directoryEntry, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: directoryEntry.path)
        try? manager.createDirectory(at: directoryEntry.appendingPathComponent(fileName), withIntermediateDirectories: true)
        guard let entryStorage = ok("entry storage", { try PrivateFileTrustedPeerStorage(directory: directoryEntry) }) else { return }
        expectError(.insecureFile, "data path is a directory") { _ = try entryStorage.load() }

        // 写入失败：状态不变，旧文件完整，目录里不留临时文件。
        if !isRoot {
            let readOnly = root.appendingPathComponent("read-only", isDirectory: true)
            guard let readOnlyStorage = ok("read-only storage", { try PrivateFileTrustedPeerStorage(directory: readOnly) }),
                  let readOnlyStore = ok("read-only store", { try TrustedPeerStore(storage: readOnlyStorage) }) else { return }
            ok("trust before failure", { try readOnlyStore.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
            try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o500)], ofItemAtPath: readOnly.path)
            defer { try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: readOnly.path) }
            let before = ok("read before failure", { try Data(contentsOf: readOnly.appendingPathComponent(fileName)) })
            expectError(.storageFailure(EACCES), "trust with unwritable directory") {
                try readOnlyStore.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 1)
            }
            check(try readOnlyStore.count() == 1 && !readOnlyStore.isTrusted(peerID: "phone-b", key: keyB),
                  "failed write leaves the store unchanged")
            check(ok("read after failure", { try Data(contentsOf: readOnly.appendingPathComponent(fileName)) }) == before,
                  "failed write leaves the old file intact")
            check(entries(readOnly) == directoryEntries, "failed write leaves no temporary file")
            expectError(.revocationNotSaved, "revoke with unwritable directory") {
                try readOnlyStore.revoke(peerID: "phone-a", atMs: t0 + 5)
            }
            check(try readOnlyStore.status(peerID: "phone-a", key: keyA) == .revoked, "revocation applies in memory")
            check(readOnlyStore.hasUnsavedRevocation, "unsaved revocation is reported")
            // 同一目录的另一份文件后端、失败之后新开的实例都看得到；其他目录不受影响。
            guard let secondStore = ok("second read-only store", {
                try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: readOnly))
            }) else { return }
            check(try secondStore.status(peerID: "phone-a", key: keyA) == .revoked,
                  "second storage object on the same directory blocks")
            check(!secondStore.isTrusted(peerID: "phone-a", key: keyA), "second storage object does not report trusted")
            check(secondStore.hasUnsavedRevocation, "second storage object reports the unsaved revocation")
            let unrelated = root.appendingPathComponent("read-only-elsewhere", isDirectory: true)
            guard let unrelatedStore = ok("unrelated store", {
                try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: unrelated))
            }) else { return }
            ok("trust elsewhere", { try unrelatedStore.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
            check(unrelatedStore.isTrusted(peerID: "phone-a", key: keyA), "another directory is not affected")
            check(!unrelatedStore.hasUnsavedRevocation, "another directory has no pending revocation")
            try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: readOnly.path)
            check(try secondStore.flushPendingRevocation() == true, "flush by the second storage object")
            check(!readOnlyStore.hasUnsavedRevocation, "flush clears the pending revocation")
            check(unrelatedStore.isTrusted(peerID: "phone-a", key: keyA), "flush leaves another directory untouched")
        }

        // 锁文件权限过宽或是链接：拒绝，不带锁读写。
        let wideLock = root.appendingPathComponent("wide-lock", isDirectory: true)
        try? manager.createDirectory(at: wideLock, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: wideLock.path)
        manager.createFile(atPath: wideLock.appendingPathComponent(lockName).path, contents: Data(),
                           attributes: [.posixPermissions: NSNumber(value: 0o644)])
        expectError(.insecureFile, "lock file is group-readable") {
            _ = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: wideLock))
        }
        let linkedLock = root.appendingPathComponent("linked-lock", isDirectory: true)
        try? manager.createDirectory(at: linkedLock, withIntermediateDirectories: true)
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: linkedLock.path)
        try? manager.createSymbolicLink(at: linkedLock.appendingPathComponent(lockName),
                                        withDestinationURL: root.appendingPathComponent("holder"))
        expectError(.insecureFile, "lock file is a symlink") {
            _ = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: linkedLock))
        }

        // 记录被外部删除：旧实例拒绝读写，不当作空表，也不把旧快照写回去。
        let deleted = root.appendingPathComponent("deleted", isDirectory: true)
        guard let deletedStorage = ok("deleted storage", { try PrivateFileTrustedPeerStorage(directory: deleted) }),
              let deletedStore = ok("deleted store", { try TrustedPeerStore(storage: deletedStorage) }) else { return }
        ok("trust before deletion", { try deletedStore.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        try? manager.removeItem(at: deleted.appendingPathComponent(fileName))
        expectError(.corruptStore, "read after external deletion") {
            _ = try deletedStore.status(peerID: "phone-a", key: keyA)
        }
        check(!deletedStore.isTrusted(peerID: "phone-a", key: keyA), "deleted store is not trusted")
        expectError(.corruptStore, "write after external deletion") {
            try deletedStore.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 1)
        }
        expectError(.corruptStore, "revoke after external deletion") {
            try deletedStore.revoke(peerID: "phone-a", atMs: t0 + 1)
        }
        check(!manager.fileExists(atPath: deleted.appendingPathComponent(fileName).path),
              "stale instance does not recreate the deleted store")
        let freshDeleted = ok("fresh instance on deleted store", { try TrustedPeerStore(storage: deletedStorage) })
        check(try freshDeleted?.count() == 0, "fresh instance on a missing file starts empty")
    }

    // MARK: 写入与读取失败

    static func persistenceFailures() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let keyA = key()
        let keyB = key()

        storage.failSave = true
        expectError(.storageFailure(28), "trust without storage") {
            try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        }
        check(try store.count() == 0 && storage.data == nil, "failed trust leaves nothing behind")

        storage.failSave = false
        ok("trust a", { try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) })
        let saved = storage.data
        storage.failSave = true
        expectError(.storageFailure(28), "rename without storage") { try store.rename(peerID: "phone-a", to: "新名字") }
        expectError(.storageFailure(28), "connect without storage") {
            try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 1)
        }
        expectError(.storageFailure(28), "second trust without storage") {
            try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 2)
        }
        check(try store.peer(peerID: "phone-a")?.name == "iPhone" && store.peer(peerID: "phone-a")?.lastConnectedAtMs == nil,
              "failed updates roll back")
        check(try store.count() == 1 && storage.data == saved, "failed updates keep the stored bytes")

        // 撤销先在登记簿里生效；写入失败时明确报告，本进程内同一后端的实例都拦截。
        expectError(.revocationNotSaved, "revoke without storage") { try store.revoke(peerID: "phone-a", atMs: t0 + 5) }
        check(try store.status(peerID: "phone-a", key: keyA) == .revoked, "revocation blocks new connections immediately")
        check(store.hasUnsavedRevocation, "unsaved revocation flag")
        check(storage.data == saved, "failed revocation did not change stored bytes")
        check(try ok("reopened view", { try TrustedPeerStore(storage: storage) })?
            .status(peerID: "phone-a", key: keyA) == .revoked, "instance opened after the failure blocks too")
        check(try TrustedPeerCodec.decode(storage.data!).contains { $0.peerID == "phone-a" && !$0.isRevoked },
              "stored snapshot still holds the old trust")
        expectError(.stalePairing, "repair at the revocation time before the flush") {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 5)
        }
        expectError(.revocationNotSaved, "repair after the revocation time before the flush") {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 6)
        }

        storage.failSave = false
        ok("trust b", { try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 6) })
        check(!store.hasUnsavedRevocation, "next successful write clears the flag")
        check(try ok("durable view", { try TrustedPeerStore(storage: storage) })?
            .status(peerID: "phone-a", key: keyA) == .revoked, "revocation is durable after the next write")
        // 写入并复读确认之后，才允许显式重配，且配对时间必须严格晚于撤销时间。
        expectError(.stalePairing, "repair at the revocation time after the flush") {
            try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 5)
        }
        ok("repair after the flush", { try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 6) })
        check(store.isTrusted(peerID: "phone-a", key: keyA), "explicit repair after the flush restores trust")

        storage.failSave = true
        expectError(.revocationNotSaved, "revoke all without storage") { try store.revokeAll(atMs: t0 + 7) }
        check(try store.trustedPeers().isEmpty && store.hasUnsavedRevocation, "revoke all applies in memory")
        storage.failSave = false
        check(ok("revoke all retry", { try store.revokeAll(atMs: t0 + 8) })?.isEmpty == true, "retry finds nothing new")
        check(ok("flush again", { try store.flushPendingRevocation() }) == false, "nothing left to flush")
        check(!store.hasUnsavedRevocation, "retry persists the pending revocation")
        check(try ok("durable view 2", { try TrustedPeerStore(storage: storage) })?.trustedPeers().isEmpty == true,
              "revoke all is durable after the retry")

        // 读取失败不是空表。
        let unreadable = MemoryStorage(saved)
        unreadable.failLoad = true
        expectError(.storageFailure(5), "open with unreadable storage") { _ = try TrustedPeerStore(storage: unreadable) }
    }

    // MARK: 不保存私钥与多余字段

    static func secrecy() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let privateKey = P256.Signing.PrivateKey()
        let publicKey = DeviceKeyPublic(x963: privateKey.publicKey.x963Representation)!
        let other = key()
        ok("trust", { try store.trust(peerID: "phone-a", name: "iPhone", key: publicKey, pairedAtMs: t0) })
        ok("connect", { try store.noteConnected(peerID: "phone-a", key: publicKey, atMs: t0 + 1) })
        ok("trust b", { try store.trust(peerID: "phone-b", name: "Pixel", key: other, pairedAtMs: t0 + 2) })
        ok("revoke b", { try store.revoke(peerID: "phone-b", atMs: t0 + 3) })

        guard let bytes = storage.data else { check(false, "stored bytes"); return }
        let raw = [UInt8](bytes)
        func contains(_ needle: Data) -> Bool {
            let pattern = [UInt8](needle)
            guard !pattern.isEmpty, pattern.count <= raw.count else { return false }
            for start in 0...(raw.count - pattern.count) where Array(raw[start..<(start + pattern.count)]) == pattern {
                return true
            }
            return false
        }
        check(!contains(privateKey.rawRepresentation), "private key scalar is not stored")
        check(!contains(privateKey.x963Representation), "private key representation is not stored")
        check(contains(publicKey.x963), "public key is stored")
        check(contains(Data("phone-a".utf8)) && contains(Data("iPhone".utf8)), "id and name are stored")

        // 字节长度恰好等于约定的字段：没有地址、凭证或其他附加字段。
        let records = try store.all()
        let expected = 8 + 2 + 4 + 32 + 4 + records.reduce(0) { total, record in
            total + 32 + 65 + 2 + record.peerID.utf8.count + 2 + record.name.utf8.count + 8 + 1
                + (record.lastConnectedAtMs == nil ? 0 : 8) + 1 + (record.revokedAtMs == nil ? 0 : 8)
        }
        check(bytes.count == expected, "stored length matches the documented fields (\(bytes.count) vs \(expected))")

        // 摘要只给出指纹前四字节。
        let shown = records.first { $0.name == "iPhone" }!
        let text = String(describing: shown)
        check(text.contains(shown.fingerprint.trustedPeerHexPrefix(4)), "summary shows a short fingerprint")
        check(!text.contains(shown.fingerprint.trustedPeerHexPrefix(32)), "summary hides the full fingerprint")
        check(!text.contains(shown.key.x963.trustedPeerHexPrefix(65)), "summary hides the public key")
        check(text.contains("manual"), "summary states manual answering")
        check(String(reflecting: shown).contains("iPhone"), "mirror description is available for debugging")
    }

    // MARK: 跨实例（内存替身）

    static func crossInstanceMemory() throws {
        let keyA = key()
        let keyB = key()
        let keyC = key()
        let seedStorage = MemoryStorage()
        let seed = try TrustedPeerStore(storage: seedStorage)
        try seed.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        let initial = try TrustedPeerCodec.encode(seed.all())

        // 两个实例共用一份存储和同一把存储门。
        let box = SharedBox(initial)
        let gate = LocalTrustedPeerGate()
        let a = try TrustedPeerStore(storage: BoxStorage(box: box, gate: gate))
        let b = try TrustedPeerStore(storage: BoxStorage(box: box, gate: gate))
        try a.revoke(peerID: "phone-a", atMs: t0 + 10)
        check(try b.status(peerID: "phone-a", key: keyA) == .revoked, "second instance sees the revocation")
        check(!b.isTrusted(peerID: "phone-a", key: keyA), "second instance does not report trusted")
        try b.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 20)
        let peers = try TrustedPeerCodec.decode(box.data!)
        check(peers.contains { $0.peerID == "phone-a" && $0.isRevoked && $0.revokedAtMs == t0 + 10 },
              "second instance did not write its old snapshot back")
        check(peers.count == 2, "second instance wrote only the new record")

        // 撤销之后的每次写入，起点都必须已经包含撤销：没有基于旧快照的写入。
        let history = box.saves
        check(history.count == 2, "two writes reached the shared box")
        check(history.first?.before == initial, "the revocation itself started from the trusted snapshot")
        check(history.dropFirst().allSatisfy { entry in
            (try? TrustedPeerCodec.decode(entry.before ?? Data()))?
                .contains { $0.peerID == "phone-a" && $0.isRevoked } == true
        }, "every later write started from a snapshot that already had the revocation")

        // 不共用存储门的旧实例：写入前先同步，撤销不会被覆盖。
        let rivalBox = SharedBox(initial)
        let stale = try TrustedPeerStore(storage: BoxStorage(box: rivalBox))
        check(stale.isTrusted(peerID: "phone-a", key: keyA), "stale instance starts trusted")
        let rival = try TrustedPeerStore(storage: BoxStorage(box: rivalBox))
        try rival.revoke(peerID: "phone-a", atMs: t0 + 10)
        try stale.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 20)
        check(try stale.status(peerID: "phone-a", key: keyA) == .revoked, "stale instance adopted the revocation")
        check(try TrustedPeerCodec.decode(rivalBox.data!).contains { $0.peerID == "phone-a" && $0.isRevoked },
              "stale instance kept the revocation on disk")

        // 竞争发生在同步与写入之间：写入后复核发现被抢先，本次变更作废。
        let rivalData = rivalBox.data!
        let racingStorage = BoxStorage(box: rivalBox)
        racingStorage.rival = rivalData
        let racing = try TrustedPeerStore(storage: racingStorage)
        expectError(.concurrentModification, "write overtaken by another instance") {
            try racing.trust(peerID: "phone-c", name: "x", key: keyC, pairedAtMs: t0 + 30)
        }
        check(rivalBox.data == rivalData, "overtaken write did not overwrite the other snapshot")
        check(try racing.status(peerID: "phone-a", key: keyA) == .revoked, "overtaken instance shows the revocation")
        check(try racing.status(peerID: "phone-c", key: keyC) == .unknown, "overtaken write is not visible")
        check(try racing.count() == 2, "overtaken instance holds the other snapshot")

        // 撤销写入失败：同一后端的本进程实例都立即拦截，即使各用各的存储门。
        let failBox = SharedBox(initial)
        let first = try TrustedPeerStore(storage: BoxStorage(box: failBox))
        let second = try TrustedPeerStore(storage: BoxStorage(box: failBox))
        let otherBox = SharedBox(initial)
        let other = try TrustedPeerStore(storage: BoxStorage(box: otherBox))
        failBox.failSave = true
        expectError(.revocationNotSaved, "revoke without storage") { try first.revoke(peerID: "phone-a", atMs: t0 + 10) }
        check(try first.status(peerID: "phone-a", key: keyA) == .revoked, "revoking instance blocks immediately")
        check(first.hasUnsavedRevocation, "revoking instance reports the unsaved revocation")
        check(try second.status(peerID: "phone-a", key: keyA) == .revoked, "second instance blocks while the revocation is unsaved")
        check(!second.isTrusted(peerID: "phone-a", key: keyA), "second instance does not report trusted")
        check(second.hasUnsavedRevocation, "second instance reports the unsaved revocation")
        check(try second.peer(peerID: "phone-a")?.revokedAtMs == t0 + 10, "second instance shows the pending revocation time")
        check(try second.trustedPeers().isEmpty, "second instance lists nothing as trusted")
        let reopened = try TrustedPeerStore(storage: BoxStorage(box: failBox))
        check(try reopened.status(peerID: "phone-a", key: keyA) == .revoked, "instance opened after the failure blocks too")
        check(reopened.hasUnsavedRevocation, "instance opened after the failure reports the unsaved revocation")
        check(failBox.data == initial, "stored bytes are still the old snapshot")
        check(try TrustedPeerCodec.decode(failBox.data!).contains { $0.peerID == "phone-a" && !$0.isRevoked },
              "stored snapshot still holds the old trust")

        // 补写之前：旧快照和任何 repair 都不能恢复信任。
        for (label, store) in [("revoking", first), ("second", second), ("reopened", reopened)] {
            expectError(.revoked, "\(label): re-trust with the old record") {
                try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
            }
            expectError(.revoked, "\(label): connect") {
                try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 11)
            }
            expectError(.revoked, "\(label): rename") { try store.rename(peerID: "phone-a", to: "新名字") }
            expectError(.stalePairing, "\(label): repair with the old record") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
            }
            expectError(.stalePairing, "\(label): repair at the revocation time") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10)
            }
            expectError(.revocationNotSaved, "\(label): repair after the revocation time before the flush") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
            }
            expectError(.revocationNotSaved, "\(label): repeated revoke still cannot be saved") {
                try store.revoke(peerID: "phone-a", atMs: t0 + 12)
            }
            expectError(.storageFailure(28), "\(label): unrelated write while storage fails") {
                try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 20)
            }
        }
        check(failBox.data == initial, "refused operations do not change the stored bytes")
        check(try second.status(peerID: "phone-a", key: keyA) == .revoked, "still revoked after refused operations")

        // 其他后端不受影响。
        check(other.isTrusted(peerID: "phone-a", key: keyA), "another backend is not affected")
        check(!other.hasUnsavedRevocation, "another backend has no pending revocation")

        // 补写被别的写入抢先：复读到的不是刚写的内容，撤销继续待补写。
        failBox.failSave = false
        let rivalStorage = BoxStorage(box: failBox)
        rivalStorage.rival = initial
        let overtaken = try TrustedPeerStore(storage: rivalStorage)
        expectError(.concurrentModification, "flush overtaken by another write") { try overtaken.flushPendingRevocation() }
        check(overtaken.hasUnsavedRevocation, "overtaken flush keeps the revocation pending")
        check(try overtaken.status(peerID: "phone-a", key: keyA) == .revoked, "overtaken flush still blocks")
        check(failBox.data == initial, "overtaken flush left the other snapshot in place")

        // 任一实例都能补写；补写并复读之后才允许显式重配。
        check(try second.flushPendingRevocation() == true, "any instance can flush the pending revocation")
        check(!first.hasUnsavedRevocation && !second.hasUnsavedRevocation && !reopened.hasUnsavedRevocation,
              "flush clears the pending flag for every instance")
        let flushed = try TrustedPeerCodec.decode(failBox.data!)
        check(flushed.contains { $0.peerID == "phone-a" && $0.isRevoked && $0.revokedAtMs == t0 + 10 },
              "flushed revocation is in the stored snapshot")
        check(try reopened.status(peerID: "phone-a", key: keyA) == .revoked, "reopened instance sees the durable revocation")
        check(try TrustedPeerStore(storage: BoxStorage(box: failBox)).status(peerID: "phone-a", key: keyA) == .revoked,
              "instance opened after the flush sees the durable revocation")
        expectError(.stalePairing, "repair at the revocation time after the flush") {
            try first.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10)
        }
        try reopened.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        check(first.isTrusted(peerID: "phone-a", key: keyA) && second.isTrusted(peerID: "phone-a", key: keyA),
              "explicit repair after the flush restores trust everywhere")
        check(other.isTrusted(peerID: "phone-a", key: keyA) && otherBox.data == initial, "another backend untouched by the flush")

        // 存储恢复可写但尚未补写：repair 仍被拒绝，不会被静默丢弃。
        let waitBox = SharedBox(initial)
        let waiting = try TrustedPeerStore(storage: BoxStorage(box: waitBox))
        waitBox.failSave = true
        expectError(.revocationNotSaved, "revoke without storage") { try waiting.revoke(peerID: "phone-a", atMs: t0 + 10) }
        waitBox.failSave = false
        expectError(.revocationNotSaved, "repair before the flush once storage is writable") {
            try waiting.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        }
        check(try waiting.status(peerID: "phone-a", key: keyA) == .revoked, "refused repair leaves the device revoked")
        check(waitBox.data == initial, "refused repair does not write")
        check(try waiting.flushPendingRevocation() == true, "flush once storage is writable")
        try waiting.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        check(waiting.isTrusted(peerID: "phone-a", key: keyA), "explicit repair after the flush restores trust")
    }

    // MARK: 待补写撤销（同一目录的多份文件后端）

    static func pendingRevocation(_ root: URL) throws {
        if geteuid() == 0 { return } // 目录权限挡不住 root 写入
        let manager = FileManager.default
        let main = root.appendingPathComponent("pending", isDirectory: true)
        let elsewhere = root.appendingPathComponent("pending-elsewhere", isDirectory: true)
        let siblingName = "second.bin"
        let keyA = key()
        let keyB = key()
        let file = main.appendingPathComponent(fileName)
        let elsewhereFile = elsewhere.appendingPathComponent(fileName)
        let siblingFile = main.appendingPathComponent(siblingName)

        let a = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: main))
        try a.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        // 同一目录、同一文件名的另一份文件后端（路径写法不同），撤销之前就已打开。
        let b = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(
            directory: URL(fileURLWithPath: main.path + "/")))
        check(b.isTrusted(peerID: "phone-a", key: keyA), "second storage object starts trusted")
        // 其他目录里同一 peerID、同一把公钥；同一目录里的另一个文件。
        let elsewhereStore = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: elsewhere))
        try elsewhereStore.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        let sibling = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: main, fileName: siblingName))
        try sibling.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        let elsewhereBytes = try Data(contentsOf: elsewhereFile)
        let siblingBytes = try Data(contentsOf: siblingFile)

        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o500)], ofItemAtPath: main.path)
        defer { try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: main.path) }
        let before = try Data(contentsOf: file)
        expectError(.revocationNotSaved, "revoke with unwritable directory") { try a.revoke(peerID: "phone-a", atMs: t0 + 10) }
        check(try a.status(peerID: "phone-a", key: keyA) == .revoked, "revoking instance blocks")
        check(try b.status(peerID: "phone-a", key: keyA) == .revoked, "another storage object on the same directory blocks")
        check(!b.isTrusted(peerID: "phone-a", key: keyA), "another storage object does not report trusted")
        check(b.hasUnsavedRevocation, "another storage object reports the unsaved revocation")
        let c = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: main))
        check(try c.status(peerID: "phone-a", key: keyA) == .revoked, "instance opened after the failure blocks")
        check(c.hasUnsavedRevocation, "instance opened after the failure reports the unsaved revocation")
        check(try Data(contentsOf: file) == before, "file still holds the old snapshot")

        // 补写之前：旧快照和任何 repair 都不能恢复信任。
        for (label, store) in [("revoking", a), ("second", b), ("reopened", c)] {
            expectError(.revoked, "\(label): re-trust with the old record") {
                try store.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
            }
            expectError(.revoked, "\(label): connect") {
                try store.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 11)
            }
            expectError(.revoked, "\(label): rename") { try store.rename(peerID: "phone-a", to: "新名字") }
            expectError(.stalePairing, "\(label): repair with the old record") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
            }
            expectError(.stalePairing, "\(label): repair at the revocation time") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10)
            }
            expectError(.revocationNotSaved, "\(label): repair after the revocation time before the flush") {
                try store.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
            }
            expectError(.revocationNotSaved, "\(label): repeated revoke still cannot be saved") {
                try store.revoke(peerID: "phone-a", atMs: t0 + 12)
            }
            expectError(.storageFailure(EACCES), "\(label): unrelated write while the directory is unwritable") {
                try store.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 20)
            }
        }
        check(try Data(contentsOf: file) == before, "refused operations do not change the file")
        expectError(.storageFailure(EACCES), "flush with unwritable directory") { try b.flushPendingRevocation() }
        check(b.hasUnsavedRevocation, "failed flush keeps the revocation pending")
        check(try b.status(peerID: "phone-a", key: keyA) == .revoked, "failed flush still blocks")

        // 其他目录、同一目录里的其他文件都不受影响。
        check(elsewhereStore.isTrusted(peerID: "phone-a", key: keyA), "another directory is not affected")
        check(!elsewhereStore.hasUnsavedRevocation, "another directory has no pending revocation")
        check(sibling.isTrusted(peerID: "phone-a", key: keyA), "another file in the same directory is not affected")
        check(!sibling.hasUnsavedRevocation, "another file in the same directory has no pending revocation")

        // 补写并复读之后才允许显式重配。
        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: main.path)
        check(try b.flushPendingRevocation() == true, "flush by another storage object")
        check(!a.hasUnsavedRevocation && !b.hasUnsavedRevocation && !c.hasUnsavedRevocation,
              "flush clears the pending revocation for every instance")
        let flushed = try TrustedPeerCodec.decode(Data(contentsOf: file))
        check(flushed.contains { $0.peerID == "phone-a" && $0.isRevoked && $0.revokedAtMs == t0 + 10 },
              "flushed revocation is in the file")
        check(try c.status(peerID: "phone-a", key: keyA) == .revoked, "instance opened before the flush sees the durable revocation")
        check(try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: main))
            .status(peerID: "phone-a", key: keyA) == .revoked, "instance opened after the flush sees the durable revocation")
        expectError(.stalePairing, "repair at the revocation time after the flush") {
            try a.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10)
        }
        try c.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        check(a.isTrusted(peerID: "phone-a", key: keyA) && b.isTrusted(peerID: "phone-a", key: keyA),
              "explicit repair after the flush restores trust everywhere")
        check(elsewhereStore.isTrusted(peerID: "phone-a", key: keyA) && sibling.isTrusted(peerID: "phone-a", key: keyA),
              "other stores stay trusted")
        check(try Data(contentsOf: elsewhereFile) == elsewhereBytes, "another directory was not written")
        check(try Data(contentsOf: siblingFile) == siblingBytes, "another file in the same directory was not written")
    }

    // MARK: 跨进程边界

    /// 子进程：打开同一目录，只读取并报告。
    static func childReadMain(_ arguments: [String]) -> Never {
        guard arguments.count == 5,
              let keyA = hexData(arguments[4]).flatMap({ DeviceKeyPublic(x963: $0) }) else {
            print("error=bad arguments")
            exit(2)
        }
        do {
            let directory = URL(fileURLWithPath: arguments[2], isDirectory: true)
            let store = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
            print("status=\(try store.status(peerID: arguments[3], key: keyA).rawValue)")
            print("trusted=\(store.isTrusted(peerID: arguments[3], key: keyA))")
            print("pending=\(store.hasUnsavedRevocation)")
            exit(0)
        } catch {
            print("error=\(error)")
            exit(3)
        }
    }

    static func runChild(_ arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Bundle.main.executablePath ?? CommandLine.arguments[0])
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return "error=launch"
        }
        let deadline = Date().addingTimeInterval(30)
        while process.isRunning, Date() < deadline { usleep(5000) }
        if process.isRunning {
            process.terminate()
            return "error=timeout"
        }
        return String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }

    /// 存储完全不可写时，待补写撤销出不了本进程：另一个进程（等同于重启后的状态）仍按旧快照判定。
    /// 这是宿主必须处理的边界，本层不解决；补写成功后边界消失。
    static func crossProcessBoundary(_ root: URL) throws {
        if geteuid() == 0 { return }
        let manager = FileManager.default
        let state = root.appendingPathComponent("boundary", isDirectory: true)
        let a = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: state))
        let keyA = key()
        try a.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        let read = ["--child-read", state.path, "phone-a", hexText(keyA.x963)]

        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o500)], ofItemAtPath: state.path)
        defer { try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: state.path) }
        expectError(.revocationNotSaved, "revoke with unwritable directory") { try a.revoke(peerID: "phone-a", atMs: t0 + 10) }
        check(try a.status(peerID: "phone-a", key: keyA) == .revoked, "the process that revoked blocks")
        let during = runChild(read)
        check(during.contains("status=trusted") && during.contains("trusted=true") && during.contains("pending=false"),
              "boundary: another process reads the old trust while storage is unwritable (\(during))")

        try? manager.setAttributes([.posixPermissions: NSNumber(value: 0o700)], ofItemAtPath: state.path)
        check(try a.flushPendingRevocation() == true, "flush after the directory is writable again")
        let after = runChild(read)
        check(after.contains("status=revoked") && after.contains("trusted=false"),
              "after the flush another process sees the revocation (\(after))")
    }

    // MARK: 跨实例（同一目录）

    static func crossInstance(_ root: URL) throws {
        let state = root.appendingPathComponent("instances", isDirectory: true)
        let storageA = try PrivateFileTrustedPeerStorage(directory: state)
        let storageB = try PrivateFileTrustedPeerStorage(directory: URL(fileURLWithPath: state.path + "/"))
        let a = try TrustedPeerStore(storage: storageA)
        let b = try TrustedPeerStore(storage: storageB) // 旧实例：先于配对打开
        let keyA = key()
        let keyB = key()
        let file = state.appendingPathComponent(fileName)

        try a.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)
        check(try b.status(peerID: "phone-a", key: keyA) == .trusted, "old instance sees the new pairing")
        try a.revoke(peerID: "phone-a", atMs: t0 + 10)
        let afterRevoke = try Data(contentsOf: file)

        // 旧实例不得继续判定可信。
        check(try b.status(peerID: "phone-a", key: keyA) == .revoked, "old instance reports revoked")
        check(!b.isTrusted(peerID: "phone-a", key: keyA), "old instance does not report trusted")
        check(try b.peer(peerID: "phone-a")?.isRevoked == true, "old instance shows the tombstone")
        check(try b.peer(fingerprint: keyA.fingerprint)?.isRevoked == true, "old instance index shows the tombstone")
        check(try b.trustedPeers().isEmpty, "old instance lists nothing as trusted")
        check(try b.count() == 1, "old instance keeps the tombstone")

        // 旧实例上的操作既不能恢复信任，也不能回写旧快照。
        let rejected: [(String, TrustedPeerError, () throws -> Void)] = [
            ("re-trust with the old record", .revoked, { try b.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) }),
            ("re-trust later", .revoked, { try b.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 100) }),
            ("connect", .revoked, { try b.noteConnected(peerID: "phone-a", key: keyA, atMs: t0 + 100) }),
            ("rename", .revoked, { try b.rename(peerID: "phone-a", to: "新名字") }),
            ("repair with the old record", .stalePairing, { try b.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0) }),
            ("repair before the revocation", .stalePairing, { try b.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 9) }),
            ("repair at the revocation time", .stalePairing, { try b.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 10) }),
        ]
        for (label, expected, body) in rejected {
            expectError(expected, "old instance: \(label)", body)
            check(try Data(contentsOf: file) == afterRevoke, "old instance: \(label): file unchanged")
        }

        // 旧实例的合法写入基于最新快照，撤销仍然在盘上。
        try b.trust(peerID: "phone-b", name: "Pixel", key: keyB, pairedAtMs: t0 + 20)
        let peers = try TrustedPeerCodec.decode(Data(contentsOf: file))
        check(peers.contains { $0.peerID == "phone-a" && $0.isRevoked && $0.revokedAtMs == t0 + 10 },
              "old instance did not write its old snapshot back")
        check(peers.count == 2, "old instance added only the new record")
        check(try a.status(peerID: "phone-b", key: keyB) == .trusted, "first instance sees the second instance's pairing")
        check(try a.status(peerID: "phone-a", key: keyA) == .revoked, "first instance still reports revoked")

        // 重新配对必须显式发生，且配对时间严格晚于撤销时间。
        try b.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 11)
        check(a.isTrusted(peerID: "phone-a", key: keyA), "explicit repair is visible to the other instance")
        check(b.isTrusted(peerID: "phone-a", key: keyA), "explicit repair is visible to the repairing instance")

        // 全部撤销同样对旧实例立即生效。
        try a.revokeAll(atMs: t0 + 30)
        check(try b.trustedPeers().isEmpty, "old instance sees revoke all")
        check(!b.isTrusted(peerID: "phone-a", key: keyA) && !b.isTrusted(peerID: "phone-b", key: keyB),
              "old instance trusts nothing after revoke all")
        let afterAll = try Data(contentsOf: file)
        try b.revoke(peerID: "phone-a", atMs: t0 + 40)
        check(try Data(contentsOf: file) == afterAll, "repeated revoke does not rewrite the file")
        expectError(.stalePairing, "old instance repair at the new revocation time") {
            try b.repair(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0 + 30)
        }
        check(try Data(contentsOf: file) == afterAll, "stale repair does not rewrite the file")
    }

    // MARK: 跨进程

    /// 子进程：打开同一目录，等放行文件出现后读取、写入，再报告结果。
    static func childMain(_ arguments: [String]) -> Never {
        guard arguments.count == 8,
              let keyA = hexData(arguments[6]).flatMap({ DeviceKeyPublic(x963: $0) }),
              let keyB = hexData(arguments[7]).flatMap({ DeviceKeyPublic(x963: $0) }) else {
            print("error=bad arguments")
            exit(2)
        }
        let directory = URL(fileURLWithPath: arguments[2], isDirectory: true)
        let ready = URL(fileURLWithPath: arguments[3])
        let go = URL(fileURLWithPath: arguments[4])
        let peerID = arguments[5]
        do {
            let store = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
            FileManager.default.createFile(atPath: ready.path, contents: Data())
            let deadline = Date().addingTimeInterval(30)
            while !FileManager.default.fileExists(atPath: go.path), Date() < deadline {
                usleep(5000)
            }
            print("status=\(try store.status(peerID: peerID, key: keyA).rawValue)")
            print("trusted=\(store.isTrusted(peerID: peerID, key: keyA))")
            try store.trust(peerID: "phone-b", name: "child", key: keyB, pairedAtMs: t0 + 100)
            let fresh = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
            print("after=\(try fresh.status(peerID: peerID, key: keyA).rawValue)")
            exit(0)
        } catch {
            print("error=\(error)")
            exit(3)
        }
    }

    static func crossProcess(_ root: URL) throws {
        let manager = FileManager.default
        let state = root.appendingPathComponent("process", isDirectory: true)
        let a = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: state))
        let keyA = key()
        let keyB = key()
        try a.trust(peerID: "phone-a", name: "iPhone", key: keyA, pairedAtMs: t0)

        let ready = root.appendingPathComponent("child-ready")
        let go = root.appendingPathComponent("child-go")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Bundle.main.executablePath ?? CommandLine.arguments[0])
        process.arguments = ["--child", state.path, ready.path, go.path, "phone-a",
                             hexText(keyA.x963), hexText(keyB.x963)]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer { if process.isRunning { process.terminate() } }

        func waitFor(_ condition: () -> Bool, seconds: TimeInterval) -> Bool {
            let deadline = Date().addingTimeInterval(seconds)
            while !condition(), Date() < deadline { usleep(5000) }
            return condition()
        }

        check(waitFor({ manager.fileExists(atPath: ready.path) || !process.isRunning }, seconds: 30),
              "child process opened the store")
        // 子进程持有自己的快照时，父进程撤销。
        try a.revoke(peerID: "phone-a", atMs: t0 + 10)
        manager.createFile(atPath: go.path, contents: Data())
        _ = waitFor({ !process.isRunning }, seconds: 30)
        if process.isRunning {
            check(false, "child process did not finish")
            return
        }
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        check(process.terminationStatus == 0, "child process exit status (\(output))")
        check(output.contains("status=revoked"), "child process reports revoked")
        check(output.contains("trusted=false"), "child process does not report trusted")
        check(output.contains("after=revoked"), "child process did not write its old snapshot back")
        check(try a.status(peerID: "phone-b", key: keyB) == .trusted, "parent sees the child pairing")
        check(try a.status(peerID: "phone-a", key: keyA) == .revoked, "parent still reports revoked")
    }

    // MARK: 并发

    static func concurrency() throws {
        let storage = MemoryStorage()
        guard let store = ok("open", { try TrustedPeerStore(storage: storage) }) else { return }
        let all = keys(24)
        race(24) { index in
            _ = try? store.trust(peerID: "phone-\(index)", name: "n\(index)", key: all[index], pairedAtMs: t0)
        }
        check(try store.count() == 24, "concurrent trust keeps every record")
        check(ok("decode concurrent", { try TrustedPeerCodec.decode(storage.data!) })?.count == 24,
              "concurrent trust persists every record")
        check(try store.all() == sortedByFingerprint(try store.all()), "concurrent trust keeps the index consistent")

        // 并发撤销、连接和重新登记：内存与磁盘始终一致，不出现半条记录。
        let extra = keys(8)
        race(32) { index in
            switch index % 4 {
            case 0: _ = try? store.revoke(peerID: "phone-\(index)", atMs: t0 + 10)
            case 1:
                if index < all.count {
                    _ = try? store.noteConnected(peerID: "phone-\(index)", key: all[index], atMs: t0 + 10)
                }
            case 2: _ = try? store.revokeAll(atMs: t0 + 11)
            default: _ = try? store.trust(peerID: "extra-\(index)", name: "x", key: extra[index / 4], pairedAtMs: t0 + 12)
            }
        }
        check(try ok("decode mixed", { try TrustedPeerCodec.decode(storage.data!) }) == store.all(),
              "memory and stored bytes agree after concurrent revocation")
        check(try store.all().allSatisfy { $0.peerID.hasPrefix("extra-") || $0.peerID.hasPrefix("phone-") },
              "no partial records")
        let seen = Set(try store.all().map(\.peerID))
        check(try store.count() == seen.count, "peer ids stay unique")
        check(try Set(store.all().map(\.fingerprint)).count == store.count(), "fingerprints stay unique")
    }
}
