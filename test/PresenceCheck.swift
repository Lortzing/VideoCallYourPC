import Foundation
import CryptoKit

// 合成单元测试：只用内存密钥替身、临时目录、临时软件密钥和假数据，
// 不访问网络、真实设备、真实钥匙串或 UI。时间全部注入。
// 编译：swiftc -parse-as-library native/DeviceKey.swift native/TrustedPeers.swift native/SignalInput.swift \
//   native/Presence.swift test/PresenceCheck.swift -o .local/presence-apple/presence-check

@main
struct PresenceCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    static let tally = Tally()
    static let label = "video-call-your-pc.presence.synthetic"
    static let now: Int64 = 1_800_000_000_000
    static let pairedAt: Int64 = 1_799_000_000_000
    static let maxTime = TrustedPeerRules.maxTimeMs

    // MARK: 替身

    /// 内存密钥后端：不接触真实钥匙串。记录创建和签名次数，用来确认签名入口从不创建密钥。
    final class MemoryKeyBackend: DeviceKeyBackend, @unchecked Sendable {
        private let lock = NSLock()
        private var keys: [Data: P256.Signing.PrivateKey] = [:]
        private var generates = 0
        private var signs = 0
        var lookupError: DeviceKeyError?
        var signError: DeviceKeyError?
        var ambiguous = false
        var vanishOnSign = false

        var generateCount: Int {
            lock.lock()
            defer { lock.unlock() }
            return generates
        }

        var signCount: Int {
            lock.lock()
            defer { lock.unlock() }
            return signs
        }

        func lookup(tag: Data) throws -> DeviceKeyMatch {
            lock.lock()
            defer { lock.unlock() }
            if let lookupError { throw lookupError }
            if ambiguous, keys[tag] != nil { return .multiple(2) }
            return DeviceKeyMatch(count: keys[tag] == nil ? 0 : 1)
        }

        func publicKey(tag: Data) throws -> DeviceKeyPublic {
            lock.lock()
            defer { lock.unlock() }
            guard let key = keys[tag] else { throw DeviceKeyError.notFound }
            return DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }

        func generate(tag: Data) throws -> DeviceKeyPublic {
            lock.lock()
            defer { lock.unlock() }
            let key = P256.Signing.PrivateKey()
            keys[tag] = key
            generates += 1
            return DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }

        func sign(tag: Data, data: Data) throws -> Data {
            lock.lock()
            defer { lock.unlock() }
            signs += 1
            if vanishOnSign { throw DeviceKeyError.notFound }
            if let signError { throw signError }
            guard let key = keys[tag] else { throw DeviceKeyError.notFound }
            return try key.signature(for: data).derRepresentation
        }
    }

    /// 内存可信记录存储。每个实例有自己的待补写范围，互不串。
    final class MemoryStorage: TrustedPeerStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Data?
        private var saves = 0
        let gate: any TrustedPeerSerialGate
        let pendingRevocationScope: String
        var failLoad = false
        var failSave = false

        init(_ data: Data? = nil) {
            stored = data
            gate = LocalTrustedPeerGate()
            pendingRevocationScope = "presence-check:" + UUID().uuidString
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

        func replace(_ data: Data?) {
            lock.lock()
            defer { lock.unlock() }
            stored = data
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

    /// 一端：固定的角色、本机公钥、已选对端，以及它自己的可信记录。
    struct Side {
        let role: PresenceRole
        let key: DeviceKeyPublic
        let backend: MemoryKeyBackend
        let storage: MemoryStorage
        let store: TrustedPeerStore
        let signer: PresenceSigner
        let peerID: String
        let peerKey: DeviceKeyPublic
        let pairedAtMs: Int64
    }

    // MARK: 工具

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            tally.passed += 1
        } else {
            tally.failed += 1
            print("FAIL: \(label)")
        }
    }

    static func expectError(_ expected: PresenceError, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as PresenceError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected \(error)")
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

    @discardableResult
    static func ok<T>(_ label: String, _ body: () throws -> T) -> T? {
        do {
            return try body()
        } catch {
            check(false, "\(label): unexpected \(error)")
            return nil
        }
    }

    static func randomKey() -> DeviceKeyPublic {
        DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
    }

    static func hexSession() -> String {
        (0..<PresenceRules.challengeByteCount).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }
            .joined()
    }

    static func challenge(offsetMs: Int64 = PresenceRules.challengeLifetimeMs,
                          session: String? = nil) -> PresenceChallenge {
        PresenceChallenge(session: session ?? hexSession(), expiresAtMs: now + offsetMs)
    }

    static func makeSide(role: PresenceRole, key: DeviceKeyPublic, backend: MemoryKeyBackend,
                         pinned: DeviceKeyPublic? = nil, peerID: String, peerKey: DeviceKeyPublic,
                         pairedAtMs: Int64, storage: MemoryStorage = MemoryStorage()) throws -> Side {
        let store = try TrustedPeerStore(storage: storage)
        try store.trust(peerID: peerID, name: "Peer", key: peerKey, pairedAtMs: pairedAtMs)
        let deviceKey = try DeviceKey(label: label, store: DeviceKeyService(backend: backend))
        let signer = PresenceSigner(role: role, localKey: pinned ?? key, key: deviceKey, peers: store)
        return Side(role: role, key: key, backend: backend, storage: storage, store: store,
                    signer: signer, peerID: peerID, peerKey: peerKey, pairedAtMs: pairedAtMs)
    }

    static func fixture(pairedAtMs: Int64 = pairedAt) throws -> (mac: Side, phone: Side) {
        let macBackend = MemoryKeyBackend()
        let phoneBackend = MemoryKeyBackend()
        let macKey = try DeviceKeyService(backend: macBackend).create(label: label)
        let phoneKey = try DeviceKeyService(backend: phoneBackend).create(label: label)
        let mac = try makeSide(role: .mac, key: macKey, backend: macBackend, peerID: "phone-1",
                               peerKey: phoneKey, pairedAtMs: pairedAtMs)
        let phone = try makeSide(role: .phone, key: phoneKey, backend: phoneBackend, peerID: "mac-1",
                                 peerKey: macKey, pairedAtMs: pairedAtMs)
        return (mac, phone)
    }

    @discardableResult
    static func sign(_ side: Side, _ operation: PresenceOperation, peerID: String? = nil,
                     fingerprint: Data? = nil, pairedAtMs: Int64? = nil,
                     challenge: PresenceChallenge = challenge(), nowMs: Int64 = now) throws -> PresenceEnvelope {
        try side.signer.sign(operation: operation, peerID: peerID ?? side.peerID,
                             peerFingerprint: fingerprint ?? side.peerKey.fingerprint,
                             pairedAtMs: pairedAtMs ?? side.pairedAtMs,
                             challenge: challenge, nowMs: nowMs)
    }

    /// 按信封（或被篡改的字段）重建签名输入，用对应角色的公钥验签。
    static func verifies(_ envelope: PresenceEnvelope, mac: DeviceKeyPublic, phone: DeviceKeyPublic,
                         role: PresenceRole? = nil, session: String? = nil,
                         expiresAtMs: Int64? = nil, message: Data? = nil) -> Bool {
        let role = role ?? envelope.role
        guard let input = try? SignalInput.encode(role: role.signalRole, mac: mac, phone: phone,
                                                  session: session ?? envelope.session,
                                                  expiresAt: UInt64(expiresAtMs ?? envelope.expiresAtMs),
                                                  message: message ?? envelope.message) else {
            return false
        }
        return (role == .mac ? mac : phone).verify(envelope.signature, for: input)
    }

    /// 被拒绝的操作既抛指定错误，也不签名、不创建密钥、不写可信记录。
    static func expectRejected(_ expected: PresenceError, _ label: String, _ side: Side,
                               _ body: () throws -> Void) {
        let data = side.storage.data
        let saves = side.storage.saveCount
        let generates = side.backend.generateCount
        let signs = side.backend.signCount
        expectError(expected, label, body)
        check(side.backend.signCount == signs, "\(label): signed anyway")
        check(side.backend.generateCount == generates, "\(label): created a key")
        check(side.storage.saveCount == saves && side.storage.data == data, "\(label): trust store written")
    }

    // MARK: 入口

    static func main() {
        run("mac operations") { try macOperations() }
        run("phone operations") { try phoneOperations() }
        run("challenge format") { try challengeFormat() }
        run("time limits") { try timeLimits() }
        run("peer checks") { try peerChecks() }
        run("local key checks") { try localKeyChecks() }
        run("store failures") { try storeFailures() }
        run("file backed store") { try fileBacked() }
        run("route enrollment") { try enrollmentChecks() }

        print("Presence checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    static func run(_ label: String, _ body: () throws -> Void) {
        do {
            try body()
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    // MARK: Mac 角色

    static func macOperations() throws {
        let (mac, phone) = try fixture()
        let allowed: [PresenceOperation] = [.register, .offline]
        for operation in allowed {
            let session = hexSession()
            let issued = challenge(session: session)
            guard let envelope = ok("mac \(operation): sign", { try sign(mac, operation, challenge: issued) }) else {
                continue
            }
            check(envelope.protocolID == "vcdirect/1", "mac \(operation): protocol")
            check(envelope.role == .mac, "mac \(operation): role")
            check(envelope.session == session, "mac \(operation): session")
            check(envelope.expiresAtMs == now + 15_000, "mac \(operation): expiresAt")
            check(envelope.message == Data("vcdirect-presence/1/\(operation.rawValue)".utf8),
                  "mac \(operation): exact message bytes")
            check(envelope.operation == operation, "mac \(operation): operation")
            check(envelope.peerID == "phone-1", "mac \(operation): peer id")
            check(envelope.peerFingerprint == phone.key.fingerprint, "mac \(operation): peer fingerprint")
            check(envelope.pairedAtMs == pairedAt, "mac \(operation): pairedAt")
            check((8...72).contains(envelope.signature.count), "mac \(operation): DER signature size")
            check(verifies(envelope, mac: mac.key, phone: phone.key), "mac \(operation): mac key verifies")
            check(!phone.key.verify(envelope.signature, for: try SignalInput.encode(
                role: .mac, mac: mac.key, phone: phone.key, session: envelope.session,
                expiresAt: UInt64(envelope.expiresAtMs), message: envelope.message)),
                  "mac \(operation): phone key does not verify a mac signature")
            check(!verifies(envelope, mac: mac.key, phone: phone.key, role: .phone),
                  "mac \(operation): role is bound")
            check(!verifies(envelope, mac: mac.key, phone: phone.key, session: hexSession()),
                  "mac \(operation): session is bound")
            check(!verifies(envelope, mac: mac.key, phone: phone.key, expiresAtMs: envelope.expiresAtMs + 1),
                  "mac \(operation): expiry is bound")
            check(!verifies(envelope, mac: mac.key, phone: phone.key,
                            message: PresenceRules.message(for: .offline == operation ? .register : .offline)),
                  "mac \(operation): operation is bound")
            check(!verifies(envelope, mac: mac.key, phone: phone.key,
                            message: Data("vcdirect-presence/1/\(operation.rawValue)\n".utf8)),
                  "mac \(operation): trailing newline is bound")
            check(!verifies(envelope, mac: mac.key, phone: randomKey()),
                  "mac \(operation): peer key is bound")
        }
        check(mac.backend.signCount == allowed.count, "mac: one signature per operation")
        check(mac.backend.generateCount == 1, "mac: no key created while signing")

        let first = try sign(mac, .register)
        let second = try sign(mac, .register, challenge: challenge(session: first.session))
        check(first.session == second.session && first.expiresAtMs == second.expiresAtMs
              && first.message == second.message && first.role == second.role,
              "mac: repeated signing keeps the envelope fields")
        check(verifies(first, mac: mac.key, phone: phone.key) && verifies(second, mac: mac.key, phone: phone.key),
              "mac: both signatures verify")

        for operation in [PresenceOperation.lookup, .dial] {
            expectRejected(.operationNotAllowed, "mac must not sign \(operation)", mac) {
                try sign(mac, operation)
            }
        }
    }

    // MARK: 手机角色

    static func phoneOperations() throws {
        let (mac, phone) = try fixture()
        for operation in [PresenceOperation.lookup, .dial] {
            guard let envelope = ok("phone \(operation): sign", { try sign(phone, operation) }) else { continue }
            check(envelope.role == .phone, "phone \(operation): role")
            check(envelope.protocolID == "vcdirect/1", "phone \(operation): protocol")
            check(envelope.message == Data("vcdirect-presence/1/\(operation.rawValue)".utf8),
                  "phone \(operation): exact message bytes")
            check(envelope.peerID == "mac-1" && envelope.peerFingerprint == mac.key.fingerprint,
                  "phone \(operation): selected mac")
            check(envelope.pairedAtMs == pairedAt, "phone \(operation): pairedAt")
            check(verifies(envelope, mac: mac.key, phone: phone.key), "phone \(operation): phone key verifies")
            check(!mac.key.verify(envelope.signature, for: try SignalInput.encode(
                role: .phone, mac: mac.key, phone: phone.key, session: envelope.session,
                expiresAt: UInt64(envelope.expiresAtMs), message: envelope.message)),
                  "phone \(operation): mac key does not verify a phone signature")
            check(!verifies(envelope, mac: mac.key, phone: phone.key, role: .mac),
                  "phone \(operation): role is bound")
            check(!verifies(envelope, mac: mac.key, phone: phone.key, session: hexSession()),
                  "phone \(operation): session is bound")
        }
        // 登记和离线是 Mac 的操作：手机签不出来，也不产生任何签名。
        for operation in [PresenceOperation.register, .offline] {
            expectRejected(.operationNotAllowed, "phone must not sign \(operation)", phone) {
                try sign(phone, operation)
            }
        }
        check(phone.backend.signCount == 2, "phone: rejected operations are not signed")
    }

    // MARK: 挑战格式

    static func challengeFormat() throws {
        let (mac, _) = try fixture()
        let valid = hexSession()
        check(PresenceRules.isValidSession(valid), "session: 64 lowercase hex accepted")
        let invalid: [(String, String)] = [
            ("", "empty"),
            (String(valid.dropLast()), "63 chars"),
            (valid + "0", "65 chars"),
            (valid.uppercased(), "uppercase"),
            ("G" + String(valid.dropFirst()), "non hex"),
            (" " + String(valid.dropFirst()), "leading space"),
            (String(repeating: "é", count: 64), "non ascii"),
            (String(repeating: "0", count: 128), "128 chars"),
        ]
        for (session, name) in invalid {
            check(!PresenceRules.isValidSession(session), "session: \(name) rejected by the rule")
            expectRejected(.invalidChallenge, "session: \(name)", mac) {
                try sign(mac, .register, challenge: challenge(session: session))
            }
        }
        // 格式先于时限核对：格式错的挑战即使已过期也报格式错。
        expectRejected(.invalidChallenge, "session: malformed and expired", mac) {
            try sign(mac, .register, challenge: PresenceChallenge(session: "abc", expiresAtMs: now - 1))
        }
    }

    // MARK: 时限与时钟

    static func timeLimits() throws {
        let (mac, _) = try fixture()
        let session = hexSession()
        @discardableResult
        func attempt(offsetMs: Int64, nowMs: Int64 = now) throws -> PresenceEnvelope {
            try sign(mac, .register, challenge: challenge(offsetMs: offsetMs, session: session), nowMs: nowMs)
        }
        check(ok("remaining 1 ms", { try attempt(offsetMs: 1) }) != nil, "time: one millisecond left is accepted")
        check(ok("remaining 15000 ms", { try attempt(offsetMs: 15_000) }) != nil,
              "time: full lifetime is accepted")
        expectRejected(.challengeExpired, "time: expiresAt equals now", mac) { try attempt(offsetMs: 0) }
        expectRejected(.challengeExpired, "time: one millisecond late", mac) { try attempt(offsetMs: -1) }
        expectRejected(.challengeExpired, "time: long expired", mac) { try attempt(offsetMs: -60_000) }
        expectRejected(.clockAnomaly, "time: beyond the lifetime", mac) { try attempt(offsetMs: 15_001) }
        expectRejected(.clockAnomaly, "time: far beyond the lifetime", mac) { try attempt(offsetMs: 3_600_000) }
        expectRejected(.clockAnomaly, "time: negative now", mac) { try attempt(offsetMs: 0, nowMs: -1) }
        expectRejected(.clockAnomaly, "time: now beyond the limit", mac) {
            try attempt(offsetMs: 0, nowMs: maxTime + 1)
        }
        expectRejected(.clockAnomaly, "time: expiresAt beyond the limit", mac) {
            try sign(mac, .register, challenge: PresenceChallenge(session: session, expiresAtMs: Int64.max))
        }
        expectRejected(.clockAnomaly, "time: negative expiresAt", mac) {
            try sign(mac, .register, challenge: PresenceChallenge(session: session, expiresAtMs: -1))
        }
        // 上限边界：expiresAt 恰为上限。
        let boundary = maxTime - 15_000
        check(ok("boundary", { try sign(mac, .register, challenge: PresenceChallenge(
            session: session, expiresAtMs: maxTime), nowMs: boundary) }) != nil, "time: upper bound accepted")

        // 时钟早于配对时间。
        let future = try fixture(pairedAtMs: now + 1_000)
        expectRejected(.clockAnomaly, "time: now before pairing", future.mac) { try sign(future.mac, .register) }
        check(ok("at pairing time", {
            try sign(future.mac, .register, nowMs: now + 1_000)
        }) != nil, "time: now equals pairing time is accepted")

        // 签名入口不读系统时钟：同一挑战在不同注入时间下结果不同。
        let issued = challenge(session: session)
        let envelope = try sign(mac, .register, challenge: issued, nowMs: now)
        expectRejected(.challengeExpired, "time: same challenge later", mac) {
            try sign(mac, .register, challenge: issued, nowMs: now + 15_000)
        }
        check(verifies(envelope, mac: mac.key, phone: mac.peerKey), "time: earlier signature stays valid")
    }

    // MARK: 对端核对

    static func peerChecks() throws {
        let (mac, _) = try fixture()
        let phoneKey = mac.peerKey

        expectRejected(.peerNotFound, "peer: unknown id", mac) { try sign(mac, .register, peerID: "phone-2") }
        expectRejected(.peerNotFound, "peer: malformed id", mac) { try sign(mac, .register, peerID: "phone 1") }
        expectRejected(.peerNotFound, "peer: empty id", mac) { try sign(mac, .register, peerID: "") }
        expectRejected(.peerKeyChanged, "peer: random fingerprint", mac) {
            try sign(mac, .register, fingerprint: randomKey().fingerprint)
        }
        expectRejected(.peerKeyChanged, "peer: empty fingerprint", mac) {
            try sign(mac, .register, fingerprint: Data())
        }
        expectRejected(.pairingChanged, "peer: pairedAt ahead", mac) {
            try sign(mac, .register, pairedAtMs: pairedAt + 1)
        }
        expectRejected(.pairingChanged, "peer: pairedAt behind", mac) {
            try sign(mac, .register, pairedAtMs: pairedAt - 1)
        }

        // 另一台设备的指纹不能拿来签。
        let other = randomKey()
        try mac.store.trust(peerID: "phone-2", name: "Other", key: other, pairedAtMs: pairedAt)
        expectRejected(.peerKeyChanged, "peer: another peer fingerprint", mac) {
            try sign(mac, .register, fingerprint: other.fingerprint)
        }
        check(ok("second peer", { try sign(mac, .register, peerID: "phone-2", fingerprint: other.fingerprint) }) != nil,
              "peer: second peer signs with its own record")

        // 撤销。
        try mac.store.revoke(peerID: "phone-1", atMs: now - 10)
        expectRejected(.peerRevoked, "peer: revoked", mac) { try sign(mac, .register) }
        expectRejected(.peerRevoked, "peer: revoked with correct pairing time", mac) {
            try sign(mac, .register, pairedAtMs: pairedAt)
        }

        // 撤销后用新钥重配：旧指纹、旧配对时间都不能再签。
        let rotated = randomKey()
        let repairedAt = now - 5
        try mac.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: repairedAt)
        expectRejected(.peerKeyChanged, "repair: old fingerprint", mac) { try sign(mac, .register) }
        expectRejected(.peerKeyChanged, "repair: old fingerprint with new pairing time", mac) {
            try sign(mac, .register, pairedAtMs: repairedAt)
        }
        expectRejected(.pairingChanged, "repair: new fingerprint with old pairing time", mac) {
            try sign(mac, .register, fingerprint: rotated.fingerprint)
        }
        guard let envelope = ok("repair: sign", {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: repairedAt)
        }) else { return }
        check(envelope.peerFingerprint == rotated.fingerprint && envelope.pairedAtMs == repairedAt,
              "repair: envelope carries the new generation")
        check(verifies(envelope, mac: mac.key, phone: rotated), "repair: signed against the rotated key")
        check(!verifies(envelope, mac: mac.key, phone: phoneKey), "repair: old key does not verify")

        // 同一把钥重配：指纹没变，但配对代次变了，旧 pairedAtMs 仍然拒绝。
        let againAt = now - 1
        try mac.store.revoke(peerID: "phone-1", atMs: now - 2)
        try mac.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: againAt)
        expectRejected(.pairingChanged, "repair: same key, previous generation", mac) {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: repairedAt)
        }
        check(ok("repair: same key, new generation", {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: againAt)
        }) != nil, "repair: same key with the new pairing time signs")

        // 撤销已在本进程生效但尚未写入：仍然拒绝，补写后仍拒绝。
        mac.storage.failSave = true
        expectError(.revocationNotSaved, "pending: revoke") {
            try mac.store.revoke(peerID: "phone-1", atMs: now)
        }
        expectRejected(.peerRevoked, "pending: unsaved revocation blocks signing", mac) {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: againAt)
        }
        expectError(.revocationNotSaved, "pending: repair while the revocation is unsaved") {
            try mac.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: now + 1)
        }
        mac.storage.failSave = false
        check(try mac.store.flushPendingRevocation(), "pending: flushed")
        expectRejected(.peerRevoked, "pending: revoked after flush", mac) {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: againAt)
        }
        expectError(.stalePairing, "pending: repair not later than the revocation") {
            try mac.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: now)
        }
        check(ok("pending: fresh pairing", {
            try mac.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: now + 1)
        }) != nil, "pending: repair later than the revocation is accepted")
        check(ok("pending: sign after fresh pairing", {
            try sign(mac, .register, fingerprint: rotated.fingerprint, pairedAtMs: now + 1, nowMs: now + 1)
        }) != nil, "pending: new generation signs")
    }

    // MARK: 本机密钥

    static func localKeyChecks() throws {
        let (mac, _) = try fixture()
        let storage = MemoryStorage()
        let store = try TrustedPeerStore(storage: storage)
        let peerKey = randomKey()
        try store.trust(peerID: "phone-1", name: "Peer", key: peerKey, pairedAtMs: pairedAt)

        func signer(_ backend: MemoryKeyBackend, pinned: DeviceKeyPublic) throws -> PresenceSigner {
            PresenceSigner(role: .mac, localKey: pinned,
                           key: try DeviceKey(label: label, store: DeviceKeyService(backend: backend)),
                           peers: store)
        }
        @discardableResult
        func attempt(_ signer: PresenceSigner) throws -> PresenceEnvelope {
            try signer.sign(operation: .register, peerID: "phone-1", peerFingerprint: peerKey.fingerprint,
                            pairedAtMs: pairedAt, challenge: challenge(), nowMs: now)
        }

        // 密钥不存在：拒绝，不创建。
        let empty = MemoryKeyBackend()
        let missing = try signer(empty, pinned: randomKey())
        expectError(.localKeyMissing, "key: missing") { try attempt(missing) }
        check(empty.generateCount == 0 && empty.signCount == 0, "key: missing creates nothing and signs nothing")

        // 查找报错、多把匹配：都拒绝，不创建。
        let denied = MemoryKeyBackend()
        _ = try DeviceKeyService(backend: denied).create(label: label)
        denied.lookupError = .permissionDenied
        expectError(.localKeyUnavailable, "key: permission denied") { try attempt(try signer(denied, pinned: randomKey())) }
        check(denied.generateCount == 1, "key: denied does not create")

        let ambiguous = MemoryKeyBackend()
        _ = try DeviceKeyService(backend: ambiguous).create(label: label)
        ambiguous.ambiguous = true
        expectError(.localKeyUnavailable, "key: ambiguous") { try attempt(try signer(ambiguous, pinned: randomKey())) }
        check(ambiguous.generateCount == 1 && ambiguous.signCount == 0, "key: ambiguous does not create or sign")

        // 读到的钥与固定的本机公钥不符。
        let present = MemoryKeyBackend()
        let created = try DeviceKeyService(backend: present).create(label: label)
        expectError(.localKeyChanged, "key: pinned public key differs") {
            try attempt(try signer(present, pinned: randomKey()))
        }
        check(present.signCount == 0, "key: mismatch does not sign")
        check(try attempt(try signer(present, pinned: created)).role == .mac, "key: pinned public key matches")
        _ = try attempt(try signer(present, pinned: created))

        // 签名时密钥消失或签名失败。
        let vanishing = MemoryKeyBackend()
        let vanishingKey = try DeviceKeyService(backend: vanishing).create(label: label)
        vanishing.vanishOnSign = true
        expectError(.localKeyMissing, "key: gone at signing time") {
            try attempt(try signer(vanishing, pinned: vanishingKey))
        }
        check(vanishing.generateCount == 1, "key: gone at signing time does not create a replacement")

        let failing = MemoryKeyBackend()
        let failingKey = try DeviceKeyService(backend: failing).create(label: label)
        failing.signError = .signingFailed(-25_300)
        expectError(.localKeyUnavailable, "key: signing failed") { try attempt(try signer(failing, pinned: failingKey)) }
        check(failing.generateCount == 1, "key: signing failure does not create a replacement")

        // 本机钥与对端是同一把：拒绝。
        let selfBackend = MemoryKeyBackend()
        let selfPinned = try DeviceKeyService(backend: selfBackend).create(label: label)
        let mirrored = try TrustedPeerStore(storage: MemoryStorage())
        try mirrored.trust(peerID: "phone-1", name: "Peer", key: selfPinned, pairedAtMs: pairedAt)
        let mirroredSigner = PresenceSigner(role: .mac, localKey: selfPinned,
                                           key: try DeviceKey(label: label, store: DeviceKeyService(backend: selfBackend)),
                                           peers: mirrored)
        expectError(.peerKeyChanged, "key: peer holds the local key") {
            _ = try mirroredSigner.sign(operation: .register, peerID: "phone-1",
                                    peerFingerprint: selfPinned.fingerprint, pairedAtMs: pairedAt,
                                    challenge: challenge(), nowMs: now)
        }
        check(selfBackend.signCount == 0, "key: self pairing does not sign")

        // 签名不写可信记录。
        let saves = storage.saveCount
        _ = try attempt(try signer(present, pinned: created))
        check(storage.saveCount == saves, "key: signing does not write the trust store")
        check(mac.backend.generateCount == 1, "key: fixture created exactly one key")
    }

    // MARK: 可信记录读取失败

    static func storeFailures() throws {
        let (mac, _) = try fixture()

        mac.storage.failLoad = true
        expectRejected(.trustStoreUnavailable, "store: load failure", mac) { try sign(mac, .register) }
        mac.storage.failLoad = false

        mac.storage.replace(Data(repeating: 0x41, count: 64))
        expectRejected(.trustStoreUnavailable, "store: corrupt content", mac) { try sign(mac, .register) }

        mac.storage.replace(nil)
        expectRejected(.trustStoreUnavailable, "store: record removed externally", mac) { try sign(mac, .register) }

        // 读不出可信记录时不去创建，也不回退到空表。
        check(mac.backend.generateCount == 1 && mac.backend.signCount == 0, "store: no key created, nothing signed")
    }

    // MARK: 临时目录文件后端

    static func fileBacked() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("presence-check-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = root.appendingPathComponent("store", isDirectory: true)
        let peerKey = randomKey()
        let backend = MemoryKeyBackend()
        let localKey = try DeviceKeyService(backend: backend).create(label: label)
        let deviceKey = try DeviceKey(label: label, store: DeviceKeyService(backend: backend))

        let storage = try PrivateFileTrustedPeerStorage(directory: directory)
        let store = try TrustedPeerStore(storage: storage)
        try store.trust(peerID: "phone-1", name: "Peer", key: peerKey, pairedAtMs: pairedAt)
        let signer = PresenceSigner(role: .mac, localKey: localKey, key: deviceKey, peers: store)
        @discardableResult
        func attempt(fingerprint: Data = peerKey.fingerprint, pairedAtMs: Int64 = pairedAt) throws -> PresenceEnvelope {
            try signer.sign(operation: .register, peerID: "phone-1", peerFingerprint: fingerprint,
                            pairedAtMs: pairedAtMs, challenge: challenge(), nowMs: now)
        }

        guard let envelope = ok("file: sign", { try attempt() }) else { return }
        check(verifies(envelope, mac: localKey, phone: peerKey), "file: signature verifies")
        let entries = ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []).sorted()
        check(entries == [".trusted-peers.bin.lock", "trusted-peers.bin"], "file: only the store files exist")
        let before = try Data(contentsOf: directory.appendingPathComponent("trusted-peers.bin"))

        // 另一个实例撤销后，本签名入口立即拒绝，不依赖内存里的旧快照。
        let other = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: directory))
        try other.revoke(peerID: "phone-1", atMs: now - 10)
        expectError(.peerRevoked, "file: revoked by another instance") { try attempt() }

        let rotated = randomKey()
        try other.repair(peerID: "phone-1", name: "Peer", key: rotated, pairedAtMs: now - 5)
        expectError(.peerKeyChanged, "file: rotated by another instance") { try attempt() }
        expectError(.pairingChanged, "file: previous generation") {
            try attempt(fingerprint: rotated.fingerprint)
        }
        check(ok("file: new generation", {
            try attempt(fingerprint: rotated.fingerprint, pairedAtMs: now - 5)
        }) != nil, "file: new generation signs")
        let after = try Data(contentsOf: directory.appendingPathComponent("trusted-peers.bin"))
        check(before != after, "file: store content changed only through the store")
        check(backend.generateCount == 1, "file: no key created")
        check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("presence").path),
              "file: nothing written outside the store directory")
    }
    // MARK: 已配对路由登记

    static func enrollmentChecks() throws {
        check(EnrollmentRules.messagePrefix == "vcdirect-enroll/1/", "enroll: domain")
        check(EnrollmentRules.challengeLifetimeMs == 15_000, "enroll: challenge lifetime")
        check(EnrollmentRules.message(for: .agree) == Data("vcdirect-enroll/1/agree".utf8), "enroll: agree bytes")
        check(EnrollmentRules.message(for: .poll) == Data("vcdirect-enroll/1/poll".utf8), "enroll: poll bytes")
        check(EnrollmentRules.Action.allCases == [.agree, .poll], "enroll: actions")
        for action in EnrollmentRules.Action.allCases {
            for operation in PresenceOperation.allCases {
                check(EnrollmentRules.message(for: action) != PresenceRules.message(for: operation),
                      "enroll: \(action) differs from presence \(operation)")
            }
        }

        let (mac, phone) = try fixture()
        func ticket(offsetMs: Int64 = EnrollmentRules.challengeLifetimeMs,
                    session: String? = nil) -> EnrollmentChallenge {
            EnrollmentChallenge(session: session ?? hexSession(), expiresAtMs: now + offsetMs)
        }
        @discardableResult
        func enroll(_ side: Side, _ action: EnrollmentRules.Action, peerID: String? = nil, fingerprint: Data? = nil,
                    pairedAtMs: Int64? = nil, challenge: EnrollmentChallenge? = nil,
                    nowMs: Int64 = now) throws -> EnrollmentEnvelope {
            try side.signer.signEnrollment(action: action, peerID: peerID ?? side.peerID,
                                           peerFingerprint: fingerprint ?? side.peerKey.fingerprint,
                                           pairedAtMs: pairedAtMs ?? side.pairedAtMs,
                                           challenge: challenge ?? ticket(), nowMs: nowMs)
        }
        func verifies(_ envelope: EnrollmentEnvelope, mac macKey: DeviceKeyPublic, phone phoneKey: DeviceKeyPublic,
                      role: PresenceRole? = nil, session: String? = nil, expiresAtMs: Int64? = nil,
                      message: Data? = nil) -> Bool {
            let role = role ?? envelope.role
            guard let input = try? SignalInput.encode(role: role.signalRole, mac: macKey, phone: phoneKey,
                                                      session: session ?? envelope.session,
                                                      expiresAt: UInt64(expiresAtMs ?? envelope.expiresAtMs),
                                                      message: message ?? envelope.message) else {
                return false
            }
            return (role == .mac ? macKey : phoneKey).verify(envelope.signature, for: input)
        }

        // 两端都可以签 agree 和 poll；签名覆盖双方公钥、挑战、期限和精确消息。
        for (side, other) in [(mac, phone), (phone, mac)] {
            for action in EnrollmentRules.Action.allCases {
                let session = hexSession()
                let issued = ticket(session: session)
                let name = "\(side.role) enroll \(action)"
                guard let envelope = ok("\(name): sign", { try enroll(side, action, challenge: issued) }) else {
                    continue
                }
                check(envelope.protocolID == "vcdirect/1", "\(name): protocol")
                check(envelope.role == side.role && envelope.action == action, "\(name): role and action")
                check(envelope.session == session && envelope.expiresAtMs == now + 15_000, "\(name): challenge bound")
                check(envelope.message == EnrollmentRules.message(for: action), "\(name): exact message")
                check(envelope.peerID == side.peerID && envelope.peerFingerprint == side.peerKey.fingerprint
                        && envelope.pairedAtMs == side.pairedAtMs, "\(name): context")
                check((8...72).contains(envelope.signature.count), "\(name): signature size")
                check(verifies(envelope, mac: mac.key, phone: phone.key), "\(name): signature verifies")
                check(!verifies(envelope, mac: mac.key, phone: phone.key, role: other.role),
                      "\(name): other role does not verify")
                check(!verifies(envelope, mac: mac.key, phone: phone.key, session: hexSession()),
                      "\(name): other session does not verify")
                check(!verifies(envelope, mac: mac.key, phone: phone.key, expiresAtMs: envelope.expiresAtMs + 1),
                      "\(name): other deadline does not verify")
                let otherAction: EnrollmentRules.Action = action == .agree ? .poll : .agree
                check(!verifies(envelope, mac: mac.key, phone: phone.key, message: EnrollmentRules.message(for: otherAction)),
                      "\(name): other action does not verify")
                check(!verifies(envelope, mac: mac.key, phone: phone.key, message: PresenceRules.message(for: .register)),
                      "\(name): presence message does not verify")
                check(!verifies(envelope, mac: phone.key, phone: mac.key), "\(name): swapped keys do not verify")
                // 登记签名不能当作 presence 签名使用。
                let presenceInput = try? SignalInput.encode(role: side.role.signalRole, mac: mac.key, phone: phone.key,
                                                            session: envelope.session,
                                                            expiresAt: UInt64(envelope.expiresAtMs),
                                                            message: PresenceRules.message(for: .register))
                let own = side.role == .mac ? mac.key : phone.key
                check(presenceInput.map { !own.verify(envelope.signature, for: $0) } == true,
                      "\(name): not a presence signature")
            }
        }

        // 挑战格式和时限：被拒绝时不签名。
        let valid = hexSession()
        for bad in ["", String(valid.dropLast()), valid + "0", valid.uppercased(), " " + valid] {
            expectRejected(.invalidChallenge, "enroll: bad session", mac) {
                try enroll(mac, .agree, challenge: ticket(session: bad))
            }
        }
        expectRejected(.challengeExpired, "enroll: expires now", mac) {
            try enroll(mac, .agree, challenge: ticket(offsetMs: 0))
        }
        expectRejected(.challengeExpired, "enroll: expired", phone) {
            try enroll(phone, .poll, challenge: ticket(offsetMs: -1))
        }
        expectRejected(.clockAnomaly, "enroll: lifetime too long", phone) {
            try enroll(phone, .poll, challenge: ticket(offsetMs: 15_001))
        }
        expectRejected(.clockAnomaly, "enroll: clock before pairing", mac) {
            try enroll(mac, .agree, nowMs: pairedAt - 1)
        }
        expectRejected(.clockAnomaly, "enroll: invalid clock", mac) { try enroll(mac, .agree, nowMs: -1) }
        check(ok("enroll: lifetime boundary", { try enroll(mac, .agree, challenge: ticket(offsetMs: 15_000)) }) != nil,
              "enroll: 15000 ms accepted")

        // 身份和记录代次。
        expectRejected(.peerNotFound, "enroll: unknown id", mac) { try enroll(mac, .agree, peerID: "phone-2") }
        expectRejected(.peerNotFound, "enroll: malformed id", phone) { try enroll(phone, .poll, peerID: "mac 1") }
        expectRejected(.peerKeyChanged, "enroll: random fingerprint", mac) {
            try enroll(mac, .agree, fingerprint: randomKey().fingerprint)
        }
        expectRejected(.pairingChanged, "enroll: pairedAt ahead", mac) { try enroll(mac, .agree, pairedAtMs: pairedAt + 1) }
        expectRejected(.pairingChanged, "enroll: pairedAt behind", phone) { try enroll(phone, .poll, pairedAtMs: pairedAt - 1) }

        // 本机密钥：不存在或与固定公钥不符都拒绝，不创建、不签名。
        let storage = MemoryStorage()
        let store = try TrustedPeerStore(storage: storage)
        let peerKey = randomKey()
        try store.trust(peerID: "phone-1", name: "Peer", key: peerKey, pairedAtMs: pairedAt)
        func signer(_ backend: MemoryKeyBackend, pinned: DeviceKeyPublic) throws -> PresenceSigner {
            PresenceSigner(role: .mac, localKey: pinned,
                           key: try DeviceKey(label: label, store: DeviceKeyService(backend: backend)),
                           peers: store)
        }
        @discardableResult
        func attempt(_ signer: PresenceSigner, _ action: EnrollmentRules.Action = .agree) throws -> EnrollmentEnvelope {
            try signer.signEnrollment(action: action, peerID: "phone-1", peerFingerprint: peerKey.fingerprint,
                                      pairedAtMs: pairedAt, challenge: ticket(), nowMs: now)
        }
        let empty = MemoryKeyBackend()
        expectError(.localKeyMissing, "enroll key: missing") { try attempt(try signer(empty, pinned: randomKey())) }
        check(empty.generateCount == 0 && empty.signCount == 0, "enroll key: missing creates nothing and signs nothing")
        let present = MemoryKeyBackend()
        let created = try DeviceKeyService(backend: present).create(label: label)
        expectError(.localKeyChanged, "enroll key: pinned public key differs") {
            try attempt(try signer(present, pinned: randomKey()))
        }
        check(present.signCount == 0, "enroll key: mismatch does not sign")
        check(try attempt(try signer(present, pinned: created), .poll).role == .mac, "enroll key: pinned public key matches")

        // 撤销后不能签；重新配对后旧指纹和旧代次都不能签。
        let (owner, _) = try fixture()
        try owner.store.revoke(peerID: "phone-1", atMs: now - 10)
        expectRejected(.peerRevoked, "enroll: revoked", owner) { try enroll(owner, .agree) }
        let rotated = randomKey()
        let repairedAt = now - 5
        try owner.store.repair(peerID: "phone-1", name: "Phone", key: rotated, pairedAtMs: repairedAt)
        expectRejected(.peerKeyChanged, "enroll repair: old fingerprint", owner) { try enroll(owner, .agree) }
        expectRejected(.pairingChanged, "enroll repair: new fingerprint with old pairing time", owner) {
            try enroll(owner, .agree, fingerprint: rotated.fingerprint)
        }
        guard let envelope = ok("enroll repair: sign", {
            try enroll(owner, .poll, fingerprint: rotated.fingerprint, pairedAtMs: repairedAt)
        }) else { return }
        check(verifies(envelope, mac: owner.key, phone: rotated), "enroll repair: signed against the rotated key")
        check(!verifies(envelope, mac: owner.key, phone: owner.peerKey), "enroll repair: old key does not verify")
    }
}
