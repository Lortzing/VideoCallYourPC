import Foundation
import Network
import CryptoKit

// runWithEnrollment 的合成回环检查：内存软件密钥、临时目录、127.0.0.1 和 ::1 随机端口。
// 不读真实钥匙串，不联网，不打印会话号、期限、路由、指纹或密钥；失败只报固定阶段名。
// 核对码只在进程内通过独立的内存通道比对，不进入协议。
// 编译：swiftc -DLOOPBACK -parse-as-library native/{Link,DeviceKey,TrustedPeers,PairingWire,PairingHandshake,PairingRegistration,PairingTransport,PairingSession}.swift \
//   test/EnrollmentHandoffCheck.swift -o .local/phase1-apple/enrollment-handoff/check

@main
struct EnrollmentHandoffCheck {
    enum Failure: Error { case mismatch, timeout }

    static let now: Int64 = 1_800_000_000_000
    static let session = String(repeating: "ab", count: 32)
    static let ticket = PairingSession.Ticket(session: session, expiresAtMs: now + 15_000)

    final class Box<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value

        init(_ value: Value) { stored = value }

        var value: Value {
            get { lock.withLock { stored } }
            set { lock.withLock { stored = newValue } }
        }
    }

    /// 内存软件密钥，不接触钥匙串。
    struct MemoryKeyStore: DeviceKeyStore {
        let key: P256.Signing.PrivateKey

        func create(label: String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }
        func load(label: String) throws -> DeviceKeyPublic {
            DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        }
        func sign(label: String, data: Data) throws -> Data {
            try key.signature(for: data).derRepresentation
        }
    }

    struct Rig {
        let root: URL
        let macStore: TrustedPeerStore
        let phoneStore: TrustedPeerStore
        let mac: P256.Signing.PrivateKey
        let phone: P256.Signing.PrivateKey
        let macPub: DeviceKeyPublic
        let phonePub: DeviceKeyPublic
    }

    struct Options {
        var address = "127.0.0.1"
        /// Mac 亮出核对码后、确认前的等待：让手机的 accept 先到。
        var macDelay: Duration = .zero
        /// 手机看到核对码后、确认前的等待：让 Mac 的 accept 先到。
        var phoneDelay: Duration = .zero
        var macNow: Int64 = EnrollmentHandoffCheck.now
        var phoneNow: Int64 = EnrollmentHandoffCheck.now
        var provider: (@Sendable (TrustedPeer) async throws -> PairingSession.Ticket)?
        var timeout: TimeInterval = 1
        /// 手机在确认时直接拒绝。
        var phoneRejects = false
        /// Mac 在确认时直接拒绝。
        var macRejects = false
        /// 手机确认后过这么久被取消：模拟对端在等待确认期间断开。
        var phoneCancelAfter: Duration?
    }

    struct Outcome {
        let mac: Result<PairingSession.Enrollment, Error>
        let phone: Result<PairingSession.Enrollment, Error>
        let providerPeer: TrustedPeer?
    }

    static func rig() throws -> Rig {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("enrollment-handoff-" + UUID().uuidString)
        let macStore = try TrustedPeerStore(
            storage: try PrivateFileTrustedPeerStorage(directory: root.appendingPathComponent("mac")))
        let phoneStore = try TrustedPeerStore(
            storage: try PrivateFileTrustedPeerStorage(directory: root.appendingPathComponent("phone")))
        let mac = P256.Signing.PrivateKey()
        let phone = P256.Signing.PrivateKey()
        return Rig(root: root, macStore: macStore, phoneStore: phoneStore, mac: mac, phone: phone,
                   macPub: DeviceKeyPublic(x963: mac.publicKey.x963Representation)!,
                   phonePub: DeviceKeyPublic(x963: phone.publicKey.x963Representation)!)
    }

    static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    static func handoff(_ result: Result<PairingSession.Enrollment, Error>) throws -> PairingSession.Handoff {
        switch result {
        case .success(let enrollment): return enrollment.handoff
        case .failure: throw Failure.mismatch
        }
    }

    static func enrollment(_ result: Result<PairingSession.Enrollment, Error>) throws -> PairingSession.Enrollment {
        switch result {
        case .success(let enrollment): return enrollment
        case .failure: throw Failure.mismatch
        }
    }

    /// 只描述状态，不打印会话号、期限或任何输入。
    static func describe(_ result: Result<PairingSession.Enrollment, Error>) -> String {
        switch result {
        case .success(let enrollment):
            switch enrollment.handoff {
            case .delivered: return "delivered"
            case .unavailable(let reason): return "unavailable(\(reason.rawValue))"
            }
        case .failure(let error): return "failure(\(type(of: error)))"
        }
    }

    /// 手机没有收到帧：等待超时，或对端先结束导致通道关闭。
    static func lost(_ handoff: PairingSession.Handoff) -> Bool {
        handoff == .unavailable(.timedOut) || handoff == .unavailable(.receiveFailed)
    }

    static func refused(_ result: Result<PairingSession.Enrollment, Error>) -> Bool {
        if case .failure(let error) = result, case PairingSession.Failure.refused = error { return true }
        return false
    }

    /// 一轮：Mac 监听，手机连接；两端各自完成握手、确认、登记和交接。
    static func round(_ rig: Rig, _ options: Options) async throws -> Outcome {
        let invite = try PairingInvite(address: options.address)
        let server = PairingTransport(invite, role: .mac)
        let client = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
        defer { server.close(); client.close() }
        let (ports, ready) = AsyncStream<NWEndpoint.Port>.makeStream()
        let (codes, compare) = AsyncStream<String>.makeStream()
        let seen = Box<TrustedPeer?>(nil)
        // 记录 provider 收到的已登记对端。
        var provider: (@Sendable (TrustedPeer) async throws -> PairingSession.Ticket)?
        if let source = options.provider {
            provider = { peer in
                seen.value = peer
                return try await source(peer)
            }
        }
        let host = Task { () throws -> PairingSession.Enrollment in
            defer { ready.finish(); compare.finish() }
            try await server.listen(on: .any, timeout: 6) { port in ready.yield(port) }
            return try await PairingSession.exchangeWithEnrollment(
                server, key: rig.macPub, signer: { try rig.mac.signature(for: $0).derRepresentation },
                store: rig.macStore, name: "Phone", nowMs: { options.macNow }, provider: provider,
                timeout: options.timeout) { digits in
                    compare.yield(digits)
                    if options.macDelay > .zero { try await Task.sleep(for: options.macDelay) }
                    return options.macRejects ? nil : digits
                }
        }
        var iterator = ports.makeAsyncIterator()
        guard let port = await iterator.next() else {
            host.cancel()
            throw Failure.timeout
        }
        try client.connect(port: port)
        let mobile = Task { () throws -> PairingSession.Enrollment in
            try await PairingSession.exchangeWithEnrollment(
                client, key: rig.phonePub, signer: { try rig.phone.signature(for: $0).derRepresentation },
                store: rig.phoneStore, name: "Mac", nowMs: { options.phoneNow },
                timeout: options.timeout) { digits in
                    var expected = codes.makeAsyncIterator()
                    guard await expected.next() == digits else { throw Failure.mismatch }
                    if options.phoneDelay > .zero { try await Task.sleep(for: options.phoneDelay) }
                    return options.phoneRejects ? nil : digits
                }
        }
        if let delay = options.phoneCancelAfter {
            try? await Task.sleep(for: delay)
            mobile.cancel()
        }
        let mac = await host.result
        let phone = await mobile.result
        return Outcome(mac: mac, phone: phone, providerPeer: seen.value)
    }

    // MARK: 入口

    static func main() async {
        let stages: [(String, () async throws -> Void)] = [
            ("frame", frame),
            ("delivered", delivered),
            ("repeat", repeated),
            ("provider", providerFailures),
            ("ticket", invalidTickets),
            ("clock", phoneClock),
            ("reject", reject),
            ("disconnect", disconnect),
            ("ordinary", ordinary),
        ]
        for (name, stage) in stages {
            do {
                try await stage()
                print("EnrollmentHandoff \(name) passed")
            } catch {
                print("EnrollmentHandoff \(name) failed: \(type(of: error))")
                exit(1)
            }
        }
        print("EnrollmentHandoff synthetic checks passed")
    }

    // MARK: 帧

    static func frame() async throws {
        let encoded = PairingSession.encode(ticket)
        guard encoded == Data("VCER1|\(session)|\(now + 15_000)".utf8),
              PairingSession.decode(encoded!) == ticket else { throw Failure.mismatch }
        guard PairingSession.encode(PairingSession.Ticket(session: session, expiresAtMs: 1))
                == Data("VCER1|\(session)|1".utf8) else { throw Failure.mismatch }
        // 期限边界：必须 now < 期限 <= now + 15000。
        guard PairingSession.isLive(ticket, now: now), PairingSession.isLive(ticket, now: now + 1),
              !PairingSession.isLive(ticket, now: now + 15_000), !PairingSession.isLive(ticket, now: now - 1),
              !PairingSession.isLive(ticket, now: -1),
              PairingSession.isLive(PairingSession.Ticket(session: session, expiresAtMs: now + 1), now: now),
              !PairingSession.isLive(PairingSession.Ticket(session: session, expiresAtMs: now + 15_001), now: now),
              !PairingSession.isLive(PairingSession.Ticket(session: session, expiresAtMs: now), now: now)
        else { throw Failure.mismatch }
        let upper = session.uppercased()
        let bad: [Data] = [
            Data(),
            Data("VCER1|".utf8),
            Data("VCER1|\(session)|".utf8),
            Data("VCER1|\(session)|0".utf8),
            Data("VCER1|\(session)|01".utf8),
            Data("VCER1|\(session)|-1".utf8),
            Data("VCER1|\(session)|+1".utf8),
            Data("VCER1|\(session)|1.5".utf8),
            Data("VCER1|\(session)| 1".utf8),
            Data("VCER1|\(session)|1 ".utf8),
            Data("VCER1|\(session)|1|2".utf8),
            Data(("VCER1|\(session)|" + String(repeating: "9", count: 19)).utf8),
            Data("VCER1|\(session.dropLast())|\(now + 15_000)".utf8),
            Data("VCER1|\(session)0|\(now + 15_000)".utf8),
            Data("VCER1|\(upper)|\(now + 15_000)".utf8),
            Data("VCER1|\(session)|\(now + 15_000)\n".utf8),
            Data("vcer1|\(session)|\(now + 15_000)".utf8),
            Data("VCER2|\(session)|\(now + 15_000)".utf8),
            Data("VCER1\(session)|\(now + 15_000)".utf8),
            Data(" VCER1|\(session)|\(now + 15_000)".utf8),
        ]
        for bytes in bad where PairingSession.decode(bytes) != nil { throw Failure.mismatch }
        guard PairingSession.encode(PairingSession.Ticket(session: upper, expiresAtMs: now + 1)) == nil,
              PairingSession.encode(PairingSession.Ticket(session: "", expiresAtMs: now + 1)) == nil,
              PairingSession.encode(PairingSession.Ticket(session: session, expiresAtMs: 0)) == nil,
              PairingSession.encode(PairingSession.Ticket(session: session, expiresAtMs: -5)) == nil
        else { throw Failure.mismatch }
    }

    // MARK: 交接成功

    static func delivered() async throws {
        for address in ["127.0.0.1", "::1"] {
            for (label, options) in [("simultaneous", Options()),
                                     ("phone-first", Options(macDelay: .milliseconds(150))),
                                     ("mac-first", Options(phoneDelay: .milliseconds(150)))] {
                let rig = try rig()
                defer { try? FileManager.default.removeItem(at: rig.root) }
                var options = options
                options.address = address
                options.provider = { _ in ticket }
                let outcome = try await round(rig, options)
                let mac = try enrollment(outcome.mac)
                let phone = try enrollment(outcome.phone)
                guard mac.handoff == .delivered(ticket), phone.handoff == .delivered(ticket),
                      mac.ticket == ticket, phone.ticket == ticket,
                      mac.routeAvailable, phone.routeAvailable else { throw Failure.mismatch }
                guard outcome.providerPeer?.peerID == hex(rig.phonePub.fingerprint),
                      mac.peer.key == rig.phonePub, phone.peer.key == rig.macPub,
                      try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
                else { throw Failure.mismatch }
                _ = label
            }
        }
    }

    /// 反复交换，确认任何确认顺序下交接帧都不会被确认阶段的监听预读吃掉。
    static func repeated() async throws {
        for (macDelay, phoneDelay) in [(Duration.zero, Duration.zero), (.milliseconds(5), .zero),
                                        (.zero, .milliseconds(5))] {
            for _ in 0..<15 {
                let rig = try rig()
                defer { try? FileManager.default.removeItem(at: rig.root) }
                var options = Options(macDelay: macDelay, phoneDelay: phoneDelay)
                options.provider = { _ in ticket }
                let outcome = try await round(rig, options)
                guard try handoff(outcome.mac) == .delivered(ticket),
                      try handoff(outcome.phone) == .delivered(ticket),
                      try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
                else { throw Failure.mismatch }
            }
        }
    }

    // MARK: provider 失败、超时、缺失

    static func providerFailures() async throws {
        struct ProviderError: Error {}

        // provider 抛错：Mac 标记路由不可用，手机等不到帧超时；两端都已入库。
        var rig = try rig()
        var options = Options()
        options.provider = { _ in throw ProviderError() }
        var started = Date()
        var outcome = try await round(rig, options)
        guard try handoff(outcome.mac) == .unavailable(.providerFailed),
              lost(try handoff(outcome.phone)),
              Date().timeIntervalSince(started) < 4,
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1,
              try rig.macStore.trustedPeers().first?.key == rig.phonePub
        else { throw Failure.mismatch }
        try? FileManager.default.removeItem(at: rig.root)

        // Mac 没有 provider：不发送任何帧。
        rig = try Self.rig()
        options = Options()
        outcome = try await round(rig, options)
        guard try handoff(outcome.mac) == .unavailable(.providerFailed),
              lost(try handoff(outcome.phone)),
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
        else { throw Failure.mismatch }
        try? FileManager.default.removeItem(at: rig.root)

        // provider 超过时限：Mac 在时限内返回并取消 provider；手机等不到帧。
        rig = try Self.rig()
        options = Options()
        options.timeout = 0.3
        let cancelled = Box(false)
        options.provider = { _ in
            do { try await Task.sleep(for: .seconds(5)) }
            catch { cancelled.value = true; throw error }
            return ticket
        }
        started = Date()
        outcome = try await round(rig, options)
        let elapsed = Date().timeIntervalSince(started)
        guard try handoff(outcome.mac) == .unavailable(.providerTimedOut), elapsed < 2, cancelled.value,
              lost(try handoff(outcome.phone)),
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
        else { throw Failure.mismatch }
        try? FileManager.default.removeItem(at: rig.root)
    }

    // MARK: provider 给出的挑战不合法

    static func invalidTickets() async throws {
        let bad: [PairingSession.Ticket] = [
            PairingSession.Ticket(session: session.uppercased(), expiresAtMs: now + 15_000),
            PairingSession.Ticket(session: String(session.dropLast()), expiresAtMs: now + 15_000),
            PairingSession.Ticket(session: session, expiresAtMs: now),
            PairingSession.Ticket(session: session, expiresAtMs: now + 15_001),
            PairingSession.Ticket(session: session, expiresAtMs: now - 1),
            PairingSession.Ticket(session: session, expiresAtMs: 0),
        ]
        for ticket in bad {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var options = Options()
            options.provider = { _ in ticket }
            let outcome = try await round(rig, options)
            // 不合法的挑战不会发出去：手机收不到帧。
            guard try handoff(outcome.mac) == .unavailable(.invalidFrame),
                  lost(try handoff(outcome.phone)),
                  try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
            else { throw Failure.mismatch }
        }
        // Mac 的时钟无效时不发送。
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        var options = Options()
        options.macNow = -1
        options.provider = { _ in ticket }
        let outcome = try await round(rig, options)
        guard try handoff(outcome.mac) == .unavailable(.invalidFrame),
              lost(try handoff(outcome.phone))
        else { throw Failure.mismatch }
    }

    // MARK: 手机用自己的时钟再核对一次

    static func phoneClock() async throws {
        for (phoneNow, expected) in [(now + 1, PairingSession.Handoff.delivered(ticket)),
                                     (now + 15_000, PairingSession.Handoff.unavailable(.invalidFrame)),
                                     (now - 1, PairingSession.Handoff.unavailable(.invalidFrame)),
                                     (-1, PairingSession.Handoff.unavailable(.invalidFrame))] {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var options = Options()
            options.phoneNow = phoneNow
            options.provider = { _ in ticket }
            let outcome = try await round(rig, options)
            guard try handoff(outcome.mac) == .delivered(ticket),
                  try handoff(outcome.phone) == expected,
                  try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
            else { throw Failure.mismatch }
        }
    }

    // MARK: 确认阶段：拒绝或断开立即退出，不入库

    static func reject() async throws {
        // 两个方向各一次：手机拒绝，或 Mac 拒绝。
        for phoneRejects in [true, false] {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var options = Options()
            options.provider = { _ in ticket }
            options.phoneRejects = phoneRejects
            options.macRejects = !phoneRejects
            // 拒绝的一方立刻决定；另一方在确认前停一下，保证拒绝先到。
            options.macDelay = phoneRejects ? .milliseconds(100) : .zero
            options.phoneDelay = phoneRejects ? .zero : .milliseconds(100)
            let started = Date()
            let outcome = try await round(rig, options)
            let elapsed = Date().timeIntervalSince(started)
            // 一端拒绝：另一端两秒内以 refused 结束；被拒绝的一方自己拒绝后也以 refused 结束。
            guard refused(outcome.mac), refused(outcome.phone), elapsed < 2,
                  try rig.macStore.count() == 0, try rig.phoneStore.count() == 0,
                  outcome.providerPeer == nil
            else { throw Failure.mismatch }
        }
    }

    static func disconnect() async throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        var options = Options()
        options.provider = { _ in ticket }
        // Mac 亮出核对码后一直等本端确认；手机确认后被取消，通道关闭。
        options.macDelay = .seconds(5)
        options.phoneCancelAfter = .milliseconds(200)
        let started = Date()
        let outcome = try await round(rig, options)
        let elapsed = Date().timeIntervalSince(started)
        guard case .failure = outcome.mac, elapsed < 2,
              try rig.macStore.count() == 0, try rig.phoneStore.count() == 0,
              outcome.providerPeer == nil
        else { throw Failure.mismatch }
    }

    // MARK: 普通配对不受影响

    static func ordinary() async throws {
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let invite = try PairingInvite(address: "127.0.0.1")
        let server = PairingTransport(invite, role: .mac)
        let client = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
        defer { server.close(); client.close() }
        let (ports, ready) = AsyncStream<NWEndpoint.Port>.makeStream()
        let (codes, compare) = AsyncStream<String>.makeStream()
        let host = Task { () throws -> TrustedPeer in
            defer { ready.finish(); compare.finish() }
            try await server.listen(on: .any, timeout: 6) { port in ready.yield(port) }
            return try await PairingSession.exchange(
                server, key: rig.macPub, signer: { try rig.mac.signature(for: $0).derRepresentation },
                store: rig.macStore, name: "Phone") { digits in
                    compare.yield(digits)
                    return digits
                }
        }
        var iterator = ports.makeAsyncIterator()
        guard let port = await iterator.next() else { throw Failure.timeout }
        try client.connect(port: port)
        let mobile = try await PairingSession.run(
            client, key: try DeviceKey(label: "synthetic", store: MemoryKeyStore(key: rig.phone)),
            store: rig.phoneStore, name: "Mac") { digits in
                var expected = codes.makeAsyncIterator()
                guard await expected.next() == digits else { throw Failure.mismatch }
                return digits
            }
        let desktop = try await host.value
        guard desktop.key == rig.phonePub, mobile.key == rig.macPub,
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1 else { throw Failure.mismatch }
        // 登记交接的时限必须有限且为正。
        for timeout in [0.0, -1.0, Double.nan, Double.infinity, PairingTransport.messageTimeout + 1] as [TimeInterval] {
            do {
                _ = try await PairingSession.exchangeWithEnrollment(
                    client, key: rig.phonePub, signer: { try rig.phone.signature(for: $0).derRepresentation },
                    store: rig.phoneStore, name: "Mac", nowMs: { now }, timeout: timeout) { _ in nil }
                throw Failure.mismatch
            } catch PairingSession.Failure.invalidTimeout {}
        }
    }
}
