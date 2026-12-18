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

    /// 手机没有收到帧：等待超时，或对端先结束导致通道关闭。
    static func lost(_ handoff: PairingSession.Handoff) -> Bool {
        handoff == .unavailable(.timedOut) || handoff == .unavailable(.receiveFailed)
    }

    /// Mac 没有报送达：没等到确认、通道关闭，或确认与这一帧不匹配。
    static func notDelivered(_ handoff: PairingSession.Handoff) -> Bool {
        handoff == .unavailable(.timedOut) || handoff == .unavailable(.receiveFailed)
            || handoff == .unavailable(.invalidFrame)
    }

    static func isFailure(_ error: Error, _ expected: PairingSession.Failure) -> Bool {
        switch (expected, error) {
        case (.refused, PairingSession.Failure.refused),
             (.unexpectedStep, PairingSession.Failure.unexpectedStep),
             (.invalidTimeout, PairingSession.Failure.invalidTimeout),
             (.invalidConfirmation, PairingSession.Failure.invalidConfirmation):
            return true
        default:
            return false
        }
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

    // MARK: 测试用的手机端

    enum FinalPlan { case valid, wrongKey, garbage, silent, noSeparator, doubleSeparator }
    enum AckPlan { case valid, wrong, silent, noSeparator }

    struct RawPlan {
        /// 发出 accept 之后立刻签发拒绝。
        var rejectAfterAccept = false
        var final: FinalPlan = .valid
        var ack: AckPlan = .valid
    }

    struct RawOutcome {
        let mac: Result<PairingSession.Enrollment, Error>
        let phone: TrustedPeer?
        let providerPeer: TrustedPeer?
    }

    /// 测试独立构造的最终确认帧：前缀和签名输入都在这里写死，不引用实现里的常量。
    static func independentFinal(_ role: String, _ prefix: String, key: P256.Signing.PrivateKey,
                                 macAccept: Data, phoneAccept: Data) throws -> Data {
        var input = Data("vcypc-final/1|".utf8)
        input.append(Data(role.utf8))
        input.append(Data("|".utf8))
        input.append(Data(SHA256.hash(data: macAccept)))
        input.append(Data(SHA256.hash(data: phoneAccept)))
        return Data(prefix.utf8) + (try key.signature(for: input).derRepresentation)
    }

    /// 按计划完成握手和后续帧，用来制造接受后的拒绝、无效确认和交接失败。
    /// 核对码只在本进程内通过内存通道比对。
    static func rawPhone(_ client: PairingTransport, key: P256.Signing.PrivateKey, store: TrustedPeerStore,
                         codes: AsyncStream<String>, plan: RawPlan) async throws -> TrustedPeer? {
        try await client.authenticate()
        let publicKey = DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        let signer: PairingHandshake.Signer = { try key.signature(for: $0).derRepresentation }
        let state = try PairingHandshake(role: .phone, key: publicKey, signer: signer,
                                         invite: await client.receive())
        try await client.send(state.offer())
        guard let reveal = try state.receive(await client.receive()) else { throw Failure.mismatch }
        try await client.send(reveal)
        var expected = codes.makeAsyncIterator()
        let digits = try state.checkCode()
        guard await expected.next() == digits else { throw Failure.mismatch }
        let accept = try state.confirm(digits)
        try await client.send(accept)
        if plan.rejectAfterAccept {
            try await client.send(state.reject())
            return nil
        }
        let macAccept = try await client.receive()
        guard try state.receive(macAccept) == nil, state.status().state == .verified else {
            throw Failure.mismatch
        }
        switch plan.final {
        case .valid:
            try await client.send(try independentFinal("phone", "VCFC1|", key: key,
                                                       macAccept: macAccept, phoneAccept: accept))
        case .wrongKey:
            try await client.send(try independentFinal("phone", "VCFC1|", key: P256.Signing.PrivateKey(),
                                                       macAccept: macAccept, phoneAccept: accept))
            return nil
        case .noSeparator:
            try await client.send(try independentFinal("phone", "VCFC1", key: key,
                                                       macAccept: macAccept, phoneAccept: accept))
            return nil
        case .doubleSeparator:
            try await client.send(try independentFinal("phone", "VCFC1||", key: key,
                                                       macAccept: macAccept, phoneAccept: accept))
            return nil
        case .garbage:
            try await client.send(Data("VCFC1|not-a-signature".utf8))
            return nil
        case .silent:
            return nil
        }
        // 只有对端的最终确认也验过，手机才登记。
        let macFinal = try await client.receive()
        guard PairingSession.verifyFinal(macFinal, peerRole: .mac, peerAccept: macAccept,
                                         macAccept: macAccept, phoneAccept: accept) else {
            throw Failure.mismatch
        }
        let peer = try store.register(state, name: "Mac")
        let frame = try await client.receive()
        switch plan.ack {
        case .valid: try await client.send(Data("VCACK1|".utf8) + Data(SHA256.hash(data: frame)))
        case .wrong: try await client.send(Data("VCACK1|".utf8) + Data(repeating: 0, count: 32))
        case .noSeparator: try await client.send(Data("VCACK1".utf8) + Data(SHA256.hash(data: frame)))
        case .silent: break
        }
        return peer
    }

    /// 测试用的 Mac 端：监听后按计划完成握手和后续帧。
    static func rawMac(_ server: PairingTransport, key: P256.Signing.PrivateKey, store: TrustedPeerStore,
                       ready: AsyncStream<NWEndpoint.Port>.Continuation, codes: AsyncStream<String>,
                       plan: RawPlan) async throws -> TrustedPeer? {
        try await server.listen(on: .any, timeout: 6) { port in ready.yield(port) }
        try await server.authenticate()
        let publicKey = DeviceKeyPublic(x963: key.publicKey.x963Representation)!
        let signer: PairingHandshake.Signer = { try key.signature(for: $0).derRepresentation }
        let state = try PairingHandshake(role: .mac, key: publicKey, signer: signer,
                                         pairingID: UUID().uuidString)
        try await server.send(state.invite())
        guard let answer = try state.receive(await server.receive()) else { throw Failure.mismatch }
        try await server.send(answer)
        _ = try state.receive(await server.receive())
        let digits = try state.checkCode()
        var expected = codes.makeAsyncIterator()
        guard await expected.next() == digits else { throw Failure.mismatch }
        let accept = try state.confirm(digits)
        try await server.send(accept)
        if plan.rejectAfterAccept {
            try await server.send(state.reject())
            return nil
        }
        let phoneAccept = try await server.receive()
        guard try state.receive(phoneAccept) == nil, state.status().state == .verified else {
            throw Failure.mismatch
        }
        switch plan.final {
        case .valid:
            try await server.send(try independentFinal("mac", "VCFC1|", key: key,
                                                      macAccept: accept, phoneAccept: phoneAccept))
        case .wrongKey:
            try await server.send(try independentFinal("mac", "VCFC1|", key: P256.Signing.PrivateKey(),
                                                      macAccept: accept, phoneAccept: phoneAccept))
            return nil
        case .noSeparator:
            try await server.send(try independentFinal("mac", "VCFC1", key: key,
                                                      macAccept: accept, phoneAccept: phoneAccept))
            return nil
        case .doubleSeparator:
            try await server.send(try independentFinal("mac", "VCFC1||", key: key,
                                                      macAccept: accept, phoneAccept: phoneAccept))
            return nil
        case .garbage:
            try await server.send(Data("VCFC1|not-a-signature".utf8))
            return nil
        case .silent:
            return nil
        }
        let phoneFinal = try await server.receive()
        guard PairingSession.verifyFinal(phoneFinal, peerRole: .phone, peerAccept: phoneAccept,
                                         macAccept: accept, phoneAccept: phoneAccept) else {
            throw Failure.mismatch
        }
        let peer = try store.register(state, name: "Phone")
        let frame = PairingSession.encode(ticket)!
        try await server.send(frame)
        guard try await server.receive() == Data("VCACK1|".utf8) + Data(SHA256.hash(data: frame)) else {
            throw Failure.mismatch
        }
        return peer
    }

    /// 一轮：手机走业务接口，Mac 是上面的测试端。
    static func roundRawMac(_ rig: Rig, _ options: Options, _ plan: RawPlan) async throws -> RawOutcome {
        let invite = try PairingInvite(address: options.address)
        let server = PairingTransport(invite, role: .mac)
        let client = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
        defer { server.close(); client.close() }
        let (ports, ready) = AsyncStream<NWEndpoint.Port>.makeStream()
        let (codes, compare) = AsyncStream<String>.makeStream()
        let host = Task { () throws -> TrustedPeer? in
            defer { ready.finish(); compare.finish() }
            return try await rawMac(server, key: rig.mac, store: rig.macStore, ready: ready,
                                    codes: codes, plan: plan)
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
                    compare.yield(digits)
                    return digits
                }
        }
        let phone = await mobile.result
        let mac = try await host.value
        return RawOutcome(mac: phone, phone: mac, providerPeer: nil)
    }

    /// 一轮：Mac 走业务接口，手机是上面的测试端。
    static func roundRaw(_ rig: Rig, _ options: Options, _ plan: RawPlan) async throws -> RawOutcome {
        let invite = try PairingInvite(address: options.address)
        let server = PairingTransport(invite, role: .mac)
        let client = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
        defer { server.close(); client.close() }
        let (ports, ready) = AsyncStream<NWEndpoint.Port>.makeStream()
        let (codes, compare) = AsyncStream<String>.makeStream()
        let seen = Box<TrustedPeer?>(nil)
        let source = options.provider
        let host = Task { () throws -> PairingSession.Enrollment in
            defer { ready.finish(); compare.finish() }
            try await server.listen(on: .any, timeout: 6) { port in ready.yield(port) }
            return try await PairingSession.exchangeWithEnrollment(
                server, key: rig.macPub, signer: { try rig.mac.signature(for: $0).derRepresentation },
                store: rig.macStore, name: "Phone", nowMs: { options.macNow },
                provider: { peer in
                    seen.value = peer
                    guard let source else { throw Failure.mismatch }
                    return try await source(peer)
                },
                timeout: options.timeout) { digits in
                    compare.yield(digits)
                    return digits
                }
        }
        var iterator = ports.makeAsyncIterator()
        guard let port = await iterator.next() else {
            host.cancel()
            throw Failure.timeout
        }
        try client.connect(port: port)
        let mobile = Task { () throws -> TrustedPeer? in
            try await rawPhone(client, key: rig.phone, store: rig.phoneStore, codes: codes, plan: plan)
        }
        let mac = await host.result
        let phone = try await mobile.value
        return RawOutcome(mac: mac, phone: phone, providerPeer: seen.value)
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
            ("final", finalConfirmation),
            ("mirrored", mirrored),
            ("ack", acknowledgement),
        ]
        // 可选参数：阶段名和重复次数。只用于加压复跑，不改变默认行为。
        let arguments = CommandLine.arguments.dropFirst()
        let selected = arguments.first.map { name in stages.filter { $0.0 == name } } ?? stages
        let repeats = arguments.dropFirst().first.flatMap(Int.init) ?? 1
        for _ in 0..<max(1, repeats) {
            for (name, stage) in selected {
                do {
                    try await stage()
                    if repeats == 1 { print("EnrollmentHandoff \(name) passed") }
                } catch {
                    print("EnrollmentHandoff \(name) failed: \(type(of: error))")
                    exit(1)
                }
            }
        }
        print(selected.isEmpty ? "EnrollmentHandoff: no such stage"
              : repeats == 1 ? "EnrollmentHandoff synthetic checks passed"
              : "EnrollmentHandoff \(selected[0].0) repeated \(repeats) times passed")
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
            for (_, options) in [("simultaneous", Options()),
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
            let mac = try handoff(outcome.mac)
            if case .delivered = expected {
                guard mac == .delivered(ticket) else { throw Failure.mismatch }
            } else {
                // 手机没有确认收到：Mac 保留已登记的对端，但路由不可用。
                guard notDelivered(mac) else { throw Failure.mismatch }
            }
            guard try handoff(outcome.phone) == expected,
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

    // MARK: 入库前的最终确认

    // accept 之后对端先发合法拒绝、发来无效签名或不发确认：两秒内结束，都不登记，provider 不被调用。
    @MainActor
    static func finalConfirmation() async throws {
        let plans: [(RawPlan, PairingSession.Failure?)] = [
            (RawPlan(rejectAfterAccept: true), .refused),
            (RawPlan(final: .wrongKey), .invalidConfirmation),
            (RawPlan(final: .garbage), .invalidConfirmation),
            (RawPlan(final: .noSeparator), .invalidConfirmation),
            (RawPlan(final: .doubleSeparator), .invalidConfirmation),
            (RawPlan(final: .silent), nil),
        ]
        for (plan, expected) in plans {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var options = Options()
            options.provider = { _ in ticket }
            let started = Date()
            let outcome = try await roundRaw(rig, options, plan)
            let elapsed = Date().timeIntervalSince(started)
            // 拒绝、无效确认两秒内结束；对端完全不发确认时等最终确认的时限。
            let bound: TimeInterval = expected == nil ? PairingSession.finalConfirmTimeout + 2 : 2
            guard case .failure(let error) = outcome.mac, elapsed < bound, outcome.phone == nil,
                  outcome.providerPeer == nil,
                  try rig.macStore.count() == 0, try rig.phoneStore.count() == 0
            else { throw Failure.mismatch }
            if let expected {
                guard isFailure(error, expected) else { throw Failure.mismatch }
            }
        }
        // 合法的确认：两端都登记，交接照常完成。
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        var options = Options()
        options.provider = { _ in ticket }
        let outcome = try await roundRaw(rig, options, RawPlan())
        guard try handoff(outcome.mac) == .delivered(ticket), outcome.phone?.key == rig.macPub,
              outcome.providerPeer?.peerID == hex(rig.phonePub.fingerprint),
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
        else { throw Failure.mismatch }
    }

    // MARK: 镜像：Mac 端在 accept 之后拒绝或发来无效确认

    // 两端同时确认，Mac 发出 accept 后立刻签发拒绝：手机两秒内以 refused 结束，不入库。
    // Mac 发来无效签名或不发确认：手机不登记。合法时两端都登记，手机拿到挑战并确认。
    @MainActor
    static func mirrored() async throws {
        let plans: [(RawPlan, PairingSession.Failure?)] = [
            (RawPlan(rejectAfterAccept: true), .refused),
            (RawPlan(final: .wrongKey), .invalidConfirmation),
            (RawPlan(final: .noSeparator), .invalidConfirmation),
            (RawPlan(final: .silent), nil),
        ]
        for (plan, expected) in plans {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let started = Date()
            let outcome = try await roundRawMac(rig, Options(), plan)
            let elapsed = Date().timeIntervalSince(started)
            let bound: TimeInterval = expected == nil ? PairingSession.finalConfirmTimeout + 2 : 2
            guard case .failure(let error) = outcome.mac, elapsed < bound, outcome.phone == nil,
                  try rig.macStore.count() == 0, try rig.phoneStore.count() == 0
            else { throw Failure.mismatch }
            if let expected {
                guard isFailure(error, expected) else { throw Failure.mismatch }
            }
        }
        let rig = try rig()
        defer { try? FileManager.default.removeItem(at: rig.root) }
        let outcome = try await roundRawMac(rig, Options(), RawPlan())
        guard try handoff(outcome.mac) == .delivered(ticket), outcome.phone?.key == rig.phonePub,
              try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
        else { throw Failure.mismatch }
    }

    // MARK: 手机对挑战的确认

    // Mac 只有收到与这一帧匹配的确认才报送达；否则保留已登记的对端，路由不可用。
    @MainActor
    static func acknowledgement() async throws {
        for (plan, expected) in [(AckPlan.wrong, PairingSession.Handoff.unavailable(.invalidFrame)),
                                 (AckPlan.noSeparator, PairingSession.Handoff.unavailable(.invalidFrame)),
                                 (AckPlan.silent, PairingSession.Handoff.unavailable(.timedOut))] {
            let rig = try rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var options = Options()
            options.provider = { _ in ticket }
            let started = Date()
            let outcome = try await roundRaw(rig, options, RawPlan(ack: plan))
            let elapsed = Date().timeIntervalSince(started)
            guard try handoff(outcome.mac) == expected, elapsed < 5, outcome.phone?.key == rig.macPub,
                  try rig.macStore.count() == 1, try rig.phoneStore.count() == 1
            else { throw Failure.mismatch }
        }
        // 确认帧的字节：VCACK1| 后接这一帧的 SHA256，分隔符只出现一次。
        let frame = PairingSession.encode(ticket)!
        guard PairingSession.ackFrame(for: frame)
                == Data("VCACK1|".utf8) + Data(SHA256.hash(data: frame)) else { throw Failure.mismatch }
        // 确认帧的字节：VCFC1| 后接原始 DER 签名。
        let mac = P256.Signing.PrivateKey()
        let signed = try independentFinal("mac", "VCFC1|", key: mac, macAccept: Data([1]), phoneAccept: Data([2]))
        guard signed.prefix(6) == Data("VCFC1|".utf8), signed.count > 6, signed.count <= 6 + 72,
              PairingSession.verifyFinal(signed, peerRole: .mac,
                                         peerAccept: try PairingWire.encode(PairingMessage(
                                            protocolName: PairingWire.protocolName, role: .mac, step: .accept,
                                            pairing: "p", key: DeviceKeyPublic(x963: mac.publicKey.x963Representation)!,
                                            commitment: Data(repeating: 0, count: 32), nonce: nil,
                                            previous: Data(repeating: 0, count: 32),
                                            signature: Data(repeating: 1, count: 64)).signed(
                                                with: try mac.signature(for: Data([9])).derRepresentation)),
                                         macAccept: Data([1]), phoneAccept: Data([2]))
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
