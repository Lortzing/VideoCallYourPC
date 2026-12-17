import Foundation
import CryptoKit
import Security

// 合成单元测试：只用内存替身、临时软件密钥和假数据，不访问真实钥匙串、真实设备或网络。
// 编译：swiftc -parse-as-library native/DeviceKey.swift test/DeviceKeyCheck.swift -o .local/device-key/device-key-check

@main
struct DeviceKeyCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    static let tally = Tally()
    static let label = "video-call-your-pc.device.synthetic"

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            tally.passed += 1
        } else {
            tally.failed += 1
            print("FAIL: \(label)")
        }
    }

    static func expectError(_ expected: DeviceKeyError, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as DeviceKeyError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    static func service(_ backend: FakeKeychainBackend = FakeKeychainBackend(),
                        gate: any DeviceKeySerialGate = ProcessDeviceKeyGate()) -> DeviceKeyService {
        DeviceKeyService(backend: backend, gate: gate)
    }

    static func race(_ count: Int, _ body: @escaping @Sendable (Int) -> Void) {
        let gate = DispatchSemaphore(value: 0)
        let group = DispatchGroup()
        for index in 0..<count {
            DispatchQueue.global().async(group: group) {
                gate.wait()
                body(index)
            }
        }
        for _ in 0..<count { gate.signal() }
        group.wait()
    }

    static func main() {
        valueTypes()
        createAndLoad()
        restart()
        signing()
        faults()
        repeatedCreate()
        createGuards()
        ambiguousKeys()
        serialization()
        concurrency()
        configuration()

        print("DeviceKey checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    // MARK: 值类型

    static func valueTypes() {
        let synthetic = P256.Signing.PrivateKey().publicKey.x963Representation
        check(DeviceKeyPublic(x963: Data([0x04]) + Data(repeating: 0, count: 64)) == nil,
              "reject off-curve coordinates before assigning identity")
        guard let parsed = DeviceKeyPublic(x963: synthetic) else {
            check(false, "synthetic X9.63 public key accepted")
            return
        }
        check(parsed.x963 == synthetic, "public key keeps X9.63 bytes")
        check(parsed.fingerprint == sha256(synthetic), "fingerprint is SHA256 of X9.63")
        check(parsed.fingerprint.count == DeviceKeyPublic.fingerprintLength, "fingerprint is 32 bytes")
        check(DeviceKeyPublic(x963: Data()) == nil, "empty public key rejected")
        check(DeviceKeyPublic(x963: Data([0x04] + (0..<63).map { UInt8($0) })) == nil,
              "64 byte public key rejected")
        check(DeviceKeyPublic(x963: Data([0x03] + (0..<64).map { UInt8($0) })) == nil,
              "compressed public key rejected")
        check(!parsed.verify(Data([0x30, 0x06]), for: Data("x".utf8)),
              "synthetic key verifies no signature")
        check(DeviceKeyPublic(x963: synthetic) == DeviceKeyPublic(x963: synthetic),
              "public key value equality")

        // 标签校验。
        let store = service()
        for invalid in ["", String(repeating: "k", count: 129), "a\u{0}b", "a\nb", "a\u{7}b"] {
            expectError(.invalidLabel, "invalid label \(invalid.count)") {
                _ = try store.create(label: invalid)
            }
            expectError(.invalidLabel, "invalid label load \(invalid.count)") {
                _ = try store.load(label: invalid)
            }
            expectError(.invalidLabel, "invalid label sign \(invalid.count)") {
                _ = try store.sign(label: invalid, data: Data("x".utf8))
            }
            expectError(.invalidLabel, "invalid label facade \(invalid.count)") {
                _ = try DeviceKey(label: invalid, store: store)
            }
        }
        let long = String(repeating: "k", count: 128)
        check((try? DeviceKey(label: long, store: store)) != nil, "128 character label accepted")
        check((try? DeviceKey(label: "with space", store: store)) != nil, "label with space accepted")
        check((try? DeviceKeyLabel.tag(for: "a")) == Data("a".utf8), "tag is the label bytes")
        check(KeychainDeviceKeyStore.isValidLabel("a"), "adapter label check forwards")
    }

    // MARK: 创建与读取

    static func createAndLoad() {
        let backend = FakeKeychainBackend()
        let store = service(backend)
        expectError(.notFound, "load before create") { _ = try store.load(label: label) }
        expectError(.notFound, "sign before create") { _ = try store.sign(label: label, data: Data("x".utf8)) }

        // 读取失败没有顺手创建。
        check(backend.itemCount(label: label) == 0, "failed reads create nothing")
        guard let created = try? store.create(label: label) else {
            check(false, "create succeeds")
            return
        }
        check(backend.callCount("lookup") == 3, "create looks up before generating")
        check(backend.callCount("generate") == 1, "create generates exactly once")
        check(created.x963.count == DeviceKeyPublic.x963Length, "created public key is 65 bytes")
        check(created.x963.first == 0x04, "created public key is uncompressed")
        check(created.fingerprint == sha256(created.x963), "created fingerprint is SHA256 of X9.63")
        guard let loaded = try? store.load(label: label) else {
            check(false, "load after create")
            return
        }
        check(loaded == created, "load returns the created key")

        // 两把不同的钥指纹不同。
        guard let other = try? store.create(label: label + ".other") else {
            check(false, "create second key")
            return
        }
        check(other.fingerprint != created.fingerprint, "different keys have different fingerprints")
        check(other.x963 != created.x963, "different keys have different public keys")
        check((try? store.load(label: label + ".other")) == other, "second key loads independently")
    }

    // MARK: 重启

    static func restart() {
        let backend = FakeKeychainBackend()
        let before = service(backend)
        guard let created = try? before.create(label: label) else {
            check(false, "create before restart")
            return
        }

        // 重启：新的服务实例接到同一份内容上。
        let after = service(backend)
        guard let loaded = try? after.load(label: label),
              let signature = try? after.sign(label: label, data: Data("restart".utf8)) else {
            check(false, "load and sign after restart")
            return
        }
        check(loaded == created, "identity survives restart")
        check(loaded.fingerprint == created.fingerprint, "fingerprint survives restart")
        check(created.verify(signature, for: Data("restart".utf8)),
              "signature after restart verifies with pre-restart public key")
        expectError(.alreadyExists, "create after restart") { _ = try after.create(label: label) }

        // 全新安装：内容为空，读取失败且不会恢复旧钥。
        let fresh = service()
        expectError(.notFound, "fresh install load") { _ = try fresh.load(label: label) }
        guard let freshKey = try? fresh.create(label: label) else {
            check(false, "fresh install create")
            return
        }
        check(freshKey.fingerprint != created.fingerprint, "fresh install is a different identity")
        check(!created.verify(try! fresh.sign(label: label, data: Data("restart".utf8)),
                             for: Data("restart".utf8)),
              "fresh install signature does not verify against old identity")
    }

    // MARK: 签名

    static func signing() {
        let store = service()
        guard let key = try? store.create(label: label) else {
            check(false, "create for signing")
            return
        }
        let message = Data("challenge-0123456789".utf8)

        guard let signature = try? store.sign(label: label, data: message) else {
            check(false, "sign succeeds")
            return
        }
        check(signature.first == 0x30, "signature is DER")
        check((8...72).contains(signature.count), "P256 DER signature length")
        check(key.verify(signature, for: message), "signature verifies")
        check(!key.verify(signature, for: Data("challenge-0123456780".utf8)),
              "signature does not verify for other data")
        check(!key.verify(signature, for: Data()), "signature does not verify for empty data")

        var tampered = signature
        tampered[tampered.count / 2] ^= 0x01
        check(!key.verify(tampered, for: message), "tampered signature rejected")
        check(!key.verify(signature.dropLast(), for: message), "truncated signature rejected")
        check(!key.verify(Data(), for: message), "empty signature rejected")
        check(!key.verify(Data([0x30, 0x00]), for: message), "malformed signature rejected")

        guard let again = try? store.sign(label: label, data: message) else {
            check(false, "second signature")
            return
        }
        check(key.verify(again, for: message), "second signature verifies")

        // 空数据与大消息。
        guard let empty = try? store.sign(label: label, data: Data()) else {
            check(false, "sign empty data")
            return
        }
        check(key.verify(empty, for: Data()), "empty data signature verifies")
        let large = Data((0..<1_000_000).map { UInt8($0 % 251) })
        guard let big = try? store.sign(label: label, data: large) else {
            check(false, "sign large data")
            return
        }
        check(key.verify(big, for: large), "large data signature verifies")

        // 另一把钥的签名不能通过。
        guard let other = try? store.create(label: label + ".other"),
              let otherSignature = try? store.sign(label: label + ".other", data: message) else {
            check(false, "other key signs")
            return
        }
        check(!key.verify(otherSignature, for: message), "other key signature rejected")
        check(other.verify(otherSignature, for: message), "other key signature verifies with its own key")
    }

    // MARK: 故障

    static func faults() {
        let backend = FakeKeychainBackend()
        let store = service(backend)
        guard let created = try? store.create(label: label) else {
            check(false, "create for faults")
            return
        }
        let message = Data("faults".utf8)

        // 权限错误：不换钥，也不创建。
        backend.faults = FakeKeychainFaults(lookup: .permissionDenied)
        expectError(.permissionDenied, "load permission denied") { _ = try store.load(label: label) }
        expectError(.permissionDenied, "facade load permission denied") {
            _ = try DeviceKey(label: label, store: store).load()
        }
        expectError(.permissionDenied, "sign permission denied by lookup") {
            _ = try store.sign(label: label, data: message)
        }
        backend.faults = .none
        check((try? store.load(label: label)) == created, "key unchanged after permission error")
        expectError(.alreadyExists, "create after permission error") { _ = try store.create(label: label) }
        check(backend.itemCount(label: label) == 1, "permission error creates nothing")

        // 读取失败的其他形态。
        for fault in [DeviceKeyError.keychainFailure(-1), .notFound, .permissionDenied] {
            backend.faults = FakeKeychainFaults(lookup: fault)
            expectError(fault, "load fault \(fault)") { _ = try store.load(label: label) }
        }
        backend.faults = .none
        check((try? store.load(label: label)) == created, "key unchanged after load faults")

        // 创建失败：不留下任何钥。
        backend.faults = FakeKeychainFaults(generate: .keychainFailure(-34018))
        expectError(.keychainFailure(-34018), "create fault") { _ = try store.create(label: label + ".new") }
        backend.faults = .none
        expectError(.notFound, "failed create leaves no key") { _ = try store.load(label: label + ".new") }

        // 签名失败：钥仍在。
        backend.faults = FakeKeychainFaults(sign: .signingFailed(-1))
        expectError(.signingFailed(-1), "sign fault") { _ = try store.sign(label: label, data: message) }
        backend.faults = FakeKeychainFaults(sign: .permissionDenied)
        expectError(.permissionDenied, "sign permission denied") { _ = try store.sign(label: label, data: message) }
        backend.faults = .none
        guard let signature = try? store.sign(label: label, data: message) else {
            check(false, "sign after faults")
            return
        }
        check(created.verify(signature, for: message), "key still signs after sign faults")

        // 故障只影响对应操作。
        backend.faults = FakeKeychainFaults(publicKey: .keychainFailure(-1))
        check((try? store.sign(label: label, data: message)) != nil, "public key fault does not block signing")
        backend.faults = FakeKeychainFaults(sign: .signingFailed(-1))
        check((try? store.load(label: label)) == created, "sign fault does not block loading")
        backend.faults = .none
    }

    // MARK: 重复创建

    static func repeatedCreate() {
        let backend = FakeKeychainBackend()
        let store = service(backend)
        guard let first = try? store.create(label: label) else {
            check(false, "first create")
            return
        }
        for index in 0..<3 {
            expectError(.alreadyExists, "repeated create \(index)") { _ = try store.create(label: label) }
        }
        check(backend.callCount("generate") == 1, "repeated create generates only the first key")
        check((try? store.load(label: label)) == first, "repeated create leaves the original key")
        let message = Data("repeat".utf8)
        guard let signature = try? store.sign(label: label, data: message) else {
            check(false, "sign after repeated create")
            return
        }
        check(first.verify(signature, for: message), "original key still signs after repeated create")

        // 外层同样不提供"取不到就创建"。
        let key = try! DeviceKey(label: label, store: store)
        expectError(.alreadyExists, "facade repeated create") { _ = try key.create() }
        check((try? key.load()) == first, "facade load returns original key")
    }

    // MARK: 创建前的查找

    static func createGuards() {
        // 纯判定。
        check(DeviceKeyService.createDecision(for: .missing) == .create, "missing permits create")
        check(DeviceKeyService.createDecision(for: .single) == .refuse(.alreadyExists),
              "existing key refuses create")
        check(DeviceKeyService.createDecision(for: .multiple(2)) == .refuse(.ambiguousKey),
              "multiple matches refuse create")
        for error in [DeviceKeyError.permissionDenied, .keychainFailure(-1), .notFound,
                      .invalidPublicKey, .signingFailed(-2)] {
            check(DeviceKeyService.createDecision(lookupError: error) == .refuse(error),
                  "lookup error \(error) refuses create")
        }
        check(DeviceKeyMatch(count: 0) == .missing, "zero matches is missing")
        check(DeviceKeyMatch(count: 1) == .single, "one match is single")
        check(DeviceKeyMatch(count: 2) == .multiple(2), "two matches is multiple")
        check(DeviceKeyMatch(count: -1) == .missing, "negative count is missing")
        expectError(.notFound, "requireSingle missing") { try DeviceKeyService.requireSingle(.missing) }
        expectError(.ambiguousKey, "requireSingle multiple") {
            try DeviceKeyService.requireSingle(.multiple(3))
        }
        check((try? DeviceKeyService.requireSingle(.single)) != nil, "requireSingle accepts single")

        // 已存在：另一个实例同样拒绝，不再生成。
        let backend = FakeKeychainBackend()
        let first = service(backend)
        let second = service(backend)
        guard let created = try? first.create(label: label) else {
            check(false, "create for cross instance check")
            return
        }
        expectError(.alreadyExists, "second instance create") { _ = try second.create(label: label) }
        check(backend.callCount("generate") == 1, "existing key is not regenerated")
        check((try? second.load(label: label)) == created, "second instance reads the same key")

        // 查找报错：不得创建；报错消失且明确缺失后才创建。
        for error in [DeviceKeyError.permissionDenied, .keychainFailure(-25308), .keychainFailure(-1),
                      .notFound, .invalidPublicKey] {
            let isolated = FakeKeychainBackend()
            let store = service(isolated)
            isolated.faults = FakeKeychainFaults(lookup: error)
            expectError(error, "create with lookup error \(error)") { _ = try store.create(label: label) }
            check(isolated.callCount("lookup") == 1, "lookup error \(error): looked up once")
            check(isolated.callCount("generate") == 0, "lookup error \(error): nothing generated")
            check(isolated.itemCount(label: label) == 0, "lookup error \(error): no key stored")
            isolated.faults = .none
            check((try? store.create(label: label)) != nil, "lookup error \(error): create after recovery")
            check(isolated.itemCount(label: label) == 1, "lookup error \(error): exactly one key after recovery")
        }

        // 生成时报已存在（跨进程竞争）：直接拒绝，不重试。
        let racing = FakeKeychainBackend()
        let racingStore = service(racing)
        racing.faults = FakeKeychainFaults(generate: .alreadyExists)
        expectError(.alreadyExists, "generate reports duplicate") { _ = try racingStore.create(label: label) }
        check(racing.callCount("generate") == 1, "duplicate generation is not retried")
        check(racing.itemCount(label: label) == 0, "duplicate generation stores nothing")

        // 查找成功但生成失败。
        let failing = FakeKeychainBackend()
        let failingStore = service(failing)
        failing.faults = FakeKeychainFaults(generate: .keychainFailure(-34018))
        expectError(.keychainFailure(-34018), "generate fails") { _ = try failingStore.create(label: label) }
        check(failing.callCount("lookup") == 1 && failing.callCount("generate") == 1,
              "failed generation is not retried")
    }

    // MARK: 多个匹配

    static func ambiguousKeys() {
        let message = Data("ambiguous".utf8)
        for count in [2, 3] {
            let backend = FakeKeychainBackend()
            backend.seed(label: label, count: count)
            let store = service(backend)
            expectError(.ambiguousKey, "\(count) matches: create") { _ = try store.create(label: label) }
            expectError(.ambiguousKey, "\(count) matches: load") { _ = try store.load(label: label) }
            expectError(.ambiguousKey, "\(count) matches: sign") { _ = try store.sign(label: label, data: message) }
            check(backend.callCount("generate") == 0, "\(count) matches: nothing generated")
            check(backend.callCount("publicKey") == 0, "\(count) matches: no public key taken")
            check(backend.callCount("sign") == 0, "\(count) matches: no key used for signing")
            check(backend.itemCount(label: label) == count, "\(count) matches: keys untouched")
        }

        // 查找后、取钥前出现第二把（跨进程竞争）：仍然拒绝，不取其中任何一把。
        for operation in ["load", "sign"] {
            let backend = FakeKeychainBackend()
            let store = service(backend)
            guard (try? store.create(label: label)) != nil else {
                check(false, "\(operation) with late duplicate: create")
                return
            }
            backend.beforeFetch = { backend.append(label: label) }
            if operation == "load" {
                expectError(.ambiguousKey, "load with late duplicate") { _ = try store.load(label: label) }
                check(backend.callCount("publicKey") == 1, "load with late duplicate: fetch attempted once")
            } else {
                expectError(.ambiguousKey, "sign with late duplicate") {
                    _ = try store.sign(label: label, data: message)
                }
                check(backend.callCount("sign") == 1, "sign with late duplicate: fetch attempted once")
            }
            check(backend.itemCount(label: label) == 2, "\(operation) with late duplicate: duplicate stored")
        }

        // 只有一把时仍可用。
        let clean = FakeKeychainBackend()
        clean.seed(label: label, count: 1)
        let cleanStore = service(clean)
        guard let loaded = try? cleanStore.load(label: label),
              let signature = try? cleanStore.sign(label: label, data: message) else {
            check(false, "single seeded key works")
            return
        }
        check(loaded.fingerprint == sha256(loaded.x963), "seeded key loads")
        check(loaded.verify(signature, for: message), "seeded key signs")
        expectError(.alreadyExists, "seeded key refuses create") { _ = try cleanStore.create(label: label) }
    }

    // MARK: 进程内串行

    static func serialization() {
        // 进程锁：不同实例共用一把锁。
        final class State: @unchecked Sendable {
            let lock = NSLock()
            var order: [String] = []
            var peak = 0
            var active = 0
            func append(_ event: String) {
                lock.lock()
                order.append(event)
                lock.unlock()
            }
        }
        let state = State()
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let finished = DispatchSemaphore(value: 0)
        let first = ProcessDeviceKeyGate()
        let second = ProcessDeviceKeyGate()
        DispatchQueue.global().async {
            first.withLock {
                state.append("first-in")
                entered.signal()
                release.wait()
                state.append("first-out")
            }
        }
        entered.wait()
        DispatchQueue.global().async {
            second.withLock { state.append("second-in") }
            finished.signal()
        }
        // 第二个实例在第一个实例释放前拿不到锁。
        check(finished.wait(timeout: .now() + 0.2) == .timedOut, "second gate instance waits")
        release.signal()
        check(finished.wait(timeout: .now() + 5) == .success, "second gate instance proceeds")
        state.lock.lock()
        check(state.order == ["first-in", "first-out", "second-in"],
              "gate instances enter one after the other: \(state.order)")
        state.lock.unlock()

        // 多线程互斥：同时只有一个线程在锁内。
        let peakGate = ProcessDeviceKeyGate()
        race(8) { _ in
            peakGate.withLock {
                state.lock.lock()
                state.active += 1
                state.peak = max(state.peak, state.active)
                state.lock.unlock()
                usleep(500)
                state.lock.lock()
                state.active -= 1
                state.lock.unlock()
            }
        }
        state.lock.lock()
        check(state.peak == 1, "process gate allows one thread at a time")
        state.lock.unlock()

        // 交错：先查找的一方在生成前停顿，后到的一方也查到缺失。
        func interleave(gate: any DeviceKeySerialGate) -> (FakeKeychainBackend, [Result<DeviceKeyPublic, DeviceKeyError>]) {
            let backend = FakeKeychainBackend()
            let store = service(backend, gate: gate)
            let started = DispatchSemaphore(value: 0)
            let proceed = DispatchSemaphore(value: 0)
            let oneShot = OneShot()
            backend.beforeGenerate = {
                if oneShot.take() {
                    started.signal()
                    proceed.wait()
                }
            }
            let results = ResultBox()
            results.expect(2)
            DispatchQueue.global().async {
                results.add(1, attempt { try store.create(label: label) })
            }
            started.wait()
            DispatchQueue.global().async {
                results.add(0, attempt { try store.create(label: label) })
            }
            // 给后到的一方时间完成查找。
            let deadline = Date().addingTimeInterval(2)
            while backend.callCount("lookup") < 2, Date() < deadline {
                usleep(1000)
            }
            proceed.signal()
            results.wait()
            return (backend, results.ordered())
        }

        let (racedBackend, raced) = interleave(gate: NoopGate())
        check(raced.allSatisfy { if case .success = $0 { return true } else { return false } },
              "without the gate both interleaved creates succeed")
        check(racedBackend.itemCount(label: label) == 2, "without the gate two keys are stored")
        check(racedBackend.eventLog() == ["lookup", "lookup", "generate", "generate"],
              "without the gate both lookups precede both generations")

        let (gatedBackend, gated) = interleave(gate: ProcessDeviceKeyGate())
        let gatedCreated = gated.filter { if case .success = $0 { return true } else { return false } }
        check(gatedCreated.count == 1, "with the gate exactly one interleaved create succeeds")
        check(gated.contains { $0 == .failure(.alreadyExists) }, "with the gate the other is refused")
        check(gatedBackend.itemCount(label: label) == 1, "with the gate one key is stored")
        check(gatedBackend.eventLog() == ["lookup", "generate", "lookup"],
              "with the gate the second lookup comes after the first generation")
    }

    // MARK: 并发

    static func concurrency() {
        final class Box: @unchecked Sendable {
            private let lock = NSLock()
            private var created: [DeviceKeyPublic] = []
            private var errors: [DeviceKeyError] = []
            private var signatures: [Int: Data] = [:]
            func add(created key: DeviceKeyPublic) { lock.lock(); created.append(key); lock.unlock() }
            func add(error: DeviceKeyError) { lock.lock(); errors.append(error); lock.unlock() }
            func add(signature: Data, index: Int) {
                lock.lock()
                signatures[index] = signature
                lock.unlock()
            }
            var snapshot: ([DeviceKeyPublic], [DeviceKeyError], [Int: Data]) {
                lock.lock()
                defer { lock.unlock() }
                return (created, errors, signatures)
            }
        }

        // 并发创建同一标签：只有一次成功，其余报已存在，最终只有一把钥。
        for round in 0..<50 {
            let store = service()
            let box = Box()
            race(16) { _ in
                do {
                    box.add(created: try store.create(label: label))
                } catch let error as DeviceKeyError {
                    box.add(error: error)
                } catch {
                    box.add(error: .keychainFailure(-1))
                }
            }
            let (created, errors, _) = box.snapshot
            guard created.count == 1, errors.count == 15,
                  errors.allSatisfy({ $0 == .alreadyExists }),
                  (try? store.load(label: label)) == created.first else {
                check(false, "concurrent create round \(round): \(created.count) created, \(errors.count) errors")
                return
            }
        }
        check(true, "concurrent create yields exactly one key in 50 rounds")

        // 两个实例交替并发创建：结果相同。
        for round in 0..<50 {
            let backend = FakeKeychainBackend()
            let first = service(backend)
            let second = service(backend)
            let box = Box()
            race(16) { index in
                let store = index.isMultiple(of: 2) ? first : second
                do {
                    box.add(created: try store.create(label: label))
                } catch let error as DeviceKeyError {
                    box.add(error: error)
                } catch {
                    box.add(error: .keychainFailure(-1))
                }
            }
            let (created, errors, _) = box.snapshot
            guard created.count == 1, errors.count == 15,
                  errors.allSatisfy({ $0 == .alreadyExists }),
                  backend.itemCount(label: label) == 1,
                  backend.callCount("generate") == 1 else {
                check(false, "cross instance round \(round): \(created.count) created, \(errors.count) errors")
                return
            }
        }
        check(true, "cross instance concurrent create yields exactly one key in 50 rounds")

        // 并发签名：全部可用同一公钥验证。
        let store = service()
        guard let key = try? store.create(label: label) else {
            check(false, "create for concurrent signing")
            return
        }
        let box = Box()
        let messages = (0..<32).map { Data("message-\($0)".utf8) }
        race(32) { index in
            if let signature = try? store.sign(label: label, data: messages[index]) {
                box.add(signature: signature, index: index)
            }
        }
        let (_, _, signatures) = box.snapshot
        check(signatures.count == 32, "all concurrent signatures produced")
        var verified = 0
        for index in 0..<32 {
            if let signature = signatures[index], key.verify(signature, for: messages[index]) {
                verified += 1
            }
        }
        check(verified == 32, "all concurrent signatures verify")

        // 创建与读取并发：读取要么看到缺失，要么看到唯一的钥，不会看到半个。
        for round in 0..<50 {
            let backend = FakeKeychainBackend()
            let writer = service(backend)
            let reader = service(backend)
            let box = Box()
            race(8) { index in
                if index == 0 {
                    if let created = try? writer.create(label: label) { box.add(created: created) }
                } else if let loaded = try? reader.load(label: label) {
                    box.add(created: loaded)
                }
            }
            let (seen, _, _) = box.snapshot
            let createdCount = backend.itemCount(label: label)
            guard createdCount == 1, seen.count >= 1,
                  seen.allSatisfy({ $0 == seen[0] }),
                  (try? reader.load(label: label)) == seen[0] else {
                check(false, "create and load round \(round): \(createdCount) keys, \(seen.count) reads")
                return
            }
        }
        check(true, "concurrent create and load agree on one key in 50 rounds")
    }

    // MARK: 配置与状态码映射

    static func configuration() {
        let standard = DeviceKeyAttributes.standard
        check(standard.keySizeInBits == 256, "standard key is P256")
        check(standard.synchronizable == false, "standard key is never synchronized")
        check(standard.protection == .afterFirstUnlockThisDeviceOnly, "standard key is this device only")
        check(standard.isPermanent, "standard key is permanent")

        // 真实适配层只检查构造参数，不接触钥匙串。
        check((try? KeychainDeviceKeyStore()) != nil, "standard adapter configuration accepted")
        for invalid in [DeviceKeyAttributes(synchronizable: true),
                        DeviceKeyAttributes(keySizeInBits: 384),
                        DeviceKeyAttributes(isPermanent: false)] {
            expectError(.invalidAttributes, "invalid adapter configuration \(invalid)") {
                _ = try KeychainDeviceKeyStore(attributes: invalid)
            }
        }

        check(DeviceKeyError.from(status: errSecItemNotFound) == .notFound, "not found status")
        check(DeviceKeyError.from(status: errSecDuplicateItem) == .alreadyExists, "duplicate status")
        for denied in [errSecAuthFailed, errSecUserCanceled, errSecInteractionNotAllowed,
                       errSecInteractionRequired, errSecMissingEntitlement] {
            check(DeviceKeyError.from(status: denied) == .permissionDenied, "permission status \(denied)")
            check(DeviceKeyError.fromSigning(status: denied) == .permissionDenied,
                  "signing permission status \(denied)")
        }
        check(DeviceKeyError.from(status: errSecParam) == .keychainFailure(errSecParam), "other status")
        check(DeviceKeyError.from(status: -12345) == .keychainFailure(-12345), "unknown status")
        check(DeviceKeyError.fromSigning(status: errSecParam) == .signingFailed(errSecParam),
              "other signing status")
        check(DeviceKeyError.fromSigning(status: errSecItemNotFound) == .notFound,
              "signing without key is not found")

        // 真实适配层的查询只构建字典，不访问钥匙串：限定私钥、P256、本机、不同步、取全部匹配。
        let tag = Data("query".utf8)
        let lookup = KeychainDeviceKeyBackend.lookupQuery(tag: tag, attributes: standard)
        check(lookup[kSecClass as String] as? String == kSecClassKey as String, "lookup queries key class")
        check(lookup[kSecAttrKeyClass as String] as? String == kSecAttrKeyClassPrivate as String,
              "lookup is limited to private keys")
        check(lookup[kSecAttrKeyType as String] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
              "lookup is limited to EC keys")
        check(lookup[kSecAttrKeySizeInBits as String] as? Int == 256, "lookup is limited to P256")
        check(lookup[kSecAttrApplicationTag as String] as? Data == tag, "lookup uses the tag")
        check(lookup[kSecAttrSynchronizable as String] as? Bool == false, "lookup excludes synchronized keys")
        check(lookup[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String,
              "lookup asks for all matches")
        check(lookup[kSecReturnAttributes as String] as? Bool == true, "lookup returns attributes")
        check(lookup[kSecReturnRef as String] == nil, "lookup does not return key references")

        let reference = KeychainDeviceKeyBackend.referenceQuery(tag: tag, attributes: standard)
        check(reference[kSecAttrKeyClass as String] as? String == kSecAttrKeyClassPrivate as String,
              "reference query is limited to private keys")
        check(reference[kSecAttrKeySizeInBits as String] as? Int == 256, "reference query is limited to P256")
        check(reference[kSecReturnRef as String] as? Bool == true, "reference query returns references")
        check(reference[kSecReturnAttributes as String] == nil, "reference query returns no attributes")
        check(reference[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String,
              "reference query asks for all matches")

        // 真实适配层的结果解码：纯函数，合成对象即可验证。
        let two: CFArray = [NSDictionary(), NSDictionary()] as CFArray
        let one: CFArray = [NSDictionary()] as CFArray
        let empty = CFArrayCreate(nil, nil, 0, nil)!
        check(KeychainDeviceKeyBackend.matchCount(two) == 2, "two results decode as two")
        check(KeychainDeviceKeyBackend.matchCount(one) == 1, "one result decodes as one")
        check(KeychainDeviceKeyBackend.matchCount(empty) == 0, "empty array decodes as zero")
        check(KeychainDeviceKeyBackend.matchCount(NSDictionary()) == 1, "single item decodes as one")
        check(KeychainDeviceKeyBackend.matchCount(nil) == 0, "no result decodes as zero")
        check(DeviceKeyMatch(count: KeychainDeviceKeyBackend.matchCount(two)) == .multiple(2),
              "two results are ambiguous")
        check(DeviceKeyMatch(count: KeychainDeviceKeyBackend.matchCount(empty)) == .missing,
              "empty result is missing")
    }
}

// MARK: - 内存替身

/// 注入的故障：对应原语直接抛出该错误，不改动任何状态。
public struct FakeKeychainFaults: Sendable, Equatable {
    public var lookup: DeviceKeyError?
    public var generate: DeviceKeyError?
    public var publicKey: DeviceKeyError?
    public var sign: DeviceKeyError?

    public init(lookup: DeviceKeyError? = nil, generate: DeviceKeyError? = nil,
                publicKey: DeviceKeyError? = nil, sign: DeviceKeyError? = nil) {
        self.lookup = lookup
        self.generate = generate
        self.publicKey = publicKey
        self.sign = sign
    }

    public static let none = FakeKeychainFaults()
}

public final class OneShot: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false

    public init() {}

    public func take() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if used { return false }
        used = true
        return true
    }
}

/// 把任意错误归为 DeviceKeyError，便于比较。
public func attempt(_ body: () throws -> DeviceKeyPublic) -> Result<DeviceKeyPublic, DeviceKeyError> {
    do {
        return .success(try body())
    } catch let error as DeviceKeyError {
        return .failure(error)
    } catch {
        return .failure(.keychainFailure(-1))
    }
}

public final class ResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private let group = DispatchGroup()
    private var results: [Int: Result<DeviceKeyPublic, DeviceKeyError>] = [:]

    public init() {}

    /// 声明将要收集的结果数量。
    public func expect(_ count: Int) {
        for _ in 0..<count { group.enter() }
    }

    public func add(_ index: Int, _ result: Result<DeviceKeyPublic, DeviceKeyError>) {
        lock.lock()
        results[index] = result
        lock.unlock()
        group.leave()
    }

    public func wait() { group.wait() }

    public func ordered() -> [Result<DeviceKeyPublic, DeviceKeyError>] {
        lock.lock()
        defer { lock.unlock() }
        return results.keys.sorted().compactMap { results[$0] }
    }
}

/// 不加锁的串行替身，用来证明查重与串行来自服务层而不是替身自己。
public struct NoopGate: DeviceKeySerialGate {
    public init() {}

    public func withLock<T>(_ body: () throws -> T) rethrows -> T { try body() }
}

/// 只实现钥匙串原语，不做任何查重：同 tag 可以存多把钥。
/// 密钥是 CryptoKit 生成的临时软件密钥，仅用于合成测试。
public final class FakeKeychainBackend: DeviceKeyBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Data: [P256.Signing.PrivateKey]] = [:]
    private var storedFaults = FakeKeychainFaults.none
    private var calls: [String: Int] = [:]
    private var events: [String] = []
    private var storedBeforeFetch: (@Sendable () -> Void)?
    private var storedBeforeGenerate: (@Sendable () -> Void)?

    public init() {}

    public var faults: FakeKeychainFaults {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storedFaults
        }
        set {
            lock.lock()
            storedFaults = newValue
            lock.unlock()
        }
    }

    /// 取公钥或签名之前执行一次，用来模拟跨进程并发写入。
    public var beforeFetch: (@Sendable () -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storedBeforeFetch
        }
        set {
            lock.lock()
            storedBeforeFetch = newValue
            lock.unlock()
        }
    }

    /// 生成之前执行一次，用来制造交错。
    public var beforeGenerate: (@Sendable () -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storedBeforeGenerate
        }
        set {
            lock.lock()
            storedBeforeGenerate = newValue
            lock.unlock()
        }
    }

    public func callCount(_ name: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return calls[name] ?? 0
    }

    public func eventLog() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }

    public func itemCount(label: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return items[Data(label.utf8)]?.count ?? 0
    }

    /// 绕过服务层预置同 tag 私钥。
    public func seed(label: String, count: Int) {
        let tag = Data(label.utf8)
        lock.lock()
        for _ in 0..<count { items[tag, default: []].append(P256.Signing.PrivateKey()) }
        lock.unlock()
    }

    /// 绕过服务层追加一把同 tag 私钥。
    public func append(label: String) {
        seed(label: label, count: 1)
    }

    public func lookup(tag: Data) throws -> DeviceKeyMatch {
        try withLock { items, faults, calls, events in
            FakeKeychainBackend.record("lookup", calls: &calls, events: &events)
            if let fault = faults.lookup { throw fault }
            return DeviceKeyMatch(count: items[tag]?.count ?? 0)
        }
    }

    public func publicKey(tag: Data) throws -> DeviceKeyPublic {
        beforeFetch?()
        return try withLock { items, faults, calls, events in
            FakeKeychainBackend.record("publicKey", calls: &calls, events: &events)
            if let fault = faults.publicKey { throw fault }
            return try FakeKeychainBackend.publicKey(of: FakeKeychainBackend.single(items[tag]))
        }
    }

    public func generate(tag: Data) throws -> DeviceKeyPublic {
        beforeGenerate?()
        return try withLock { items, faults, calls, events in
            FakeKeychainBackend.record("generate", calls: &calls, events: &events)
            if let fault = faults.generate { throw fault }
            let key = P256.Signing.PrivateKey()
            items[tag, default: []].append(key)
            return FakeKeychainBackend.publicKey(of: key)
        }
    }

    public func sign(tag: Data, data: Data) throws -> Data {
        beforeFetch?()
        return try withLock { items, faults, calls, events in
            FakeKeychainBackend.record("sign", calls: &calls, events: &events)
            if let fault = faults.sign { throw fault }
            let key = try FakeKeychainBackend.single(items[tag])
            do {
                return try key.signature(for: data).derRepresentation
            } catch {
                throw DeviceKeyError.signingFailed(errSecParam)
            }
        }
    }

    // MARK: 内部

    private func withLock<T>(_ body: (inout [Data: [P256.Signing.PrivateKey]], FakeKeychainFaults,
                                            inout [String: Int], inout [String]) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(&items, storedFaults, &calls, &events)
    }

    /// 调用计数和顺序只在锁内记录。
    private static func record(_ name: String, calls: inout [String: Int], events: inout [String]) {
        calls[name, default: 0] += 1
        events.append(name)
    }

    private static func single(_ keys: [P256.Signing.PrivateKey]?) throws -> P256.Signing.PrivateKey {
        switch DeviceKeyMatch(count: keys?.count ?? 0) {
        case .missing: throw DeviceKeyError.notFound
        case .single: return keys![0]
        case .multiple: throw DeviceKeyError.ambiguousKey
        }
    }

    private static func publicKey(of key: P256.Signing.PrivateKey) -> DeviceKeyPublic {
        DeviceKeyPublic(x963: key.publicKey.x963Representation)!
    }
}
