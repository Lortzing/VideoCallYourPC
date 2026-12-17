import Foundation
import CryptoKit

// 合成单元测试：只用临时目录和合成数据，不接触真实设备、网络、UI 或真实应用数据。
// 编译：swiftc -parse-as-library native/DeviceKey.swift native/TrustedPeers.swift native/AutoAnswerGuard.swift test/AutoAnswerGuardCheck.swift -o .local/auto-guard/auto-answer-guard-check
// 跨进程用例启动本二进制自身作为子进程；存储完全不可写时的跨进程与重启边界由 crossProcessBoundary 固定。

@main
struct AutoAnswerGuardCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    static let tally = Tally()
    static let t0: Int64 = 1_800_000_000_000
    static let lockName = AutoAnswerGuard.lockFileName
    static let markerName = AutoAnswerGuard.markerFileName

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

    static func expectError(_ expected: AutoAnswerGuardError, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as AutoAnswerGuardError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    static func expectStoreError(_ expected: TrustedPeerError, _ label: String, _ body: () throws -> Void) {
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

    static func key() -> DeviceKeyPublic {
        DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
    }

    static func permissions(_ url: URL) -> UInt16? {
        let attributes = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attributes?[.posixPermissions] as? NSNumber)?.uint16Value
    }

    static func entries(_ url: URL) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []).sorted()
    }

    static func markerURL(_ directory: URL) -> URL {
        directory.appendingPathComponent(markerName, isDirectory: false)
    }

    static func markerData(_ directory: URL) -> Data? {
        try? Data(contentsOf: markerURL(directory))
    }

    static func readText(_ url: URL) -> String {
        (try? Data(contentsOf: url)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }

    /// 文件的类型、权限和内容（或链接目标），用于核对"标记没有被改动"。
    static func fingerprint(_ url: URL) -> String {
        let manager = FileManager.default
        guard let attributes = try? manager.attributesOfItem(atPath: url.path) else { return "absent" }
        let type = (attributes[.type] as? FileAttributeType)?.rawValue ?? "?"
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
        switch type {
        case FileAttributeType.typeSymbolicLink.rawValue:
            return "link|" + ((try? manager.destinationOfSymbolicLink(atPath: url.path)) ?? "?")
        case FileAttributeType.typeRegular.rawValue:
            let bytes = (try? Data(contentsOf: url)) ?? Data()
            return "file|\(permissions)|\(bytes.base64EncodedString())"
        default:
            return "\(type)|\(permissions)"
        }
    }

    static func setPermissions(_ url: URL, _ mode: Int) {
        try? FileManager.default.setAttributes([.posixPermissions: NSNumber(value: mode)], ofItemAtPath: url.path)
    }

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
            print("AutoAnswerGuard checks: \(tally.passed) passed, \(tally.failed) failed")
            exit(1)
        }
    }

    // MARK: 记录层替身

    /// 没有挂起撤销的记录层。
    struct CleanLedger: AutoAnswerRevocationLedger {
        var hasUnsavedRevocation: Bool { false }
        func flushPendingRevocation() throws -> Bool { false }
    }

    final class StubLedger: AutoAnswerRevocationLedger, @unchecked Sendable {
        private let lock = NSLock()
        private var pending: Bool
        private var flushes = 0
        var flushError: TrustedPeerError?
        var flushResult = true
        var keepPendingAfterFlush = false
        var probeError: TrustedPeerError?

        init(pending: Bool = false) {
            self.pending = pending
        }

        var hasUnsavedRevocation: Bool {
            lock.lock()
            defer { lock.unlock() }
            return pending
        }

        var flushCalls: Int {
            lock.lock()
            defer { lock.unlock() }
            return flushes
        }

        func setPending(_ value: Bool) {
            lock.lock()
            defer { lock.unlock() }
            pending = value
        }

        func flushPendingRevocation() throws -> Bool {
            lock.lock()
            defer { lock.unlock() }
            flushes += 1
            if let flushError { throw flushError }
            if !keepPendingAfterFlush { pending = false }
            return flushResult
        }

        func probeStorage() throws {
            if let probeError { throw probeError }
        }
    }

    final class Notes: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [String] = []

        func add(_ value: String) {
            lock.lock()
            defer { lock.unlock() }
            items.append(value)
        }

        var all: [String] {
            lock.lock()
            defer { lock.unlock() }
            return items
        }
    }

    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0

        @discardableResult
        func adjust(_ delta: Int) -> Int {
            lock.lock()
            defer { lock.unlock() }
            value += delta
            return value
        }

        var current: Int {
            lock.lock()
            defer { lock.unlock() }
            return value
        }
    }

    // MARK: 子进程

    /// 子进程：取得排他锁并进入待机，等放行文件出现后按模式正常关闭或异常退出。
    static func childMain(_ arguments: [String]) -> Never {
        guard arguments.count == 6 else {
            print("error=bad arguments")
            exit(2)
        }
        let directory = URL(fileURLWithPath: arguments[2], isDirectory: true)
        let ready = URL(fileURLWithPath: arguments[3])
        let go = URL(fileURLWithPath: arguments[4])
        let mode = arguments[5]
        do {
            let host = try AutoAnswerGuard(directory: directory)
            do {
                try host.beginStandby(ledger: CleanLedger())
            } catch {
                FileManager.default.createFile(atPath: ready.path, contents: Data("error=\(error)".utf8))
                exit(4)
            }
            FileManager.default.createFile(atPath: ready.path, contents: Data("armed".utf8))
            let deadline = Date().addingTimeInterval(30)
            while !FileManager.default.fileExists(atPath: go.path), Date() < deadline {
                usleep(5000)
            }
            if mode == "clean" {
                try host.endStandby(ledger: CleanLedger())
                print("ended")
                exit(0)
            }
            print("crash")
            fflush(stdout)
            _exit(9) // 异常退出：不调用 endStandby，标记留在盘上
        } catch {
            print("error=\(error)")
            exit(3)
        }
    }

    static func launch(_ arguments: [String]) -> Process? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Bundle.main.executablePath ?? CommandLine.arguments[0])
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            return process
        } catch {
            return nil
        }
    }

    static func launchGuardChild(directory: URL, ready: URL, go: URL, mode: String) -> Process? {
        launch(["--guard-child", directory.path, ready.path, go.path, mode])
    }

    static func waitForFile(_ url: URL, seconds: TimeInterval = 30) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while !FileManager.default.fileExists(atPath: url.path), Date() < deadline { usleep(5000) }
        return FileManager.default.fileExists(atPath: url.path)
    }

    static func waitForExit(_ process: Process, seconds: TimeInterval = 30) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while process.isRunning, Date() < deadline { usleep(5000) }
        return !process.isRunning
    }

    static func finish(_ process: Process) -> (status: Int32, output: String) {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
        let data = (process.standardOutput as? Pipe)?.fileHandleForReading.readDataToEndOfFile() ?? Data()
        return (process.terminationStatus, String(data: data, encoding: .utf8) ?? "")
    }

    static func runChild(_ arguments: [String]) -> (status: Int32, output: String) {
        guard let process = launch(arguments) else { return (-1, "error=launch") }
        _ = waitForExit(process)
        return finish(process)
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

    /// 子进程：像重启后的宿主一样打开同一目录，只读取并报告。
    static func childReadMain(_ arguments: [String]) -> Never {
        guard arguments.count == 6,
              let deviceKey = hexData(arguments[5]).flatMap({ DeviceKeyPublic(x963: $0) }) else {
            print("error=bad arguments")
            exit(2)
        }
        do {
            let host = try AutoAnswerGuard(directory: URL(fileURLWithPath: arguments[2], isDirectory: true))
            if let marker = try host.readMarker() {
                print("marker=\(marker.runID)")
            } else {
                print("marker=none")
            }
            do {
                try host.beginStandby(ledger: CleanLedger())
                print("begin=none")
                host.abandon()
            } catch {
                print("begin=\(error)")
            }
            let store = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(
                directory: URL(fileURLWithPath: arguments[3], isDirectory: true)))
            print("status=\(try store.status(peerID: arguments[4], key: deviceKey).rawValue)")
            print("pending=\(store.hasUnsavedRevocation)")
            exit(0)
        } catch {
            print("error=\(error)")
            exit(3)
        }
    }

    // MARK: 入口

    static func main() {
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--guard-child" {
            childMain(CommandLine.arguments)
        }
        if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--guard-read" {
            childReadMain(CommandLine.arguments)
        }
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("vcypc-auto-guard-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        run("markerFormat") { markerFormat() }
        run("normalRestart") { try normalRestart(root) }
        run("abnormalExit") { try abnormalExit(root) }
        run("pendingRevocation") { try pendingRevocation(root) }
        run("writeFailure") { try writeFailure(root) }
        run("dualProcess") { try dualProcess(root) }
        run("crossProcessBoundary") { try crossProcessBoundary(root) }
        run("concurrency") { try concurrency(root) }

        try? FileManager.default.removeItem(at: root)
        check(!FileManager.default.fileExists(atPath: root.path), "temporary root removed after cleanup")

        print("AutoAnswerGuard checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    // MARK: 标记格式

    static func markerFormat() {
        let runID = "0123456789abcdef0123456789abcdef"
        let marker = AutoAnswerRunMarker(runID: runID)
        let data = AutoAnswerMarkerCodec.encode(marker)
        check(String(data: data, encoding: .utf8) == "VCYP-AUTO-GUARD 1 \(runID)\n", "marker layout")
        check(AutoAnswerMarkerCodec.decode(data) == marker, "marker round trip")
        check(AutoAnswerRunMarker.isValidRunID(runID), "run id accepted")
        for invalid in ["", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0",
                        "0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdeg",
                        "0123456789abcdef0123456789abcde-"] {
            check(!AutoAnswerRunMarker.isValidRunID(invalid), "run id rejected")
        }
        let text = "VCYP-AUTO-GUARD 1 \(runID)"
        let invalid: [Data] = [
            Data(),
            Data(text.utf8),
            Data((text + "\n\n").utf8),
            Data((text + " \n").utf8),
            Data((text + "x\n").utf8),
            Data("VCYP-AUTO-GUARD 2 \(runID)\n".utf8),
            Data("VCYP-AUTO-GUARD 1\n".utf8),
            Data("VCYP-AUTO-GUARD 1 \(runID) extra\n".utf8),
            Data("vcyp-auto-guard 1 \(runID)\n".utf8),
            Data("VCYP-AUTO-GUARD 1 0123456789ABCDEF0123456789abcdef\n".utf8),
            Data(repeating: 0x41, count: AutoAnswerMarkerCodec.maxBytes + 1),
            Data([0xff, 0xfe, 0x0a]),
        ]
        for bytes in invalid {
            check(AutoAnswerMarkerCodec.decode(bytes) == nil, "malformed marker rejected")
        }
        for error in [AutoAnswerGuardError.lockUnavailable, .unreadableMarker, .pendingRevocation,
                      .storageUnavailable, .revocationNotFlushed, .markerMismatch, .reviewMismatch,
                      .reviewNotCompleted, .nothingToRecover, .alreadyArmed] {
            let description = String(describing: error)
            check(!description.contains("/") && !description.contains("phone") && !description.contains("iPhone"),
                  "error text carries no path or record content: \(error)")
        }
        check(String(describing: AutoAnswerGuardError.uncleanShutdown(marker)).contains("unclean"),
              "unclean shutdown error is recognisable")
    }

    // MARK: 正常关闭后重启

    static func normalRestart(_ root: URL) throws {
        let directory = root.appendingPathComponent("normal", isDirectory: true)
        let clean = CleanLedger()
        let first = try AutoAnswerGuard(directory: directory)
        check(!first.isArmed && first.runID == nil, "idle before standby")
        check(try first.readMarker() == nil, "no marker before standby")
        check(entries(directory).isEmpty, "nothing written before standby")

        try first.beginStandby(ledger: clean)
        check(first.isArmed, "armed after standby")
        guard let runID = first.runID else { check(false, "run id present"); return }
        check(AutoAnswerRunMarker.isValidRunID(runID), "run id format")
        check(try first.readMarker()?.runID == runID, "marker on disk names this run")
        check(entries(directory) == [lockName, markerName], "only the lock file and the marker exist")
        check(permissions(directory) == 0o700, "directory is 0700")
        check(permissions(directory.appendingPathComponent(lockName)) == 0o600, "lock file is 0600")
        check(permissions(markerURL(directory)) == 0o600, "marker is 0600")
        let bytes = markerData(directory)

        expectError(.alreadyArmed, "second standby on the same host") { try first.beginStandby(ledger: clean) }
        check(markerData(directory) == bytes, "repeated standby does not rewrite the marker")

        // 同一目录的另一个宿主：锁冲突，不得自动接听，也不动标记。
        let second = try AutoAnswerGuard(directory: directory)
        expectError(.lockUnavailable, "second host on the same directory") { try second.beginStandby(ledger: clean) }
        check(!second.isArmed, "second host is not armed")
        check(try second.readMarker()?.runID == runID, "marker untouched by the losing host")
        let review = AutoAnswerLocalReview(subject: .run(runID), devicesReverified: true, authorizationsReverified: true)
        expectError(.lockUnavailable, "recovery while another host holds the lock") {
            try second.recover(review: review, ledger: clean)
        }
        expectError(.lockUnavailable, "shutdown while another host holds the lock") {
            try second.endStandby(ledger: clean)
        }
        check(markerData(directory) == bytes, "lock conflict does not change the marker")

        // 正常关闭。
        try first.endStandby(ledger: clean)
        check(!first.isArmed && first.runID == nil, "idle after shutdown")
        check(try first.readMarker() == nil, "marker cleared after a clean shutdown")
        check(entries(directory) == [lockName], "only the lock file remains")

        // 正常关闭后重启：可以继续持有资格，有效授权由宿主沿用。
        try second.beginStandby(ledger: clean)
        check(second.isArmed && second.runID != runID, "restart after a clean shutdown gets a new run")
        try second.endStandby(ledger: clean)
        try first.beginStandby(ledger: clean)
        check(first.isArmed, "same host can stand by again")
        try first.endStandby(ledger: clean)
        try first.endStandby(ledger: clean)
        check(try first.readMarker() == nil, "shutdown while idle with no marker is a no-op")

        // 另一个目录互不影响。
        let other = try AutoAnswerGuard(directory: root.appendingPathComponent("normal-other", isDirectory: true))
        try first.beginStandby(ledger: clean)
        try other.beginStandby(ledger: clean)
        check(first.isArmed && other.isArmed, "hosts on different directories are independent")
        try first.endStandby(ledger: clean)
        try other.endStandby(ledger: clean)
    }

    // MARK: 异常退出

    static func abnormalExit(_ root: URL) throws {
        let clean = CleanLedger()
        let directory = root.appendingPathComponent("abnormal", isDirectory: true)
        let first = try AutoAnswerGuard(directory: directory)
        try first.beginStandby(ledger: clean)
        guard let runID = first.runID else { check(false, "run id present"); return }
        let bytes = markerData(directory)
        first.abandon()
        check(!first.isArmed && first.runID == nil, "abandon releases the qualification")
        check(markerData(directory) == bytes, "abandon leaves the marker")

        let second = try AutoAnswerGuard(directory: directory)
        let unclean = AutoAnswerGuardError.uncleanShutdown(AutoAnswerRunMarker(runID: runID))
        expectError(unclean, "standby after an abnormal exit") { try second.beginStandby(ledger: clean) }
        check(!second.isArmed, "no auto-answer after an abnormal exit")
        expectError(unclean, "restart alone does not clean") { try second.beginStandby(ledger: clean) }
        check(markerData(directory) == bytes, "blocked standby does not touch the marker")
        expectError(.markerMismatch, "normal shutdown of an abandoned run") { try first.endStandby(ledger: clean) }
        check(markerData(directory) == bytes, "abandoned run cannot be cleared as a clean shutdown")

        // 复核对象不对或未完成：标记保留。
        let otherID = "00000000000000000000000000000000"
        let rejected: [(String, AutoAnswerLocalReview, AutoAnswerGuardError)] = [
            ("wrong run", AutoAnswerLocalReview(subject: .run(otherID), devicesReverified: true, authorizationsReverified: true), .reviewMismatch),
            ("devices not verified", AutoAnswerLocalReview(subject: .run(runID), devicesReverified: false, authorizationsReverified: true), .reviewNotCompleted),
            ("authorizations not verified", AutoAnswerLocalReview(subject: .run(runID), devicesReverified: true, authorizationsReverified: false), .reviewNotCompleted),
            ("nothing verified", AutoAnswerLocalReview(subject: .run(runID), devicesReverified: false, authorizationsReverified: false), .reviewNotCompleted),
            ("unreadable subject", AutoAnswerLocalReview(subject: .unreadableMarker, devicesReverified: true, authorizationsReverified: true), .reviewMismatch),
        ]
        for (label, review, expected) in rejected {
            expectError(expected, "recovery: \(label)") { try second.recover(review: review, ledger: clean) }
            check(markerData(directory) == bytes, "recovery: \(label): marker kept")
            check(!second.isArmed, "recovery: \(label): not armed")
        }

        // 显式本机复核通过。
        let review = AutoAnswerLocalReview(subject: .run(runID), devicesReverified: true, authorizationsReverified: true)
        try second.recover(review: review, ledger: clean)
        check(second.isArmed, "explicit review restores the qualification")
        guard let newRunID = second.runID else { check(false, "new run id present"); return }
        check(newRunID != runID, "recovery starts a new run")
        check(try second.readMarker()?.runID == newRunID, "recovery writes a fresh marker")
        expectError(.alreadyArmed, "recovery while armed") { try second.recover(review: review, ledger: clean) }

        // 旧的复核对象不能用于下一次异常退出。
        second.abandon()
        expectError(.reviewMismatch, "stale review on a later abnormal exit") { try second.recover(review: review, ledger: clean) }
        try second.recover(review: AutoAnswerLocalReview(subject: .run(newRunID), devicesReverified: true,
                                                         authorizationsReverified: true), ledger: clean)
        try second.endStandby(ledger: clean)
        check(try second.readMarker() == nil, "clean shutdown after recovery")
        expectError(.nothingToRecover, "recovery without a marker") { try second.recover(review: review, ledger: clean) }

        // 实例直接释放（等同于进程退出）：标记保留。
        var droppedID = ""
        do {
            let transient = try AutoAnswerGuard(directory: directory)
            try transient.beginStandby(ledger: clean)
            droppedID = transient.runID ?? ""
        }
        let afterDrop = try AutoAnswerGuard(directory: directory)
        expectError(.uncleanShutdown(AutoAnswerRunMarker(runID: droppedID)), "standby after a dropped host") {
            try afterDrop.beginStandby(ledger: clean)
        }
        check(!afterDrop.isArmed, "dropped host blocks the next standby")

        // 标记读不出：按"存在"处理，只能用 unreadableMarker 显式复核。
        let corrupt = root.appendingPathComponent("abnormal-corrupt", isDirectory: true)
        let writer = try AutoAnswerGuard(directory: corrupt)
        try writer.beginStandby(ledger: clean)
        writer.abandon()
        FileManager.default.createFile(atPath: markerURL(corrupt).path, contents: Data("garbage\n".utf8),
                                       attributes: [.posixPermissions: NSNumber(value: 0o600)])
        let garbage = markerData(corrupt)
        let reader = try AutoAnswerGuard(directory: corrupt)
        expectError(.unreadableMarker, "standby with an unreadable marker") { try reader.beginStandby(ledger: clean) }
        expectError(.unreadableMarker, "read an unreadable marker") { _ = try reader.readMarker() }
        check(markerData(corrupt) == garbage, "unreadable marker is not removed")
        expectError(.reviewMismatch, "run review on an unreadable marker") {
            try reader.recover(review: AutoAnswerLocalReview(subject: .run(otherID), devicesReverified: true,
                                                             authorizationsReverified: true), ledger: clean)
        }
        check(markerData(corrupt) == garbage, "mismatched review keeps the unreadable marker")
        try reader.recover(review: AutoAnswerLocalReview(subject: .unreadableMarker, devicesReverified: true,
                                                         authorizationsReverified: true), ledger: clean)
        check(reader.isArmed, "explicit review of an unreadable marker restores the qualification")
        try reader.endStandby(ledger: clean)
        check(try reader.readMarker() == nil, "clean shutdown after recovering an unreadable marker")
    }

    // MARK: 挂起撤销

    static func pendingRevocation(_ root: URL) throws {
        let directory = root.appendingPathComponent("pending", isDirectory: true)
        let host = try AutoAnswerGuard(directory: directory)

        // 记录层有挂起撤销：不得进入待机，也不替宿主补写。
        let pending = StubLedger(pending: true)
        expectError(.pendingRevocation, "standby with a pending revocation") { try host.beginStandby(ledger: pending) }
        check(pending.flushCalls == 0, "blocked standby does not flush")
        check(try !host.isArmed && host.readMarker() == nil, "no marker after a blocked standby")
        let other = try AutoAnswerGuard(directory: directory)
        expectError(.pendingRevocation, "lock was released after a blocked standby") { try other.beginStandby(ledger: pending) }

        // 记录层探测失败：不得进入待机。
        let broken = StubLedger()
        broken.probeError = .corruptStore
        expectError(.storageUnavailable, "standby with unreadable storage") { try host.beginStandby(ledger: broken) }
        check(try !host.isArmed && host.readMarker() == nil, "no marker after a failed probe")

        // 待机期间出现挂起撤销：正常关闭时补写并复读。
        let flushable = StubLedger()
        try host.beginStandby(ledger: flushable)
        flushable.setPending(true)
        try host.endStandby(ledger: flushable)
        check(flushable.flushCalls == 1, "shutdown flushes the pending revocation")
        check(try host.readMarker() == nil, "clean shutdown after a confirmed flush")

        // 补写失败或复读仍有挂起：标记保留，重试和复核都不能绕过。
        let cases: [(String, (StubLedger) -> Void)] = [
            ("flush throws", { $0.flushError = .storageFailure(28) }),
            ("still pending after flush", { $0.keepPendingAfterFlush = true }),
        ]
        for (index, item) in cases.enumerated() {
            let (label, configure) = item
            let caseDirectory = root.appendingPathComponent("pending-\(index)", isDirectory: true)
            let caseHost = try AutoAnswerGuard(directory: caseDirectory)
            let ledger = StubLedger()
            try caseHost.beginStandby(ledger: ledger)
            ledger.setPending(true)
            configure(ledger)
            let bytes = markerData(caseDirectory)
            expectError(.revocationNotFlushed, "\(label): shutdown") { try caseHost.endStandby(ledger: ledger) }
            check(!caseHost.isArmed, "\(label): not armed after a failed shutdown")
            check(markerData(caseDirectory) == bytes, "\(label): marker kept")
            expectError(.revocationNotFlushed, "\(label): retry") { try caseHost.endStandby(ledger: ledger) }
            guard let marker = try caseHost.readMarker() else { check(false, "\(label): marker present"); continue }
            let review = AutoAnswerLocalReview(subject: .run(marker.runID), devicesReverified: true,
                                               authorizationsReverified: true)
            expectError(.revocationNotFlushed, "\(label): recovery") { try caseHost.recover(review: review, ledger: ledger) }
            check(markerData(caseDirectory) == bytes, "\(label): recovery keeps the marker")
            check(!caseHost.isArmed, "\(label): recovery did not arm")

            ledger.flushError = nil
            ledger.keepPendingAfterFlush = false
            try caseHost.recover(review: review, ledger: ledger)
            check(caseHost.isArmed, "\(label): recovery after the flush succeeds")
            try caseHost.endStandby(ledger: ledger)
            check(try caseHost.readMarker() == nil, "\(label): clean shutdown after recovery")
        }

        // 补写返回 false 但复读已无挂起：视为已补写。
        let odd = StubLedger()
        try host.beginStandby(ledger: odd)
        odd.setPending(true)
        odd.flushResult = false
        try host.endStandby(ledger: odd)
        check(try host.readMarker() == nil, "shutdown follows the re-read state")

        // 真实记录层：目录只读造成挂起撤销。
        if geteuid() == 0 { return }
        let storeDirectory = root.appendingPathComponent("pending-store", isDirectory: true)
        let guardDirectory = root.appendingPathComponent("pending-guard", isDirectory: true)
        let store = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: storeDirectory))
        let deviceKey = key()
        try store.trust(peerID: "phone-a", name: "iPhone", key: deviceKey, pairedAtMs: t0)
        let storeHost = try AutoAnswerGuard(directory: guardDirectory)
        try storeHost.beginStandby(ledger: store)
        check(storeHost.isArmed, "standby with a clean store")

        setPermissions(storeDirectory, 0o500)
        defer { setPermissions(storeDirectory, 0o700) }
        expectStoreError(.revocationNotSaved, "revoke with an unwritable store") {
            try store.revoke(peerID: "phone-a", atMs: t0 + 10)
        }
        check(store.hasUnsavedRevocation, "store reports the unsaved revocation")
        let bytes = markerData(guardDirectory)
        expectError(.revocationNotFlushed, "shutdown with an unsaved revocation") { try storeHost.endStandby(ledger: store) }
        check(markerData(guardDirectory) == bytes, "marker kept while the revocation is unsaved")
        guard let marker = try storeHost.readMarker() else { check(false, "marker present"); return }
        let next = try AutoAnswerGuard(directory: guardDirectory)
        expectError(.uncleanShutdown(marker), "next host sees the unclean shutdown") { try next.beginStandby(ledger: store) }
        let elsewhere = try AutoAnswerGuard(directory: root.appendingPathComponent("pending-guard-other", isDirectory: true))
        expectError(.pendingRevocation, "standby elsewhere with a pending revocation") { try elsewhere.beginStandby(ledger: store) }
        check(try !elsewhere.isArmed && elsewhere.readMarker() == nil, "pending revocation leaves no marker")

        // 恢复可写后：显式复核 → 补写 → 待机 → 正常关闭。
        setPermissions(storeDirectory, 0o700)
        try next.recover(review: AutoAnswerLocalReview(subject: .run(marker.runID), devicesReverified: true,
                                                        authorizationsReverified: true), ledger: store)
        check(next.isArmed && !store.hasUnsavedRevocation, "recovery flushes and arms")

        // 可写时出现挂起撤销：正常关闭补写成功。
        try store.repair(peerID: "phone-a", name: "iPhone", key: deviceKey, pairedAtMs: t0 + 20)
        try next.endStandby(ledger: store)
        try next.beginStandby(ledger: store)
        setPermissions(storeDirectory, 0o500)
        expectStoreError(.revocationNotSaved, "second revoke with an unwritable store") { try store.revokeAll(atMs: t0 + 30) }
        setPermissions(storeDirectory, 0o700)
        try next.endStandby(ledger: store)
        check(try next.readMarker() == nil, "shutdown flushes once the store is writable again")
    }

    // MARK: 写入失败与不安全文件

    static func writeFailure(_ root: URL) throws {
        let clean = CleanLedger()
        let manager = FileManager.default

        // 目录权限过宽、是链接或是普通文件：构造即拒绝，不自动改权限。
        for mode in [0o755, 0o711, 0o770] {
            let wide = root.appendingPathComponent("wide-\(mode)", isDirectory: true)
            try? manager.createDirectory(at: wide, withIntermediateDirectories: true)
            setPermissions(wide, mode)
            expectError(.insecureDirectory, "directory with mode \(String(mode, radix: 8))") {
                _ = try AutoAnswerGuard(directory: wide)
            }
            check(permissions(wide) == UInt16(mode), "rejected directory is not modified")
        }
        let plain = root.appendingPathComponent("plain-file")
        manager.createFile(atPath: plain.path, contents: Data([1]))
        expectError(.insecureDirectory, "directory path is a file") { _ = try AutoAnswerGuard(directory: plain) }
        let linkTarget = root.appendingPathComponent("link-target", isDirectory: true)
        try? manager.createDirectory(at: linkTarget, withIntermediateDirectories: true)
        setPermissions(linkTarget, 0o700)
        let link = root.appendingPathComponent("link")
        try? manager.createSymbolicLink(at: link, withDestinationURL: linkTarget)
        expectError(.insecureDirectory, "directory path is a symlink") { _ = try AutoAnswerGuard(directory: link) }
        let nested = root.appendingPathComponent("n1/n2/n3", isDirectory: true)
        check(ok("nested directory", { try AutoAnswerGuard(directory: nested) }) != nil, "nested directory created")
        for directory in [root.appendingPathComponent("n1"), root.appendingPathComponent("n1/n2"), nested] {
            check(permissions(directory) == 0o700, "intermediate directory is 0700")
        }

        // 锁文件是链接或权限过宽：拒绝，不带锁运行。
        let lockLink = root.appendingPathComponent("lock-link", isDirectory: true)
        try? manager.createDirectory(at: lockLink, withIntermediateDirectories: true)
        setPermissions(lockLink, 0o700)
        try? manager.createSymbolicLink(at: lockLink.appendingPathComponent(lockName), withDestinationURL: plain)
        let lockLinkHost = try AutoAnswerGuard(directory: lockLink)
        expectError(.insecureFile, "lock file is a symlink") { try lockLinkHost.beginStandby(ledger: clean) }
        check(!lockLinkHost.isArmed && entries(lockLink) == [lockName], "symlinked lock file is not replaced")
        let lockWide = root.appendingPathComponent("lock-wide", isDirectory: true)
        try? manager.createDirectory(at: lockWide, withIntermediateDirectories: true)
        setPermissions(lockWide, 0o700)
        manager.createFile(atPath: lockWide.appendingPathComponent(lockName).path, contents: Data(),
                           attributes: [.posixPermissions: NSNumber(value: 0o644)])
        let lockWideHost = try AutoAnswerGuard(directory: lockWide)
        expectError(.insecureFile, "lock file is group-readable") { try lockWideHost.beginStandby(ledger: clean) }
        check(permissions(lockWide.appendingPathComponent(lockName)) == 0o644, "rejected lock file is not modified")

        // 标记是链接、权限过宽、内容损坏、过大或是目录：按"存在"处理，不清除。
        let holder = root.appendingPathComponent("marker-holder")
        manager.createFile(atPath: holder.path, contents: Data("VCYP-AUTO-GUARD 1 0123456789abcdef0123456789abcdef\n".utf8),
                           attributes: [.posixPermissions: NSNumber(value: 0o600)])
        for variant in ["symlink", "wide", "garbage", "oversized", "directory"] {
            let directory = root.appendingPathComponent("marker-\(variant)", isDirectory: true)
            let writer = try AutoAnswerGuard(directory: directory)
            try writer.beginStandby(ledger: clean)
            writer.abandon()
            let marker = markerURL(directory)
            switch variant {
            case "symlink":
                try? manager.removeItem(at: marker)
                try? manager.createSymbolicLink(at: marker, withDestinationURL: holder)
            case "wide":
                setPermissions(marker, 0o644)
            case "garbage":
                manager.createFile(atPath: marker.path, contents: Data("x\n".utf8),
                                   attributes: [.posixPermissions: NSNumber(value: 0o600)])
            case "oversized":
                manager.createFile(atPath: marker.path, contents: Data(repeating: 0x41, count: 200),
                                   attributes: [.posixPermissions: NSNumber(value: 0o600)])
            default:
                try? manager.removeItem(at: marker)
                try? manager.createDirectory(at: marker, withIntermediateDirectories: true)
            }
            let before = fingerprint(marker)
            let reader = try AutoAnswerGuard(directory: directory)
            expectError(.unreadableMarker, "\(variant): standby") { try reader.beginStandby(ledger: clean) }
            expectError(.unreadableMarker, "\(variant): read") { _ = try reader.readMarker() }
            expectError(.reviewMismatch, "\(variant): run review") {
                try reader.recover(review: AutoAnswerLocalReview(subject: .run("0123456789abcdef0123456789abcdef"),
                                                                 devicesReverified: true, authorizationsReverified: true),
                                   ledger: clean)
            }
            check(fingerprint(marker) == before, "\(variant): marker left as found")
            check(!reader.isArmed, "\(variant): not armed")
            if variant == "directory" {
                // 标记位置是目录：替换失败，标记原样保留，宿主须自行处理。
                expectError(.storageFailure(EISDIR), "\(variant): explicit review cannot replace a directory") {
                    try reader.recover(review: AutoAnswerLocalReview(subject: .unreadableMarker, devicesReverified: true,
                                                                     authorizationsReverified: true), ledger: clean)
                }
                check(fingerprint(marker) == before, "\(variant): directory left as found")
                continue
            }
            try reader.recover(review: AutoAnswerLocalReview(subject: .unreadableMarker, devicesReverified: true,
                                                             authorizationsReverified: true), ledger: clean)
            check(reader.isArmed, "\(variant): explicit review restores the qualification")
            try reader.endStandby(ledger: clean)
            check(try reader.readMarker() == nil, "\(variant): clean shutdown after review")
        }

        if geteuid() == 0 { return }

        // 目录只读、锁文件不存在：连排他锁都建不了。
        let directory = root.appendingPathComponent("write-fail", isDirectory: true)
        let host = try AutoAnswerGuard(directory: directory)
        setPermissions(directory, 0o500)
        expectError(.storageFailure(EACCES), "standby without a lock file in a read-only directory") {
            try host.beginStandby(ledger: clean)
        }
        check(!host.isArmed && entries(directory).isEmpty, "nothing written")
        setPermissions(directory, 0o700)

        // 锁文件已存在、目录只读：取得锁后标记写不进去。
        try host.beginStandby(ledger: clean)
        try host.endStandby(ledger: clean)
        setPermissions(directory, 0o500)
        expectError(.storageFailure(EACCES), "marker write fails") { try host.beginStandby(ledger: clean) }
        check(!host.isArmed, "not armed when the marker cannot be written")
        check(entries(directory) == [lockName], "no marker and no temporary file")
        setPermissions(directory, 0o700)
        try host.beginStandby(ledger: clean)
        check(host.isArmed, "standby works once the directory is writable again")
        try host.endStandby(ledger: clean)

        // 正常关闭时标记清不掉：锁已释放，标记保留，下次启动按异常退出处理。
        try host.beginStandby(ledger: clean)
        setPermissions(directory, 0o500)
        let bytes = markerData(directory)
        expectError(.storageFailure(EACCES), "marker cannot be cleared") { try host.endStandby(ledger: clean) }
        check(!host.isArmed && markerData(directory) == bytes, "marker kept when it cannot be cleared")
        setPermissions(directory, 0o700)
        let next = try AutoAnswerGuard(directory: directory)
        guard let marker = try next.readMarker() else { check(false, "marker present"); return }
        expectError(.uncleanShutdown(marker), "next host sees the unclean shutdown") { try next.beginStandby(ledger: clean) }
        try next.recover(review: AutoAnswerLocalReview(subject: .run(marker.runID), devicesReverified: true,
                                                       authorizationsReverified: true), ledger: clean)
        check(next.isArmed, "explicit review restores the qualification")
        try next.endStandby(ledger: clean)
    }

    // MARK: 双进程

    static func dualProcess(_ root: URL) throws {
        let manager = FileManager.default
        let clean = CleanLedger()
        let directory = root.appendingPathComponent("process", isDirectory: true)
        let ready1 = root.appendingPathComponent("guard-ready-1")
        let ready2 = root.appendingPathComponent("guard-ready-2")
        let go = root.appendingPathComponent("guard-go")
        let parent = try AutoAnswerGuard(directory: directory)

        // 子进程取得资格并持有。
        guard let child = launchGuardChild(directory: directory, ready: ready1, go: go, mode: "clean") else {
            check(false, "child process launched")
            return
        }
        defer { if child.isRunning { child.terminate() } }
        check(waitForFile(ready1), "child reached standby")
        check(readText(ready1) == "armed", "child holds the lock")
        guard let marker = try parent.readMarker() else { check(false, "child wrote a marker"); return }
        let bytes = markerData(directory)
        expectError(.lockUnavailable, "parent standby while the child holds the lock") { try parent.beginStandby(ledger: clean) }
        expectError(.lockUnavailable, "parent recovery while the child holds the lock") {
            try parent.recover(review: AutoAnswerLocalReview(subject: .run(marker.runID), devicesReverified: true,
                                                             authorizationsReverified: true), ledger: clean)
        }
        expectError(.lockUnavailable, "parent shutdown while the child holds the lock") { try parent.endStandby(ledger: clean) }
        check(markerData(directory) == bytes, "lock conflict does not change the marker")

        // 第二个子进程也拿不到。
        if let second = launchGuardChild(directory: directory, ready: ready2, go: go, mode: "clean") {
            check(waitForFile(ready2), "second child reported")
            check(readText(ready2).hasPrefix("error=lock unavailable"), "second child is refused")
            _ = waitForExit(second, seconds: 5)
            if second.isRunning { second.terminate() }
        } else {
            check(false, "second child process launched")
        }

        // 放行：子进程正常关闭。
        manager.createFile(atPath: go.path, contents: Data())
        check(waitForExit(child), "child finished")
        let ended = finish(child)
        check(ended.status == 0 && ended.output.contains("ended"), "child shut down cleanly (\(ended.output))")
        check(try parent.readMarker() == nil, "no marker after the child shut down cleanly")
        try parent.beginStandby(ledger: clean)
        check(parent.isArmed, "parent standby after the child released the lock")
        try parent.endStandby(ledger: clean)

        // 子进程异常退出：锁随进程释放，标记留在盘上。
        try? manager.removeItem(at: go)
        try? manager.removeItem(at: ready1)
        guard let crashing = launchGuardChild(directory: directory, ready: ready1, go: go, mode: "crash") else {
            check(false, "crashing child process launched")
            return
        }
        defer { if crashing.isRunning { crashing.terminate() } }
        check(waitForFile(ready1) && readText(ready1) == "armed", "crashing child reached standby")
        expectError(.lockUnavailable, "parent standby while the crashing child holds the lock") {
            try parent.beginStandby(ledger: clean)
        }
        manager.createFile(atPath: go.path, contents: Data())
        check(waitForExit(crashing), "crashing child finished")
        let crashed = finish(crashing)
        check(crashed.status == 9, "child exit status after the abnormal exit (\(crashed.status))")
        check(crashed.output.contains("crash"), "child reported the abnormal exit (\(crashed.output))")
        guard let crashMarker = try parent.readMarker() else { check(false, "crashed child left a marker"); return }
        let crashBytes = markerData(directory)
        let unclean = AutoAnswerGuardError.uncleanShutdown(crashMarker)
        expectError(unclean, "parent standby after the child crashed") { try parent.beginStandby(ledger: clean) }
        expectError(unclean, "restart alone does not clean") { try parent.beginStandby(ledger: clean) }
        check(markerData(directory) == crashBytes, "crash marker is not cleared automatically")
        try parent.recover(review: AutoAnswerLocalReview(subject: .run(crashMarker.runID), devicesReverified: true,
                                                         authorizationsReverified: true), ledger: clean)
        check(parent.isArmed, "explicit review after the crash restores the qualification")
        try parent.endStandby(ledger: clean)
        check(try parent.readMarker() == nil, "clean shutdown after the crash recovery")
    }

    // MARK: 跨进程与重启边界

    /// 异常退出后、撤销补写之前就退出进程：待补写撤销出不了本进程。
    /// 新的进程（等同于重启后的宿主）没有登记簿，看到运行标记仍在、记录层按旧快照判定。
    /// 这是宿主必须处理的边界，本层不解决；补写并正常关闭后边界消失。
    static func crossProcessBoundary(_ root: URL) throws {
        if geteuid() == 0 { return }
        let storeDirectory = root.appendingPathComponent("boundary-store", isDirectory: true)
        let guardDirectory = root.appendingPathComponent("boundary-guard", isDirectory: true)
        let store = try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: storeDirectory))
        let deviceKey = key()
        try store.trust(peerID: "phone-a", name: "iPhone", key: deviceKey, pairedAtMs: t0)
        let host = try AutoAnswerGuard(directory: guardDirectory)
        try host.beginStandby(ledger: store)
        guard let runID = host.runID else { check(false, "run id present"); return }
        let read = ["--guard-read", guardDirectory.path, storeDirectory.path, "phone-a", hexText(deviceKey.x963)]

        setPermissions(storeDirectory, 0o500)
        defer { setPermissions(storeDirectory, 0o700) }
        expectStoreError(.revocationNotSaved, "revoke with an unwritable store") {
            try store.revoke(peerID: "phone-a", atMs: t0 + 10)
        }
        check(store.hasUnsavedRevocation, "store reports the unsaved revocation")
        host.abandon() // 模拟进程在补写之前退出
        check(try host.readMarker()?.runID == runID, "marker stays after the host goes away")

        // 新的进程：标记在、登记簿不在。
        let during = runChild(read)
        check(during.status == 0, "fresh process ran (\(during.output))")
        check(during.output.contains("marker=\(runID)"), "fresh process sees the running marker")
        check(during.output.contains("begin=unclean shutdown"), "fresh process refuses standby")
        check(during.output.contains("status=trusted") && during.output.contains("pending=false"),
              "boundary: fresh process reads the old snapshot as trusted (\(during.output))")
        let fresh = try AutoAnswerGuard(directory: guardDirectory)
        expectError(.uncleanShutdown(AutoAnswerRunMarker(runID: runID)), "same process after the host went away") {
            try fresh.beginStandby(ledger: store)
        }

        // 恢复可写后显式复核：补写、进入待机、正常关闭。边界随之消失。
        setPermissions(storeDirectory, 0o700)
        try fresh.recover(review: AutoAnswerLocalReview(subject: .run(runID), devicesReverified: true,
                                                        authorizationsReverified: true), ledger: store)
        check(fresh.isArmed && !store.hasUnsavedRevocation, "recovery flushes and arms")
        try fresh.endStandby(ledger: store)
        let after = runChild(read)
        check(after.status == 0, "fresh process ran after recovery (\(after.output))")
        check(after.output.contains("marker=none") && after.output.contains("begin=none"),
              "fresh process may stand by after a clean shutdown (\(after.output))")
        check(after.output.contains("status=revoked") && after.output.contains("pending=false"),
              "fresh process sees the durable revocation (\(after.output))")
    }

    // MARK: 并发

    static func concurrency(_ root: URL) throws {
        let directory = root.appendingPathComponent("concurrent", isDirectory: true)
        let armedNow = Counter()
        let violations = Counter()
        let conflicts = Counter()
        let failures = Counter()
        let notes = Notes()
        race(16) { _ in
            do {
                let host = try AutoAnswerGuard(directory: directory)
                do {
                    try host.beginStandby(ledger: CleanLedger())
                } catch AutoAnswerGuardError.lockUnavailable {
                    conflicts.adjust(1)
                    return
                }
                if armedNow.adjust(1) != 1 { violations.adjust(1) }
                usleep(20_000) // 持有资格一小段时间，让其他宿主必然撞上排他锁
                try host.endStandby(ledger: CleanLedger())
                armedNow.adjust(-1)
            } catch {
                failures.adjust(1)
                notes.add(String(describing: error))
            }
        }
        check(violations.current == 0, "never more than one armed host")
        check(armedNow.current == 0, "every standby was closed")
        check(failures.current == 0, "no unexpected failures (\(notes.all.prefix(4).joined(separator: "; ")))")
        check(conflicts.current > 0, "concurrent hosts actually contended")
        let host = try AutoAnswerGuard(directory: directory)
        check(try host.readMarker() == nil, "no marker left after concurrent clean shutdowns")
        try host.beginStandby(ledger: CleanLedger())
        check(host.isArmed, "standby after the concurrent section")
        try host.endStandby(ledger: CleanLedger())
    }
}
