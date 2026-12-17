#if os(macOS)
import Foundation
import Darwin

// 自动接听启动保护：只允许一个 Mac 宿主持有自动接听资格，进入待机前先落盘运行标记。
// 规则：
// - 同一目录的排他锁（flock）只允许一个宿主取得；锁冲突不得自动接听。
// - 取得锁后，目录里已有运行标记说明上次没有正常关闭：不得自动接听，也不自动清标记。
// - 标记写入失败、记录层探测失败、撤销尚未补写：都不得自动接听。
// - 正常关闭：先停止接听，再确认撤销已补写并复读为无挂起，然后才清除自己写入的标记。
// - 异常退出后只能靠显式本机复核恢复：复核对象必须指明磁盘上的标记，并声明已重新核对设备和授权；
//   重启、重试或换一个宿主都不会清标记。
// 边界：
// - guard 只回答"本宿主现在是否可以评估自动接听"，不是任何设备的授权凭证；
//   每通来电仍须按设备身份和权限（AccessPolicy）单独判定。
// - 排他锁和标记都在本机目录内；本模块不解决多台 Mac、跨进程共享目录或存储完全不可写时的跨进程与重启问题。
//   撤销未补写时进程退出，标记保留，其他进程和重启后的宿主会看到 uncleanShutdown。
// - 宿主必须把 revocationNotFlushed 当作"关闭未完成、撤销未提交"处理：不得显示已撤销，
//   不得用旧快照继续自动接听，应重试 endStandby 或 recover。
// 仅依赖 Foundation 和 Darwin；与 TrustedPeerStore 的对接只有 hasUnsavedRevocation、flushPendingRevocation
// 和一次可读性探测。测试只用临时目录和合成数据，不接触真实设备、网络、UI 或真实应用数据。

// MARK: - 错误

public enum AutoAnswerGuardError: Error, Equatable, Sendable {
    case insecureDirectory
    case insecureFile
    case storageFailure(Int32)     // 平台错误码，仅用于诊断
    case alreadyArmed
    case lockUnavailable           // 另一个宿主持有排他锁
    case uncleanShutdown(AutoAnswerRunMarker) // 上次运行没有正常关闭
    case unreadableMarker          // 标记存在但读不出或内容不合法；按"存在"处理
    case pendingRevocation         // 记录层还有未补写的撤销
    case storageUnavailable        // 记录层探测失败
    case revocationNotFlushed      // 未能确认撤销已补写，标记保留
    case markerMismatch            // 磁盘上的标记不是本实例写入的，不能按正常关闭清除
    case nothingToRecover          // 没有异常标记
    case reviewMismatch            // 复核对象与磁盘上的标记不符
    case reviewNotCompleted        // 复核未声明完成
}

extension AutoAnswerGuardError: CustomStringConvertible {
    /// 固定文案，不含路径、设备或记录内容。
    public var description: String {
        switch self {
        case .insecureDirectory: return "insecure directory"
        case .insecureFile: return "insecure file"
        case .storageFailure(let code): return "storage failure \(code)"
        case .alreadyArmed: return "already armed"
        case .lockUnavailable: return "lock unavailable"
        case .uncleanShutdown: return "unclean shutdown"
        case .unreadableMarker: return "unreadable marker"
        case .pendingRevocation: return "pending revocation"
        case .storageUnavailable: return "storage unavailable"
        case .revocationNotFlushed: return "revocation not flushed"
        case .markerMismatch: return "marker mismatch"
        case .nothingToRecover: return "nothing to recover"
        case .reviewMismatch: return "review mismatch"
        case .reviewNotCompleted: return "review not completed"
        }
    }
}

// MARK: - 运行标记

/// 运行标记的内容：只有版本和一个随机运行号，不含设备、授权或时间。
public struct AutoAnswerRunMarker: Sendable, Equatable {
    public static let runIDLength = 32

    public let runID: String

    init(runID: String) {
        self.runID = runID
    }

    public static func isValidRunID(_ value: String) -> Bool {
        value.count == runIDLength && value.unicodeScalars.allSatisfy {
            ($0.value >= 0x30 && $0.value <= 0x39) || ($0.value >= 0x61 && $0.value <= 0x66)
        }
    }
}

/// 标记文件格式：`<magic> <version> <runID>\n`。任何偏差都算不可读，按"标记存在"处理。
enum AutoAnswerMarkerCodec {
    static let magic = "VCYP-AUTO-GUARD"
    static let version = "1"
    static let maxBytes = 128

    static func encode(_ marker: AutoAnswerRunMarker) -> Data {
        Data("\(magic) \(version) \(marker.runID)\n".utf8)
    }

    static func decode(_ data: Data) -> AutoAnswerRunMarker? {
        guard !data.isEmpty, data.count <= maxBytes,
              let text = String(data: data, encoding: .utf8), text.hasSuffix("\n") else { return nil }
        let fields = text.dropLast().split(separator: " ", omittingEmptySubsequences: false)
        guard fields.count == 3, fields[0] == Substring(magic), fields[1] == Substring(version),
              AutoAnswerRunMarker.isValidRunID(String(fields[2])) else { return nil }
        return AutoAnswerRunMarker(runID: String(fields[2]))
    }
}

// MARK: - 记录层对接

/// guard 只看记录层的这三件事：有没有未补写的撤销、能否补写并复读、存储是否可读。
public protocol AutoAnswerRevocationLedger: Sendable {
    var hasUnsavedRevocation: Bool { get }
    func flushPendingRevocation() throws -> Bool
    /// 存储可读性探测。默认不做额外检查。
    func probeStorage() throws
}

extension AutoAnswerRevocationLedger {
    public func probeStorage() throws {}
}

extension TrustedPeerStore: AutoAnswerRevocationLedger {
    /// 读取并严格校验一次存储；损坏、读不出或记录被外部删除都会抛错。
    public func probeStorage() throws {
        _ = try count()
    }
}

// MARK: - 显式本机复核

public enum AutoAnswerReviewSubject: Sendable, Equatable {
    case run(String)        // 复核的是某次运行留下的标记，参数是标记里的运行号
    case unreadableMarker   // 标记存在但读不出或内容不合法
}

/// 宿主完成本机复核后显式构造的值。没有默认构造路径：重启、重试都不会得到它。
/// guard 无法验证复核内容，只能要求宿主明确声明：已重新核对设备和授权。
public struct AutoAnswerLocalReview: Sendable, Equatable {
    public let subject: AutoAnswerReviewSubject
    public let devicesReverified: Bool
    public let authorizationsReverified: Bool

    public init(subject: AutoAnswerReviewSubject, devicesReverified: Bool, authorizationsReverified: Bool) {
        self.subject = subject
        self.devicesReverified = devicesReverified
        self.authorizationsReverified = authorizationsReverified
    }
}

// MARK: - 保护器

/// 目录内固定两个文件：排他锁文件（`auto-answer.lock`）和运行标记（`auto-answer.running`）。
/// 目录权限必须是 0700，两个文件 0600；目录或文件是符号链接一律拒绝。
/// 全部状态变更在同一把锁内完成；文件操作在持有排他锁之后进行。
public final class AutoAnswerGuard: @unchecked Sendable {
    public static let lockFileName = "auto-answer.lock"
    public static let markerFileName = "auto-answer.running"

    public let directory: URL
    private let lockURL: URL
    private let markerURL: URL
    private let lock = NSLock()
    private var lockFD: Int32 = -1
    private var standbyLedger: (any AutoAnswerRevocationLedger)?
    private var armed = false
    private var ownedRunID: String?

    public init(directory: URL) throws {
        try Self.prepareDirectory(directory)
        self.directory = directory
        self.lockURL = directory.appendingPathComponent(Self.lockFileName, isDirectory: false)
        self.markerURL = directory.appendingPathComponent(Self.markerFileName, isDirectory: false)
    }

    /// 实例释放时只关闭锁文件句柄（排他锁随之释放），不清除标记：这不是正常关闭。
    deinit {
        if lockFD >= 0 { close(lockFD) }
    }

    /// 本宿主是否处于待机资格：已取得排他锁、运行标记已落盘、记录层无挂起撤销。
    /// 这不是任何设备的授权凭证；每通来电仍须单独判定身份和权限。
    public var isArmed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return armed
    }

    // Only for the synchronous admission decision, never for UI or network work.
    // Re-check the ledger used at startup, not one supplied by the caller.
    func withCurrentTrust<T>(peerID: String, key: DeviceKeyPublic, pairedAtMs: Int64,
                             decision: () -> T) -> T? {
        lock.lock()
        defer { lock.unlock() }
        guard armed, let run = ownedRunID, let peers = standbyLedger as? TrustedPeerStore,
              let marker = try? readMarker(), marker.runID == run,
              !peers.hasUnsavedRevocation,
              let peer = try? peers.peer(peerID: peerID),
              !peer.isRevoked, peer.key == key, peer.pairedAtMs == pairedAtMs else { return nil }
        return decision()
    }

    /// 本实例写入的运行号；未持有资格时为 nil。
    public var runID: String? {
        lock.lock()
        defer { lock.unlock() }
        return ownedRunID
    }

    /// 读取目录里的运行标记。存在但读不出或内容不合法时抛 unreadableMarker。
    public func readMarker() throws -> AutoAnswerRunMarker? {
        switch try readMarkerFile() {
        case .absent: return nil
        case .unreadable: throw AutoAnswerGuardError.unreadableMarker
        case .present(let marker): return marker
        }
    }

    // MARK: 待机与关闭

    /// 进入待机：取得排他锁，确认没有遗留标记、记录层无挂起撤销且可读，然后落盘运行标记。
    /// 任何一步失败都释放锁并抛错，不清除已有标记，也不留下新标记。
    public func beginStandby(ledger: any AutoAnswerRevocationLedger) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !armed else { throw AutoAnswerGuardError.alreadyArmed }
        try acquireLock()
        do {
            switch try readMarkerFile() {
            case .present(let marker): throw AutoAnswerGuardError.uncleanShutdown(marker)
            case .unreadable: throw AutoAnswerGuardError.unreadableMarker
            case .absent: break
            }
            guard !ledger.hasUnsavedRevocation else { throw AutoAnswerGuardError.pendingRevocation }
            do {
                try ledger.probeStorage()
            } catch {
                throw AutoAnswerGuardError.storageUnavailable
            }
            let marker = AutoAnswerRunMarker(runID: Self.newRunID())
            try writeMarker(marker)
            ownedRunID = marker.runID
            standbyLedger = ledger
            armed = true
        } catch {
            releaseLock()
            throw error
        }
    }

    /// 正常关闭：立即停止接听，确认撤销已补写并复读为无挂起，再清除本实例写入的标记并释放锁。
    /// 确认不了时抛 revocationNotFlushed，标记保留；宿主应重试，而不是当作已正常关闭。
    public func endStandby(ledger: any AutoAnswerRevocationLedger) throws {
        lock.lock()
        defer { lock.unlock() }
        armed = false
        do {
            try acquireLock()
            switch try readMarkerFile() {
            case .absent:
                ownedRunID = nil
                releaseLock()
                return
            case .unreadable:
                throw AutoAnswerGuardError.unreadableMarker
            case .present(let marker):
                guard let owned = ownedRunID, owned == marker.runID else {
                    throw AutoAnswerGuardError.markerMismatch
                }
            }
            if let original = standbyLedger as? TrustedPeerStore {
                try confirmRevocationsFlushed(original)
            }
            try confirmRevocationsFlushed(ledger)
            try clearMarker()
            ownedRunID = nil
            releaseLock()
        } catch {
            releaseLock()
            throw error
        }
    }

    /// 异常退出后的显式恢复：复核对象必须指明磁盘上的标记，并声明已重新核对设备和授权。
    /// 记录层还有挂起撤销时，必须先补写成功并复读为无挂起；否则标记保留。
    /// 成功后用新标记原子替换旧标记并直接进入待机；写入失败时旧标记保留，可以重试。锁冲突时同样拒绝。
    public func recover(review: AutoAnswerLocalReview, ledger: any AutoAnswerRevocationLedger) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !armed else { throw AutoAnswerGuardError.alreadyArmed }
        try acquireLock()
        do {
            switch try readMarkerFile() {
            case .absent:
                throw AutoAnswerGuardError.nothingToRecover
            case .unreadable:
                guard review.subject == .unreadableMarker else { throw AutoAnswerGuardError.reviewMismatch }
            case .present(let marker):
                guard review.subject == .run(marker.runID) else { throw AutoAnswerGuardError.reviewMismatch }
            }
            guard review.devicesReverified, review.authorizationsReverified else {
                throw AutoAnswerGuardError.reviewNotCompleted
            }
            try confirmRevocationsFlushed(ledger)
            do {
                try ledger.probeStorage()
            } catch {
                throw AutoAnswerGuardError.storageUnavailable
            }
            // 新标记原子替换旧标记：写入失败时旧标记仍在，恢复可以重试。
            let marker = AutoAnswerRunMarker(runID: Self.newRunID())
            try writeMarker(marker)
            ownedRunID = marker.runID
            standbyLedger = ledger
            armed = true
        } catch {
            releaseLock()
            throw error
        }
    }

    /// 放弃资格并释放排他锁，但不清除运行标记。这不是正常关闭：下次启动必须走显式复核。
    public func abandon() {
        lock.lock()
        defer { lock.unlock() }
        armed = false
        ownedRunID = nil
        releaseLock()
    }

    // MARK: 内部

    private enum MarkerRead {
        case absent
        case unreadable
        case present(AutoAnswerRunMarker)
    }

    private static func newRunID() -> String {
        UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    private static func prepareDirectory(_ directory: URL) throws {
        let manager = FileManager.default
        let path = directory.path
        if (try? manager.attributesOfItem(atPath: path)) == nil {
            let parent = directory.deletingLastPathComponent()
            if (try? manager.attributesOfItem(atPath: parent.path)) == nil {
                do {
                    try manager.createDirectory(at: parent, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: NSNumber(value: 0o700)])
                } catch {
                    throw AutoAnswerGuardError.storageFailure(Int32(truncatingIfNeeded: (error as NSError).code))
                }
            }
            // 叶子目录用 mkdir(2) 一次建成 0700（umask 只会再收紧），避免"先宽后窄"的窗口：
            // 并发构造时别的线程不会看到权限过宽的半成品。别的线程已建成时按存在处理。
            if mkdir(path, 0o700) != 0, errno != EEXIST {
                throw AutoAnswerGuardError.storageFailure(errno)
            }
        }
        // 创建后再核对一次：已存在、权限过宽、或是链接都拒绝，不自动改权限。
        guard let attributes = try? manager.attributesOfItem(atPath: path),
              attributes[.type] as? FileAttributeType == .typeDirectory,
              let permissions = (attributes[.posixPermissions] as? NSNumber)?.uint16Value,
              permissions & 0o077 == 0 else {
            throw AutoAnswerGuardError.insecureDirectory
        }
    }

    private func acquireLock() throws {
        guard lockFD < 0 else { return }
        let fd = open(lockURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw errno == ELOOP ? AutoAnswerGuardError.insecureFile : AutoAnswerGuardError.storageFailure(errno)
        }
        var info = stat()
        guard fstat(fd, &info) == 0 else {
            let code = errno
            close(fd)
            throw AutoAnswerGuardError.storageFailure(code)
        }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_mode & 0o077 == 0 else {
            close(fd)
            throw AutoAnswerGuardError.insecureFile
        }
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            if code == EINTR { continue }
            close(fd)
            throw code == EWOULDBLOCK ? AutoAnswerGuardError.lockUnavailable : AutoAnswerGuardError.storageFailure(code)
        }
        lockFD = fd
    }

    private func releaseLock() {
        if lockFD >= 0 {
            close(lockFD)
            lockFD = -1
        }
    }

    private func readMarkerFile() throws -> MarkerRead {
        let fd = open(markerURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return .absent }
            if errno == ELOOP { return .unreadable }
            throw AutoAnswerGuardError.storageFailure(errno)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_mode & 0o077 == 0,
              info.st_size <= Int64(AutoAnswerMarkerCodec.maxBytes) else { return .unreadable }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 256)
        while true {
            let read = buffer.withUnsafeMutableBytes { raw in Darwin.read(fd, raw.baseAddress, raw.count) }
            if read < 0 {
                if errno == EINTR { continue }
                throw AutoAnswerGuardError.storageFailure(errno)
            }
            if read == 0 { break }
            data.append(contentsOf: buffer[0..<read])
            guard data.count <= AutoAnswerMarkerCodec.maxBytes else { return .unreadable }
        }
        guard let marker = AutoAnswerMarkerCodec.decode(data) else { return .unreadable }
        return .present(marker)
    }

    /// 同目录临时文件（O_EXCL、0600）→ fsync → rename 原子替换 → fsync 目录。
    /// 替换完成后目录落盘失败也算失败：标记可能已在盘上，本层不自动清除。
    private func writeMarker(_ marker: AutoAnswerRunMarker) throws {
        let data = AutoAnswerMarkerCodec.encode(marker)
        let tempURL = directory.appendingPathComponent(".\(Self.markerFileName).\(UUID().uuidString).tmp",
                                                       isDirectory: false)
        let fd = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        var closed = false
        var replaced = false
        defer {
            if !closed { close(fd) }
            if !replaced { unlink(tempURL.path) }
        }
        try Self.writeAll(fd: fd, data: data)
        guard fsync(fd) == 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        closed = true
        guard close(fd) == 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        guard rename(tempURL.path, markerURL.path) == 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        replaced = true
        try Self.syncDirectory(directory)
    }

    private func clearMarker() throws {
        if unlink(markerURL.path) != 0, errno != ENOENT {
            throw AutoAnswerGuardError.storageFailure(errno)
        }
        try Self.syncDirectory(directory)
    }

    private func confirmRevocationsFlushed(_ ledger: any AutoAnswerRevocationLedger) throws {
        guard ledger.hasUnsavedRevocation else { return }
        do {
            _ = try ledger.flushPendingRevocation()
        } catch {
            throw AutoAnswerGuardError.revocationNotFlushed
        }
        // 复读：补写返回后必须确认已无挂起。
        guard !ledger.hasUnsavedRevocation else { throw AutoAnswerGuardError.revocationNotFlushed }
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let written = write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw AutoAnswerGuardError.storageFailure(errno)
                }
                guard written > 0 else { throw AutoAnswerGuardError.storageFailure(EIO) }
                offset += written
            }
        }
    }

    private static func syncDirectory(_ directory: URL) throws {
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw AutoAnswerGuardError.storageFailure(errno) }
        let result = fsync(fd)
        let code = errno
        close(fd)
        guard result == 0 else { throw AutoAnswerGuardError.storageFailure(code) }
    }
}
#endif
