#if os(macOS)
import AppKit

// Initiated only by a local opt-in and a verified first-frame receipt.
// Voice ownership never follows application name alone or crosses a call.
@MainActor final class SkydiveVoice {
    struct Target: Equatable { let pid: pid_t; let launch: Date }
    enum State { case listening, off, busy, uncertain, failed }
    typealias Open = @MainActor () async -> Target?
    typealias Control = @MainActor (Target, Bool) async -> State
    private let open: Open
    private let control: Control
    private var requested: UUID?
    private var operation: Task<Void,Never>?
    private var owned: Target?
    private var release: (() -> Void)?
    private var status: ((String) -> Void)?
    private var uncertain: (() -> Void)?
    var busy: Bool { operation != nil || owned != nil }

    init(open: @escaping Open = { await SkydiveVoice.launch() },
         control: @escaping Control = { await SkydiveVoice.execute($0, start: $1) }) {
        self.open = open
        self.control = control
    }

    func begin(_ session: UUID, listen: Bool, reserve: () -> Bool, release: @escaping () -> Void,
               allowed: @escaping () -> Bool, status: @escaping (String) -> Void,
               uncertain: @escaping () -> Void = {}) {
        guard allowed(), !busy, reserve() else { status("Skydive 正忙，未自动启动"); return }
        requested = session
        self.release = release
        self.status = status
        self.uncertain = uncertain
        operation = Task {
            guard requested == session, allowed() else { complete(); return }
            guard let target = await open() else { status("无法确认 Skydive 进程"); complete(); return }
            guard requested == session, allowed() else { complete(); return }
            guard listen else { status("Skydive 已在运行，未开启语音"); complete(); return }
            switch await control(target, true) {
            case .listening:
                owned = target
                if requested == session && allowed() {
                    operation = nil
                    status("已确认 Skydive 开始监听")
                } else { await stopOwned() }
            case .busy:
                status("已有会话或语音正忙，保留原状态")
                complete()
            case .uncertain:
                uncertain()
                status("监听状态未确认，请手动检查 Skydive")
                complete()
            default:
                status("未能开启监听，请检查自动化和辅助功能授权")
                complete()
            }
        }
    }

    func end() {
        requested = nil
        if owned != nil && operation == nil { operation = Task { await stopOwned() } }
    }
    func waitForCleanup() async { await operation?.value }
    private func stopOwned() async {
        if let target = owned {
            owned = nil
            if await control(target, false) != .off {
                uncertain?()
                status?("未确认 Skydive 停止监听，请手动检查")
            }
            else { status?("本次开启的语音已停止") }
        }
        complete()
    }
    private func complete() {
        requested = nil
        operation = nil
        release?()
        release = nil
        status = nil
        uncertain = nil
    }

    private static let identifier = "com.openai.sky.dive"
    private static let path = URL(fileURLWithPath: "/Applications/ChatGPT.app/Contents/Resources/Skydive.app")
    private static func current() -> Target? {
        let matches = NSRunningApplication.runningApplications(withBundleIdentifier: identifier)
        guard matches.count == 1, let app = matches.first, !app.isTerminated,
              app.bundleURL?.resolvingSymlinksInPath().path == path.resolvingSymlinksInPath().path,
              let launch = app.launchDate else { return nil }
        return Target(pid: app.processIdentifier, launch: launch)
    }
    private static func launch() async -> Target? {
        guard Bundle(url: path)?.bundleIdentifier == identifier else { return nil }
        if NSRunningApplication.runningApplications(withBundleIdentifier: identifier).isEmpty {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = false
            guard (try? await NSWorkspace.shared.openApplication(at: path, configuration: config)) != nil
            else { return nil }
        }
        return current()
    }
    private static func execute(_ target: Target, start: Bool) async -> State {
        guard current() == target, let script = Bundle.main.url(forResource: "skydive", withExtension: "applescript")
        else { return .failed }
        return await Task.detached {
            let process = Process(), result = Pipe(), trace = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = [script.path, start ? "start" : "stop", String(target.pid)]
            process.standardOutput = result
            process.standardError = trace
            do { try process.run() } catch { return State.failed }
            let expiry = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: expiry)
            process.waitUntilExit()
            expiry.cancel()
            let output = String(decoding: result.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let evidence = String(decoding: trace.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            if start && output == "on" && evidence.contains("VCPC_START_CLICKED") { return .listening }
            if start && output == "busy" { return .busy }
            if !start && output == "off" { return .off }
            return evidence.contains("VCPC_START_ATTEMPT") ? .uncertain : .failed
        }.value
    }
}
#endif
