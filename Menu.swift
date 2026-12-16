import AppKit
import Foundation

// Only control our own child over an inherited pipe. No console URL or admin
// capability is stored in preferences or passed through the menu.
final class MenuController: NSObject, NSApplicationDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let status = NSMenuItem(title: "准备启动", action: nil, keyEquivalent: "")
    private let toggle = NSMenuItem(title: "启动服务", action: #selector(toggleServer), keyEquivalent: "")
    private let console = NSMenuItem(title: "打开控制台与任务中心", action: #selector(openConsole), keyEquivalent: "")
    private let end = NSMenuItem(title: "结束通话或取消待接听", action: #selector(endCall), keyEquivalent: "")
    private var child: Process?
    private var commands: FileHandle?
    private var quitting = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        item.button?.title = "◩ Mac"
        let menu = NSMenu()
        menu.autoenablesItems = false
        status.isEnabled = false
        for action in [status, console, end, toggle] {
            action.target = self
            menu.addItem(action)
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出并停止服务", action: #selector(quit), keyEquivalent: "q").target = self
        item.menu = menu
        start()
    }
    private func update(_ text: String, ready: Bool = false) {
        status.title = text
        item.button?.toolTip = text
        console.isEnabled = ready
        end.isEnabled = ready
        toggle.title = child == nil ? "启动服务" : "停止服务及任务调度"
        toggle.isEnabled = true
    }
    private func start() {
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: CommandLine.arguments[1])
        process.arguments = ["server.js"]
        var env = ProcessInfo.processInfo.environment
        env["VC_MENU"] = "1"
        env["NO_OPEN"] = "1"
        process.environment = env
        process.standardInput = input
        process.standardOutput = output
        process.terminationHandler = { [weak self] p in
            DispatchQueue.main.async { [weak self] in
                guard let self, self.child === p else { return }
                self.child = nil
                self.commands = nil
                self.update(p.terminationStatus == 0 ? "服务已停止" : "启动或运行失败，请查看终端")
                if self.quitting { NSApp.terminate(nil) }
            }
        }
        do {
            try process.run()
            child = process
            commands = input.fileHandleForWriting
            update("正在启动…")
            DispatchQueue.global().async { [weak self] in
                var buffer = Data()
                while true {
                    let chunk = output.fileHandleForReading.availableData
                    if chunk.isEmpty { return }
                    buffer.append(chunk)
                    while let newline = buffer.firstIndex(of: 10) {
                        let line = String(decoding: buffer[..<newline], as: UTF8.self)
                        buffer.removeSubrange(...newline)
                        guard line.hasPrefix("STATUS ") else { continue }
                        DispatchQueue.main.async { [weak self] in
                            guard self?.child === process else { return }
                            self?.update(String(line.dropFirst(7)), ready: true)
                        }
                    }
                }
            }
        } catch { update("未能运行 Node.js") }
    }
    private func send(_ command: String) {
        guard child?.isRunning == true else { return }
        try? commands?.write(contentsOf: Data((command + "\n").utf8))
    }
    @objc private func openConsole() { send("open") }
    @objc private func endCall() { send("end") }
    @objc private func toggleServer() {
        if let child {
            toggle.isEnabled = false
            child.terminate()
        } else { start() }
    }
    @objc private func quit() {
        quitting = true
        if let child { child.terminate() } else { NSApp.terminate(nil) }
    }
    func applicationWillTerminate(_ notification: Notification) {
        commands?.closeFile()
        if let child, child.isRunning { child.terminate(); child.waitUntilExit() }
    }
}
guard CommandLine.arguments.count == 2 else { exit(2) }
signal(SIGPIPE, SIG_IGN)
let app = NSApplication.shared
let controller = MenuController()
app.setActivationPolicy(.accessory)
app.delegate = controller
app.run()
