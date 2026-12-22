#if os(macOS)
import SwiftUI

struct NativeTaskRecipient: Identifiable, Equatable {
    let id: String   // Local opaque key including pairing generation. Never a route or display name.
    let name: String
}

struct NativeTaskItem: Decodable, Identifiable, Equatable {
    let id: UUID
    let recipient: String
    let text: String
    let at: Int64
}

struct NativeTaskRecord: Decodable, Identifiable {
    struct Entry: Decodable { let at: Int64; let text: String }
    let id, mode, schedule, name, prompt, status: String
    let enabled: Bool
    let closed, unread, revoked, imported, sending: Bool?
    let minutes, submitted, limit: Int?
    let at, cron, target, marker: String?
    let next, pending, delivered, expires, retryAt: Int64?
    let history: [Entry]

    var modern: Bool { ["period","timed","cron"].contains(schedule) }
    var title: String { name.isEmpty ? "未命名任务" : name }
    var trigger: String {
        if let at { return at.replacingOccurrences(of: "T", with: " ") }
        if let cron { return cron }
        if schedule == "once" { return "单次" }
        return "每 \(minutes ?? 0) 分钟"
    }
}

struct NativeTaskDraft: Equatable {
    var name = ""
    var prompt = ""
    var schedule = "period"
    var minutes = "5"
    var limit = "1"
    var date = Date().addingTimeInterval(3600)
    var cron = "*/5 * * * *"
    var target = ""
    static var calendar: DateFormatter {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.timeZone = .current
        format.dateFormat = "yyyy-MM-dd'T'HH:mm"
        return format
    }
    var plan: [String: Any] {
        var fields: [String:Any] = ["schedule": schedule]
        switch schedule {
        case "period": fields["minutes"] = Int(minutes) ?? 0
        case "timed": fields["at"] = Self.calendar.string(from: date)
        case "cron": fields["cron"] = cron
        default: break
        }
        return fields
    }
    var fields: [String:Any] {
        var result = plan
        result["action"] = "create"
        result["mode"] = "skydive"
        result["name"] = name
        result["prompt"] = prompt
        result["limit"] = schedule == "timed" ? 1 : Int(limit) ?? 0
        if !target.isEmpty { result["target"] = target }
        return result
    }
    var valid: Bool {
        let count = Int(limit) ?? 0
        return !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
            prompt.utf16.count <= 1800 && name.utf16.count <= 60 &&
            (schedule == "timed" || (1...100).contains(count))
    }
}

private struct NativeTaskResponse: Decodable {
    struct Snapshot: Decodable {
        let tasks: [NativeTaskRecord]
        let enabled: Bool
        let inbox: [NativeTaskItem]
    }
    let state: Snapshot?
    let message, error, unavailable: String?
    let preview: Int64?
}

// A single serial pipe owned by the app, not by a floating window or phone.
// Bound the input and reply; one command at a time, no command-line prompts.
private final class NativeTaskPipe: @unchecked Sendable {
    private let process = Process()
    private let input = Pipe(), output = Pipe()
    private let worker = DispatchQueue(label: "VideoCallYourPC.tasks")
    private let lock = NSLock()
    private var stopped = false
    enum Failure: Error { case closed, unavailable }

    init(directory: URL, resources: URL, ended: @escaping @Sendable () -> Void) throws {
        guard let node = ["/opt/homebrew/bin/node", "/usr/local/bin/node"].first(where: {
            FileManager.default.isExecutableFile(atPath: $0)
        }) else { throw Failure.unavailable }
        let script = resources.appendingPathComponent("native-tasks.js")
        guard FileManager.default.isReadableFile(atPath: script.path) else { throw Failure.unavailable }
        process.executableURL = URL(fileURLWithPath: node)
        process.currentDirectoryURL = resources
        process.arguments = [script.path, directory.path]
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": NSHomeDirectory(),
                               "LANG": "en_US.UTF-8", "TMPDIR": NSTemporaryDirectory()]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { _ in ended() }
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            throw Failure.unavailable
        }
        try process.run()
    }

    func exchange(_ request: Data) async throws -> NativeTaskResponse {
        try await withCheckedThrowingContinuation { continuation in
            worker.async { [self] in
                do {
                    guard process.isRunning, !lock.withLock({stopped}), request.count <= 16_384 else { throw Failure.closed }
                    try input.fileHandleForWriting.write(contentsOf: request + Data([10]))
                    var bytes = Data()
                    while bytes.last != 10 {
                        let chunk = output.fileHandleForReading.availableData
                        guard !chunk.isEmpty, bytes.count + chunk.count <= 4_194_304 else { throw Failure.closed }
                        bytes.append(chunk)
                    }
                    continuation.resume(returning: try JSONDecoder().decode(NativeTaskResponse.self, from: bytes))
                } catch { continuation.resume(throwing: Failure.closed) }
            }
        }
    }
    func close() {
        guard lock.withLock({ if stopped { return false }; stopped = true; return true }) else { return }
        if process.isRunning { process.terminate() }
        worker.async { [self] in
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
        }
    }
    deinit { if process.isRunning { process.terminate() } }
}

@MainActor final class NativeTasks: ObservableObject {
    @Published private(set) var tasks: [NativeTaskRecord] = []
    @Published private(set) var recipients: [NativeTaskRecipient] = []
    @Published private(set) var enabled = false
    @Published private(set) var online = false
    @Published private(set) var submitting = false
    @Published private(set) var inboxRevision = 0
    @Published private(set) var preview: Int64?
    @Published private(set) var previewError = ""
    @Published private(set) var notice = ""
    @Published private(set) var saving = false
    @Published var draft = NativeTaskDraft() {
        didSet {
            if !NSDictionary(dictionary: draft.plan).isEqual(to: oldValue.plan) {
                queuePreview()
            }
        }
    }

    var unread: Bool { tasks.contains { $0.unread == true } }
    var occupied: Bool { tasks.contains { $0.mode == "skydive" && $0.enabled } }
    var mayActivate: Bool { online && enabled && !occupied }
    private var pipe: NativeTaskPipe?
    private var generation = UUID()
    private var timer: Task<Void,Never>?
    private var retryLoad: Task<Void,Never>?
    private var previewTask: Task<Void,Never>?
    private var messages: [NativeTaskItem] = []
    private var voice = false
    private var recipientsKnown = false
    var refreshRecipients: (() -> Void)?
    private var revision = 0
    private var synced = -1
    private struct Command {
        let operation: String
        let bytes: Data
        let completion: ((NativeTaskResponse) -> Void)?
    }
    private var commands: [Command] = []

    func start() {
        if retryLoad != nil { load(); return }
        guard pipe == nil else { return }
        do {
            guard let resources = Bundle.main.resourceURL else { throw NativeTaskPipe.Failure.unavailable }
            let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
            try connect(directory: base.appendingPathComponent("VideoCallYourPC-Tasks"),
                        resources: resources.appendingPathComponent("Tasks"))
        } catch { disconnect() }
    }

    #if NATIVE_TASK_TEST
    func startTest(directory: URL, resources: URL) throws {
        try connect(directory: directory, resources: resources)
    }
    #endif

    private func connect(directory: URL, resources: URL) throws {
        generation = UUID()
        let current = generation
        pipe = try NativeTaskPipe(directory: directory, resources: resources) { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.generation == current else { return }
                self.disconnect()
            }
        }
        load()
        timer = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                guard let self, self.generation == current else { return }
                self.tick()
            }
        }
    }
    private func load(afterBusy delay: Int = 1) {
        retryLoad?.cancel()
        retryLoad = nil
        notice = "正在连接任务服务…"
        request("load") { [weak self] response in
            guard let self else { return }
            if response.unavailable == "busy" {
                notice = "任务库正被占用。请退出另一个运行中的版本，释放后将自动重连。"
                let current = generation
                retryLoad = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(delay)) } catch { return }
                    guard let self, generation == current else { return }
                    load(afterBusy: min(delay * 2, 15))
                }
                return
            }
            guard response.state != nil else {
                stop()
                notice = "无法打开本机任务库，请检查目录权限和数据库完整性。未重置原库。"
                return
            }
            // Another instance may have paired devices while it held the store.
            // Never reconcile from a cached list after waiting for the lock.
            if let refreshRecipients {
                suspendRecipients()
                refreshRecipients()
            }
            online = true
            notice = ""
            syncRecipients()
            queuePreview()
        }
    }

    func stop() {
        generation = UUID()
        retryLoad?.cancel()
        retryLoad = nil
        timer?.cancel()
        previewTask?.cancel()
        pipe?.close()
        pipe = nil
        commands.removeAll()
        synced = -1
        online = false
        submitting = false
        saving = false
        enabled = false
        preview = nil
        messages = []
        inboxRevision &+= 1
    }
    private func disconnect() {
        stop()
        notice = "任务服务已断开，无法保存。请核对安装包和 Node 22.13 或更高版本。重连后先核对记录再操作。"
    }

    // The app reserves input synchronously before it starts Skydive. No tick
    // that can submit runs concurrently with that reservation or a probe.
    func beginVoice() -> Bool {
        guard !submitting, !voice else { return false }
        voice = true
        return true
    }
    func endVoice() { voice = false }

    func setRecipients(_ values: [NativeTaskRecipient]) {
        guard !recipientsKnown || recipients != values else { return }
        recipientsKnown = true
        recipients = values
        revision &+= 1
        syncRecipients()
    }
    // A failed trust-store read must not be treated as a confirmed removal.
    // Hide the outbox immediately, and suspend only device-bound schedules.
    func suspendRecipients() {
        guard recipientsKnown else { return }
        recipientsKnown = false
        recipients = []
        synced = -1
        revision &+= 1
        inboxRevision &+= 1
        if online { request("suspend") }
    }
    private func syncRecipients() {
        guard online, recipientsKnown else { return }
        let token = revision
        request("sync", ["ids": recipients.map(\.id)]) { [weak self] response in
            guard let self else { return }
            guard response.error == nil else { disconnect(); return }
            if token == revision {
                synced = token
                inboxRevision &+= 1
            }
        }
    }
    func inbox(for recipient: String) -> [NativeTaskItem] {
        guard online, synced == revision, recipients.contains(where: { $0.id == recipient }) else { return [] }
        return messages.filter { $0.recipient == recipient }
    }
    func delivered(id: UUID, recipient: String) {
        guard inbox(for: recipient).contains(where: { $0.id == id }) else { return }
        request("delivered", ["id": id.uuidString.lowercased(), "recipient": recipient])
    }
    private func tick() {
        guard online, !tasks.isEmpty, !saving, commands.isEmpty, !submitting else { return }
        if recipientsKnown && synced != revision { return }
        let reserve = !voice && enabled && occupied
        if reserve { submitting = true }
        request("tick", ["allow": reserve]) { [weak self] _ in
            if reserve { self?.submitting = false }
        }
    }

    private func request(_ op: String, _ payload: [String:Any] = [:],
                         completion: ((NativeTaskResponse) -> Void)? = nil) {
        guard pipe != nil else { return }
        var command = payload
        command["op"] = op
        guard commands.count < 128, let bytes = try? JSONSerialization.data(withJSONObject: command) else {
            disconnect(); return
        }
        commands.append(Command(operation: op, bytes: bytes, completion: completion))
        if commands.count == 1 { serviceNext() }
    }

    // Preserve actor call order all the way through the reply. In particular
    // revocation followed by a refresh must not be reordered by sibling Tasks.
    private func serviceNext() {
        guard let pipe, let command = commands.first else { return }
        Task { [weak self] in
            guard let self, self.pipe === pipe else { return }
            let timeout = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(45)) } catch { return }
                if let self, self.pipe === pipe { self.disconnect() }
            }
            defer { timeout.cancel() }
            do {
                let response = try await pipe.exchange(command.bytes)
                guard self.pipe === pipe else { return }
                if let value = response.state {
                    tasks = value.tasks
                    enabled = value.enabled
                    if value.inbox != messages {
                        messages = value.inbox
                        inboxRevision &+= 1
                    }
                }
                if command.operation != "preview", let info = response.error ?? response.message { notice = info }
                command.completion?(response)
                guard self.pipe === pipe else { return }
                commands.removeFirst()
                serviceNext()
            } catch {
                if self.pipe === pipe { disconnect() }
            }
        }
    }
    func queuePreview() {
        preview = nil
        previewError = ""
        previewTask?.cancel()
        let plan = draft.plan
        previewTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(200)) } catch { return }
            guard let self, online else { return }
            request("preview", plan) { [weak self] reply in
                guard let self, NSDictionary(dictionary: draft.plan).isEqual(to: plan) else { return }
                preview = reply.preview
                previewError = reply.error ?? ""
            }
        }
    }
    func inspect() {
        guard online, !submitting, !voice else { notice = "语音或文字输入正忙"; return }
        submitting = true
        request("inspect", ["admin":true]) { [weak self] _ in self?.submitting = false }
    }
    func setEnabled(_ value: Bool) {
        guard online, !submitting else { return }
        request("gate", ["enabled":value, "admin":true]) { [weak self] reply in
            if reply.error == nil { self?.notice = value ? "本次运行已启用文字调度" : "文字调度已关闭" }
        }
    }
    func importTasks(from path: String) {
        guard online, !saving else { return }
        saving = true
        request("import", ["path": path, "admin":true, "confirmed":true]) { [weak self] _ in
            self?.saving = false
        }
    }
    func create(_ confirmed: NativeTaskDraft, activate: Bool) {
        guard online, !saving, draft == confirmed, draft.prompt.utf8.elementsEqual(confirmed.prompt.utf8) else {
            notice = "草稿已变化或服务已断开，请重新确认"
            return
        }
        var command = confirmed.fields
        command["confirmed"] = true
        command["activate"] = activate
        saving = true
        request("change", command) { [weak self] reply in
            guard let self else { return }
            saving = false
            if reply.error == nil {
                if draft == confirmed { draft = NativeTaskDraft() }
                notice = activate ? "已创建，等待提交" : "已暂停保存"
                queuePreview()
            }
        }
    }
    func change(_ action: String, task: NativeTaskRecord, result: String? = nil, target: String? = nil) {
        guard online, !saving else { return }
        var command: [String:Any] = ["taskId": task.id, "action": action]
        if action == "resume" { command["confirmed"] = true }
        if let result {
            command["result"] = result
            command["round"] = task.submitted
        }
        if let target { command["target"] = target }
        saving = true
        request("change", command) { [weak self] reply in
            guard let self else { return }
            saving = false
            if reply.error == nil { notice = "已更新任务" }
        }
    }
}
#endif
