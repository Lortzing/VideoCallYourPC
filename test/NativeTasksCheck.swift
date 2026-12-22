import Foundation

// Test only the local IPC with a temporary store. Even when using packaged
// JS resources, never enable the dispatcher or probe a real control.
@main @MainActor struct NativeTasksCheck {
    static func wait(_ condition: () -> Bool) async throws {
        let end = ContinuousClock.now + .seconds(8)
        while !condition() {
            guard ContinuousClock.now < end else { fatalError("Timed out waiting for task IPC") }
            try await Task.sleep(for: .milliseconds(20))
        }
    }
    static func main() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Application Support " + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var resources = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        if let variant = CommandLine.arguments.dropFirst().first {
            precondition(["apps", "apps-rtc"].contains(variant))
            resources.appendPathComponent(".local/\(variant)/Release/VideoCallYourPC.app/Contents/Resources/Tasks")
        }
        // Exercise a LaunchServices-style alias without touching the user's app data.
        let alias = root.appendingPathExtension("link")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: resources)
        defer { try? FileManager.default.removeItem(at: alias) }
        let tasks = NativeTasks()
        let recipient = NativeTaskRecipient(id: "synthetic", name: "test")
        precondition(tasks.beginVoice())
        precondition(!tasks.beginVoice())
        tasks.endVoice()
        tasks.setRecipients([recipient])
        try tasks.startTest(directory: root, resources: resources)
        try await wait { tasks.online && tasks.preview != nil }
        precondition(!tasks.enabled && tasks.tasks.isEmpty)
        let other = NativeTasks()
        other.setRecipients([])
        other.refreshRecipients = { [weak other] in
            other?.setRecipients([recipient])
        }
        try other.startTest(directory: root, resources: alias)
        other.draft.name = "test"
        try await wait { other.notice.contains("占用") }
        precondition(!other.online)
        other.start() // manual retry must still use the same isolated pipe
        try await wait { other.notice.contains("占用") }
        precondition(!other.online && other.draft.name == "test")
        tasks.draft.prompt = " synthetic\n text "
        tasks.draft.minutes = "bad"
        try await wait { !tasks.previewError.isEmpty }
        tasks.draft.minutes = "2"
        tasks.draft.target = recipient.id
        try await wait { tasks.preview != nil }
        let draft = tasks.draft
        tasks.create(draft, activate: false)
        try await wait { !tasks.saving && tasks.tasks.count == 1 }
        precondition(!tasks.tasks[0].enabled && tasks.tasks[0].prompt == draft.prompt)
        tasks.draft = draft
        tasks.stop()
        tasks.create(draft, activate: true)
        precondition(!tasks.online && tasks.draft == draft)
        try await wait { other.online && other.preview != nil }
        precondition(other.draft.name == "test" && !other.enabled && other.tasks.count == 1)
        precondition(other.recipients == [recipient] && other.tasks[0].revoked != true)
        other.stop()
        try tasks.startTest(directory: root, resources: resources)
        try await wait { tasks.online && tasks.tasks.count == 1 && tasks.preview != nil }
        precondition(!tasks.enabled && !tasks.tasks[0].enabled)
        let revision = tasks.inboxRevision
        tasks.suspendRecipients()
        precondition(tasks.inboxRevision > revision && tasks.recipients.isEmpty)
        tasks.setRecipients([recipient])
        try await wait { tasks.inboxRevision > revision + 1 }
        precondition(tasks.tasks[0].revoked != true)
        tasks.setRecipients([])
        try await wait { tasks.tasks[0].revoked == true }
        precondition(tasks.inbox(for: recipient.id).isEmpty)
        tasks.stop()
        let invalid = root.appendingPathComponent("empty-store")
        try FileManager.default.createDirectory(at: invalid, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let empty = invalid.appendingPathComponent("tasks-v1.sqlite")
        try Data().write(to: empty)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: empty.path)
        try other.startTest(directory: invalid, resources: resources)
        try await wait { other.notice.contains("无法打开本机任务库") }
        let data = try Data(contentsOf: empty)
        precondition(data.isEmpty && !other.online)
        other.stop()
        print("Native task IPC, lock, offline draft, paused persistence and revocation passed")
    }
}
