#if os(macOS)
import SwiftUI

private func taskDate(_ ms: Int64) -> String {
    Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .standard)
}

struct NativeTasksView: View {
    @ObservedObject var tasks: NativeTasks
    let floating: Bool

    @State private var confirm: Confirmation?
    private struct Confirmation {
        let title: String
        let details: String
        let commit: () -> Void
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("任务中心").font(.title2.bold())
                    Spacer()
                    if !tasks.online {
                        Button("重新连接") { tasks.start() }
                    } else if floating {
                        Text(tasks.enabled ? "文字调度已开启" : "文字调度未启用").font(.caption)
                    }
                }
                if !tasks.online {
                    Label("任务服务离线，无法保存。草稿将留在当前应用中。", systemImage: "exclamationmark.triangle")
                }
                if !tasks.notice.isEmpty {
                    Text(tasks.notice).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                if !floating { adminControls }
                editor
                ForEach(tasks.tasks.reversed()) { item in
                    NativeTaskCard(tasks: tasks, task: item)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
        .onAppear { tasks.queuePreview() }
        .alert(confirm?.title ?? "确认", isPresented: Binding(get: { confirm != nil },
            set: { if !$0 { confirm = nil } }), presenting: confirm) { action in
            Button("确认") { action.commit() }
            Button("取消", role: .cancel) {}
        } message: { action in Text(action.details) }
    }

    private var adminControls: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Toggle("Skydive 文字调度", isOn: Binding(get: { tasks.enabled }, set: { next in
                    if !next { tasks.setEnabled(false); return }
                    confirm = Confirmation(title: "启用本次文字调度？",
                        details: "任务到点后会激活 Skydive 并提交原文。与最近一次失败任务完全一致的残留草稿会移回任务历史，不重发。其他草稿、语音和正在生成的回复会保留，最多等到原定时间后一小时。挂断后调度继续，退出应用后停止。") {
                            tasks.setEnabled(true)
                        }
                }))
                .toggleStyle(.switch)
                HStack {
                    Button("只读检查输入框") { tasks.inspect() }
                    Button("导入任务配置…") {
                        let panel = NSOpenPanel()
                        panel.title = "选择 task-settings-v1.json 或旧项目 .local 中的 desk.json"
                        panel.allowsMultipleSelection = false
                        panel.canChooseDirectories = false
                        panel.showsHiddenFiles = true
                        guard panel.runModal() == .OK, let file = panel.url else { return }
                        confirm = Confirmation(title: "只导入任务记录？",
                            details: "原库不变。请先停用旧版调度，核对备份之后是否已经执行。导入的任务默认暂停，不继承手机授权。") {
                                tasks.importTasks(from: file.path)
                            }
                    }
                }
                Text("只读检查不会改动草稿。任务到点遇忙会自动等待，提交回执仅表示界面已接收。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
        .disabled(!tasks.online || tasks.submitting || tasks.saving)
    }

    private var editor: some View {
        GroupBox("新建 Skydive 任务") {
            VStack(alignment: .leading, spacing: 10) {
                TextField("名称（选填）", text: $tasks.draft.name)
                Text("提示词 · 原文提交").font(.headline)
                TextEditor(text: $tasks.draft.prompt)
                    .frame(minHeight: 88, maxHeight: 180)
                    .accessibilityLabel("提示词")
                Text("\(tasks.draft.prompt.utf16.count) / 1800").font(.caption).foregroundStyle(.secondary)
                Picker("触发方式", selection: $tasks.draft.schedule) {
                    Text("周期").tag("period")
                    Text("定时").tag("timed")
                    Text("高级 Cron").tag("cron")
                }
                .pickerStyle(.segmented).labelsHidden()
                switch tasks.draft.schedule {
                case "timed":
                    DatePicker("Mac 本地时间", selection: $tasks.draft.date, displayedComponents: [.date,.hourAndMinute])
                    Text("仅执行一次").font(.caption)
                case "cron":
                    TextField("五段 Cron 表达式", text: $tasks.draft.cron)
                    Text("分 时 日 月 星期").font(.caption).foregroundStyle(.secondary)
                default:
                    LabeledContent("周期（1–1440 分钟）") {
                        TextField("分钟", text: $tasks.draft.minutes).frame(width: 70)
                    }
                }
                if tasks.draft.schedule != "timed" {
                    LabeledContent("次数（1–100）") {
                        TextField("次数", text: $tasks.draft.limit).frame(width: 70)
                    }
                }
                if let next = tasks.preview {
                    Text(tasks.draft.schedule == "period" ? "启用后 \(tasks.draft.minutes) 分钟首次提交" :
                         "下次执行预计 \(taskDate(next))").font(.callout)
                } else if !tasks.previewError.isEmpty {
                    Text(tasks.previewError).foregroundStyle(.red)
                }
                Picker("提交回执", selection: $tasks.draft.target) {
                    Text("仅本机").tag("")
                    ForEach(tasks.recipients) { phone in Text(phone.name).tag(phone.id) }
                }
                if !tasks.draft.target.isEmpty {
                    Text("只发送任务名称和提交状态。离线时暂存，重新连接后补送。").font(.caption)
                }
                if !tasks.mayActivate {
                    Text(tasks.occupied ? "已有启用的 Skydive 任务，只能暂停保存。" : "请在控制中心开启文字调度，当前仅可暂停保存。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Button(tasks.mayActivate ? "确认并创建" : "确认并创建（暂停）") {
                    let draft = tasks.draft
                    let activate = tasks.mayActivate
                    let target = tasks.recipients.first { $0.id == draft.target }?.name ?? "仅本机"
                    let times = draft.schedule == "timed" ? "1" : draft.limit
                    let next = draft.schedule == "period" ? "启用后 \(draft.minutes) 分钟" : tasks.preview.map(taskDate) ?? ""
                    let summary = (activate ? "到点后将激活 Skydive 并提交原文。" : "本次仅暂停保存，不会提交。")
                    confirm = Confirmation(title: activate ? "确认创建并启用？" : "确认暂停保存？",
                        details: "\(summary)\n预计下次 \(next) · \(times) 次\n回执发往 \(target)\n\n\(draft.prompt)") {
                            tasks.create(draft, activate: activate)
                        }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!tasks.online || tasks.saving || tasks.preview == nil || !tasks.draft.valid ||
                    (!tasks.draft.target.isEmpty && !tasks.recipients.contains(where: { $0.id == tasks.draft.target })))
            }
            .textFieldStyle(.roundedBorder)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }
}

private struct NativeTaskCard: View {
    @ObservedObject var tasks: NativeTasks
    let task: NativeTaskRecord
    @State private var reply = ""
    @State private var recipient = ""
    @State private var confirmation: String?

    private var type: String {
        switch task.mode {
        case "reminder": return "本机文字提醒"
        case "project": return "Git 摘要"
        default: return task.modern ? "Skydive 原文" : (task.schedule == "monitor" ? "旧版监测" : "旧版 Skydive")
        }
    }
    private var allowsTarget: Bool {
        task.imported == true && task.target == nil && (task.modern || task.schedule == "monitor" || task.schedule == "interval")
    }
    private var destination: String {
        let key = task.target ?? recipient
        return key.isEmpty ? "仅本机" : tasks.recipients.first { $0.id == key }?.name ?? "设备已失效"
    }
    private func expired(_ date: Date) -> Bool {
        if task.schedule == "timed", let at = task.at {
            guard let when = NativeTaskDraft.calendar.date(from: at) else { return true }
            return when <= date
        }
        if let end = task.schedule == "once" ? task.next : task.expires {
            return Double(end)/1000 <= date.timeIntervalSince1970
        }
        return false
    }
    private func loadDraft() {
        var draft = NativeTaskDraft()
        draft.schedule = task.schedule
        draft.name = task.name
        draft.prompt = task.prompt
        draft.minutes = String(task.minutes ?? 5)
        draft.cron = task.cron ?? draft.cron
        draft.limit = String(task.limit ?? 1)
        if let peer = task.target, tasks.recipients.contains(where: { $0.id == peer }) { draft.target = peer }
        tasks.draft = draft
    }
    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Text(task.title).font(.headline)
                Text("\(type) · \(task.trigger)").font(.caption)
                Text(task.status).fixedSize(horizontal: false, vertical: true)
                if let limit = task.limit {
                    Text("已提交 \(task.submitted ?? 0) / \(limit) 次").font(.caption)
                }
                if let next = task.next, task.enabled, task.pending == nil {
                    if let retry = task.retryAt {
                        Text("下次检查 \(taskDate(retry)) · 等待截止 \(taskDate(next + 3_600_000))").font(.caption)
                    } else {
                        Text("下次执行 \(taskDate(next))").font(.caption)
                    }
                }
                if task.target != nil {
                    Text("收件箱 · \(destination)").font(.caption)
                    if let sent = task.delivered { Text("已投递手机收件箱 · \(taskDate(sent))").font(.caption) }
                }
                if let waiting = task.pending, task.enabled {
                    if let code = task.marker {
                        Text("第 \(task.submitted ?? 0) 次 · 回填码 \(code)").textSelection(.enabled)
                    }
                    Text("回填截止 \(taskDate(waiting))").font(.caption)
                    TextField(task.marker == nil ? "结果" : "回填码 空格 结果（最多 300 字）", text: $reply)
                    Button("提交结果") { tasks.change("result", task: task, result: reply) }
                }
                DisclosureGroup("提示词与历史") {
                    Text(task.prompt).textSelection(.enabled)
                    ForEach(task.history.indices, id: \.self) { index in
                        let row = task.history[index]
                        Text("\(taskDate(row.at)) · \(row.text)").textSelection(.enabled)
                    }
                }
                if allowsTarget && !task.enabled && task.closed != true {
                    Picker("通知目标", selection: $recipient) {
                        Text("仅本机").tag("")
                        ForEach(tasks.recipients) { phone in Text(phone.name).tag(phone.id) }
                    }
                }
                TimelineView(.periodic(from: .now, by: 1)) { timer in
                    HStack {
                        if task.unread == true { Button("标记已读") { tasks.change("read", task: task) } }
                        if task.enabled {
                            if task.schedule != "once", task.pending == nil, task.sending != true {
                                Button("暂停") { tasks.change("pause", task: task) }
                            } else if task.limit != nil || task.schedule == "once" {
                                Button("取消任务") { confirmation = "cancel" }
                            }
                        } else if task.closed != true && task.revoked != true {
                            if expired(timer.date) {
                                if task.modern { Button("载入草稿重新创建") { loadDraft() } }
                                else { Text("已过期") }
                            } else {
                                Button("恢复") { confirmation = "resume" }
                                    .disabled(task.mode == "skydive" && !tasks.mayActivate)
                            }
                        }
                        Button("删除", role: .destructive) { confirmation = "delete" }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
        .disabled(!tasks.online || tasks.saving)
        .onChange(of: task.pending) { _, _ in reply = "" }
        .alert(confirmation == "resume" ? "确认恢复任务？" : "确认结束或删除任务？",
               isPresented: Binding(get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }),
               presenting: confirmation) { action in
            Button("确认") {
                tasks.change(action, task: task, target: action == "resume" && allowsTarget && !recipient.isEmpty ? recipient : nil)
            }
            Button("取消", role: .cancel) {}
        } message: { action in
            Text(action == "resume" ?
                "\(type) · \(task.trigger)\n通知目标 \(destination)\n\(task.prompt)" :
                "此操作不会撤回已提交的指令。")
        }
    }
}
#endif
