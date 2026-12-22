#if os(macOS)
import SwiftUI
import Combine
import ScreenCaptureKit

@MainActor final class MacTools: ObservableObject, ToolEndpoint {
    struct Options {
        var output: VoiceDevice?
        var open = false
        var listen = false
    }
    @Published var options = [String:Options]()
    @Published var includeSource = false
    @Published var notice = ""
    @Published var listening = ""
    @Published private(set) var needsVoiceReview = false
    @Published var outputStatus = ""
    let assistant = NativeAssistant()
    let sky = SkydiveVoice()
    private weak var call: Call?
    private weak var pairing: PairingController?
    private weak var tasks: NativeTasks?
    private var subscriptions = Set<AnyCancellable>()
    private var peer: String?
    private var scope: String?
    private var pipe: ToolPipe?
    private var config = UUID()
    private var acceptsVideoStatus = false
    @Published private(set) var closingSource = false
    var sharingSourceAudio: Bool { source != nil || closingSource }
    func videoStatus() {
        guard acceptsVideoStatus, let call else { return }
        pipe?.send(ToolPacket(.videoApplied, config, call.video.bytes))
    }
    private var target: VoiceDevice?
    private var sink: PinnedSpeaker?
    private var source: SourceSound?
    private var sourceTask: Task<Void,Never>?
    private var pressing = false
    private var silence: Task<Void,Never>?
    private var delivery: UUID?
    private var recent: UUID?
    private var waiting: Task<Void,Never>?
    private var helloSent = false
    private var acceptsMP3 = false
    private var recentOnline: UUID?
    private var onlineTitle = ""
    private var speechRequests = [UUID: (String, String)]()
    private var rendering: UUID?
    private var renderTask: Task<Void,Never>?
    private var recentRendered: UUID?
    private var renderedVoice = ""

    private func cancelReplyVoice(clear: Bool = true) {
        rendering = nil
        renderTask?.cancel()
        renderTask = nil
        pipe?.cancelRenderedSpeech()
        if clear {
            if let recentOnline, recentOnline == recent {
                waiting?.cancel()
                waiting = nil
                recent = nil
                update("已取消在线语音")
            }
            recentOnline = nil
            recentRendered = nil
            renderedVoice = ""
            speechRequests.removeAll()
        }
    }

    private func renderReply(_ id: UUID, _ channel: ToolPipe) {
        // Only text sent by this Mac in this configuration can be synthesized.
        guard let (text, voiceID) = speechRequests.removeValue(forKey: id) else { return }
        guard rendering == nil else { channel.send(ToolPacket(.renderedSpeech, id)); return }
        rendering = id
        recentRendered = id
        guard let voice = ReplyVoices.selected(voiceID) else {
            rendering = nil
            channel.send(ToolPacket(.renderedSpeech, id))
            return
        }
        renderedVoice = ReplyVoices.title(voice)
        if recent == id { update("Mac 离线合成 · \(renderedVoice)") }
        renderTask = Task { [weak self, weak channel] in
            let data = await LocalReplyVoice().render(text, voice: voice)
            guard !Task.isCancelled, let channel, self?.rendering == id else { return }
            defer {
                if self?.rendering == id { self?.rendering = nil; self?.renderTask = nil }
            }
            if let data, let packets = try? ToolPacket.render(data, id: id) {
                let deadline = ContinuousClock.now + .seconds(25)
                for part in packets {
                    while !channel.canSendSpeech && channel.ready && ContinuousClock.now < deadline {
                        do { try await Task.sleep(for: .milliseconds(20)) } catch { return }
                    }
                    guard !Task.isCancelled, self?.rendering == id, channel.ready else { return }
                    guard ContinuousClock.now < deadline, channel.send(part) else {
                        channel.send(ToolPacket(.renderedSpeech, id))
                        return
                    }
                    do { try await Task.sleep(for: .milliseconds(60)) } catch { return }
                }
            } else {
                channel.send(ToolPacket(.renderedSpeech, id))
                if self?.recent == id { self?.update("Mac 离线合成不可用") }
            }
        }
    }

    func attach(call: Call, pairing: PairingController, tasks: NativeTasks) {
        self.call = call
        if self.tasks !== tasks {
            subscriptions.removeAll()
            tasks.$tasks.map { records in records.contains { $0.unread == true } }.removeDuplicates()
                .sink { [weak self] in self?.assistant.update(unread: $0) }.store(in: &subscriptions)
            tasks.$inboxRevision.sink { [weak self] _ in
                Task { @MainActor [weak self] in self?.deliverNext() }
            }.store(in: &subscriptions)
        }
        self.tasks = tasks
        self.pairing = pairing
        tasks.refreshRecipients = { [weak self] in
            guard let self, let pairing = self.pairing, !pairing.busy else { return }
            pairing.refresh()
            self.syncDevices()
        }
        call.endpoint = self
        call.sourceAudioActive = { [weak self] in self?.sharingSourceAudio != false }
        syncDevices()
    }
    func syncDevices() {
        guard let pairing, !pairing.busy else { return }
        let recipients = pairing.peers.compactMap { device -> NativeTaskRecipient? in
            guard let scope = pairing.toolScope(device.id) else { return nil }
            return NativeTaskRecipient(id: scope, name: device.name)
        }
        guard pairing.toolRecordsReady, recipients.count == pairing.peers.count else {
            tasks?.suspendRecipients()
            return
        }
        options = options.filter { key, _ in key == "once" || recipients.contains { $0.id == key } }
        tasks?.setRecipients(recipients)
        if let scope, !recipients.contains(where: { $0.id == scope }) { call?.stop("设备授权已失效") }
    }
    func present() {
        guard let tasks else { return }
        assistant.show(tasks: AnyView(NativeTasksView(tasks: tasks, floating: true)))
        assistant.update(unread: tasks.unread)
    }
    func begin(_ pipe: ToolPipe, peer: String?, automatic: Bool, window: Bool) {
        guard self.pipe == nil, let call, let tasks else { return }
        self.pipe = pipe
        self.peer = peer
        scope = peer.flatMap { pairing?.toolScope($0) }
        let prefs = options[scope ?? (peer == nil ? "once" : "")] ?? Options()
        let session = pipe.id
        let selected = prefs.output
        target = selected?.alive == true ? selected : nil
        notice = ""
        outputStatus = target.map { "按住说话 → " + $0.name } ?? (selected == nil ? "未开启手机语音" : "输出设备不可用，未开启语音")
        assistant.bind(session: session, wholeScreen: !window, ring: { [weak self] in
            self?.reply(session, .ring)
        }, voice: { [weak self] text in
            self?.reply(session, .speech, Data(text.utf8))
        }, board: { [weak self] data in
            self?.reply(session, .board, data)
        }, hangup: { [weak self] in
            if self?.pipe?.id == session { self?.call?.stop("已挂断") }
        }, stopPlayback: { [weak self] in
            guard let self, self.pipe?.id == session else { return }
            self.cancelReplyVoice()
            let sent = self.pipe?.send(ToolPacket(.stop, UUID())) == true
            self.update(sent ? "已请求停止播放" : "停止请求未发送")
        })
        configure()
        if includeSource, !automatic, let filter = call.captureFilter { startSource(filter) }
        includeSource = false
        if prefs.open, scope != nil, pipe.ready, !needsVoiceReview {
            sky.begin(session, listen: prefs.listen, reserve: { tasks.beginVoice() },
                release: { [weak self] in
                    // Keep text submission blocked if a click may have started
                    // listening or the owned session could not be stopped.
                    if self?.needsVoiceReview != true { tasks.endVoice() }
                },
                allowed: { [weak self] in self?.pipe?.id == session && self?.pipe?.ready == true },
                status: { [weak self] text in self?.listening = text },
                uncertain: { [weak self] in self?.needsVoiceReview = true })
        }
    }

    func confirmVoiceReview() {
        guard needsVoiceReview, !sky.busy else { return }
        needsVoiceReview = false
        listening = ""
        tasks?.endVoice()
    }
    private func startSource(_ filter: SCContentFilter) {
        let input = SourceSound()
        source = input
        sourceTask = Task { [weak self] in
            do {
                guard !Task.isCancelled else { return }
                try await input.start(filter)
                guard self?.source === input else { input.stop(); return }
                self?.notice = "正在回传共享源声音"
                for await pcm in input.audio.frames.stream {
                    guard let self, self.source === input, !Task.isCancelled else { return }
                    if !pressing, call?.phoneInBackground == false, let pipe, pipe.ready { pipe.send(ToolPacket(.source, config, pcm)) }
                }
            } catch {}
            guard let self, self.source === input else { return }
            self.stopSource()
            self.notice = "共享源声音已停止，画面不受影响"
            self.configure()
        }
    }
    func endSourceForSwitch() {
        guard source != nil, pipe?.ready == true, !closingSource else { return }
        stopSource()
        configure()
        notice = "已关闭共享源声音回传"
    }
    private func stopSource() {
        sourceTask?.cancel()
        sourceTask = nil
        guard let input = source else { return }
        closingSource = true
        source = nil
        let stopped = input.stop()
        call?.waitForCapture(stopped)
        Task { [weak self, weak pipe] in
            let success = await stopped.value
            guard let self, let pipe, self.pipe === pipe else { return }
            if !success { self.call?.stop("未确认共享源声音已停止，已结束共享"); return }
            self.closingSource = false
        }
    }
    private func configure() {
        cancelReplyVoice()
        mute()
        config = ToolPacket.backgroundConfigID()
        acceptsMP3 = false
        acceptsVideoStatus = false
        sendFlags()
    }
    private func sendFlags() {
        guard let pipe, pipe.ready else { return }
        var flags: UInt8 = 0
        if target?.alive == true { flags |= 1 }
        if source != nil || (includeSource && call?.automaticallyAnswered == false && call?.captureFilter != nil) { flags |= 2 }
        if scope != nil { flags |= 4 }
        helloSent = pipe.send(ToolPacket(.config, config, Data([flags])))
        if helloSent { deliverNext() }
    }
    func deliverNext() {
        guard delivery == nil, let pipe, helloSent, pipe.ready, let peer, let scope,
              pairing?.toolScope(peer) == scope, let next = tasks?.inbox(for: scope).first else { return }
        if pipe.send(ToolPacket(.inbox, next.id, Data(next.text.utf8))) { delivery = next.id }
    }
    private func update(_ text: String, busy: Bool = false) {
        if let id = pipe?.id { assistant.update(session: id, status: text, busy: busy) }
    }
    private func reply(_ session: UUID, _ kind: ToolPacket.Kind, _ data: Data = Data()) {
        guard let pipe, pipe.id == session else { return }
        if kind == .speech, let voice = NaturalVoice(rawValue: UserDefaults.standard.string(forKey: ReplyVoices.key) ?? "") {
            sendNatural(voice, text: String(decoding: data, as: UTF8.self), channel: pipe)
            return
        }
        let fallback = kind == .speech && speechRequests.count < 16
        let id = fallback ? ToolPacket.speechID() : UUID()
        let packets: [ToolPacket]
        if kind == .board {
            guard (try? NativeBoard(data: data)) != nil, let batch = try? ToolPacket.drawing(data, id: id)
            else { update("画板无效，草稿已保留"); return }
            packets = batch
        } else { packets = [ToolPacket(kind, id, data)] }
        guard helloSent && pipe.send(packets) else { update("未发送，请重试"); return }
        if fallback { speechRequests[id] = (String(decoding: data, as: UTF8.self), UserDefaults.standard.string(forKey: ReplyVoices.key) ?? "") }
        recent = id
        awaitReceipt(id)
    }
    private func awaitReceipt(_ id: UUID) {
        update("已排队，等待手机接收", busy: true)
        waiting?.cancel()
        waiting = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(12)) } catch { return }
            if self?.recent == id { self?.update("未收到手机确认，投递状态未知") }
        }
    }
    private func sendNatural(_ voice: NaturalVoice, text: String, channel: ToolPipe) {
        guard helloSent, channel.ready, acceptsMP3 else {
            update("手机尚未确认在线音频支持，请检查两端版本。未发送文字。")
            return
        }
        guard rendering == nil, call?.phoneInBackground == false else {
            update("请等朗读结束并让手机保持前台。")
            return
        }
        let id = UUID()
        recent = id
        recentOnline = id
        onlineTitle = voice.title
        rendering = id
        waiting?.cancel()
        update("微软" + voice.title + " · 正在合成", busy: true)
        renderTask = Task { [weak self, weak channel] in
            guard !Task.isCancelled, let self, let channel, self.rendering == id else { return }
            defer {
                if self.rendering == id { self.rendering = nil; self.renderTask = nil }
            }
            guard channel.ready, self.pipe === channel else { self.update("已断开，未合成"); return }
            let audio = await voice.render(text)
            guard !Task.isCancelled, self.pipe === channel, self.rendering == id else { return }
            guard let audio, let parts = try? ToolPacket.mp3(audio, id: id) else {
                self.recentOnline = nil
                self.recent = nil
                self.update("微软" + voice.title + "合成失败，请检查语音组件和网络。未换用其他声音。")
                return
            }
            let deadline = ContinuousClock.now + .seconds(20)
            for part in parts {
                while !channel.canSendSpeech && channel.ready && ContinuousClock.now < deadline {
                    do { try await Task.sleep(for: .milliseconds(25)) } catch { return }
                }
                guard !Task.isCancelled, self.rendering == id else { return }
                guard self.call?.phoneInBackground == false, ContinuousClock.now < deadline, channel.send(part) else {
                    channel.cancelRenderedSpeech()
                    channel.send(ToolPacket(.stop, UUID()))
                    self.recentOnline = nil
                    self.recent = nil
                    self.update("音频传输未完成，请让手机保持前台。")
                    return
                }
            }
            self.awaitReceipt(id)
        }
    }
    func receive(_ packet: ToolPacket) throws {
        guard let pipe, pipe.ready, helloSent else { return }
        if packet.kind == .requestSpeech {
            renderReply(packet.id, pipe)
            return
        }
        if packet.kind == .videoPreference {
            guard packet.id == config, let fields = packet.body.last, let value = VideoPreference(packet.body.prefix(2)) else { return }
            acceptsVideoStatus = true
            call?.applyPhoneVideo(value, fields: fields)
            videoStatus()
            return
        }
        if packet.kind == .h264 {
            if packet.id == config { call?.enableH264() }
            return
        }
        if packet.kind == .refresh {
            delivery = nil
            if packet.id == config {
                configure()
            } else {
                // Both peers may have recovered, but the phone could have
                // discarded our first configuration while it was paused.
                sendFlags()
            }
            return
        }
        if packet.kind == .receipt {
            if packet.id == config && packet.value == 1 { acceptsMP3 = true; return }
            if packet.value == 3 || packet.value == 4 {
                speechRequests[packet.id] = nil
                if rendering == packet.id { cancelReplyVoice(clear: false) }
            }
            if packet.id == delivery, let peer, let scope, pairing?.toolScope(peer) == scope {
                if packet.value == 1 {
                    delivery = nil
                    tasks?.delivered(id: packet.id, recipient: scope)
                } else if packet.value == 4 { notice = "手机收件箱保存失败，稍后重拨补取" }
            }
            if packet.id == recent {
                waiting?.cancel()
                if recentOnline == packet.id && packet.value >= 3 {
                    recent = nil
                    recentOnline = nil
                    update("微软" + onlineTitle + (packet.value == 3 ? " · 手机报告播放完成" : " · 手机未完成播放"))
                    return
                }
                switch packet.value {
                case 1: update("手机已收到")
                case 2: update("对方说话中，已延后")
                case 3: update(recentRendered == packet.id ? "Mac 离线合成 · \(renderedVoice) · 手机报告播放完成" : "手机报告播放完成")
                case 4: update(recentRendered == packet.id ? "备用朗读未完成，请检查手机提示" : "手机未完成播放，可在手机重播")
                default: break
                }
            }
            return
        }
        guard packet.id == config, let target else { return }
        switch packet.kind {
        case .press:
            mute()
            if packet.value == 1 {
                guard let player = PinnedSpeaker(target) else { outputLost(); return }
                sink = player
                pressing = true
                armSilence()
            }
        case .mic:
            guard pressing else { return }
            guard sink?.play(packet.body) == true else { outputLost(); return }
            armSilence()
        default: throw ToolPacket.Fault.invalid
        }
    }
    private func armSilence() {
        silence?.cancel()
        silence = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            self?.mute()
        }
    }
    private func mute() {
        pressing = false
        silence?.cancel()
        silence = nil
        sink?.stop()
        sink = nil
        pipe?.mute()
    }
    private func outputLost() {
        target = nil
        outputStatus = "所选输出不可用，已停止手机语音"
        configure()
    }
    func interrupted(_ paused: Bool) {
        cancelReplyVoice()
        mute()
        helloSent = false
        delivery = nil
        recent = nil
        waiting?.cancel()
        if paused {
            update("直连中断，已静音", busy: true)
            sky.end()
            if source != nil { stopSource(); notice = "断线后已关闭共享源声音" }
        } else {
            configure()
            update("直连已恢复，请重新按住说话")
        }
    }
    func end() {
        cancelReplyVoice()
        mute()
        stopSource()
        closingSource = false
        sky.end()
        if let id = pipe?.id { assistant.end(session: id) }
        waiting?.cancel()
        waiting = nil
        delivery = nil
        recent = nil
        pipe = nil
        scope = nil
        peer = nil
        helloSent = false
        acceptsVideoStatus = false
        target = nil
        outputStatus = ""
        notice = ""
        clearOneShot()
    }
    func clearOneShot() {
        includeSource = false
        options["once"] = nil
    }
}

struct MacInCallTools: View {
    @EnvironmentObject private var host: MacTools
    @EnvironmentObject private var tasks: NativeTasks
    let palette: StudioPalette
    let stop: () -> Void

    var body: some View {
        host.assistant.inline(tasks: NativeTasksView(tasks: tasks, floating: true)) {
            Button("结束共享并挂断", action: stop)
                .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
        }
    }
}

struct MacVoiceControls: View {
    @EnvironmentObject private var host: MacTools
    @ObservedObject var call: Call
    let scope: String?
    let trusted: Bool
    @State private var devices: [VoiceDevice] = []
    @State private var expanded = false
    private var key: String { scope ?? "once" }
    private var settings: MacTools.Options { host.options[key] ?? .init() }
    private var output: Binding<String> {
        Binding(get: { settings.output?.id ?? "" }, set: { uid in
            host.options[key, default: .init()].output = devices.first { $0.id == uid }
        })
    }
    var body: some View {
        DisclosureGroup("语音与 Skydive", isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 8) {
                if call.phase == .sharing {
                    Text(host.outputStatus.isEmpty ? "等待手机首帧确认，尚未启动语音" : host.outputStatus)
                    if !host.notice.isEmpty { Text(host.notice) }
                } else {
                    HStack {
                        Picker("允许手机按住说话", selection: output) {
                            Text("关闭").tag("")
                            ForEach(devices) { Text($0.name).tag($0.id) }
                        }
                        Button("刷新输出") { devices = VoiceDevice.outputs() }
                    }
                    Text("选择输出即允许手机说话。可选已有虚拟声卡，不更改系统输入。").font(.caption)
                    if trusted, let scope {
                        Toggle("首帧确认后打开 Skydive", isOn: Binding(get: { settings.open }, set: { enabled in
                            host.options[scope, default: .init()].open = enabled
                            if !enabled { host.options[scope]?.listen = false }
                        }))
                        Toggle("允许开启 Skydive 语音监听", isOn: Binding(get: { settings.listen }, set: {
                            host.options[scope, default: .init()].listen = $0
                        })).disabled(!settings.open)
                        Text("仅限这台手机，本次应用运行内有效。监听使用 Mac 当前输入。").font(.caption)
                    }
                    if call.phase == .ringing {
                        Toggle("仅本次手动共享源声音", isOn: $host.includeSource)
                        Text("共享整个屏幕时可能包含其他应用的声音。手机说话时暂停回传。").font(.caption)
                    }
                }
                if !host.listening.isEmpty { Text(host.listening) }
            }
            .padding(.top, 6)
        }
        .disabled(trusted && scope == nil)
        .onAppear {
            devices = VoiceDevice.outputs()
            expanded = call.phase == .ringing
        }
        .onChange(of: call.phase) { _, phase in
            if phase == .ringing {
                devices = VoiceDevice.outputs()
                expanded = true
            }
        }
    }
}
#endif
