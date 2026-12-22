#if os(iOS)
import SwiftUI
import AVFoundation

@MainActor final class PhoneTools: NSObject, ObservableObject, ToolEndpoint, AVSpeechSynthesizerDelegate, AVAudioPlayerDelegate {
    @Published var board: NativeBoard?
    enum Panel { case board, inbox }
    @Published var panel: Panel?
    @Published private(set) var boardID: UUID?
    private var pendingDisplay: UUID?
    private let display = DisplayInterval()
    func displayed(_ id: UUID) {
        guard id == boardID, pendingDisplay == id else { return }
        display.cancel()
        display.afterRefresh { [weak self] in
            guard let self, self.boardID == id, self.panel == .board,
                  self.pendingDisplay == id, self.pipe?.ready == true else { return }
            self.pendingDisplay = nil
            self.ack(id, 1)
        }
    }
    @Published var notes: [String: [PhoneNote]] = [:]
    @Published var names: [String:String] = [:]
    @Published var feedback = ""
    @Published private(set) var micAllowed = false
    @Published private(set) var talking = false
    @Published private(set) var lastReply: ToolPacket?
    @Published private(set) var playing = false
    private weak var pairing: PairingController?
    private var pipe: ToolPipe?
    private var peer: String?
    private var scope: String?
    @Published private(set) var video = VideoPreference.load()
    @Published private(set) var videoStatus = ""
    func changeVideo(side: Int? = nil, fps: Int? = nil) {
        video = VideoPreference(side: side ?? video.side, fps: fps ?? video.fps)
        video.save()
        sendVideo(fields: side != nil ? 1 : 2)
    }
    func sendVideo(fields: UInt8 = 0) {
        guard let config else { return }
        guard config.uuid.6 >> 4 == 8 else { videoStatus = "请更新 Mac 端以调整画面"; return }
        videoStatus = pipe?.send(ToolPacket(.videoPreference, config, video.bytes + Data([fields]))) == true
            ? "等待 Mac 确认" : "已保存，等待连接"
    }
    private var config: UUID?
    private var previous: UUID?
    private var sourceEnabled = false
    @Published private(set) var acceptsInbox = false
    private var assembling = ToolDrawing()
    private var audioParts = ToolDrawing(kind: .mp3)
    private var seen: [UUID] = []
    private var waiting: [ToolPacket] = []
    private var active: ToolPacket?
    private var speech: AVSpeechSynthesizer?
    private var bell: AVAudioPlayer?
    private var watchdog: Task<Void,Never>?
    private var microphone: AVAudioEngine?
    private var producer: VoiceFrames?
    private var micTask: Task<Void,Never>?
    private var holding = false
    private var downlink: AVAudioEngine?
    private var speaker: AVAudioPlayerNode?
    private var queued = 0
    private var streamID = UUID()
    private var audioActive = false
    var unread: Int { visibleScopes.flatMap { notes[$0] ?? [] }.filter { !$0.read }.count }
    var visibleScopes: [String] {
        if pipe != nil { return scope.map { [$0] } ?? [] }
        return names.keys.sorted { (names[$0] ?? "") < (names[$1] ?? "") }
    }
    private func mailbox(_ scope: String) throws -> PhoneMailbox {
        let dir = try PairingController.liveDependencies().directory()
        return try PhoneMailbox(storage: PrivateFileTrustedPeerStorage(directory: dir, fileName: "inbox-" + scope + ".bin"))
    }
    private var clearing = [String: PairingController.Peer]()
    func refresh(_ pairing: PairingController) {
        self.pairing = pairing
        guard !pairing.busy else { return }
        var next = [String:String]()
        for item in pairing.peers {
            if let key = pairing.toolScope(item.id) { next[key] = item.name }
        }
        if pairing.toolRecordsReady {
            for (key, old) in clearing {
                guard !pairing.peers.contains(where: { $0.id == old.id && $0.pairedAtMs == old.pairedAtMs }) else { continue }
                do { try mailbox(key).retain([]); clearing[key] = nil }
                catch { pairing.warnMailboxCleanup() }
            }
        }
        names = next
        notes = next.mapValues { _ in [] }
        for key in next.keys { notes[key] = try? mailbox(key).read(key) }
    }
    func forget(_ peer: String, pairing: PairingController) {
        guard let old = pairing.peers.first(where: { $0.id == peer }) else { return }
        let key = pairing.toolScope(peer)
        if let key { clearing[key] = old }
        pairing.remove(id: peer)
        if key == nil { pairing.warnMailboxCleanup() }
        refresh(pairing)
    }
    func forgetAll(_ pairing: PairingController) {
        var incomplete = false
        for old in pairing.peers {
            if let key = pairing.toolScope(old.id) { clearing[key] = old }
            else { incomplete = true }
        }
        pairing.removeAll()
        if incomplete { pairing.warnMailboxCleanup() }
        refresh(pairing)
    }
    func markRead(_ id: UUID, scope: String) {
        guard visibleScopes.contains(scope) else { return }
        do { notes[scope] = try mailbox(scope).update(scope, id: id) }
        catch { feedback = "已读状态未保存" }
    }
    func begin(_ pipe: ToolPipe, peer: String?, automatic: Bool, window: Bool) {
        end()
        self.pipe = pipe
        self.peer = peer
        scope = peer.flatMap { pairing?.toolScope($0) }
    }
    private func ack(_ id: UUID, _ status: UInt8) {
        pipe?.send(ToolPacket(.receipt, id, Data([status])))
    }
    private func remember(_ id: UUID) {
        seen.append(id)
        if seen.count > 256 { seen.removeFirst() }
    }
    func receive(_ packet: ToolPacket) throws {
        guard pipe?.ready == true else { return }
        if packet.kind == .config {
            guard packet.value & 4 == 0 || scope != nil else { throw ToolPacket.Fault.invalid }
            stopPlayback()
            lastReply = nil
            if ToolPacket.offersMP3(packet.id) { ack(packet.id, 1) }
            release()
            stopSource()
            config = packet.id
            micAllowed = packet.value & 1 != 0
            sourceEnabled = packet.value & 2 != 0
            acceptsInbox = packet.value & 4 != 0
            pipe?.send(ToolPacket(.h264, packet.id))
            sendVideo()
            assembling = ToolDrawing()
            return
        }
        guard config != nil else { return }
        switch packet.kind {
        case .videoApplied:
            guard packet.id == config, let value = VideoPreference(packet.body) else { return }
            let side = value.side == 0 ? "自动清晰度" : String(value.side) + " px"
            let rate = value.fps == 0 ? "自动帧率" : String(value.fps) + " 帧/秒"
            videoStatus = "Mac 已设为 " + side + " · " + rate
        case .source:
            if packet.id == config, sourceEnabled, !talking, !playing { playSource(packet.body) }
        case .board:
            if let data = try assembling.append(packet) {
                let value = try NativeBoard(data: data)
                if !seen.contains(packet.id) {
                    remember(packet.id)
                    release()
                    board = value
                    pendingDisplay = packet.id
                    boardID = packet.id
                    panel = .board
                }
            }
        case .inbox:
            guard acceptsInbox, let scope, let peer, pairing?.toolScope(peer) == scope else { throw ToolPacket.Fault.invalid }
            do {
                notes[scope] = try mailbox(scope).update(scope, id: packet.id, text: packet.text)
                ack(packet.id, 1)
            } catch { feedback = "收件箱保存失败"; ack(packet.id, 4) }
        case .ring, .speech, .mp3:
            guard !seen.contains(packet.id) else { return }
            let reply: ToolPacket
            if packet.kind == .mp3 {
                guard let config, ToolPacket.offersMP3(config) else { throw ToolPacket.Fault.invalid }
                guard let bytes = try audioParts.append(packet) else { return }
                reply = ToolPacket(.mp3, packet.id, bytes)
            } else { reply = packet }
            remember(packet.id)
            guard waiting.count < 8 else { ack(packet.id, 4); return }
            lastReply = reply
            waiting.append(reply)
            if talking { ack(packet.id, 2) }
            else { ack(packet.id, 1); playNext() }
        case .stop: stopPlayback()
        default: throw ToolPacket.Fault.invalid
        }
    }
    func interrupted(_ paused: Bool) {
        if paused {
            lastReply = nil
            pendingDisplay = nil
            display.cancel()
            previous = config ?? previous
            stopPlayback()
            release()
            stopSource()
            config = nil
            videoStatus = ""
            micAllowed = false
            sourceEnabled = false
            acceptsInbox = false
            deactivate()
            assembling = ToolDrawing()
        } else if let previous {
            pipe?.send(ToolPacket(.refresh, previous))
        }
    }
    func end() {
        interrupted(true)
        pipe = nil
        previous = nil
        peer = nil
        scope = nil
        panel = nil
        boardID = nil
        board = nil
        lastReply = nil
        seen.removeAll()
        feedback = ""
        deactivate()
    }
    private func activate(record: Bool = false) throws {
        let session = AVAudioSession.sharedInstance()
        if record {
            try session.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker])
        } else { try session.setCategory(.playback, mode: .default) }
        try session.setActive(true)
        audioActive = true
    }
    private func deactivate() {
        guard audioActive else { return }
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        audioActive = false
    }
    func press() {
        guard !holding, !talking, micAllowed, let id = config, let pipe, pipe.ready else { return }
        holding = true
        guard AVAudioApplication.shared.recordPermission == .granted else {
            feedback = "请允许麦克风后重新按住"
            if AVAudioApplication.shared.recordPermission == .undetermined {
                AVAudioApplication.requestRecordPermission { _ in }
            }
            return
        }
        stopSource()
        if active != nil { stopPlayback() }
        do {
            try activate(record: true)
            let engine = AVAudioEngine()
            let input = engine.inputNode
            let format = input.outputFormat(forBus: 0)
            guard format.sampleRate > 0, format.channelCount > 0 else { throw ToolPacket.Fault.invalid }
            let frames = VoiceFrames()
            producer = frames
            microphone = engine
            input.installTap(onBus: 0, bufferSize: 960, format: format) { buffer, _ in frames.consume(buffer) }
            try engine.start()
            guard pipe.send(ToolPacket(.press, id, Data([1]))) else { throw ToolPacket.Fault.invalid }
            talking = true
            feedback = "正在说话"
            micTask = Task { [weak self] in
                for await data in frames.frames.stream {
                    guard let self, self.talking, self.config == id, self.producer === frames, pipe.ready else { break }
                    pipe.send(ToolPacket(.mic, id, data))
                }
                if self?.producer === frames { self?.release() }
            }
        } catch { release(); deactivate(); feedback = "无法开启麦克风，仍可查看画面" }
    }
    func release() {
        holding = false
        let wasTalking = talking
        talking = false
        micTask?.cancel()
        micTask = nil
        producer?.finish()
        producer = nil
        if let microphone {
            microphone.inputNode.removeTap(onBus: 0)
            microphone.stop()
            self.microphone = nil
            deactivate()
        }
        if wasTalking, let config {
            pipe?.mute()
            pipe?.send(ToolPacket(.press, config, Data([0])))
            feedback = ""
            if pipe?.ready == true { playNext() }
        }
    }
    private func playSource(_ audio: Data) {
        let session = AVAudioSession.sharedInstance()
        guard let format = AVAudioFormat(standardFormatWithSampleRate: 16000, channels: 1) else { return }
        do {
            if downlink == nil {
                try activate()
                guard !session.currentRoute.outputs.isEmpty else { throw ToolPacket.Fault.invalid }
                let engine = AVAudioEngine(), player = AVAudioPlayerNode()
                engine.attach(player)
                engine.connect(player, to: engine.mainMixerNode, format: format)
                try engine.start()
                player.play()
                downlink = engine
                speaker = player
            }
            guard let speaker, queued < 5, let buffer = AVAudioPCMBuffer(pcmFormat: format,
                frameCapacity: AVAudioFrameCount(audio.count / 2)), let samples = buffer.floatChannelData?[0] else { return }
            buffer.frameLength = buffer.frameCapacity
            audio.withUnsafeBytes { raw in
                for i in 0..<(audio.count / 2) {
                    samples[i] = Float(Int16(littleEndian: raw.loadUnaligned(fromByteOffset: i*2, as: Int16.self))) / 32768
                }
            }
            queued += 1
            let token = streamID
            speaker.scheduleBuffer(buffer) { [weak self] in
                Task { @MainActor in
                    if let self, self.streamID == token { self.queued = max(0, self.queued - 1) }
                }
            }
        } catch { stopSource(); sourceEnabled = false; feedback = "共享源声音播放失败" }
    }
    private func stopSource() {
        streamID = UUID()
        speaker?.stop()
        speaker = nil
        downlink?.stop()
        downlink = nil
        queued = 0
    }
    func replay() {
        guard pipe?.ready == true, config != nil, let lastReply, !talking, !playing else { return }
        waiting.append(lastReply)
        playNext()
    }
    func readNote(_ note: PhoneNote) {
        guard !talking, pipe == nil || pipe?.ready == true else { return }
        stopPlayback()
        // Inbox playback is strictly local. Never echo an inbox ID or text.
        waiting.append(ToolPacket(.speech, UUID(), Data(note.text.utf8)))
        playNext()
    }
    func stopPlayback() {
        if let id = audioParts.id {
            remember(id)
            audioParts = ToolDrawing(kind: .mp3)
            ack(id, 4)
        }
        for item in waiting where seen.contains(item.id) { ack(item.id, 4) }
        waiting.removeAll()
        finish(false)
    }
    private func playNext() {
        guard !talking, !playing, !waiting.isEmpty else { return }
        stopSource()
        let item = waiting.removeFirst()
        active = item
        playing = true
        do {
            try activate()
            feedback = item.kind == .ring ? "正在响铃" : "正在朗读"
            if item.kind == .ring || item.kind == .mp3 {
                let player = try AVAudioPlayer(data: item.kind == .ring ? VoiceFrames.chime() : item.body)
                guard player.duration > 0, player.duration <= 120 else { throw ToolPacket.Fault.invalid }
                bell = player
                player.delegate = self
                guard player.play() else { throw ToolPacket.Fault.invalid }
            } else {
                let synth = AVSpeechSynthesizer()
                speech = synth
                synth.delegate = self
                let utterance = AVSpeechUtterance(string: item.text)
                utterance.voice = ReplyVoices.selected(UserDefaults.standard.string(forKey: ReplyVoices.key) ?? "") ?? AVSpeechSynthesisVoice(language: "zh-CN")
                synth.speak(utterance)
            }
            watchdog = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(item.kind == .ring ? 5 : item.kind == .mp3 ? 125 : min(1200, 15 + item.text.utf16.count))) }
                catch { return }
                if self?.active?.id == item.id { self?.finish(false) }
            }
        } catch { finish(false) }
    }
    private func finish(_ success: Bool) {
        guard let item = active else { return }
        active = nil
        watchdog?.cancel()
        watchdog = nil
        bell?.delegate = nil
        bell?.stop()
        bell = nil
        speech?.delegate = nil
        speech?.stopSpeaking(at: .immediate)
        speech = nil
        playing = false
        if seen.contains(item.id) { ack(item.id, success ? 3 : 4) }
        feedback = success ? "播放完成" : "播放未完成，可重播"
        deactivate()
        playNext()
    }
    nonisolated func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) {
        Task { @MainActor in if self.bell === player { self.finish(flag) } }
    }
    nonisolated func speechSynthesizer(_ synthesizer: AVSpeechSynthesizer, didFinish utterance: AVSpeechUtterance) {
        Task { @MainActor in if self.speech === synthesizer { self.finish(true) } }
    }
    nonisolated func speechSynthesizer(_ synthesizer: AVSpeechSynthesizer, didCancel utterance: AVSpeechUtterance) {
        Task { @MainActor in if self.speech === synthesizer { self.finish(false) } }
    }
}

struct PhoneVideoMenu: View {
    @ObservedObject var phone: PhoneTools
    @AppStorage(ReplyVoices.key) private var voice = ""
    @State private var voices: [AVSpeechSynthesisVoice] = []
    var body: some View {
        Menu {
            if !phone.videoStatus.isEmpty {
                Text(phone.videoStatus)
                Button("重新应用画面设置") { phone.sendVideo(fields: 3) }
            }
            Picker("清晰度", selection: Binding(get: { phone.video.side }, set: { phone.changeVideo(side: $0) })) {
                ForEach(VideoPreference.sides, id: \.self) { side in
                    Text(side == 0 ? "跟随 Mac" : "长边 " + String(side) + " px").tag(side)
                }
            }.pickerStyle(.menu)
            Picker("帧率上限", selection: Binding(get: { phone.video.fps }, set: { phone.changeVideo(fps: $0) })) {
                ForEach(VideoPreference.rates, id: \.self) { fps in
                    Text(fps == 0 ? "跟随 Mac" : String(fps) + " 帧/秒").tag(fps)
                }
            }.pickerStyle(.menu)
            Picker("本机朗读音色", selection: $voice) {
                Text("自动").tag("")
                ForEach(voices, id: \.identifier) { item in Text(ReplyVoices.title(item)).tag(item.identifier) }
            }.pickerStyle(.menu)
        } label: { Label("画面与声音", systemImage: "slider.horizontal.3").labelStyle(.iconOnly) }
        .disabled(phone.talking)
        .onAppear { voices = ReplyVoices.installed }
    }
}

struct PhoneToolBar: View {
    @ObservedObject var phone: PhoneTools
    let vertical: Bool
    @GestureState private var pressed = false
    @State private var started = false
    var body: some View {
        let layout = vertical ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 16))
        VStack(spacing: 5) {
            if !phone.feedback.isEmpty {
                Text(phone.feedback).font(.caption).lineLimit(2).accessibilityLabel(phone.feedback)
            }
            layout {
                PhoneVideoMenu(phone: phone)
                if phone.acceptsInbox {
                    Button { phone.panel = .inbox } label: {
                        Label("收件箱", systemImage: phone.unread > 0 ? "tray.full.fill" : "tray")
                    }.labelStyle(.iconOnly).disabled(phone.talking)
                }
                if phone.board != nil {
                    Button { phone.panel = .board } label: {
                        Label("查看画板", systemImage: "scribble")
                    }.labelStyle(.iconOnly).disabled(phone.talking)
                }
                if phone.micAllowed {
                    Text(phone.talking ? "松开结束" : "按住说话")
                        .font(.callout.bold()).foregroundStyle(.black)
                        .padding(.horizontal, 12).frame(minHeight: 44)
                        .background(StudioPalette(.dark).accentPrimary, in: Capsule())
                        .contentShape(Capsule())
                        .gesture(DragGesture(minimumDistance: 0)
                            .updating($pressed) { _, held, _ in held = true }
                            .onChanged { _ in
                                guard !started else { return }
                                started = true
                                phone.press()
                            }
                            .onEnded { _ in started = false; phone.release() })
                        .onChange(of: pressed) { _, holding in if !holding { started = false; phone.release() } }
                        .onDisappear { started = false; phone.release() }
                        .accessibilityAddTraits(.isButton)
                        .accessibilityHint("按住期间发送语音，松开立即静音")
                }
                if phone.playing {
                    Button("停止") { phone.stopPlayback() }
                } else if phone.lastReply != nil {
                    Button("重播") { phone.replay() }.disabled(phone.talking)
                }
            }
        }
        .tint(StudioPalette(.dark).accentPrimary)
    }
}

struct PhonePanel: View {
    @ObservedObject var phone: PhoneTools
    var body: some View {
        if phone.panel == .board, let board = phone.board, let id = phone.boardID {
            NativeBoardViewer(board: board) { phone.panel = nil }
                .id(id)
                .onAppear { phone.displayed(id) }
        } else if phone.panel == .inbox {
            PhoneInboxView(phone: phone)
        }
    }
}

struct PhoneInboxView: View {
    @ObservedObject var phone: PhoneTools
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            List {
                if phone.visibleScopes.allSatisfy({ phone.notes[$0]?.isEmpty != false }) {
                    Text("暂无任务结果")
                }
                ForEach(phone.visibleScopes, id: \.self) { scope in
                    Section(phone.names[scope] ?? "已配对电脑") {
                        ForEach(phone.notes[scope] ?? []) { note in
                            DisclosureGroup {
                                Text(verbatim: note.text)
                                HStack {
                                    if !note.read {
                                        Button("标为已读") { phone.markRead(note.id, scope: scope) }
                                    }
                                    if phone.playing {
                                        Button("停止") { phone.stopPlayback() }
                                    } else {
                                        Button("朗读") { phone.readNote(note) }
                                    }
                                }.buttonStyle(.borderless)
                            } label: {
                                VStack(alignment: .leading) {
                                    Text(verbatim: note.text).lineLimit(1)
                                    Text((note.read ? "已读 · " : "未读 · ") + note.date.formatted()).font(.caption)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("收件箱")
            .toolbar { Button("关闭") { dismiss() } }
            .onDisappear { if phone.playing { phone.stopPlayback() } }
        }
    }
}
#endif
