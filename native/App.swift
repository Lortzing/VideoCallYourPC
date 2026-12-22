import SwiftUI
#if os(macOS)
import AppKit
import AVFoundation
import ServiceManagement
#elseif os(iOS)
import PhotosUI
import UIKit
import AVFoundation
#endif

@main struct VideoCall: App {
    #if os(macOS)
    @StateObject private var call = Call()
    @StateObject private var tools = MacTools()
    @StateObject private var tasks = NativeTasks()
    @NSApplicationDelegateAdaptor(MacLifecycle.self) private var lifecycle
    #endif
    var body: some Scene {
        #if os(macOS)
        Window("VideoCallYourPC", id: "call") {
            MacControlCenterView(call: call)
                .environmentObject(tools)
                .environmentObject(tasks)
                .onAppear { lifecycle.connect(call: call, tools: tools, tasks: tasks) }
                .frame(minWidth: 740, minHeight: 540)
        }
        .defaultSize(width: 960, height: 680)
        MenuBarExtra {
            MacCallMenu(tools: tools, call: call)
        } label: {
            Label(call.phase == .sharing ? call.sharingTitle : "VideoCallYourPC",
                  systemImage: call.phase == .sharing ? "rectangle.inset.filled.and.person.filled" :
                    (call.paused ? "phone.down" : "display"))
        }
        #else
        WindowGroup {
            IOSRootView()
        }
        #endif
    }
}

// MARK: - macOS 控制中心

#if os(macOS)

@MainActor private final class MacLifecycle: NSObject, NSApplicationDelegate {
    private weak var call: Call?
    private weak var tools: MacTools?
    private weak var tasks: NativeTasks?
    func connect(call: Call, tools: MacTools, tasks: NativeTasks) {
        self.call = call
        self.tools = tools
        self.tasks = tasks
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        call?.stop()
        tools?.assistant.hide()
        tasks?.stop()
        let sky = tools?.sky
        guard sky?.busy == true || call?.releasing == true else { return .terminateNow }
        sky?.end()
        Task {
            await sky?.waitForCleanup()
            while call?.releasing == true { try? await Task.sleep(for: .milliseconds(50)) }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

private struct MacCallMenu: View {
    @ObservedObject var tools: MacTools
    @ObservedObject var call: Call
    @Environment(\.openWindow) private var openWindow
    @State private var loginStatus = SMAppService.mainApp.status
    @State private var loginFailure = false
    var body: some View {
        Text(call.releasing ? "正在结束连接并下线…" : call.status)
        if !tools.listening.isEmpty { Text(tools.listening) }
        Button("显示通话悬浮球") { tools.present() }
        Button("隐藏通话悬浮球") { tools.assistant.hide() }
        Button("显示控制中心") {
            openWindow(id: "call")
            NSApp.activate()
        }
        if !call.available {
            Button(call.phase == .sharing ? "立即停止共享并挂断" : "停止接听") { call.stop() }
        }
        Button(call.paused ? "恢复接收来电" : "暂停接收所有来电") {
            call.setPaused(!call.paused)
        }
        Divider()
        let enabled = loginStatus == .enabled || loginStatus == .requiresApproval
        Button(enabled ? "关闭登录时启动" : "登录时启动应用") {
            do {
                if enabled { try SMAppService.mainApp.unregister() }
                else { try SMAppService.mainApp.register() }
                loginFailure = false
            } catch { loginFailure = true }
            loginStatus = SMAppService.mainApp.status
        }
        .onAppear { loginStatus = SMAppService.mainApp.status }
        if loginFailure { Text("登录项更改失败，请检查应用签名和系统授权") }
        if loginStatus == .requiresApproval { Text("登录时启动仍需系统批准") }
        Button("退出 VideoCallYourPC") {
            call.stop()
            NSApp.terminate(nil)
        }
    }
}

private struct MediaPreferences: View {
    @ObservedObject var call: Call
    @ObservedObject var tools: MacTools
    @AppStorage(ReplyVoices.key) private var voice = ""
    @State private var preview: LocalReplyVoice?
    @State private var previewError = false
    @State private var voices: [AVSpeechSynthesisVoice] = []
    @State private var selection: ShareDisplay?
    @State private var session: UUID?
    @State private var displays = ShareDisplay.choices
    private var sharing: Bool { call.phase == .sharing }
    private var current: String { sharing ? call.activeDisplay?.id ?? "" : call.displayKey }
    private var available: Bool { call.canChooseDisplay && !tools.sharingSourceAudio }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("画面与声音").font(.headline)
            Picker("清晰度", selection: Binding(get: { call.video.side }, set: {
                call.setVideo(side: $0)
                tools.videoStatus()
            })) {
                ForEach(VideoPreference.sides, id: \.self) { side in
                    Text(side == 0 ? "自动" : "长边 " + String(side) + " px").tag(side)
                }
            }
            Picker("帧率上限", selection: Binding(get: { call.video.fps }, set: {
                call.setVideo(fps: $0)
                tools.videoStatus()
            })) {
                ForEach(VideoPreference.rates, id: \.self) { fps in
                    Text(fps == 0 ? "自动" : String(fps) + " 帧/秒").tag(fps)
                }
            }
            if sharing {
                Text(call.targetSummary).font(.caption)
                if let rate = call.diagnostics.confirmedFPS {
                    Text(String(format: "手机最近确认 %.1f 帧/秒（静止画面会降频）", rate)).font(.caption)
                }
            }
            Text("本机记住你的选择。手机可调整本次通话的画质和帧率。").font(.caption).foregroundStyle(.secondary)
            Divider()
            Picker("共享显示器", selection: Binding(get: { selection?.id ?? current }, set: { key in
                let picked = displays.first { $0.id == key }
                if sharing { session = call.displaySession; selection = picked }
                else if let picked { call.chooseDisplay(picked) }
            })) {
                if !displays.contains(where: { $0.id == current }) {
                    Text(current.isEmpty ? "指定窗口" : "已断开，请重选").tag(current)
                }
                ForEach(displays) { display in Text(display.name).tag(display.id) }
            }.disabled(!available)
            if sharing, let selection, selection.id != current, let session, session == call.displaySession, available {
                Button("确认共享「" + selection.name + "」整个屏幕并记住") {
                    call.confirmSwitch(selection, session: session)
                    self.selection = nil
                }.buttonStyle(.borderedProminent)
            }
            if tools.sharingSourceAudio, call.activeDisplay != nil {
                Button("停止回传共享源声音以换屏") { tools.endSourceForSwitch() }
                    .disabled(tools.closingSource)
            }
            Text(call.pendingDisplay != nil ? "正在切换显示器…" :
                tools.sharingSourceAudio ? "共享源声音停止后才能切换显示器。" :
                "仅手动接听沿用所选显示器。每次自动接听从主屏开始，换屏需本机确认。窗口共享不能切到整屏。")
                .font(.caption).foregroundStyle(.secondary)
            Divider()
            Picker("语音回复", selection: $voice) {
                ForEach(NaturalVoice.allCases, id: \.rawValue) { option in
                    Text("微软 · " + option.title + "（在线）").tag(option.rawValue)
                }
                Divider()
                Text("自动" + (voices.first.map { " · " + $0.name } ?? "")).tag("")
                if !voice.isEmpty && NaturalVoice(rawValue: voice) == nil && !voices.contains(where: { $0.identifier == voice }) {
                    Text("原音色不可用，使用自动").tag(voice)
                }
                ForEach(voices, id: \.identifier) { item in Text(ReplyVoices.title(item)).tag(item.identifier) }
            }
            HStack {
                Button("本机试听") {
                    if preview == nil { preview = LocalReplyVoice() }
                    previewError = false
                    preview?.preview(voice) { previewError = true }
                }.disabled((voices.isEmpty && NaturalVoice(rawValue: voice) == nil) || tools.sharingSourceAudio || tools.includeSource)
                Button("停止试听") { preview?.stop() }
            }
            if previewError { Text("试听失败，请检查在线语音组件和网络。").foregroundStyle(.orange).font(.caption) }
            Text(NaturalVoice(rawValue: voice) != nil
                ? "试听例句和发送的语音回复文字会交给微软在线合成。手机直接播放，失败不换声。"
                : "离线模式优先由手机朗读。Android 无可用本地声音时由 Mac 合成。")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(18).frame(width: 370).fixedSize(horizontal: false, vertical: true)
        .onAppear { voices = ReplyVoices.installed }
        .onChange(of: voice) { _, _ in preview?.stop(); previewError = false }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didChangeScreenParametersNotification)) { _ in
            displays = ShareDisplay.choices
            selection = nil
        }
        .onChange(of: call.phase) { _, _ in selection = nil; preview?.stop() }
        .onDisappear { preview?.stop() }
    }
}

struct MacControlCenterView: View {
    @State private var showMedia = false
    @State private var showDiagnostics = false
    @State private var sidebarVisible = true
    @EnvironmentObject private var tools: MacTools
    @EnvironmentObject private var tasks: NativeTasks
    @ObservedObject var call: Call
    @StateObject private var pairing = PairingController()
    @Environment(\.colorScheme) private var colorScheme

    @State private var selection: MacSection = .trusted
    @State private var selectedPhone: String?
    @State private var addresses: [LocalAddress] = []
    @State private var automaticAddress: LocalAddress?
    @State private var pairAddress = ""
    @State private var pairName = PairingFormat.defaultPhoneName
    @State private var activePairName = PairingFormat.defaultPhoneName
    @State private var pairingStartedAt: Date?
    @State private var pairingClipboardVersion: Int?
    @State private var pairCopied = false

    @State private var tempAddress = ""
    @State private var tempCopied = false
    @State private var repair: PairingController.Peer?
    @State private var pendingRevokePeer: PairingController.Peer?
    @State private var standbyError = ""

    private var palette: StudioPalette { StudioPalette(colorScheme) }

    private var panes: some View {
        // Bound both panes to the window even when a focused call editor disappears.
        GeometryReader { window in
            HStack(alignment: .top, spacing: 0) {
                if sidebarVisible {
                    sidebar
                        .frame(width: min(226, window.size.width * 0.28), height: window.size.height, alignment: .top)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .clipped()
                    Divider()
                }
                VStack(spacing: 0) {
                    if selection != .tasks { deviceHeader }
                    if call.phase != .idle { sessionBanner }
                    detailContent
                        // A long in-call scroll offset cannot belong to the shorter idle page.
                        .id((selection == .temp || selection == .trusted) && call.phase == .sharing)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                        .clipped()
                }
                .frame(maxWidth: .infinity, alignment: .topLeading)
                .frame(height: window.size.height, alignment: .top)
                .background(palette.bgCanvas)
                .clipped()
            }
            .frame(width: window.size.width, height: window.size.height, alignment: .topLeading)
        }
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button { sidebarVisible.toggle() } label: { Label("切换侧边栏", systemImage: "sidebar.left") }
            }
        }
    }

    var body: some View {
        panes
        .onAppear {
            pairing.refresh()
            tools.attach(call: call, pairing: pairing, tasks: tasks)
            if !tasks.online { tasks.start() }
            refreshAddresses(keepManual: true)
        }
        .onChange(of: pairing.peers) { _, peers in
            if let selectedPhone, !peers.contains(where: { $0.id == selectedPhone }) { self.selectedPhone = nil }
            tools.syncDevices()
        }
        .onChange(of: pairing.status) { _, _ in tools.syncDevices() }
        .onDisappear {
            cleanupForSystemEvent()
        }
        .onChange(of: selection) { previous, next in
            if next != .pair { repair = nil }
            if previous == .pair && next != .pair && pairing.busy {
                cancelPairing()
            }
            if next == .pair || next == .temp {
                refreshAddresses(keepManual: true)
            }
        }
        .onChange(of: pairing.removed) { _, removed in
            if let current = repair, !removed.contains(current) { repair = nil }
        }
        .onChange(of: pairing.busy) { wasBusy, isBusy in
            if isBusy {
                pairingStartedAt = Date()
            } else {
                pairingStartedAt = nil
                tools.syncDevices()
                clearPairingClipboard()
                if wasBusy && PairingFormat.pairingSucceeded(pairing.status) {
                    selectDevice(nil)
                    pairName = PairingFormat.defaultPhoneName
                }
            }
        }
        .onChange(of: pairing.invitation) { _, next in
            if next.isEmpty {
                clearPairingClipboard()
            }
        }
        .onChange(of: pairing.code) { _, next in
            if !next.isEmpty {
                clearPairingClipboard()
            }
        }
        .onChange(of: call.phase) { _, phase in
            if phase == .idle {
                showMedia = false
                showDiagnostics = false
                tools.clearOneShot()
            }
            if phase == .ringing || phase == .sharing { showCurrentSession() }
        }
        .onChange(of: call.invitation) { _, next in
            if next.isEmpty {
                tempCopied = false
            }
        }
        .alert(
            "撤销这台手机？",
            isPresented: Binding(
                get: { pendingRevokePeer != nil },
                set: { if !$0 { pendingRevokePeer = nil } }
            ),
            presenting: pendingRevokePeer
        ) { peer in
            Button("撤销", role: .destructive) {
                guard !pairing.busy, pairing.peers.contains(where: {
                    $0.id == peer.id && $0.pairedAtMs == peer.pairedAtMs
                }) else {
                    standbyError = "手机配对已变化，请刷新后再次确认撤销"
                    pendingRevokePeer = nil
                    return
                }
                pairing.revokePhone(id: peer.id)
                tools.syncDevices()
                if call.pairedPeerID == peer.id || call.waitingIDs.contains(peer.id) { call.stop("已停止接听") }
                pendingRevokePeer = nil
            }
            Button("取消", role: .cancel) {
                pendingRevokePeer = nil
            }
        } message: { peer in
            Text("撤销「\(peer.name)」后将从本机移除，并尝试注销其当前信令登记。普通配对不能恢复该记录。")
        }
        .onReceive(DistributedNotificationCenter.default().publisher(for: .init("com.apple.screenIsLocked"))) { _ in
            cleanupForSystemEvent()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
            cleanupForSystemEvent()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
            cleanupForSystemEvent()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.screensDidSleepNotification)) { _ in
            cleanupForSystemEvent()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
            cleanupForSystemEvent()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            if !pairing.busy {
                if call.available { refreshAddresses(keepManual: true) }
                pairing.refresh()
                tools.syncDevices()
            }
        }
    }


    private var sidebar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(palette.accentSoft)
                        .frame(width: 30, height: 30)
                    Image(systemName: "display.2")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(palette.accentPrimary)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text("VideoCallYourPC")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(palette.textPrimary)
                    Text("控制中心")
                        .font(.caption2)
                        .foregroundStyle(palette.textSecondary)
                }
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            Divider()

            List {
                Section("我的设备") {
                    ForEach(pairing.peers) { phone in
                        deviceRow(phone.name, icon: "iphone", selected: selection == .trusted && selectedPhone == phone.id,
                            active: call.phase != .idle && (call.pairedPeerID == phone.id || call.waitingIDs.contains(phone.id))) {
                            selectDevice(phone.id)
                        }
                    }
                    if temporarySession {
                        deviceRow("临时连接", icon: "qrcode", selected: selection == .temp, active: true) {
                            showCurrentSession()
                        }
                    }
                    deviceRow("全部设备", icon: "square.grid.2x2.fill",
                        selected: selection != .tasks && selectedPhone == nil && !(selection == .temp && temporarySession)) {
                        selectDevice(nil)
                    }
                }
                Section("工具") {
                    deviceRow("任务中心", icon: "checklist", selected: selection == .tasks, active: tasks.unread) {
                        selection = .tasks
                    }
                }
            }
            .listStyle(.sidebar)

            Divider()

            sidebarFooter
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch selection {
        case .tasks:
            NativeTasksView(tasks: tasks, floating: false)
        case .trusted:
            MacTrustedDevicesView(
                pairing: pairing,
                call: call,
                standbyError: $standbyError,
                palette: palette,
                onStandby: { peer in
                    guard call.available, !pairing.busy else { return }
                    standbyError = ""
                    call.witnessStandby()
                    if !call.startPaired(peerID: peer.id, pairing: pairing) { standbyError = call.message }
                },
                onRefresh: { pairing.refresh() },
                selectedPhone: selectedPhone,
                onSelectPhone: { selectDevice($0) },
                onRequestRevoke: { peer in pendingRevokePeer = peer },
                onRevokeAll: {
                    guard !pairing.busy else { return }
                    call.stop("已停止接听")
                    pairing.revokeAllPhones()
                    tools.syncDevices()
                }
            )
        case .pair:
            MacPairingView(
                pairing: pairing,
                address: $pairAddress,
                peerName: $pairName,
                repair: $repair,
                addresses: addresses,
                automaticAddress: automaticAddress,
                activePairName: activePairName,
                pairingStartedAt: pairingStartedAt,
                copiedFeedback: pairCopied,
                callActive: !call.available,
                palette: palette,
                onRefreshAddresses: { refreshAddresses(keepManual: false) },
                onStartListen: startPairingListen,
                onCopyInvitation: copyPairingInvitation,
                onConfirm: { pairing.confirm() },
                onCancel: cancelPairing,
                onGoTemp: { selection = .temp },
                onRetryFlush: { pairing.refresh() }
            )
        case .temp:
            MacTempCallView(
                call: call,
                address: $tempAddress,
                addresses: addresses,
                automaticAddress: automaticAddress,
                pairingBusy: pairing.busy,
                copiedFeedback: tempCopied,
                palette: palette,
                onRefreshAddresses: { refreshAddresses(keepManual: false) },
                onStartHost: startTempHost,
                onCopyInvitation: copyTempInvitation,
                onAccept: { call.accept() },
                onStop: { call.stop() },
                onGoTrusted: { selection = .trusted },
                onGoPair: { selection = .pair }
            )
        }
    }

    private var temporarySession: Bool {
        call.phase != .idle && call.pairedPeerID == nil && call.waitingIDs.isEmpty && call.diagnostics.kind != .paired
    }
    private func selectDevice(_ id: String?) {
        selectedPhone = id
        selection = .trusted
    }
    private func showCurrentSession() {
        if temporarySession { selectedPhone = nil; selection = .temp }
        else { selectDevice(call.pairedPeerID) }
    }
    private func deviceRow(_ name: String, icon: String, selected: Bool, active: Bool = false,
                           action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon).foregroundStyle(Color.blue).frame(width: 20)
                Text(name).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 0)
                if active { Circle().fill(Color.green).frame(width: 7, height: 7) }
            }
            .padding(.vertical, 8).padding(.horizontal, 8).contentShape(Rectangle())
            .background(selected ? Color.primary.opacity(0.09) : Color.clear, in: RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
    private var deviceHeader: some View {
        HStack(spacing: 12) {
            if selection != .trusted || selectedPhone != nil {
                Button { selectDevice(nil) } label: { Image(systemName: "chevron.left") }
                    .help("全部设备").accessibilityLabel("返回全部设备")
                    .disabled(pairing.busy)
            }
            Text(selection == .trusted ? (pairing.peers.first(where: { $0.id == selectedPhone })?.name ?? "全部设备") :
                 selection == .temp ? "临时连接" : "添加手机")
                .font(.title3.bold()).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 0)
            if call.phase == .idle && !pairing.busy {
                if selection != .temp {
                    Button {
                        selectedPhone = nil
                        selection = .temp
                        // A manual override must be visible before binding it.
                        if tempAddress.isEmpty && !call.paused { startTempHost() }
                    } label: { Label("临时连接", systemImage: "qrcode") }
                    .disabled(!call.available || call.paused)
                }
                Button { selectedPhone = nil; selection = .pair } label: {
                    Label("添加手机", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent).tint(.blue)
                .disabled(!call.available || selection == .pair)
            }
        }
        .controlSize(.large)
        .padding(.horizontal, 24).padding(.vertical, 14)
        .background(palette.bgSurface)
        .overlay(alignment: .bottom) { Divider() }
    }
    private var sessionBanner: some View {
        let name = pairing.peers.first { $0.id == call.pairedPeerID }?.name ??
            (temporarySession ? "临时连接" : "可信手机")
        return HStack(spacing: 10) {
            Image(systemName: call.phase == .sharing ? "rectangle.on.rectangle" : "phone")
            VStack(alignment: .leading, spacing: 3) {
                Text(name).font(.headline).lineLimit(1)
                Text(currentSidebarStatus.title).font(.callout).lineLimit(2)
            }
            Spacer(minLength: 0)
            if selection == .tasks || (temporarySession ? selection != .temp : (selection != .trusted || selectedPhone != call.pairedPeerID)) {
                Button("返回连接") { showCurrentSession() }
            }
            Button(call.phase == .sharing ? "停止共享" : call.phase == .ringing ? "拒绝来电" : "结束连接",
                   role: .destructive) { call.stop(call.phase == .sharing ? "已挂断" : "已结束连接") }
                .buttonStyle(.bordered)
        }
        .foregroundStyle(palette.textPrimary)
        .padding(14)
        .background(Color.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.blue.opacity(0.24)))
        .padding(.horizontal, 24).padding(.top, 14)
    }

    private var sidebarFooter: some View {
        let stateInfo = currentSidebarStatus
        return VStack(alignment: .leading, spacing: 6) {
            Button { showMedia.toggle() } label: { Label("画面与声音", systemImage: "slider.horizontal.3") }
                .popover(isPresented: $showMedia, arrowEdge: .trailing) { MediaPreferences(call: call, tools: tools) }
            Button("显示通话悬浮球") { tools.present() }
            if !tools.listening.isEmpty { Text(tools.listening).font(.caption).fixedSize(horizontal: false, vertical: true) }
            if tools.needsVoiceReview {
                Button("已确认监听关闭，解除文字调度阻止") {
                    tools.confirmVoiceReview()
                }
            }
            HStack(spacing: 7) {
                Circle()
                    .fill(stateInfo.color)
                    .frame(width: 7, height: 7)
                Text(stateInfo.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
            }
            if !call.diagnostics.summary.isEmpty {
                Button("连接诊断") { showDiagnostics.toggle() }
                    .popover(isPresented: $showDiagnostics, arrowEdge: .trailing) {
                        ScrollView {
                            Text(call.diagnostics.summary).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading).padding()
                        }.frame(width: 360, height: 240)
                    }
            }
            Text("仅直连 · 无中继 · 锁屏自动清理")
                .font(.caption2)
                .foregroundStyle(palette.textMuted)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var currentSidebarStatus: (title: String, color: Color) {
        if call.releasing { return ("正在结束连接", palette.textMuted) }
        if call.reconnecting { return (call.status, palette.semanticWarn) }
        if call.phase == .sharing && call.phoneInBackground {
            return ("手机在后台 · 仍在共享，暂停发送画面", palette.semanticWarn)
        }
        if (call.pairedPeerID != nil || !call.waitingIDs.isEmpty) && call.phase != .idle {
            return (call.status, call.phase == .ringing ? palette.semanticWarn : palette.accentPrimary)
        }
        if call.phase == .sharing {
            return (call.sharingTitle + "（VC1）", palette.accentPrimary)
        }
        if call.phase == .ringing {
            return ("收到临时来电", palette.semanticWarn)
        }
        if call.phase != .idle {
            return ("临时邀请等待连接", palette.accentPrimary)
        }
        if pairing.busy {
            if !pairing.code.isEmpty {
                return ("等待核对六位安全码", palette.accentPrimary)
            }
            if PairingFormat.isListeningReady(busy: pairing.busy, invitation: pairing.invitation, code: pairing.code, status: pairing.status) {
                return ("配对监听就绪（VCP2）", palette.accentPrimary)
            }
            return ("配对进行中", palette.accentPrimary)
        }
        return ("空闲 · 手动触发", palette.textMuted)
    }

    private func refreshAddresses(keepManual: Bool) {
        addresses = LocalAddress.available()
        automaticAddress = LocalAddress.automatic(in: addresses)
        if !keepManual {
            if !addresses.contains(where: { $0.address == pairAddress }) { pairAddress = "" }
            if !addresses.contains(where: { $0.address == tempAddress }) { tempAddress = "" }
        }
    }

    private func listeningAddress(_ manual: String) -> String? {
        refreshAddresses(keepManual: true)
        let value = manual.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? automaticAddress?.address : value
    }

    private func startPairingListen() {
        guard call.available, !pairing.busy else { return }
        var note = pairName.trimmingCharacters(in: .whitespacesAndNewlines)
        if note.isEmpty {
            note = PairingFormat.defaultPhoneName
            pairName = note
        }
        guard let targetAddress = listeningAddress(pairAddress) else { return }
        activePairName = note
        clearPairingClipboard()
        pairing.listen(address: targetAddress, name: note, repairing: repair)
    }

    private func cancelPairing() {
        clearPairingClipboard()
        pairing.cancel()
    }

    private func copyPairingInvitation() {
        guard PairingFormat.isListeningReady(
            busy: pairing.busy,
            invitation: pairing.invitation,
            code: pairing.code,
            status: pairing.status
        ) else { return }
        let board = NSPasteboard.general
        board.clearContents()
        if board.setString(pairing.invitation, forType: .string) {
            pairingClipboardVersion = board.changeCount
            call.clipboardVersion = nil
            pairCopied = true
        }
    }

    /// 仅清除仍由本次配对复制写入的剪贴板内容，避免误清用户后续复制的其他文本。
    private func clearPairingClipboard() {
        if let version = pairingClipboardVersion, NSPasteboard.general.changeCount == version {
            NSPasteboard.general.clearContents()
        }
        pairingClipboardVersion = nil
        pairCopied = false
    }

    private func startTempHost() {
        guard !pairing.busy, call.available else { return }
        standbyError = ""
        tempCopied = false
        clearPairingClipboard()
        guard let targetAddress = listeningAddress(tempAddress) else { return }
        call.start(targetAddress, host: true)
    }

    private func copyTempInvitation() {
        guard !call.invitation.isEmpty else { return }
        let board = NSPasteboard.general
        board.clearContents()
        if board.setString(call.invitation, forType: .string) {
            call.clipboardVersion = board.changeCount
            pairingClipboardVersion = nil
            tempCopied = true
        }
    }

    private func cleanupForSystemEvent() {
        pendingRevokePeer = nil
        repair = nil
        clearPairingClipboard()
        if pairing.busy {
            pairing.cancel()
        }
        if !call.available {
            call.stop()
        }
    }
}

#endif

// MARK: - iOS 应用外壳

#if os(iOS)

struct IOSRootView: View {
    @StateObject private var phone = PhoneTools()
    @StateObject private var call = Call()
    @StateObject private var pairing = PairingController()
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme

    @State private var activeTab: IOSTab = .home
    @State private var pairName = PairingFormat.defaultMacName
    @State private var activePairName = PairingFormat.defaultMacName
    @State private var pairInvite = ""
    @State private var tempInvite = ""
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var decoding = false
    @State private var decodeGeneration = 0
    @State private var decodeTask: Task<Void, Never>?

    @State private var bannerMessage = ""
    @State private var bannerTone: StatusTone = .neutral
    private struct Scan: Identifiable { let id = UUID() }
    @State private var scan: Scan?
    @State private var repair: PairingController.Peer?
    @State private var pendingForgetPeer: PairingController.Peer?

    private var palette: StudioPalette { StudioPalette(colorScheme) }
    private var canInteract: Bool { call.available && !decoding && !pairing.busy && scan == nil }

    var body: some View {
        ZStack {
            if call.phase != .idle {
                IOSCallStageView(call: call) {
                    call.stop("已挂断")
                }
            } else {
                homeShell
            }

            if scenePhase != .active && (pairing.busy || call.phase != .idle) {
                privacyOverlay
            }
        }
        .onAppear {
            call.endpoint = phone
            pairing.refresh()
            phone.refresh(pairing)
        }
        .environmentObject(phone)
        .onChange(of: pairing.peers) { _, _ in phone.refresh(pairing) }
        .sheet(isPresented: Binding(get: { phone.panel != nil }, set: { if !$0 { phone.panel = nil } })) {
            PhonePanel(phone: phone)
        }
        .sheet(item: $scan) { request in
            NavigationStack {
                InvitationScanner { result in
                    guard scan?.id == request.id else { return }
                    scan = nil
                    guard canInteract, scenePhase != .background else { return }
                    switch result {
                    case .recognized(let kind): preview(kind)
                    case .invalid: setBanner("请只扫描一个有效邀请二维码", tone: .warn)
                    case .unavailable: setBanner("相机不可用或未获授权，可从相册导入或粘贴邀请", tone: .warn)
                    }
                }
                .navigationTitle("扫描邀请二维码")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("取消") { scan = nil } }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { event in
            if event.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt == AVAudioSession.InterruptionType.began.rawValue {
                phone.end()
                if !call.available { call.stop("音频被系统中断，通话已结束") }
            }
        }
        .onDisappear {
            cleanupForBackgroundOrLock()
        }
        .onChange(of: pickedPhoto) { _, item in
            handlePickedPhoto(item)
        }
        .onChange(of: pairing.removed) { _, removed in
            if let current = repair, !removed.contains(current) { repair = nil }
        }
        .onChange(of: pairing.busy) { wasBusy, isBusy in
            if isBusy {
                pairInvite = ""
                setBanner("", tone: .neutral)
            } else if wasBusy {
                phone.refresh(pairing)
                if PairingFormat.pairingSucceeded(pairing.status) {
                    activeTab = .home
                    repair = nil
                    pairName = PairingFormat.defaultMacName
                }
                if !pairing.status.isEmpty {
                    setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
                }
            }
        }
        .onChange(of: pairing.status) { _, next in
            guard !pairing.busy, !decoding, call.phase == .idle else { return }
            if !next.isEmpty {
                setBanner(next, tone: PairingFormat.classifyTone(next))
            } else if PairingFormat.isUnsavedRevocation(bannerMessage) {
                setBanner("", tone: .neutral)
            }
        }
        .onReceive(call.$message.dropFirst()) { message in
            // A rejected call can enter and leave connecting in one layout pass.
            if call.phase == .idle && !message.isEmpty {
                setBanner(message, tone: PairingFormat.classifyTone(message))
            }
        }
        .onChange(of: scenePhase) { _, next in
            if next != .active { phone.stopPlayback(); phone.release() }
            if next == .background {
                cleanupForBackgroundOrLock()
            } else if next == .active && !pairing.busy && call.phase == .idle {
                pairing.refresh()
                phone.refresh(pairing)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) { _ in
            cleanupForBackgroundOrLock()
        }
        .alert(
            "忘记这台电脑？",
            isPresented: Binding(
                get: { pendingForgetPeer != nil },
                set: { if !$0 { pendingForgetPeer = nil } }
            ),
            presenting: pendingForgetPeer
        ) { peer in
            Button("忘记", role: .destructive) {
                phone.forget(peer.id, pairing: pairing)
                if !pairing.status.isEmpty {
                    setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
                }
                pendingForgetPeer = nil
            }
            Button("取消", role: .cancel) {
                pendingForgetPeer = nil
            }
        } message: { peer in
            Text("将从本机移除「\(peer.name)」的可信配对记录。移除后不会自动恢复，再次使用需重新配对。")
        }
    }

    private var homeShell: some View {
        NavigationStack {
            VStack(spacing: 0) {
                topBar
                Rectangle()
                    .fill(palette.borderDefault)
                    .frame(height: 1)
                segmentedTabs
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        if !bannerMessage.isEmpty && !pairing.busy {
                            let unsaved = PairingFormat.isUnsavedRevocation(bannerMessage)
                            StudioStatusBanner(
                                message: bannerMessage,
                                tone: bannerTone,
                                palette: palette,
                                actionTitle: unsaved ? "重试补写" : nil,
                                action: unsaved ? {
                                    pairing.refresh()
                                    phone.refresh(pairing)
                                    if !pairing.status.isEmpty {
                                        setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
                                    } else {
                                        setBanner("", tone: .neutral)
                                    }
                                } : nil
                            )
                        }

                        switch activeTab {
                        case .home:
                            if !call.diagnostics.summary.isEmpty {
                                Text(call.diagnostics.summary).font(.caption).textSelection(.enabled)
                            }
                            IOSHomeTabView(
                                pairing: pairing,
                                canCall: canInteract && scenePhase == .active,
                                onCall: startPairedCall,
                                palette: palette,
                                onGoPair: { selectTab(.pair) },
                                onGoTemp: { selectTab(.temp) },
                                onRequestForget: { peer in pendingForgetPeer = peer },
                                onForgetAll: {
                                    guard canInteract else { return }
                                    phone.forgetAll(pairing)
                                    setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
                                }
                            )
                        case .pair:
                            IOSPairingTabView(
                                pairing: pairing,
                                pairName: $pairName,
                                pairInvite: $pairInvite,
                                repair: $repair,
                                onScan: startScan,
                                pickedPhoto: $pickedPhoto,
                                activePairName: activePairName,
                                decoding: decoding,
                                canInteract: canInteract,
                                palette: palette,
                                onPaste: { pasteInvitation(for: .pair) },
                                onSwitchToTemp: {
                                    let text = pairInvite.trimmingCharacters(in: .whitespacesAndNewlines)
                                    pairInvite = ""
                                    tempInvite = text
                                    selectTab(.temp)
                                },
                                onStartPairing: startPairing,
                                onConfirm: { pairing.confirm() },
                                onCancel: { pairing.cancel() }
                            )
                        case .temp:
                            IOSTempCallTabView(
                                tempInvite: $tempInvite,
                                onScan: startScan,
                                pickedPhoto: $pickedPhoto,
                                decoding: decoding,
                                canInteract: canInteract,
                                palette: palette,
                                onPaste: { pasteInvitation(for: .temp) },
                                onSwitchToPair: {
                                    let text = tempInvite.trimmingCharacters(in: .whitespacesAndNewlines)
                                    tempInvite = ""
                                    ensureDefaultPairName()
                                    pairInvite = text
                                    selectTab(.pair)
                                },
                                onStartTempCall: startTempCall
                            )
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 28)
                }
                .scrollDismissesKeyboard(.interactively)
            }
            .background(palette.bgCanvas.ignoresSafeArea())
            .toolbar(.hidden, for: .navigationBar)
        }
    }

    private var topBar: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("VideoCallYourPC")
                    .font(.title3.weight(.bold))
                    .foregroundStyle(palette.textPrimary)
                Text("加密直连 · 仅直连无中继")
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }
            Spacer()
            PhoneVideoMenu(phone: phone)
            Button { phone.panel = .inbox } label: {
                Label(phone.unread > 0 ? "收件箱 · 有未读" : "收件箱",
                      systemImage: phone.unread > 0 ? "tray.full.fill" : "tray").labelStyle(.iconOnly)
            }
            .disabled(!canInteract)
            if activeTab != .pair {
                Button {
                    selectTab(.pair)
                } label: {
                    Text("+ 配对")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(palette.accentPrimary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(Capsule().fill(palette.accentSoft))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(palette.bgSurface)
    }

    private var segmentedTabs: some View {
        HStack(spacing: 4) {
            tabSegment(.home, title: pairing.peers.isEmpty ? "我的电脑" : "我的电脑 (\(pairing.peers.count))")
            tabSegment(.pair, title: "配对电脑")
            tabSegment(.temp, title: "临时连接")
        }
        .padding(4)
        .background(
            Capsule().fill(palette.bgSurfaceAlt)
        )
        .overlay(
            Capsule().stroke(palette.borderDefault, lineWidth: 1)
        )
        .padding(.horizontal, 16)
        .padding(.top, 12)
        .padding(.bottom, 6)
    }

    private func tabSegment(_ tab: IOSTab, title: String) -> some View {
        let selected = activeTab == tab
        return Button {
            selectTab(tab)
        } label: {
            Text(title)
                .font(.footnote.weight(selected ? .semibold : .regular))
                .foregroundStyle(selected ? palette.textPrimary : palette.textSecondary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(
                    Capsule().fill(selected ? palette.bgSurface : Color.clear)
                )
                .overlay(
                    Capsule().stroke(selected ? palette.borderDefault : Color.clear, lineWidth: 1)
                )
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    private var privacyOverlay: some View {
        ZStack {
            palette.bgStageDark.ignoresSafeArea()
            VStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.largeTitle)
                    .foregroundStyle(StudioPalette(.dark).accentPrimary)
                Text("VideoCallYourPC")
                    .font(.headline)
                    .foregroundStyle(Color(hex: 0xF1F4F8))
                Text("离开前台时已保护屏幕与配对会话")
                    .font(.caption)
                    .foregroundStyle(Color(hex: 0x9CA5B4))
            }
        }
    }

    private func selectTab(_ tab: IOSTab) {
        guard call.phase == .idle else { return }
        if tab != activeTab {
            var cancelled = false
            if pairing.busy {
                pairing.cancel()
                cancelled = true
            }
            if tab != .pair { repair = nil }
            activeTab = tab
            if !cancelled && !decoding {
                setBanner("", tone: .neutral)
            }
        }
    }

    private func ensureDefaultPairName() {
        if pairName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            pairName = PairingFormat.defaultMacName
        }
    }

    private func setBanner(_ message: String, tone: StatusTone) {
        bannerMessage = message
        bannerTone = tone
    }

    private func startScan() {
        guard canInteract, scenePhase == .active else { return }
        pairInvite = ""
        tempInvite = ""
        guard InvitationScanner.supported else {
            setBanner("此设备不支持实时扫码，可从相册导入或粘贴邀请", tone: .warn)
            return
        }
        setBanner("", tone: .neutral)
        scan = Scan()
    }

    private func preview(_ kind: InvitationKind) {
        switch kind {
        case .pairing(let text):
            activeTab = .pair
            tempInvite = ""
            ensureDefaultPairName()
            pairInvite = text
            setBanner("已识别配对邀请（VCP2），请确认备注后点击「开始配对」", tone: .accent)
        case .temporary(let text):
            activeTab = .temp
            repair = nil
            pairInvite = ""
            tempInvite = text
            setBanner("已识别一次性临时邀请（VC1），请确认后点击「发起临时直连」", tone: .accent)
        }
    }

    private func handlePickedPhoto(_ item: PhotosPickerItem?) {
        guard let item else { return }
        pickedPhoto = nil
        guard call.phase == .idle, !pairing.busy else { return }

        decodeTask?.cancel()
        decodeGeneration += 1
        let generation = decodeGeneration

        // 新一次导入会取代之前暂存的邀请，即使识别失败也不保留旧值。
        pairInvite = ""
        tempInvite = ""
        decoding = true
        setBanner("正在识别邀请二维码…", tone: .neutral)

        decodeTask = Task {
            do {
                guard let data = try await item.loadTransferable(type: Data.self) else {
                    throw LinkError.invalid
                }
                let kind = try await Task.detached(priority: .userInitiated) {
                    try InvitationQR.extractKind(data)
                }.value
                guard !Task.isCancelled, generation == decodeGeneration,
                      call.phase == .idle, !pairing.busy else { return }
                decoding = false
                preview(kind)
            } catch {
                guard !Task.isCancelled, generation == decodeGeneration,
                      call.phase == .idle, !pairing.busy else { return }
                decoding = false
                setBanner("请选用只含一个有效邀请二维码的图片", tone: .warn)
            }
        }
    }

    private func cancelDecoding() {
        decodeGeneration += 1
        decodeTask?.cancel()
        decodeTask = nil
        pickedPhoto = nil
        if decoding {
            decoding = false
            if call.phase == .idle {
                setBanner("", tone: .neutral)
            }
        }
    }

    private func pasteInvitation(for targetTab: IOSTab) {
        guard canInteract else { return }
        pairInvite = ""
        tempInvite = ""
        let text = (UIPasteboard.general.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            setBanner("剪贴板中没有可粘贴的邀请", tone: .warn)
            return
        }
        if text.hasPrefix("VCP2|") {
            activeTab = .pair
            tempInvite = ""
            ensureDefaultPairName()
            pairInvite = text
            setBanner("已粘贴配对邀请（VCP2），请确认备注后点击「开始配对」", tone: .accent)
            return
        }
        if text.hasPrefix("VC1|") {
            repair = nil
            activeTab = .temp
            pairInvite = ""
            tempInvite = text
            setBanner("已粘贴一次性临时邀请（VC1），请确认后点击「发起临时直连」", tone: .accent)
            return
        }
        if targetTab == .pair {
            pairInvite = text
        } else {
            tempInvite = text
        }
        setBanner("已粘贴文本，请确认为 VCP2| 配对邀请或 VC1| 临时邀请", tone: .warn)
    }

    private func startPairing() {
        guard canInteract else { return }
        let text = pairInvite.trimmingCharacters(in: .whitespacesAndNewlines)
        var note = pairName.trimmingCharacters(in: .whitespacesAndNewlines)
        if note.isEmpty {
            note = PairingFormat.defaultMacName
            pairName = note
        }
        guard !text.isEmpty else {
            setBanner("请粘贴或导入电脑的配对邀请", tone: .warn)
            return
        }
        if text.hasPrefix("VC1|") {
            setBanner("这是临时通话邀请（VC1），请在「临时连接」页使用", tone: .warn)
            return
        }
        guard text.hasPrefix("VCP2|") else {
            setBanner("配对邀请无效，请确认以 VCP2| 开头", tone: .warn)
            return
        }
        activePairName = note
        setBanner("", tone: .neutral)
        pairing.join(invitation: text, name: note, repairing: repair)
        if pairing.busy {
            pairInvite = ""
        } else if !pairing.status.isEmpty {
            setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
        }
    }

    private func startPairedCall(_ peer: PairingController.Peer) {
        guard canInteract, scenePhase == .active, pendingForgetPeer == nil else { return }
        setBanner("", tone: .neutral)
        if call.startPaired(peerID: peer.id, pairing: pairing) {
            tempInvite = ""
            pairInvite = ""
        } else {
            setBanner(call.message, tone: .warn)
        }
    }

    private func startTempCall() {
        guard canInteract else { return }
        let text = tempInvite.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            setBanner("请粘贴或导入一次性临时邀请（VC1）", tone: .warn)
            return
        }
        if text.hasPrefix("VCP2|") {
            setBanner("这是配对邀请（VCP2），请在「配对电脑」页使用", tone: .warn)
            return
        }
        guard text.hasPrefix("VC1|") else {
            setBanner("临时通话邀请无效，请确认以 VC1| 开头", tone: .warn)
            return
        }
        pendingForgetPeer = nil
        cancelDecoding()
        setBanner("", tone: .neutral)
        call.start(text)
        if call.phase != .idle {
            tempInvite = ""
            pairInvite = ""
        } else if !call.message.isEmpty {
            setBanner(call.message, tone: PairingFormat.classifyTone(call.message))
        }
    }

    private func cleanupForBackgroundOrLock() {
        scan = nil
        repair = nil
        phone.end()
        pendingForgetPeer = nil
        cancelDecoding()
        pairInvite = ""
        tempInvite = ""
        if pairing.busy {
            pairing.cancel()
        }
        if call.phase != .idle {
            call.stop("已挂断")
        }
    }
}

#endif
