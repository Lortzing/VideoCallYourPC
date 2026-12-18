import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import PhotosUI
import UIKit
#endif

@main struct VideoCall: App {
    var body: some Scene {
        #if os(macOS)
        Window("VideoCallYourPC", id: "call") {
            MacControlCenterView()
                .frame(minWidth: 740, minHeight: 540)
        }
        .defaultSize(width: 860, height: 620)
        #else
        WindowGroup {
            IOSRootView()
        }
        #endif
    }
}

// MARK: - macOS 控制中心

#if os(macOS)

struct MacControlCenterView: View {
    @StateObject private var call = Call()
    @StateObject private var pairing = PairingController()
    @Environment(\.colorScheme) private var colorScheme

    @State private var selection: MacSection? = .trusted
    @State private var addresses: [LocalAddress] = []
    @State private var pairAddress = ""
    @State private var pairName = PairingFormat.defaultPhoneName
    @State private var activePairName = PairingFormat.defaultPhoneName
    @State private var pairingStartedAt: Date?
    @State private var pairingClipboardVersion: Int?
    @State private var pairCopied = false

    @State private var tempAddress = ""
    @State private var tempCopied = false
    @State private var pendingRevokePeer: PairingController.Peer?

    private var palette: StudioPalette { StudioPalette(colorScheme) }

    var body: some View {
        NavigationSplitView {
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

                List(MacSection.allCases, selection: $selection) { section in
                    HStack(spacing: 8) {
                        Label(section.title, systemImage: section.systemImage)
                        Spacer()
                        sidebarAccessory(for: section)
                    }
                    .tag(section)
                }
                .listStyle(.sidebar)

                Divider()

                sidebarFooter
            }
            .navigationSplitViewColumnWidth(min: 204, ideal: 226, max: 260)
        } detail: {
            detailContent
        }
        .onAppear {
            pairing.refresh()
            refreshAddresses(keepManual: true)
        }
        .onDisappear {
            cleanupForSystemEvent()
        }
        .onChange(of: selection) { previous, next in
            if previous == .pair && next != .pair && pairing.busy {
                cancelPairing()
            }
            if next == .pair || next == .temp {
                refreshAddresses(keepManual: true)
            }
        }
        .onChange(of: pairing.busy) { wasBusy, isBusy in
            if isBusy {
                pairingStartedAt = Date()
            } else {
                pairingStartedAt = nil
                clearPairingClipboard()
                if wasBusy && pairing.status == PairingFormat.pairedSuccessStatus {
                    selection = .trusted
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
                pairing.remove(id: peer.id)
                pendingRevokePeer = nil
            }
            Button("取消", role: .cancel) {
                pendingRevokePeer = nil
            }
        } message: { peer in
            Text("撤销「\(peer.name)」后将立即从本机可信列表中移除，且普通配对不能恢复该记录。")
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
                pairing.refresh()
            }
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch selection ?? .trusted {
        case .trusted:
            MacTrustedDevicesView(
                pairing: pairing,
                callActive: call.phase != .idle,
                palette: palette,
                onRefresh: { pairing.refresh() },
                onGoPair: { selection = .pair },
                onGoTemp: { selection = .temp },
                onRequestRevoke: { peer in pendingRevokePeer = peer }
            )
        case .pair:
            MacPairingView(
                pairing: pairing,
                address: $pairAddress,
                peerName: $pairName,
                addresses: addresses,
                activePairName: activePairName,
                pairingStartedAt: pairingStartedAt,
                copiedFeedback: pairCopied,
                callActive: call.phase != .idle,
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
                pairingBusy: pairing.busy,
                copiedFeedback: tempCopied,
                palette: palette,
                onRefreshAddresses: { refreshAddresses(keepManual: false) },
                onStartHost: startTempHost,
                onCopyInvitation: copyTempInvitation,
                onAccept: { call.accept() },
                onStop: { call.stop() },
                onGoPair: { selection = .pair }
            )
        }
    }

    @ViewBuilder
    private func sidebarAccessory(for section: MacSection) -> some View {
        switch section {
        case .trusted:
            if !pairing.peers.isEmpty {
                Text("\(pairing.peers.count)")
                    .font(.caption2.weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(palette.textSecondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(palette.bgSurfaceAlt))
            }
        case .pair:
            if pairing.busy {
                Circle()
                    .fill(palette.accentPrimary)
                    .frame(width: 7, height: 7)
            }
        case .temp:
            if call.phase != .idle {
                Circle()
                    .fill(call.phase == .ringing ? palette.semanticWarn : palette.accentPrimary)
                    .frame(width: 7, height: 7)
            }
        }
    }

    private var sidebarFooter: some View {
        let stateInfo = currentSidebarStatus
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 7) {
                Circle()
                    .fill(stateInfo.color)
                    .frame(width: 7, height: 7)
                Text(stateInfo.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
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
        if call.phase == .sharing {
            return ("正在共享主屏幕（VC1）", palette.accentPrimary)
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
        if !keepManual {
            if !addresses.contains(where: { $0.address == pairAddress }) { pairAddress = "" }
            if !addresses.contains(where: { $0.address == tempAddress }) { tempAddress = "" }
        }
    }

    private func startPairingListen() {
        guard call.phase == .idle, !pairing.busy else { return }
        var note = pairName.trimmingCharacters(in: .whitespacesAndNewlines)
        if note.isEmpty {
            note = PairingFormat.defaultPhoneName
            pairName = note
        }
        let targetAddress = pairAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        activePairName = note
        clearPairingClipboard()
        pairing.listen(address: targetAddress, name: note)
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
        guard !pairing.busy, call.phase == .idle else { return }
        tempCopied = false
        clearPairingClipboard()
        call.start(tempAddress.trimmingCharacters(in: .whitespacesAndNewlines), host: true)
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
        clearPairingClipboard()
        if pairing.busy {
            pairing.cancel()
        }
        if call.phase != .idle {
            call.stop()
        }
    }
}

#endif

// MARK: - iOS 应用外壳

#if os(iOS)

struct IOSRootView: View {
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
    @State private var pendingForgetPeer: PairingController.Peer?

    private var palette: StudioPalette { StudioPalette(colorScheme) }
    private var canInteract: Bool { call.phase == .idle && !decoding && !pairing.busy }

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
            pairing.refresh()
        }
        .onDisappear {
            cleanupForBackgroundOrLock()
        }
        .onChange(of: pickedPhoto) { _, item in
            handlePickedPhoto(item)
        }
        .onChange(of: pairing.busy) { wasBusy, isBusy in
            if isBusy {
                pairInvite = ""
                setBanner("", tone: .neutral)
            } else if wasBusy {
                if pairing.status == PairingFormat.pairedSuccessStatus {
                    activeTab = .home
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
        .onChange(of: call.phase) { previous, next in
            if previous != .idle && next == .idle && !call.message.isEmpty {
                setBanner(call.message, tone: PairingFormat.classifyTone(call.message))
            }
        }
        .onChange(of: scenePhase) { _, next in
            if next == .background {
                cleanupForBackgroundOrLock()
            } else if next == .active && !pairing.busy && call.phase == .idle {
                pairing.refresh()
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
                pairing.remove(id: peer.id)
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
                            IOSHomeTabView(
                                peers: pairing.peers,
                                palette: palette,
                                onGoPair: { selectTab(.pair) },
                                onGoTemp: { selectTab(.temp) },
                                onRequestForget: { peer in pendingForgetPeer = peer }
                            )
                        case .pair:
                            IOSPairingTabView(
                                pairing: pairing,
                                pairName: $pairName,
                                pairInvite: $pairInvite,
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
                switch kind {
                case .pairing(let text):
                    activeTab = .pair
                    tempInvite = ""
                    ensureDefaultPairName()
                    pairInvite = text
                    setBanner("已识别配对邀请（VCP2），请确认备注后点击「开始配对」", tone: .accent)
                case .temporary(let text):
                    activeTab = .temp
                    pairInvite = ""
                    tempInvite = text
                    setBanner("已识别一次性临时邀请（VC1），请确认后点击「发起临时直连」", tone: .accent)
                }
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
        pairing.join(invitation: text, name: note)
        if pairing.busy {
            pairInvite = ""
        } else if !pairing.status.isEmpty {
            setBanner(pairing.status, tone: PairingFormat.classifyTone(pairing.status))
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
