#if os(macOS)
import AppKit
import SwiftUI

// A view retains only the capabilities of its original call. Invalidation
// removes the closures as well as the drafts, even if a view outlives the call.
@MainActor final class AssistantSession: ObservableObject {
    struct Actions {
        let ring: () -> Void
        let voice: (String) -> Void
        let board: (Data) -> Void
        let hangup: () -> Void
        let stopPlayback: () -> Void
    }
    let id: UUID
    let wholeScreen: Bool
    let draft = NativeBoardDraft()
    private var actions: Actions?
    @Published private(set) var busy = false
    @Published private(set) var status = ""
    @Published private(set) var text = ""
    var message: String { text.trimmingCharacters(in: .whitespacesAndNewlines) }

    init(id: UUID, wholeScreen: Bool, actions: Actions) {
        self.id = id
        self.wholeScreen = wholeScreen
        self.actions = actions
    }
    func edit(_ value: String) {
        guard actions != nil else { return }
        text = value.prefixUTF16(300).replacingOccurrences(of: "\0", with: "")
    }
    func update(_ status: String, busy: Bool) {
        guard actions != nil else { return }
        self.status = status
        self.busy = busy
    }
    private func submit(_ action: (Actions) -> Void) {
        guard !busy, let actions else { return }
        update("正在发送", busy: true)
        action(actions)
    }
    func ring() { submit { $0.ring() } }
    func speak() {
        let value = message
        guard !value.isEmpty, value.utf16.count <= 300 else { return }
        submit { $0.voice(value) }
    }
    func sendBoard(_ data: Data) {
        guard let current = try? draft.sendable().encoded(), current == data else { return }
        submit { $0.board(data) }
    }
    func hangup() { actions?.hangup() }
    func stopPlayback() { actions?.stopPlayback() }
    func invalidate() {
        actions = nil
        text = ""
        status = ""
        busy = true
        draft.reset()
    }
}

private enum AssistantTab { case compact, voice, board, tasks }

@MainActor private final class AssistantState: ObservableObject {
    @Published var tab: AssistantTab = .compact
    @Published var active: AssistantSession?
    var tasks = AnyView(EmptyView())
    var resize: (() -> Void)?
    var fold: (() -> Void)?
    func select(_ next: AssistantTab) {
        tab = next
        resize?()
    }
}

private struct AssistantControls: View {
    @AppStorage(ReplyVoices.key) private var replyVoice = ""
    @ObservedObject var state: AssistantState
    @ObservedObject var session: AssistantSession
    let palette: StudioPalette

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if session.wholeScreen {
                Text("正在共享整个显示器，手机可能看到正在编辑的草稿")
                    .font(.callout).foregroundStyle(palette.semanticWarn)
            }
            HStack {
                Button("响铃") { session.ring() }
                    .accessibilityIdentifier("响铃").disabled(session.busy)
                    .help("让手机播放两声提示音")
                Button("语音回复") { state.select(.voice) }.accessibilityIdentifier("语音回复")
                Button("画板回复") { state.select(.board) }.accessibilityIdentifier("画板回复")
                Button("定时任务") { state.select(.tasks) }.accessibilityIdentifier("定时任务")
                Spacer()
                Button("挂断", role: .destructive) { session.hangup() }
                    .accessibilityIdentifier("挂断").tint(palette.semanticDanger)
            }
            HStack {
                Text(session.status.isEmpty ? "已接通" : session.status)
                    .font(.callout).foregroundStyle(palette.textSecondary)
                    .accessibilityIdentifier("回复状态")
                Spacer()
                Button("停止手机播放") { session.stopPlayback() }
                    .controlSize(.small).accessibilityIdentifier("停止手机播放")
            }
            if state.tab == .voice {
                Divider()
                Text(NaturalVoice(rawValue: replyVoice).map { "微软" + $0.title + " · 发送的文字会交给微软在线合成" } ?? "离线朗读 · 在「画面与声音」可选微软晓晓或晓伊")
                    .font(.callout).foregroundStyle(palette.textSecondary)
                TextEditor(text: Binding(get: { session.text }, set: { session.edit($0) }))
                    .font(.body).padding(5).frame(height: 120)
                    .background(palette.bgSurfaceAlt, in: RoundedRectangle(cornerRadius: 10))
                    .accessibilityLabel("语音回复内容").accessibilityIdentifier("语音回复内容")
                HStack {
                    Text("\(session.text.utf16.count) / 300").monospacedDigit().foregroundStyle(palette.textSecondary)
                    Spacer()
                    Button("发送语音") { session.speak() }
                        .buttonStyle(.borderedProminent).accessibilityIdentifier("发送语音")
                        .disabled(session.busy || session.message.isEmpty)
                }
            } else if state.tab == .board {
                Divider()
                NativeBoardEditor(draft: session.draft, busy: session.busy, send: session.sendBoard)
            }
        }
    }
}

// Both windows operate on the same call-bound session. Only their selected
// tab is local, so an inline action never opens or resizes a floating panel.
private struct InlineAssistant<Tasks: View, Pending: View>: View {
    @ObservedObject var source: AssistantState
    @StateObject private var tabs = AssistantState()
    @Environment(\.colorScheme) private var scheme
    let tasks: Tasks
    let pending: Pending

    var body: some View {
        if let session = source.active {
            AssistantControls(state: tabs, session: session, palette: StudioPalette(scheme))
                .id(session.id)
            if tabs.tab == .tasks {
                tasks.frame(height: 480)
            }
        } else {
            pending
        }
    }
}

private struct AssistantContent: View {
    @ObservedObject var state: AssistantState
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let palette = StudioPalette(scheme)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("通话助手").font(.headline)
                Spacer()
                Button { state.fold?() } label: {
                    Image(systemName: "xmark.circle.fill").font(.title3)
                }
                .buttonStyle(.plain).accessibilityLabel("收起通话助手")
                .accessibilityIdentifier("收起通话助手")
            }
            if let session = state.active {
                AssistantControls(state: state, session: session, palette: palette).id(session.id)
            } else {
                HStack {
                    ForEach(["响铃", "语音回复", "画板回复"], id: \.self) { name in
                        Button(name) {}.accessibilityIdentifier(name).disabled(true)
                    }
                    Button("定时任务") { state.select(.tasks) }.accessibilityIdentifier("定时任务")
                    Spacer()
                    Button("挂断") {}.accessibilityIdentifier("挂断").disabled(true)
                }
                Text("待机中，可管理定时任务。通话接通后可回复手机。")
                    .font(.callout).foregroundStyle(palette.textSecondary)
            }
            if state.tab == .tasks {
                Divider()
                state.tasks.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer(minLength: 0)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .tint(palette.accentPrimary)
        .background(palette.bgSurface)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(palette.borderDefault))
        .accessibilityElement(children: .contain).accessibilityIdentifier("通话助手")
    }
}

private final class AssistantPanel: NSPanel {
    var fold: (() -> Void)?
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { fold?() }
    override func performClose(_ sender: Any?) { fold?() }
    override func sendEvent(_ event: NSEvent) {
        if event.type == .keyDown, event.keyCode == 53, attachedSheet == nil {
            fold?()
            return
        }
        super.sendEvent(event)
    }
}

// Keep Floating.swift's click threshold, first click handling and cross-space
// placement, but use ordinary event delivery so a drag cannot stall call cleanup.
private final class AssistantOrb: NSButton {
    private var start = NSPoint.zero, origin = NSPoint.zero
    private var dragging = false
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) {
        start = NSEvent.mouseLocation
        origin = window?.frame.origin ?? .zero
        dragging = false
    }
    override func mouseDragged(with event: NSEvent) {
        let point = NSEvent.mouseLocation
        let dx = point.x - start.x, dy = point.y - start.y
        guard let window, dragging || hypot(dx, dy) > 4 else { return }
        dragging = true
        let screen = NSScreen.screens.first(where: { $0.frame.contains(point) }) ?? window.screen
        guard let bounds = screen?.visibleFrame else { return }
        let x = max(bounds.minX, min(bounds.maxX - window.frame.width, origin.x + dx))
        let y = max(bounds.minY, min(bounds.maxY - window.frame.height, origin.y + dy))
        window.setFrameOrigin(NSPoint(x: x, y: y))
    }
    override func mouseUp(with event: NSEvent) {
        guard dragging else { performClick(nil); return }
        dragging = false
        guard let window, let bounds = window.screen?.visibleFrame else { return }
        let x = window.frame.midX > bounds.midX ? bounds.maxX - window.frame.width - 16 : bounds.minX + 16
        window.setFrameOrigin(NSPoint(x: x, y: window.frame.minY))
    }
}

@MainActor final class NativeAssistant: NSObject, ObservableObject {
    private let state = AssistantState()
    private var orb: AssistantPanel?
    private var panel: AssistantPanel?
    private var unread = false
    var active: AssistantSession? { state.active }

    func inline<Tasks: View, Pending: View>(tasks: Tasks, @ViewBuilder pending: () -> Pending) -> some View {
        InlineAssistant(source: state, tasks: tasks, pending: pending())
    }

    func bind(session: UUID, wholeScreen: Bool, ring: @escaping () -> Void,
              voice: @escaping (String) -> Void, board: @escaping (Data) -> Void,
              hangup: @escaping () -> Void, stopPlayback: @escaping () -> Void) {
        if let previous = active { end(session: previous.id) }
        state.active = AssistantSession(id: session, wholeScreen: wholeScreen,
            actions: .init(ring: ring, voice: voice, board: board, hangup: hangup, stopPlayback: stopPlayback))
    }
    func update(session: UUID, status: String, busy: Bool) {
        guard let active, active.id == session else { return }
        active.update(status, busy: busy)
    }
    func end(session: UUID) {
        guard let active, active.id == session else { return }
        if state.tab != .tasks {
            panel?.makeFirstResponder(nil)
            state.select(.compact)
        }
        active.invalidate()
        state.active = nil
    }

    func update(unread: Bool) {
        self.unread = unread
        guard let button = orb?.contentView as? AssistantOrb else { return }
        button.layer?.backgroundColor = unread
            ? NSColor(srgbRed: 1, green: 189/255, blue: 82/255, alpha: 1).cgColor
            : NSColor(srgbRed: 117/255, green: 245/255, blue: 194/255, alpha: 1).cgColor
        let label = unread ? "通话悬浮球 · 有未读任务结果" : "通话悬浮球"
        button.setAccessibilityLabel(label)
        button.toolTip = label + " · 点击展开或收起，拖动左右停靠"
    }

    func show(tasks: AnyView) {
        guard orb == nil, let screen = NSScreen.main else { return }
        let ball = AssistantPanel(contentRect: NSRect(x: 0, y: 0, width: 64, height: 64),
            styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        let tools = AssistantPanel(contentRect: .zero, styleMask: [.borderless], backing: .buffered, defer: false)
        orb = ball
        panel = tools
        state.tasks = tasks
        state.resize = { [weak self] in self?.placePanel() }
        state.fold = { [weak self] in self?.fold() }
        for window in [ball, tools] {
            window.isOpaque = false
            window.backgroundColor = .clear
            window.level = .floating
            window.hidesOnDeactivate = false
            window.hasShadow = true
            window.isReleasedWhenClosed = false
            window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            window.fold = state.fold
        }
        ball.title = "通话悬浮球"
        tools.title = "通话助手"
        let button = AssistantOrb(frame: NSRect(origin: .zero, size: ball.frame.size))
        button.title = ""
        button.isBordered = false
        button.wantsLayer = true
        button.layer?.cornerRadius = 32
        button.layer?.borderColor = NSColor.white.withAlphaComponent(0.8).cgColor
        button.layer?.borderWidth = 2
        button.image = NSImage(systemSymbolName: "ellipsis.bubble.fill", accessibilityDescription: "通话悬浮球")?
            .withSymbolConfiguration(.init(pointSize: 30, weight: .medium))
        button.imagePosition = .imageOnly
        button.contentTintColor = NSColor(srgbRed: 0.05, green: 0.2, blue: 0.19, alpha: 1)
        button.setAccessibilityIdentifier("通话悬浮球")
        button.target = self
        button.action = #selector(toggle)
        ball.contentView = button
        update(unread: unread)
        placeBall(screen)
        NotificationCenter.default.addObserver(self, selector: #selector(placePanel),
            name: NSWindow.didMoveNotification, object: ball)
        NotificationCenter.default.addObserver(self, selector: #selector(screensChanged),
            name: NSApplication.didChangeScreenParametersNotification, object: nil)
        ball.orderFrontRegardless()
    }

    func hide() {
        fold()
        NotificationCenter.default.removeObserver(self)
        orb?.close()
        panel?.close()
        panel?.contentView = nil
        panel = nil
        orb = nil
        state.tasks = AnyView(EmptyView())
        state.resize = nil
        state.fold = nil
    }
    private func fold() {
        active?.draft.finish(cancel: true)
        panel?.orderOut(nil)
    }
    @objc private func toggle() {
        guard let panel else { return }
        if panel.isVisible { fold(); return }
        placePanel()
        if panel.contentView as? NSHostingView<AssistantContent> == nil {
            panel.contentView = NSHostingView(rootView: AssistantContent(state: state))
        }
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }
    private func placeBall(_ screen: NSScreen) {
        let bounds = screen.visibleFrame
        orb?.setFrameOrigin(NSPoint(x: bounds.maxX - 80, y: bounds.midY + 48))
    }
    @objc private func screensChanged() {
        if let screen = NSScreen.main { placeBall(screen); placePanel() }
    }
    @objc private func placePanel() {
        guard let orb, let panel, let bounds = (orb.screen ?? NSScreen.main)?.visibleFrame else { return }
        let preferred: CGFloat
        switch state.tab {
        case .compact: preferred = 192
        case .voice: preferred = 396
        case .board: preferred = 684
        case .tasks: preferred = 720
        }
        let width = min(state.tab == .tasks ? 568 : 476, max(1, bounds.width - 100))
        let height = min(preferred, max(1, bounds.height - 24))
        let left = orb.frame.midX > bounds.midX
        let x = left ? orb.frame.minX - width - 10 : orb.frame.maxX + 10
        let y = max(bounds.minY + 10, min(bounds.maxY - 10, orb.frame.midY + 100) - height)
        panel.setFrame(NSRect(x: max(bounds.minX, min(x, bounds.maxX - width)), y: y, width: width, height: height),
                       display: true)
    }
}
#endif
