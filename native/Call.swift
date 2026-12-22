import SwiftUI
#if os(macOS)
import ScreenCaptureKit
import CoreImage

// Persist a display UUID, never a reusable numeric display ID or screen title.
@MainActor struct ShareDisplay: Identifiable, Equatable {
    let id: String
    let number: CGDirectDisplayID
    let name: String
    static func key(_ number: CGDirectDisplayID) -> String? {
        guard let uuid = CGDisplayCreateUUIDFromDisplayID(number)?.takeRetainedValue() else { return nil }
        return CFUUIDCreateString(nil, uuid) as String
    }
    static var choices: [Self] {
        let attached = NSScreen.screens.enumerated().compactMap { index, screen -> Self? in
            guard let number = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? UInt32,
                  let key = key(number) else { return nil }
            return Self(id: key, number: number, name: "显示器 " + String(index + 1) + " · " + screen.localizedName)
        }
        // Identical/ambiguous IDs cannot represent a persistent selection.
        let unique = attached.filter { item in attached.filter { $0.id == item.id }.count == 1 }
        return [Self(id: "main", number: CGMainDisplayID(), name: "主屏幕")] + unique
    }
    var valid: Bool {
        CGDisplayIsActive(number) != 0 && CGDisplayIsAsleep(number) == 0 && (id == "main" ? number == CGMainDisplayID() : Self.key(number) == id)
    }
}

// One observer per explicit manual answer. Consume the result only while the
// same verified incoming channel is still ringing. Never fall back to a display.
private final class WindowChoice: NSObject, SCContentSharingPickerObserver {
    @MainActor var completion: ((SCContentFilter?) -> Void)?
    @MainActor func present() {
        let picker = SCContentSharingPicker.shared
        var settings = SCContentSharingPickerConfiguration()
        settings.allowedPickerModes = [.singleWindow]
        settings.allowsChangingSelectedContent = false
        picker.defaultConfiguration = settings
        picker.add(self)
        picker.isActive = true
        picker.present(using: .window)
    }
    @MainActor func cancel() {
        completion = nil
        let picker = SCContentSharingPicker.shared
        picker.remove(self)
        picker.isActive = false
    }
    func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        Task { @MainActor in self.completion?(nil) }
    }
    func contentSharingPicker(_ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?) {
        guard stream == nil else { return }
        Task { @MainActor in self.completion?(filter.style == .window ? filter : nil) }
    }
    func contentSharingPickerStartDidFailWithError(_ error: Error) {
        Task { @MainActor in self.completion?(nil) }
    }
}
#else
import UIKit

// Allow one complete active display interval after SwiftUI applies content.
// A local receipt cannot establish that a human saw the physical screen.
@MainActor final class DisplayInterval: NSObject {
    private var link: CADisplayLink?
    private var next = false
    private var complete: (() -> Void)?
    func afterRefresh(_ action: @escaping () -> Void) {
        guard link == nil else { return }
        let timer = CADisplayLink(target: self, selector: #selector(refresh(_:)))
        next = false
        link = timer
        complete = action
        timer.add(to: .main, forMode: .common)
    }
    func cancel() {
        link?.invalidate()
        link = nil
        complete = nil
    }
    @objc private func refresh(_ timer: CADisplayLink) {
        guard timer === link else { timer.invalidate(); return }
        guard UIApplication.shared.applicationState == .active else { next = false; return }
        guard next else { next = true; return }
        let action = complete
        cancel()
        action?()
    }
}
#endif

extension Link: ScreenConnection {}

// One attempt owns its signaling lease until the media connection is closed.
// The ordinary VC1 invitation path does not implement or use this interface.
@MainActor protocol PairedScreenAttempt: AnyObject {
    var isCurrent: Bool { get }
    func connect() async throws -> ScreenConnection
    func validate() async throws
    func cancel()
    func release() async -> Bool
    func failureMessage(_ error: Error) -> String
    func firstDisplay()
    #if os(macOS)
    var automatic: Bool { get }
    var cleanupFailed: Bool { get }
    func authorizeScreen(unlocked: Bool, permitted: Bool) -> Bool
    func monitorGrant() -> Bool
    #endif
}

extension PairedScreenAttempt {
    func firstDisplay() {}
}

#if os(macOS)
extension PairedScreenAttempt {
    var automatic: Bool { false }
    var cleanupFailed: Bool { false }
    func authorizeScreen(unlocked: Bool, permitted: Bool) -> Bool { false }
    func monitorGrant() -> Bool { true }
}
#endif

@MainActor final class Call: ObservableObject {
    enum Phase { case idle, connecting, waiting, ringing, sharing }
    @Published private(set) var diagnostics = CallDiagnostics()
    @Published var phase = Phase.idle
    @Published var message = "尚未连接"
    @Published var invitation = ""
    @Published private(set) var pairedPeerID: String?
    var available: Bool { phase == .idle && !releasing }
    @Published private(set) var paused = false
    #if os(macOS)
    @Published private(set) var waitingIDs = Set<String>()
    func setPaused(_ value: Bool) {
        paused = value
        if value { stop("已暂停接收所有来电") }
        else if available { message = "可以重新开启待机" }
    }
    #endif
    private var pendingStops: [Task<Bool,Never>] = []
    func waitForCapture(_ task: Task<Bool,Never>) { pendingStops.append(task) }
    private var current: ScreenConnection?
    weak var endpoint: (any ToolEndpoint)?
    private var tools: ToolPipe?
    #if os(macOS)
    private(set) var captureFilter: SCContentFilter?
    private var plan = VideoPlan()
    @Published private(set) var video = VideoPreference.load()
    private var phoneVideo: VideoPreference?
    func applyPhoneVideo(_ request: VideoPreference, fields: UInt8) {
        guard phase == .sharing, receivedFirstAck else { return }
        video = video.applying(request, fields: fields, previous: phoneVideo, defaults: .load())
        phoneVideo = request
        plan.preference = video
    }
    func setVideo(side: Int? = nil, fps: Int? = nil) {
        let prior = VideoPreference.load()
        VideoPreference(side: side ?? prior.side, fps: fps ?? prior.fps).save()
        video = VideoPreference(side: side ?? video.side, fps: fps ?? video.fps)
        plan.preference = video
    }
    var targetSummary: String { "长边最多 " + String(plan.side) + " px · 目标 " + String(plan.fps) + " 帧/秒" }
    @Published private(set) var displayKey = UserDefaults.standard.string(forKey: "video.display") ?? "main"
    var preferredDisplay: ShareDisplay? { ShareDisplay.choices.first { $0.id == displayKey } }
    var answerTitle: String { "接听并共享" + (preferredDisplay?.name ?? "（显示器不可用）") }
    // Only the Mac confirmation button receives this scope. Automatic
    // admission always starts on main, regardless of manual preferences.
    private(set) var displaySession: UUID?
    @Published private(set) var activeDisplay: ShareDisplay?
    @Published private(set) var pendingDisplay: ShareDisplay?
    var sourceAudioActive: () -> Bool = { false }
    var canChooseDisplay: Bool {
        if phase != .sharing { return !checkingAnswer && windowChoice == nil && !releasing }
        return activeDisplay != nil && pendingDisplay == nil && receivedFirstAck && !reconnecting &&
            !sharingWindow && !sourceAudioActive()
    }
    private func rememberDisplay(_ display: ShareDisplay) {
        displayKey = display.id
        UserDefaults.standard.set(display.id, forKey: "video.display")
    }
    func chooseDisplay(_ display: ShareDisplay) {
        guard phase != .sharing, canChooseDisplay, display.valid, ShareDisplay.choices.contains(display) else { return }
        rememberDisplay(display)
    }
    func confirmSwitch(_ display: ShareDisplay, session: UUID) {
        guard phase == .sharing, displaySession == session, canChooseDisplay,
              let link = current, authorized(link), !link.recovering, unlocked(),
              display.valid, ShareDisplay.choices.contains(display) else { return }
        pendingDisplay = display
    }
    private var sentAt: UInt64 = 0
    private(set) var phoneInBackground = false
    private var sentSize = 0
    private var sentCompressed = false
    private var allowH264 = false
    func enableH264() { if receivedFirstAck && phase == .sharing { allowH264 = true } }
    #if !RTC_PEER_LOOP
    private var feed: ScreenFeed?
    #endif
    #endif

    private func startTools(_ link: ScreenConnection) {
        guard let endpoint, tools == nil, authorized(link), phase == .sharing else { return }
        let pipe = ToolPipe(endpoint, link: link, allowed: { [weak self] in
            self?.phase == .sharing && self?.authorized(link) == true
        }, failure: { [weak self] in self?.mediaEnded(link, reason: "通话消息传输失败") })
        tools = pipe
        #if os(macOS)
        endpoint.begin(pipe, peer: pairedPeerID, automatic: automaticallyAnswered, window: sharingWindow)
        #else
        endpoint.begin(pipe, peer: pairedPeerID, automatic: false, window: false)
        #endif
    }
    private var deadline: Task<Void,Never>?
    private var paired: PairedScreenAttempt?
    private var opening: Task<Void,Never>?
    private var pairingWatch: Task<Void,Never>?
    @Published private(set) var releasing = false
    @Published private(set) var reconnecting = false
    var status: String { reconnecting ? "直连中断，正在恢复（最多 8 秒）" : message }
    private(set) var offlineUnconfirmed = false
    private func authorized(_ link: ScreenConnection) -> Bool {
        current === link && paired?.isCurrent != false && link.isAuthorized
    }
    #if os(iOS)
    @Published var image: UIImage?
    private let receipt = FrameReceipt()
    private let display = DisplayInterval()
    func imageApplied(_ frame: UIImage) {
        guard frame === image, receipt.isPending(frame), current != nil else { return }
        display.afterRefresh { [weak self] in
            guard let self, self.image === frame else { return }
            self.receipt.applied(frame)
        }
    }
    #endif

    private func clearInvitation() {
        #if os(macOS)
        if let version = clipboardVersion, NSPasteboard.general.changeCount == version {
            NSPasteboard.general.clearContents()
        }
        clipboardVersion = nil
        #endif
        invitation = ""
    }

    #if os(macOS)
    var returnToStandby: (() -> Void)?
    private var restartPending = false
    private var localSourceValid: (() -> Bool)?
    // An explicit local foreground click witnesses this console session.
    // Lock, sleep and user switching invalidate that witness via stop().
    private var witnessedConsole = false
    func witnessStandby() {
        witnessedConsole = NSApp.isActive && NSApp.keyWindow != nil
    }
    private func canWaitAgain() -> Bool {
        #if RTC_PEER_LOOP
        return true
        #else
        return unlocked() && CGPreflightScreenCaptureAccess()
        #endif
    }
    #endif

    func stop(_ reason: String = "通话已结束", transportEnded: Bool = false) {
        #if os(macOS)
        windowChoice?.cancel()
        windowChoice = nil
        sharingWindow = false
        pendingDisplay = nil
        displaySession = nil
        activeDisplay = nil
        phoneVideo = nil
        video = .load()
        restartPending = transportEnded && localSourceValid?() != false && automaticallyAnswered && receivedFirstAck &&
            returnToStandby != nil && paired?.monitorGrant() == true && canWaitAgain()
        if !restartPending { returnToStandby = nil; witnessedConsole = false }
        #endif
        guard !releasing else { return }
        if let tools { tools.close() }
        else { endpoint?.end() }
        tools = nil
        #if os(macOS)
        #if !RTC_PEER_LOOP
        if let feed { waitForCapture(feed.stop()) }
        feed = nil
        #endif
        allowH264 = false
        localSourceValid = nil
        captureFilter = nil
        #endif
        deadline?.cancel()
        pairingWatch?.cancel()
        pairingWatch = nil
        reconnecting = false
        let setup = opening
        opening = nil
        setup?.cancel()
        current?.close()
        current = nil
        if paired != nil || !pendingStops.isEmpty {
            let attempt = paired
            let stops = pendingStops
            pendingStops = []
            paired = nil
            releasing = true
            attempt?.cancel()
            Task {
                // Even a transport that completes late must close its media first.
                await setup?.value
                var stopped = true
                for task in stops where !(await task.value) { stopped = false }
                offlineUnconfirmed = await attempt?.release() == false
                releasing = false
                if !stopped { message += " · 未确认采集已停止，请检查系统共享状态" }
                if offlineUnconfirmed { message += " · 未确认待机下线，等待租约到期" }
                #if os(macOS)
                if attempt?.cleanupFailed == true { message += " · 待机保护未正常关闭，请复核授权" }
                let restart = returnToStandby
                returnToStandby = nil
                let resume = restartPending && stopped && !paused && attempt?.cleanupFailed == false && !offlineUnconfirmed && canWaitAgain()
                restartPending = false
                if resume { restart?() }
                if available { witnessedConsole = false }
                #endif
            }
        }
        #if os(macOS)
        waitingIDs.removeAll()
        checkingAnswer = false
        automaticallyAnswered = false
        frameProgress = .preparing
        receivedFirstAck = false
        phoneInBackground = false
        #endif
        clearInvitation()
        diagnostics.stage = .ended
        phase = .idle
        message = reason
        #if os(iOS)
        display.cancel()
        receipt.cancel()
        image = nil
        #endif
    }

    #if os(macOS)
    enum FrameProgress: Equatable {
        case preparing, sending(UUID), waiting
        var timeoutMessage: String {
            switch self {
            case .preparing: return "Mac 准备下一帧超时，已停止共享"
            case .sending: return "Mac 发送画面超时，已停止共享"
            case .waiting: return "画面已发出，等待手机确认超时，已停止共享"
            }
        }
        mutating func sent(_ token: UUID) -> Bool {
            guard self == .sending(token) else { return false }
            self = .waiting
            return true
        }
    }
    #endif

    private func timeout(_ seconds: UInt64, reason: String? = nil) {
        deadline?.cancel()
        deadline = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: seconds * 1_000_000_000) } catch { return }
            guard let self, !Task.isCancelled else { return }
            #if os(macOS)
            if reason == nil, phase == .sharing, receivedFirstAck {
                stop(frameProgress.timeoutMessage)
                return
            }
            #endif
            stop(reason ?? "直连超时，请检查网络是否可达")
        }
    }

    func start(_ input: String, host: Bool = false) {
        guard !paused else { message = "已暂停接收所有来电"; return }
        guard available else { return }
        pairedPeerID = nil
        guard let invite = try? Invite(input, create:host) else {
            message = "请检查本机 IP 地址或邀请内容"
            return
        }
        diagnostics = CallDiagnostics(.temporary)
        let link = Link(invite,mac:host)
        current = link
        phase = .connecting
        message = "正在建立直连…"
        timeout(15)
        Task {
            do {
                #if os(macOS)
                try await link.listen { _ in
                    guard current === link else { return }
                    invitation = invite.text
                    phase = .waiting
                    message = "等待手机直连 · 邀请两分钟内有效"
                    timeout(120)
                }
                guard current === link else { return }
                clearInvitation()
                timeout(10)
                try await link.authenticate()
                guard current === link else { return }
                #else
                link.connect()
                try await link.authenticate()
                guard current === link else { return }
                #endif
                try await established(link)
            } catch {
                if current === link { stop("直连已关闭或不可达，请检查网络和邀请有效期") }
            }
        }
    }

    // Only call after authenticating the paired peer and opening a direct channel.
    // A new Mac call still requires local acceptance before capture starts.
    func startAuthenticated(_ link: ScreenConnection) {
        guard !paused, available, link.isAuthorized else { link.close(); return }
        pairedPeerID = nil
        current = link
        phase = .connecting
        Task {
            do { try await established(link) }
            catch { if current === link { stop("直连已关闭或不可达，请检查网络和邀请有效期") } }
        }
    }

    @discardableResult
    func startPaired(_ attempt: PairedScreenAttempt, peerID: String? = nil) -> Bool {
        guard !paused, available, attempt.isCurrent else { return false }
        pairedPeerID = peerID
        paired = attempt
        diagnostics = CallDiagnostics(.paired)
        offlineUnconfirmed = false
        phase = .connecting
        #if os(macOS)
        message = attempt.automatic ? "正在待机 · 已授权自动共享主屏幕" : "正在等待已配对手机来电"
        #else
        message = "正在呼叫已配对的 Mac"
        #endif
        // Neither a parked standby request nor a ringing channel necessarily
        // receives another message. Check only the controller's memory here.
        #if os(macOS)
        var waitingForAuto = attempt.automatic
        if let group = attempt as? StandbyGroup {
            waitingIDs = group.selectedIDs
            message = "正在等待所选的 \(waitingIDs.count) 台手机来电"
        }
        #endif
        pairingWatch = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
                guard self?.paired === attempt else { return }
                guard let self else { return }
                #if os(macOS)
                if let group = attempt as? StandbyGroup, current == nil, waitingIDs != group.selectedIDs {
                    waitingIDs = group.selectedIDs
                    message = "仍等待 \(waitingIDs.count) 台手机 · \(group.failedCount) 台未能待机"
                }
                guard attempt.monitorGrant() else {
                    stop("自动接听授权已失效，已停止共享")
                    return
                }
                if current == nil && waitingForAuto && !attempt.automatic {
                    waitingForAuto = false
                    returnToStandby = nil
                    message = "自动接听授权已失效 · 正在等待手动接听"
                }
                #endif
                guard attempt.isCurrent else {
                    stop("配对状态已变化，直连已停止")
                    return
                }
                guard let link = current else { continue }
                if !link.isAuthorized {
                    mediaEnded(link, reason: "直连已结束")
                    return
                }
                if link.recovering {
                    tools?.interrupt(true)
                    reconnecting = true
                    do {
                        try await attempt.validate()
                        guard paired === attempt, authorized(link) else { throw ScreenStreamError.closed }
                        try await link.checkRecovery()
                    } catch {
                        if current === link { stop("直连恢复失败，请重新呼叫") }
                        return
                    }
                }
                if current === link && reconnecting && !link.recovering {
                    reconnecting = false
                    diagnostics.recoveries += 1
                    tools?.interrupt(false)
                }
            }
        }
        opening = Task {
            do {
                try Task.checkCancellation()
                let link = try await attempt.connect()
                guard paired === attempt, attempt.isCurrent, !Task.isCancelled, link.isAuthorized else {
                    link.close()
                    throw ScreenStreamError.closed
                }
                opening = nil
                #if os(macOS)
                if let group = attempt as? StandbyGroup {
                    pairedPeerID = group.selectedID
                    waitingIDs.removeAll()
                }
                #endif
                current = link
                do { try await established(link) }
                catch { mediaEnded(link, reason: "直连已关闭或不可达") }
            } catch {
                if paired === attempt { stop(attempt.failureMessage(error)) }
            }
        }
        return true
    }

    // Both the reader and the sender can observe the same closed transport.
    // Never rearm for a local capture failure on a healthy channel.
    private func mediaEnded(_ link: ScreenConnection, reason: String) {
        guard current === link else { return }
        stop(reason, transportEnded: !link.isAuthorized)
    }

    private func established(_ link: ScreenConnection) async throws {
        guard current === link else { return }
        diagnostics.stage = .direct
        #if os(macOS)
        phase = .ringing
        message = "手机请求查看屏幕"
        timeout(60, reason: "来电已超时，未接听")
        if let attempt = paired, attempt.automatic, !link.recovering {
            // connect() has just revalidated ownership after the signed handoff.
            // The automatic branch must never prompt for system permissions.
            #if RTC_PEER_LOOP
            if attempt.authorizeScreen(unlocked: true, permitted: true) {
                automaticallyAnswered = true
                startSharing()
            }
            #else
            if attempt.authorizeScreen(unlocked: unlocked(), permitted: CGPreflightScreenCaptureAccess()) {
                automaticallyAnswered = true
                beginCapture(link)
            } else {
                message = "自动接听条件未满足，请核对授权后手动接听"
            }
            #endif
        }
        while current === link {
            let reply = try await link.receive()
            if reply.first == 0x31, let tools, current === link, receivedFirstAck {
                try tools.receive(reply, fromPhone: true)
                continue
            }
            guard authorized(link), phase == .sharing, awaitingAck else { throw LinkError.invalid }
            // Background receipts consume an outstanding image or heartbeat, never a display.
            if reply == Data([3]) || reply == Data([4]) {
                guard receivedFirstAck, reply == Data([3]) || phoneInBackground else { throw LinkError.invalid }
                let hidden = reply == Data([3])
                if hidden != phoneInBackground {
                    phoneInBackground = hidden
                    diagnostics.pauseSampling()
                    message = hidden ? "手机已转入后台 · 仍在共享，暂停发送画面" : sharingTitle
                }
                frameProgress = .preparing
                timeout(15)
                continue
            }
            guard !phoneInBackground, reply == Data([2]) else { throw LinkError.invalid }
            frameProgress = .preparing
            let latency = CallDiagnostics.now - sentAt
            plan.observe(ms: latency, bytes: sentSize)
            plan.observeCodec(compressed: sentCompressed, ms: latency, bytes: sentSize)
            diagnostics.latencyJPEG = plan.preferJPEG
            diagnostics.confirmed(size: sentSize, compressed: sentCompressed, candidates: link.selectedTypes)
            if !receivedFirstAck {
                receivedFirstAck = true
                paired?.firstDisplay()
                startTools(link)
                message = (automaticallyAnswered ? "自动接听 · " : "") + sharingTitle + " · 已收到手机首帧确认"
            }
            timeout(15)
        }
        #else
        phase = .waiting
        diagnostics.startViewing()
        message = "等待 Mac 接听…"
        timeout(75, reason: "等待 Mac 接听或首帧超时")
        while current === link {
            let data = try await link.receive()
            if data.first == 0x31, let tools, current === link {
                try tools.receive(data, fromPhone: false)
                continue
            }
            guard authorized(link) else { throw LinkError.invalid }
            let compressed = data.starts(with: Data("VCH1".utf8))
            let frame = try await Task.detached(priority: .userInitiated) {
                try compressed ? ScreenH264.decode(data) : ScreenJPEG.decode(data)
            }.value
            guard authorized(link) else { throw LinkError.invalid }
            diagnostics.decoded += 1
            let decoded = UIImage(cgImage:frame)
            try await receipt.wait(for: decoded) { image = decoded }
            guard authorized(link), image === decoded else { throw LinkError.invalid }
            phase = .sharing
            message = "正在查看 Mac 共享画面"
            timeout(15, reason: "等待 Mac 下一帧超时")
            try await link.send(Data([2]))
            guard authorized(link) else { return }
            diagnostics.confirmed(size: data.count, compressed: compressed, candidates: link.selectedTypes)
            if diagnostics.frames == 1 { paired?.firstDisplay() }
            startTools(link)
        }
        #endif
    }

    #if os(macOS)
    var clipboardVersion: Int?
    private var frameProgress: FrameProgress = .preparing
    private var awaitingAck: Bool { frameProgress != .preparing }
    private(set) var receivedFirstAck = false
    private var checkingAnswer = false
    private var windowChoice: WindowChoice?
    private var sharingWindow = false
    var sharingTitle: String { sharingWindow ? "正在共享指定窗口" : "正在共享" + (activeDisplay?.name ?? "主屏幕") }
    private(set) var automaticallyAnswered = false
    private func unlocked() -> Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String:Any] else { return false }
        guard session[kCGSessionOnConsoleKey as String] as? Bool == true,
              session[kCGSessionLoginDoneKey as String] as? Bool == true,
              CGDisplayIsActive(CGMainDisplayID()) != 0, CGDisplayIsAsleep(CGMainDisplayID()) == 0
        else { return false }
        if let lock = session["CGSSessionScreenIsLocked"] { return (lock as? Bool) == false }
        // Some unlocked desktops omit the key. Require a foreground local
        // action since the last system event in addition to the console checks.
        return witnessedConsole
    }
    func authorizedIncoming() -> ScreenConnection? {
        guard phase == .ringing, let link = current, !link.recovering else { return nil }
        guard authorized(link) else { stop(); return nil }
        return link
    }
    func chooseWindow() {
        guard !checkingAnswer, windowChoice == nil, let link = authorizedIncoming() else { return }
        witnessStandby()
        guard unlocked() else { message = "请先解锁本机"; return }
        let choice = WindowChoice()
        windowChoice = choice
        choice.completion = { [weak self, weak choice] filter in
            guard let self, let choice, self.windowChoice === choice else { return }
            choice.cancel()
            self.windowChoice = nil
            guard self.authorizedIncoming() === link else { return }
            guard let filter else { self.message = "未选择窗口，尚未共享"; return }
            self.accept(window: filter)
        }
        choice.present()
    }

    func accept(window: SCContentFilter? = nil) {
        guard !checkingAnswer, windowChoice == nil, let link = authorizedIncoming() else { return }
        // A picker may still hold the frontmost window when its callback
        // arrives. Preserve the witness from the original local click.
        if window == nil { witnessStandby() }
        let selected = window == nil ? preferredDisplay : nil
        guard window != nil || selected?.valid == true else { message = "所选显示器不可用，请重新选择"; return }
        guard let attempt = paired else { beginCapture(link, window: window, selected: selected); return }
        checkingAnswer = true
        Task {
            do { try await attempt.validate() }
            catch {
                if current === link { stop("配对或连接已变化，未共享屏幕") }
                return
            }
            guard paired === attempt, current === link else { return }
            checkingAnswer = false
            guard authorizedIncoming() === link else { return }
            beginCapture(link, window: window, selected: selected)
        }
    }
    private func startSharing() {
        diagnostics.startViewing()
        plan = VideoPlan()
        plan.preference = video
        phase = .sharing
        frameProgress = .preparing
        receivedFirstAck = false
        phoneInBackground = false
        message = sharingTitle + " · 等待手机首帧确认"
        timeout(15, reason: "未收到手机首帧确认，已停止共享")
    }

    private func transmit(_ data: Data, on link: ScreenConnection, allowed: () -> Bool) async throws {
        guard phase == .sharing, authorized(link), !awaitingAck, allowed() else { throw LinkError.invalid }
        let token = UUID()
        frameProgress = .sending(token)
        if receivedFirstAck { timeout(15) }
        sentSize = data.count
        sentCompressed = data.starts(with: Data("VCH1".utf8))
        sentAt = CallDiagnostics.now
        var denied = false
        do {
            try await link.sendScreen(data) {
                guard current === link, paired?.isCurrent != false, phase == .sharing, allowed()
                else { denied = true; return false }
                return true
            }
            // The receiver may already have acknowledged this frame while sendScreen suspended.
            if current === link, phase == .sharing, frameProgress.sent(token), receivedFirstAck {
                timeout(15)
            }
        } catch {
            if current === link && (denied || !allowed()) { stop("本机已停止共享") }
            else { mediaEnded(link, reason: "画面传输已中断") }
            throw error
        }
    }

    #if RTC_PEER_LOOP
    var syntheticLink: ScreenConnection? { current }
    // Sandbox-only simulated consent. The SDK test never enters beginCapture.
    func sendSyntheticFirstFrame(_ bytes: Data) async throws {
        if phase == .sharing, let link = current, let paired {
            try await paired.validate()
            try await transmit(bytes, on: link) { true }
            return
        }
        guard let attempt = paired, let link = authorizedIncoming() else { throw LinkError.invalid }
        try await attempt.validate()
        guard paired === attempt, authorizedIncoming() === link else { throw LinkError.invalid }
        startSharing()
        try await transmit(bytes, on: link) { true }
    }
    #endif

    private func beginCapture(_ link: ScreenConnection, window: SCContentFilter? = nil, selected: ShareDisplay? = nil) {
        #if RTC_PEER_LOOP
        preconditionFailure("Capture unavailable in loopback")
        #else
        guard window == nil || (!automaticallyAnswered && window?.style == .window) else { stop(); return }
        guard CGPreflightScreenCaptureAccess() || (!automaticallyAnswered && CGRequestScreenCaptureAccess()) else {
            stop("请在系统设置允许录屏，重启应用后再试")
            return
        }
        guard authorized(link), !link.recovering, unlocked() else { if current === link { stop() }; return }
        sharingWindow = window != nil
        let initial = automaticallyAnswered ? ShareDisplay.choices.first : selected
        guard sharingWindow || initial?.valid == true else { stop("所选显示器已不可用"); return }
        displaySession = window == nil ? UUID() : nil
        activeDisplay = initial
        startSharing()
        if automaticallyAnswered { message = "自动接听 · " + message }
        Task {
            do {
                guard current === link else { return }
                try await paired?.validate()
                guard authorized(link), unlocked() else { throw LinkError.invalid }
                var display = initial
                var capturedBase = 0, droppedBase = 0
                while current === link {
                    let bound = display
                    let filter: SCContentFilter
                    if let window {
                        filter = window
                    } else {
                        let content = try await SCShareableContent.excludingDesktopWindows(false,onScreenWindowsOnly:true)
                        guard let bound, bound.valid,
                              let screen = content.displays.first(where: { $0.displayID == bound.number })
                        else { throw LinkError.invalid }
                        filter = SCContentFilter(display: screen, excludingWindows: [])
                    }
                    guard current === link else { return }
                    try await paired?.validate()
                    guard authorized(link), !link.recovering, unlocked(), CGPreflightScreenCaptureAccess(),
                          bound?.valid != false else { throw LinkError.invalid }
                    captureFilter = filter
                    let source = ScreenFeed()
                    feed = source
                    localSourceValid = { [weak source] in source?.live == true && bound?.valid != false }
                    try await source.start(filter)
                    guard current === link else { source.stop(); return }
                    if let bound, pendingDisplay == bound {
                        activeDisplay = bound
                        pendingDisplay = nil
                        rememberDisplay(bound)
                        message = sharingTitle
                    }
                    let converter = ScreenCompressor()
                    var lastSent: UInt64 = 0, lastHeartbeat: UInt64 = 0
                    @MainActor func permitted() -> Bool {
                        current === link && source.live && unlocked() && CGPreflightScreenCaptureAccess()
                            && bound?.valid != false
                    }
                    while current === link {
                        guard authorized(link), permitted() else { throw LinkError.invalid }
                        if let next = pendingDisplay {
                            // No overlapping streams, cached surfaces or cross-display ACKs.
                            if awaitingAck { try await Task.sleep(for: .milliseconds(5)); continue }
                            guard next.valid, !link.recovering, displaySession != nil, !sharingWindow, !sourceAudioActive() else {
                                throw LinkError.invalid
                            }
                            let stopped = source.stop()
                            waitForCapture(stopped)
                            guard await stopped.value, current === link, pendingDisplay == next else { throw LinkError.invalid }
                            feed = nil
                            captureFilter = nil
                            capturedBase = diagnostics.captured
                            droppedBase = diagnostics.dropped
                            display = next
                            break
                        }
                        let now = CallDiagnostics.now
                        if phoneInBackground {
                            if !awaitingAck, !link.recovering, now - lastHeartbeat >= 1000 {
                                lastHeartbeat = now
                                lastSent = 0
                                try await transmit(Data([4]), on: link, allowed: permitted)
                            }
                            try await Task.sleep(for: .milliseconds(100))
                            continue
                        }
                        if !awaitingAck, !link.recovering, now - lastSent >= plan.interval,
                           let (sample,count,skipped) = source.take(repeatLast: lastSent == 0 || now - lastSent >= 2000) {
                            diagnostics.captured = capturedBase + count
                            diagnostics.dropped = droppedBase + skipped
                            let (bytes,failed) = try await converter.encode(sample, plan: plan, h264: allowH264 && !plan.preferJPEG)
                            guard current === link else { return }
                            guard permitted() else { throw LinkError.invalid }
                            if !link.recovering, pendingDisplay == nil {
                                diagnostics.encoded += 1
                                diagnostics.encoderFailed = failed
                                lastSent = now
                                try await transmit(bytes, on: link, allowed: permitted)
                            }
                        }
                        try await Task.sleep(for: .milliseconds(plan.fps > 15 ? 4 : 10))
                    }
                }
            } catch {
                mediaEnded(link, reason: "共享已停止，请检查录屏权限和网络")
            }
        }
        #endif
    }
    #endif
}
