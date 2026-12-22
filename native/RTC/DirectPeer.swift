#if canImport(WebRTC)
import Foundation
import WebRTC

// 一次已配对直连通话的宿主：Mac 提供 offer，手机提供 answer，只承载一条可靠有序的屏幕数据通道。
// 输入是 RendezvousFlow 上已经存在的一通呼叫（Mac 的 incoming 或手机的 dialed），输出是交接后的 ScreenConnection。
//
// - 完整描述：每端只发一份带全部已收集候选的 SDP，经 flow.submit 签名提交、flow.waitForDescription 验签取回；
//   不做增量候选。描述进入 WebRTC 之前先过 DirectRTC 门控。
// - 门控与统计：SDK 的状态、选中对变化全部转给同一个 DirectRTC；交接后的每次收发由 ScreenChannel 复核统计。
//   选中对变化可能早于本端完整描述进入门控，引擎先暂存，门控收齐两份描述后再送入。
// - 期限：建连、交换描述、通道打开和交接都以本通呼叫的到期时间为同一个截止点；到期即失败并释放。
// - 信任：每次 flow 操作都会在可信记录里重新核对对端；交接由 ScreenChannel.claim 再核对一次服务器名额。
// - 取消与失败：关闭数据通道、连接和门控，并让 flow 结束这通呼叫（有效时发送签名挂断）。
// - 只用 STUN 或不配置任何服务；不配置 TURN，门控另外拒绝 relay。没有日志、测试伙伴、回环限制或真实采集。
// - 不阻塞主线程：SDK 的回调只做加锁的转发，所有等待都是可取消、可超时的异步等待。
// - 持有关系：DirectPeer 持有引擎，引擎持有连接；没有反向引用。交接前失败或取消时由 DirectPeer 释放引擎；
//   交接后引擎由屏幕连接的结束回调释放，连接关闭时解绑委托并放下连接。
//
// 引擎通过 DirectEngine 隔离：本文件末尾的 SDKEngine 是产品实现，测试用内存替身离线验证同一套流程。

/// 固定失败原因，不携带 SDP、候选、地址、会话或签名。
enum DirectPeerFailure: Error, Equatable {
    case busy                // 已经连接过
    case callMismatch        // flow 当前不是这一通呼叫
    case setup               // 无法建立连接、描述或数据通道
    case localDescription    // 本端描述不是只含一条数据通道的完整描述
    case remoteDescription   // 对端已验签描述的形状不对
    case channel             // 数据通道不是唯一、可靠、有序的一条
    case expired             // 超过本通呼叫的协商期限
    case rejected(String)    // 统计或 ICE 门控拒绝，代码来自固定集合
    case signaling           // 信令流程拒绝
    case closed              // 连接在交接前断开
}

/// 跨引擎边界的一份会话描述。只有 offer 和 answer 可以继续使用。
struct DirectDescription: Equatable, Sendable {
    enum Kind: Equatable, Sendable { case offer, answer, other }
    let kind: Kind
    let sdp: String
}

/// 唯一的屏幕数据通道。可靠且有序是它的属性，由本端创建或由对端打开后核对。
protocol DirectChannel: AnyObject, Sendable {
    var isOpen: Bool { get }
    var isOrdered: Bool { get }
    var isReliable: Bool { get }
    func close()
}

/// 一次性结果：第一次 resolve 生效，之后的调用被忽略；等待可以被取消或超时打断。
final class DirectSignal<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Value, Error>?
    private var waiters: [CheckedContinuation<Value, Error>] = []

    func resolve(_ value: Result<Value, Error>) {
        lock.lock()
        guard result == nil else {
            lock.unlock()
            return
        }
        result = value
        let pending = waiters
        waiters = []
        lock.unlock()
        for waiter in pending { waiter.resume(with: value) }
    }

    func wait(until deadline: ContinuousClock.Instant) async throws -> Value {
        try await withTaskCancellationHandler {
            let timer = Task { [self] in
                try? await Task.sleep(until: deadline)
                resolve(.failure(DirectPeerFailure.expired))
            }
            defer { timer.cancel() }
            return try await withCheckedThrowingContinuation { continuation in
                lock.lock()
                if let result {
                    lock.unlock()
                    continuation.resume(with: result)
                } else {
                    waiters.append(continuation)
                    lock.unlock()
                }
            }
        } onCancel: {
            resolve(.failure(CancellationError()))
        }
    }
}

/// 一次通话用到的 WebRTC 子集。门控由 DirectPeer 创建并交给引擎，引擎只转发 SDK 报告的事件。
@MainActor
protocol DirectEngine: AnyObject {
    /// setLocal 之后的本端描述；收集完成后带全部候选。
    var localDescription: DirectDescription? { get }
    /// 候选收集完成。
    var gathering: DirectSignal<Void> { get }
    /// 唯一的数据通道已打开。
    var opened: DirectSignal<any DirectChannel> { get }
    /// 引擎记录的第一次失败（门控拒绝、ICE 失败、通道异常）；没有则为空。
    var failure: Error? { get }
    func offer() async throws -> DirectDescription
    func answer() async throws -> DirectDescription
    func setLocal(_ description: DirectDescription) async throws
    func setRemote(_ description: DirectDescription) async throws
    /// 只由 Mac 调用：在 offer 之前创建唯一的数据通道。
    func makeChannel() throws -> any DirectChannel
    /// 门控已收齐两份描述：此前暂存的选中对变化现在送入门控。
    func selectionReady()
    /// 交接前：关闭通道和连接、解绑委托并放下引用。
    func close()
    /// 交接后：通道和连接由屏幕连接关闭；引擎只解绑委托并放下引用。
    func unbind()
}

@MainActor
final class DirectPeer {
    typealias EngineFactory = @MainActor @Sendable (DirectRTC) throws -> any DirectEngine
    /// 交接：核对服务器名额和直连统计，返回宿主随后使用的屏幕连接。
    typealias Handoff = @MainActor @Sendable (RendezvousCall, RendezvousFlow, any DirectChannel, any DirectEngine,
                                              DirectRTC, [String], [String]) async throws -> any ScreenConnection

    static let channelLabel = "vcypc-screen"

    private let flow: RendezvousFlow
    private let call: RendezvousCall
    private let makeEngine: EngineFactory
    private let handoff: Handoff
    private let nowMs: @Sendable () -> Int64
    private var engine: (any DirectEngine)?
    private var gate: DirectRTC?
    private var link: (any ScreenConnection)?
    private var started = false

    init(flow: RendezvousFlow, call: RendezvousCall, engine: @escaping EngineFactory,
         handoff: @escaping Handoff,
         nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.flow = flow
        self.call = call
        self.makeEngine = engine
        self.handoff = handoff
        self.nowMs = nowMs
    }

    /// 交接完成后由宿主持有；挂断时调用 close() 或 cancel()。
    var isConnected: Bool { link != nil }

    /// 建立连接、交换已签名描述、打开数据通道并交接。失败或取消时释放一切并结束这通呼叫。
    private static var recent = RecentInterfaces()
    func connect(scope: String? = nil) async throws -> any ScreenConnection {
        guard !started else { throw DirectPeerFailure.busy }
        started = true
        do {
            let link = try await withTaskCancellationHandler {
                try await self.negotiate(scope: scope)
            } onCancel: {
                Task { @MainActor [weak self] in self?.release() }
            }
            return link
        } catch {
            release()
            throw Self.failure(error)
        }
    }

    /// 取消、离开页面或退到后台。交接后调用等于挂断。
    func cancel() {
        release()
    }

    // MARK: 协商

    private func negotiate(scope: String?) async throws -> any ScreenConnection {
        let mac = flow.role == .mac
        guard flow.call == call else { throw DirectPeerFailure.callMismatch }
        let remaining = call.expiresAtMs - nowMs()
        guard remaining > 0 else { throw DirectPeerFailure.expired }
        let deadline = ContinuousClock.now + .milliseconds(remaining)

        let gate = DirectRTC()
        let engine = try makeEngine(gate)
        self.gate = gate
        self.engine = engine

        let channel: any DirectChannel
        let local: DirectDescription
        let remote: String
        func complete(_ kind: DirectDescription.Kind) throws -> DirectDescription {
            let description = try Self.complete(engine, kind)
            guard let scope else { return description }
            return DirectDescription(kind: kind, sdp: Self.recent.preferred(description.sdp, for: scope))
        }
        if mac {
            let created = try engine.makeChannel()
            try Self.check(created)
            let offer = try await within(deadline) { try await engine.offer() }
            try await within(deadline) { try await engine.setLocal(offer) }
            try await engine.gathering.wait(until: deadline)
            local = try complete(.offer)
            try Self.admit(gate, .local, local)
            try Self.alive(engine)
            try await within(deadline) { try await self.flow.submit(local.sdp, for: self.call) }
            remote = try await within(deadline) { try await self.flow.waitForDescription(self.call) }
            try Self.admit(gate, .remote, DirectDescription(kind: .answer, sdp: remote))
            try await within(deadline) { try await engine.setRemote(DirectDescription(kind: .answer, sdp: remote)) }
            engine.selectionReady()
            try Self.alive(engine)
            channel = try await engine.opened.wait(until: deadline)
            guard channel === created else { throw DirectPeerFailure.channel }
        } else {
            remote = try await within(deadline) { try await self.flow.waitForDescription(self.call) }
            try Self.admit(gate, .remote, DirectDescription(kind: .offer, sdp: remote))
            try await within(deadline) { try await engine.setRemote(DirectDescription(kind: .offer, sdp: remote)) }
            let answer = try await within(deadline) { try await engine.answer() }
            try await within(deadline) { try await engine.setLocal(answer) }
            try await engine.gathering.wait(until: deadline)
            local = try complete(.answer)
            try Self.admit(gate, .local, local)
            engine.selectionReady()
            // 门控已经拒绝时不再把描述发出去，对端只会看到本端结束呼叫。
            try Self.alive(engine)
            try await within(deadline) { try await self.flow.submit(local.sdp, for: self.call) }
            channel = try await engine.opened.wait(until: deadline)
        }
        try Self.check(channel)
        try Self.alive(engine)
        guard channel.isOpen else { throw DirectPeerFailure.channel }
        let link = try await within(deadline) {
            try await self.handoff(self.call, self.flow, channel, engine, gate,
                                   DirectSDP.candidates(in: local.sdp), DirectSDP.candidates(in: remote))
        }
        self.link = link
        if let scope, link.isAuthorized, let tag = gate.provedInterface {
            Self.recent.remember(tag, for: scope)
        }
        return link
    }

    /// 在截止点之前完成；超时取消操作并判 expired。操作本身不响应取消时，仍要等它返回。
    private func within<T: Sendable>(_ deadline: ContinuousClock.Instant,
                                     _ operation: @escaping @MainActor @Sendable () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask {
                try await Task.sleep(until: deadline)
                throw DirectPeerFailure.expired
            }
            let first = try await group.next()!
            group.cancelAll()
            return first
        }
    }

    private static func complete(_ engine: any DirectEngine, _ kind: DirectDescription.Kind) throws -> DirectDescription {
        guard let current = engine.localDescription, current.kind == kind else {
            throw DirectPeerFailure.localDescription
        }
        return current
    }

    /// 门控先核对形状和候选，再让描述进入 WebRTC。
    private static func admit(_ gate: DirectRTC, _ side: ICENegotiation.Side,
                              _ description: DirectDescription) throws {
        let failure = side == .local ? DirectPeerFailure.localDescription : DirectPeerFailure.remoteDescription
        guard description.kind != .other, DirectSDP.isScreenOnly(description.sdp) else { throw failure }
        try gate.description(side, kind: description.kind == .offer ? .offer : .answer, sdp: description.sdp)
    }

    private static func alive(_ engine: any DirectEngine) throws {
        if let failure = engine.failure { throw failure }
    }

    private static func check(_ channel: any DirectChannel) throws {
        guard channel.isOrdered, channel.isReliable else { throw DirectPeerFailure.channel }
    }

    /// 交接后先关屏幕连接（它的结束回调会释放引擎），再兜底释放一次引擎；交接前直接释放引擎。
    private func release() {
        if let link {
            self.link = nil
            link.close()
        }
        engine?.close()
        engine = nil
        gate?.close()
        gate = nil
        flow.ended(call)
    }

    private static func failure(_ error: Error) -> Error {
        switch error {
        case let error as DirectPeerFailure: return error
        case is CancellationError: return CancellationError()
        case let error as DirectRTC.Rejected: return DirectPeerFailure.rejected(error.code)
        case ScreenStreamError.unverified: return DirectPeerFailure.rejected("unverified-path")
        case ScreenStreamError.invalid: return DirectPeerFailure.channel
        case is RendezvousError: return DirectPeerFailure.signaling
        default: return DirectPeerFailure.closed
        }
    }
}

// MARK: - SDK 适配

/// 描述和候选的纯映射，只用 SDK 的值对象。
enum DirectSDP {
    static func kind(of type: RTCSdpType) -> DirectDescription.Kind {
        switch type {
        case .offer: return .offer
        case .answer: return .answer
        default: return .other
        }
    }

    static func description(_ sdk: RTCSessionDescription) throws -> DirectDescription {
        let kind = kind(of: sdk.type)
        guard kind != .other else { throw DirectPeerFailure.setup }
        return DirectDescription(kind: kind, sdp: sdk.sdp)
    }

    static func session(_ description: DirectDescription) throws -> RTCSessionDescription {
        switch description.kind {
        case .offer: return RTCSessionDescription(type: .offer, sdp: description.sdp)
        case .answer: return RTCSessionDescription(type: .answer, sdp: description.sdp)
        case .other: throw DirectPeerFailure.setup
        }
    }

    /// SDK 给出的候选全文可能带属性前缀；门控只认候选本身。
    static func candidateText(_ sdp: String) -> String {
        sdp.hasPrefix("a=") ? String(sdp.dropFirst(2)) : sdp
    }

    /// 描述里的候选全文，不带 "a=" 前缀。
    static func candidates(in sdp: String) -> [String] {
        sdp.split(separator: "\r\n", omittingEmptySubsequences: true)
            .filter { $0.hasPrefix("a=candidate:") }
            .map { String($0.dropFirst(2)) }
    }

    /// 只允许一条数据通道：没有音视频媒体，恰好一条 UDP/DTLS/SCTP 数据通道，并有 DTLS 指纹。
    static func isScreenOnly(_ sdp: String) -> Bool {
        var media = 0
        var application = 0
        var fingerprint = false
        for line in sdp.split(separator: "\r\n", omittingEmptySubsequences: true) {
            if line.hasPrefix("m=") {
                if line.hasPrefix("m=application ") {
                    guard line.contains("UDP/DTLS/SCTP"), line.contains("webrtc-datachannel") else { return false }
                    application += 1
                } else if line.hasPrefix("m=audio ") || line.hasPrefix("m=video ") {
                    media += 1
                } else {
                    return false
                }
            } else if line.hasPrefix("a=fingerprint:sha-256 ") {
                fingerprint = true
            }
        }
        return media == 0 && application == 1 && fingerprint
    }
}

private final class SDKChannel: DirectChannel, @unchecked Sendable {
    let channel: RTCDataChannel

    init(_ channel: RTCDataChannel) { self.channel = channel }

    var isOpen: Bool { channel.readyState == .open }
    var isOrdered: Bool { channel.isOrdered }
    /// 只认 SDK 自己的可靠判定。两个重传上限都是 UInt16，为 0 可能是"零次重传"而不是"未设置"，
    /// 所以不能拿它们当可靠的证据；SDK 已把它标为弃用，这里只读这一个属性。
    @available(*, deprecated)
    var isReliable: Bool { channel.isReliable }
    func close() { channel.close() }
}

/// 真实的 RTCPeerConnection。委托回调在 SDK 线程上只做加锁的转发，不阻塞、不做同步拆除。
/// 引擎单向持有连接；close 和 unbind 都会解绑委托并放下连接，不会留下引用环。
private final class SDKEngine: NSObject, DirectEngine, RTCPeerConnectionDelegate, RTCDataChannelDelegate,
                               @unchecked Sendable {
    let gathering = DirectSignal<Void>()
    let opened = DirectSignal<any DirectChannel>()

    /// 交接时交给屏幕连接；close 或 unbind 之后为空。
    private(set) var connection: RTCPeerConnection?

    private let gate: DirectRTC
    private let constraints = RTCMediaConstraints(mandatoryConstraints: nil, optionalConstraints: nil)
    private let lock = NSLock()
    private var channel: RTCDataChannel?
    private var wrapper: SDKChannel?
    private let selectionLock = NSLock()
    private var pending: (String, String)?
    private var gateReady = false
    private var closed = false
    private var failed = false
    private var firstFailure: Error?

    init(factory: RTCPeerConnectionFactory, configuration: RTCConfiguration, gate: DirectRTC) throws {
        self.gate = gate
        guard let connection = factory.peerConnection(with: configuration, constraints: constraints,
                                                      delegate: nil) else {
            throw DirectPeerFailure.setup
        }
        self.connection = connection
        super.init()
        connection.delegate = self
    }

    var failure: Error? { lock.withLock { firstFailure } }

    var localDescription: DirectDescription? {
        guard let description = connection?.localDescription else { return nil }
        #if RTC_PEER_LOOP
        // 联调：本端描述先经 RTCDataLoop 的回环筛选；筛选丢弃时本轮直接失败。
        guard let sdp = RTCDataLoop.filtered(description.sdp) else { return nil }
        return try? DirectSDP.description(RTCSessionDescription(type: description.type, sdp: sdp))
        #else
        return try? DirectSDP.description(description)
        #endif
    }

    func offer() async throws -> DirectDescription {
        let connection = try live()
        return try await perform { try DirectSDP.description(try await connection.offer(for: constraints)) }
    }

    func answer() async throws -> DirectDescription {
        let connection = try live()
        return try await perform { try DirectSDP.description(try await connection.answer(for: constraints)) }
    }

    func setLocal(_ description: DirectDescription) async throws {
        let connection = try live()
        let session = try DirectSDP.session(description)
        try await perform { try await connection.setLocalDescription(session) }
    }

    func setRemote(_ description: DirectDescription) async throws {
        let connection = try live()
        let session = try DirectSDP.session(description)
        try await perform { try await connection.setRemoteDescription(session) }
    }

    func makeChannel() throws -> any DirectChannel {
        let connection = try live()
        // 配置里两个重传上限是 Int32，-1 表示不设置，即可靠；创建后还要按 SDK 的可靠判定复核。
        let configuration = RTCDataChannelConfiguration()
        configuration.isOrdered = true
        configuration.maxPacketLifeTime = -1
        configuration.maxRetransmits = -1
        guard let channel = connection.dataChannel(forLabel: DirectPeer.channelLabel,
                                                   configuration: configuration) else {
            throw DirectPeerFailure.setup
        }
        return adopt(channel)
    }

    func selectionReady() {
        // Do not replay an older buffered pair after a live callback.
        selectionLock.lock()
        defer { selectionLock.unlock() }
        let pair: (String, String)? = lock.withLock {
            guard !closed else { return nil }
            gateReady = true
            return pending
        }
        if let pair { feed(pair.0, pair.1) }
    }

    func close() {
        let resources = detach()
        resources.channel?.close()
        resources.connection?.close()
        gate.close()
    }

    func unbind() {
        _ = detach()
    }

    // MARK: 内部

    private func live() throws -> RTCPeerConnection {
        guard let connection, !lock.withLock({ closed }) else { throw DirectPeerFailure.closed }
        return connection
    }

    /// 解绑两个委托并放下通道和连接；只做一次。
    private func detach() -> (channel: RTCDataChannel?, connection: RTCPeerConnection?) {
        let resources: (RTCDataChannel?, RTCPeerConnection?) = lock.withLock {
            let resources = (channel, connection)
            channel = nil
            wrapper = nil
            pending = nil
            closed = true
            return resources
        }
        resources.0?.delegate = nil
        resources.1?.delegate = nil
        connection = nil
        return resources
    }

    private func perform<T>(_ operation: () async throws -> T) async throws -> T {
        do { return try await operation() }
        catch let error as DirectPeerFailure { throw error }
        catch { throw DirectPeerFailure.setup }
    }

    /// 同一条通道只包装一次：创建它的一端和打开它的一端拿到的是同一个对象，宿主才能核对身份。
    private func adopt(_ channel: RTCDataChannel) -> SDKChannel {
        let wrapper: SDKChannel? = lock.withLock {
            guard !closed, self.channel == nil else { return nil }
            let wrapper = SDKChannel(channel)
            self.channel = channel
            self.wrapper = wrapper
            return wrapper
        }
        guard let wrapper else {
            // 协议只允许一条数据通道。
            fail(DirectPeerFailure.channel)
            return SDKChannel(channel)
        }
        channel.delegate = self
        // 委托设置之前的状态变化不会重放，设置之后要自己读一次。
        if channel.readyState == .open { opened.resolve(.success(wrapper)) }
        return wrapper
    }

    private func feed(_ local: String, _ remote: String) {
        do { try gate.selected(local: local, remote: remote) }
        catch let error as DirectRTC.Rejected { fail(DirectPeerFailure.rejected(error.code)) }
        catch { fail(DirectPeerFailure.closed) }
    }

    private func fail(_ error: Error) {
        let first: Bool = lock.withLock {
            guard !failed else { return false }
            failed = true
            firstFailure = error
            return true
        }
        guard first else { return }
        gathering.resolve(.failure(error))
        opened.resolve(.failure(error))
    }

    // MARK: RTCPeerConnectionDelegate

    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCSignalingState) {}
    func peerConnection(_ pc: RTCPeerConnection, didAdd stream: RTCMediaStream) {}
    func peerConnection(_ pc: RTCPeerConnection, didRemove stream: RTCMediaStream) {}
    func peerConnectionShouldNegotiate(_ pc: RTCPeerConnection) {}

    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCIceConnectionState) {
        gate.state(sdk: state)
        if state == .failed || state == .closed { fail(DirectPeerFailure.closed) }
    }

    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCIceGatheringState) {
        if state == .complete { gathering.resolve(.success(())) }
    }

    func peerConnection(_ pc: RTCPeerConnection, didChangeLocalCandidate local: RTCIceCandidate,
                        remoteCandidate remote: RTCIceCandidate, lastReceivedMs: Int32, changeReason: String) {
        selectionLock.lock()
        defer { selectionLock.unlock() }
        let pair = (DirectSDP.candidateText(local.sdp), DirectSDP.candidateText(remote.sdp))
        let now: Bool = lock.withLock {
            guard !closed else { return false }
            pending = pair
            return gateReady
        }
        if now { feed(pair.0, pair.1) }
    }

    // 完整描述已经包含候选，不做增量候选。
    func peerConnection(_ pc: RTCPeerConnection, didGenerate candidate: RTCIceCandidate) {}
    func peerConnection(_ pc: RTCPeerConnection, didRemove candidates: [RTCIceCandidate]) {}

    func peerConnection(_ pc: RTCPeerConnection, didOpen channel: RTCDataChannel) {
        _ = adopt(channel)
    }

    // MARK: RTCDataChannelDelegate

    func dataChannelDidChangeState(_ channel: RTCDataChannel) {
        guard let wrapper = lock.withLock({ self.channel === channel ? self.wrapper : nil }) else { return }
        switch channel.readyState {
        case .open: opened.resolve(.success(wrapper))
        case .closing, .closed: fail(DirectPeerFailure.channel)
        default: break
        }
    }

    func dataChannel(_ channel: RTCDataChannel, didReceiveMessageWith buffer: RTCDataBuffer) {}
}

extension DirectPeer {
    /// 产品入口：真实连接，STUN 或不配置服务；交接给 ScreenChannel。
    convenience init(flow: RendezvousFlow, call: RendezvousCall, factory: RTCPeerConnectionFactory,
                     stunHost: String? = nil, stunPort: Int = 0,
                     nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.init(flow: flow, call: call, engine: { gate in
            try SDKEngine(factory: factory,
                          configuration: try DirectRTC.sdkConfiguration(stunHost: stunHost, port: stunPort),
                          gate: gate)
        }, handoff: { call, flow, channel, engine, gate, local, remote in
            guard let channel = channel as? SDKChannel, let engine = engine as? SDKEngine,
                  let connection = engine.connection else {
                throw DirectPeerFailure.setup
            }
            let link = try await ScreenChannel.claim(call, flow: flow, channel: channel.channel,
                                                     connection: connection, gate: gate,
                                                     local: local, remote: remote)
            // 交接之后引擎随屏幕连接释放：连接关闭时解绑委托并放下连接，不会留下引用环。
            link.addEndHandler { engine.unbind() }
            return link
        }, nowMs: nowMs)
    }

    /// 进程内唯一的工厂：关闭 SDK 日志，初始化 TLS。不限制任何网卡，不使用回环专用选项。
    static func makeFactory() -> RTCPeerConnectionFactory {
        RTCSetMinDebugLogLevel(.none)
        RTCInitializeSSL()
        return RTCPeerConnectionFactory()
    }
}
#endif
