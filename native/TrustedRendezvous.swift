import Foundation

// 已配对会话入口（纯 Swift）：从"选中的设备 id + 安装包里的 HTTPS /v1 端点"开始，
// Mac 待机等这台手机的来电，手机向这台 Mac 拨号，交付可供 DirectPeer.connect 使用的 RendezvousFlow 和本轮呼叫。
//
// - 启动参数只有角色、设备 id、端点、私有目录、现有 DeviceKey 句柄、超时和注入的时间；
//   没有路由参数，界面或调用方无法手填路由。路由只在每一轮开始时从同目录新建的 PairedRouteStore 重新读取。
// - 只加载本机已有密钥并核对配对时登记的本机标记：缺钥、标记缺失、损坏或与密钥不符都拒绝，没有创建或覆盖的路径。
// - 目标按设备 id 在可信记录里查出并固定（指纹 + 精确配对时间）；交付前再整体复核一次，路由、身份、代次、
//   撤销或文件任何一项变化都拒绝并释放本轮。
// - 取消待机：先让本轮任务退出，再签名下线；取消协商：对当前呼叫签名挂断（未过期时），Mac 再下线。
//   交付之前本轮一定释放：没有残留的 flow、呼叫或在线登记。
// - 本入口自己的文件和密钥操作都在非隔离的异步上下文里完成，不占用 MainActor；只有 RendezvousFlow 本身在 MainActor 上推进。
//   RendezvousFlow 每次操作内部仍会在 MainActor 上同步读密钥和可信记录，这是现有流程的行为，本文件没有改。
// - 状态、错误和提示都是固定枚举或固定文案，不含路由、挑战、会话、签名、SDP、指纹、密钥或地址；本文件不写任何日志。
// - 登记、交接和出画面都不是接听授权；这里不采集、不传屏、不自动接听，也不依赖 WebRTC。
// 仅依赖 Foundation、DeviceKey.swift、TrustedPeers.swift、Presence.swift、RendezvousClient.swift、
// RendezvousFlow.swift、PairedRouteStore.swift，以及 PairingController.swift 里两个纯函数（标记文件名、标记解码）。

// MARK: - 固定结果

/// 固定失败原因，不携带路由、挑战、会话、签名、描述、指纹或地址。
enum TrustedRendezvousError: Error, Equatable, Sendable {
    /// 端点不是规范的 HTTPS /v1，设备 id 不合规，或超时不在 1 到 30 秒之间。
    case invalidConfiguration
    /// 角色与操作不符：Mac 只能待机，手机只能拨号。
    case wrongRole
    /// 这一对端已有一轮在进行（准备、待机、拨号、已交付或正在释放）。
    case busy
    /// 本轮已取消或已关闭。
    case closed
    /// 本轮在待机或拨号途中被取消。
    case cancelled
    /// 本机密钥不存在。
    case identityMissing
    /// 本机密钥读取或签名失败。
    case identityUnreadable
    /// 配对时登记的本机标记不存在。
    case markerMissing
    /// 本机标记读不出来。
    case markerUnreadable
    /// 本机标记内容不合法。
    case markerCorrupt
    /// 本机密钥与标记登记的指纹不同。
    case markerMismatch
    /// 可信记录读不出来。
    case trustStoreUnreadable
    /// 可信记录里没有这台设备。
    case peerNotFound
    /// 这台设备已撤销，必须重新配对。
    case peerRevoked
    /// 这台设备在当前端点上没有已保存的路由。
    case routeMissing
    /// 交接前复核发现路由已不是本轮这一条（重新登记或换端点）。
    case routeChanged
    /// 交接前复核发现本机指纹、对端指纹或配对时间已不是本轮开始时的那一组（换钥或重配），即使路由文本相同。
    case pairingChanged
    /// 读取路由时身份、可信记录、文件或并发核对失败。
    case routeStore(PairedRouteError)
    /// 信令流程拒绝。
    case signaling(RendezvousError)
}

extension TrustedRendezvousError: CustomStringConvertible {
    var description: String {
        switch self {
        case .invalidConfiguration: return "invalid configuration"
        case .wrongRole: return "wrong role"
        case .busy: return "busy"
        case .closed: return "closed"
        case .cancelled: return "cancelled"
        case .identityMissing: return "local key missing"
        case .identityUnreadable: return "local key unavailable"
        case .markerMissing: return "identity marker missing"
        case .markerUnreadable: return "identity marker unreadable"
        case .markerCorrupt: return "identity marker corrupt"
        case .markerMismatch: return "local key does not match identity marker"
        case .trustStoreUnreadable: return "trust store unavailable"
        case .peerNotFound: return "peer not found"
        case .peerRevoked: return "peer revoked"
        case .routeMissing: return "route missing"
        case .routeChanged: return "route changed"
        case .pairingChanged: return "pairing changed"
        case .routeStore(let error): return "route store: \(error)"
        case .signaling(let error): return "signaling: \(error)"
        }
    }
}

/// 一轮对外可见的阶段。
enum TrustedRendezvousState: String, Sendable, Equatable, CaseIterable {
    /// 没有进行中的一轮。
    case idle
    /// 正在核对本机身份、标记、可信记录和路由。
    case preparing
    /// Mac：已上线，等待这台手机的来电。
    case standby
    /// 手机：已发出拨号。
    case dialing
    /// 本轮呼叫已交付，等待宿主建立连接并交接。
    case ready
    /// 本轮正在挂断并下线。
    case releasing

    /// 固定提示，不含设备、路由或地址。
    var status: String {
        switch self {
        case .idle: return "未开始"
        case .preparing: return "正在核对本机身份和已保存的路由"
        case .standby: return "等待来电"
        case .dialing: return "正在拨号"
        case .ready: return "已接通协商，等待交接"
        case .releasing: return "正在结束本轮"
        }
    }
}

/// 一轮释放的结果。
enum TrustedRendezvousRelease: String, Sendable, Equatable {
    /// 本轮已释放；Mac 已确认下线。
    case released
    /// Mac 的下线请求没有成功确认；在线登记会在租约到期后自行失效，不能显示为已下线。
    case offlineUnconfirmed
}

// MARK: - 入口

/// 一个已配对对端的会话入口。每一轮只产生一个会话；交付之后由持有方关闭。
final class TrustedRendezvous: @unchecked Sendable {
    /// 启动参数。全部是非秘密的配置：没有路由、挑战、密钥或配对码。
    struct Configuration: Sendable {
        typealias StorageFactory = @Sendable () throws -> any TrustedPeerStorage

        /// 本端角色。
        let role: PresenceRole
        /// 选中的对端设备 id。
        let peerID: String
        /// 安装包里的信令端点，必须是规范的 HTTPS /v1。
        let endpoint: URL
        /// 可信记录、路由记录和本机标记所在的私有目录。
        let directory: URL
        /// 本机已有的 DeviceKey 句柄；只读取和签名，不创建。
        let key: DeviceKey
        /// 单次请求的时限，秒。
        let requestTimeout: TimeInterval
        /// 注入的当前时间，毫秒。
        let nowMs: @Sendable () -> Int64
        /// 仅测试用的传输替身；不给则用系统的 HTTPS 传输。
        let transport: (any RendezvousTransport)?
        /// 可信记录的后端。默认是同目录下的 trusted-peers.bin。
        let trustStorage: StorageFactory
        /// 路由记录的后端。默认是同目录下的 paired-routes.bin。
        let routeStorage: StorageFactory
        /// 本机标记的后端。默认是同目录下的 identity-marker.bin。
        let markerStorage: StorageFactory

        init(role: PresenceRole, peerID: String, endpoint: URL, directory: URL, key: DeviceKey,
             requestTimeout: TimeInterval = RendezvousRules.defaultTimeoutSeconds,
             nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
             transport: (any RendezvousTransport)? = nil,
             trustStorage: StorageFactory? = nil,
             routeStorage: StorageFactory? = nil,
             markerStorage: StorageFactory? = nil) {
            self.role = role
            self.peerID = peerID
            self.endpoint = endpoint
            self.directory = directory
            self.key = key
            self.requestTimeout = requestTimeout
            self.nowMs = nowMs
            self.transport = transport
            self.trustStorage = trustStorage ?? {
                try PrivateFileTrustedPeerStorage(directory: directory)
            }
            self.routeStorage = routeStorage ?? {
                try PrivateFileTrustedPeerStorage(directory: directory,
                                                  fileName: PairedRouteStore.defaultFileName)
            }
            self.markerStorage = markerStorage ?? {
                try PrivateFileTrustedPeerStorage(directory: directory,
                                                  fileName: PairingController.markerFileName)
            }
        }
    }

    /// 本轮开始时固定下来的一组：路由、本机公钥指纹、对端 id、对端公钥指纹和精确配对时间。
    /// 交付前复核和之后的 recheck 都要求重新读到的结果与它逐项相同。
    struct Pin: Sendable, Equatable {
        let route: String
        let localFingerprint: Data
        let target: RendezvousTarget
    }

    /// 核对过一轮之后的结果。
    fileprivate struct Resolved: Sendable {
        let client: RendezvousClient
        let pin: Pin
    }

    let configuration: Configuration
    private let lock = NSLock()
    private var current: TrustedRendezvousState = .idle
    private var work: Task<TrustedRendezvousSession, Error>?
    private var cancelled = false
    private var delivered: TrustedRendezvousSession?
    private var lastReleaseValue: TrustedRendezvousRelease?

    /// 只核对参数，不读密钥、不读文件、不发请求。端点按规范化后的文本使用。
    init(configuration: Configuration) throws {
        guard TrustedPeerRules.isValidPeerID(configuration.peerID),
              configuration.requestTimeout.isFinite,
              (RendezvousRules.minTimeoutSeconds...RendezvousRules.maxTimeoutSeconds)
                  .contains(configuration.requestTimeout),
              RendezvousClient.isValidEndpoint(configuration.endpoint, testLoopbackPort: nil),
              let canonical = try? PairedRouteStore.canonicalEndpoint(configuration.endpoint),
              let endpoint = URL(string: canonical)
        else { throw TrustedRendezvousError.invalidConfiguration }
        self.configuration = Configuration(role: configuration.role, peerID: configuration.peerID,
                                           endpoint: endpoint, directory: configuration.directory,
                                           key: configuration.key, requestTimeout: configuration.requestTimeout,
                                           nowMs: configuration.nowMs, transport: configuration.transport,
                                           trustStorage: configuration.trustStorage,
                                           routeStorage: configuration.routeStorage,
                                           markerStorage: configuration.markerStorage)
    }

    enum Availability: Sendable, Equatable {
        case online(until: Int64), busy(until: Int64), offline
    }

    static func retirement(_ input: Configuration, pairedAtMs: Int64) throws -> @Sendable () async -> Bool {
        guard input.role == .mac else { throw TrustedRendezvousError.wrongRole }
        let resolved = try resolve(TrustedRendezvous(configuration: input).configuration)
        guard resolved.pin.target.pairedAtMs == pairedAtMs else { throw TrustedRendezvousError.pairingChanged }
        return try resolved.client.prepareRetirement()
    }

    /// Signed read-only lookup. Never open a negotiation or return session data.
    static func lookup(_ input: Configuration, pairedAtMs: Int64) async throws -> Availability {
        guard input.role == .phone else { throw TrustedRendezvousError.wrongRole }
        let configuration = try TrustedRendezvous(configuration: input).configuration
        try Task.checkCancellation()
        let first = try resolve(configuration)
        guard first.pin.target.pairedAtMs == pairedAtMs else { throw TrustedRendezvousError.pairingChanged }
        try Task.checkCancellation()
        let result = try await first.client.lookup()
        try Task.checkCancellation()
        let checked = try resolve(configuration)
        guard first.pin == checked.pin else { throw drift(first.pin, checked.pin) }
        switch result {
        case .online(let until): return until > configuration.nowMs() ? .online(until: until) : .offline
        case .offline: return .offline
        case .incoming(let call), .snapshot(let call, _):
            return call.expiresAtMs > configuration.nowMs() ? .busy(until: call.expiresAtMs) : .offline
        default: throw RendezvousError.malformedResponse
        }
    }

    /// 当前阶段。
    var state: TrustedRendezvousState { lock.withLock { current } }

    /// 当前阶段的固定提示。
    var status: String { state.status }

    /// 最近一轮释放的结果：交付前被取消或失败的那一轮也在其中。
    /// Mac 的下线没有成功确认时是 offlineUnconfirmed，不能当作已下线。
    var lastRelease: TrustedRendezvousRelease? { lock.withLock { lastReleaseValue } }

    // MARK: 操作

    /// Mac：从选中的手机开始待机，直到收到来电并通过交付前复核，返回本轮会话。
    /// 失败或被取消时本轮已释放（已下线）。
    func standby(pause: @escaping RendezvousFlow.Pause = { try await Task.sleep(for: $0) }) async throws
        -> TrustedRendezvousSession {
        guard configuration.role == .mac else { throw TrustedRendezvousError.wrongRole }
        let task = try start { [self] in
            try await run(.standby) { try await $0.standby(pause) }
        }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            task.cancel()
        }
    }

    /// 手机：向选中的 Mac 拨号，返回本轮会话。失败或被取消时本轮已释放（已签名挂断）。
    func dial() async throws -> TrustedRendezvousSession {
        guard configuration.role == .phone else { throw TrustedRendezvousError.wrongRole }
        let task = try start { [self] in
            try await run(.dialing) { try await $0.dial() }
        }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            task.cancel()
        }
    }

    /// 取消尚未交付的一轮：待机中则让任务退出后签名下线，拨号或复核中则对当前呼叫签名挂断。
    /// 不阻塞调用方；本轮释放完成后阶段回到 idle。已交付的会话由持有方调用 close()。
    func cancel() {
        let task: Task<TrustedRendezvousSession, Error>? = lock.withLock { () -> Task<TrustedRendezvousSession, Error>? in
            guard work != nil, !cancelled else { return nil }
            cancelled = true
            current = .releasing
            return work
        }
        task?.cancel()
    }

    // MARK: 一轮

    private func start(_ round: @escaping @Sendable () async throws -> TrustedRendezvousSession) throws
        -> Task<TrustedRendezvousSession, Error> {
        try lock.withLock {
            guard current == .idle, work == nil, delivered == nil else { throw TrustedRendezvousError.busy }
            current = .preparing
            cancelled = false
            lastReleaseValue = nil
            let task = Task { try await round() }
            work = task
            return task
        }
    }

    /// 本轮仍然有效：没有被 cancel() 取消，所在任务没有被取消（调用方取消同样作废本轮），也没有被别的轮次取代。
    private func guardActive() throws {
        try lock.withLock {
            guard work != nil, !cancelled, !Task.isCancelled else { throw TrustedRendezvousError.closed }
        }
    }

    private func enter(_ state: TrustedRendezvousState) throws {
        try lock.withLock {
            guard work != nil, !cancelled, !Task.isCancelled else { throw TrustedRendezvousError.closed }
            current = state
        }
    }

    private func finish(session: TrustedRendezvousSession? = nil, release: TrustedRendezvousRelease? = nil) {
        lock.withLock {
            if let session, delivered !== session { return }
            if let release { lastReleaseValue = release }
            work = nil
            delivered = nil
            cancelled = false
            current = .idle
        }
    }

    private func deliver(_ session: TrustedRendezvousSession) throws {
        try lock.withLock {
            guard work != nil, !cancelled, !Task.isCancelled else { throw TrustedRendezvousError.closed }
            work = nil
            delivered = session
            current = .ready
        }
    }

    private func run(_ state: TrustedRendezvousState, _ begin: @escaping @Sendable (Round) async throws -> RendezvousCall) async throws
        -> TrustedRendezvousSession {
        let resolved: Resolved
        do {
            // 密钥、标记、可信记录和路由文件都在这里读，不在 MainActor 上。
            resolved = try Self.resolve(configuration)
            try enter(state)
        } catch {
            finish()
            throw Task.isCancelled ? TrustedRendezvousError.cancelled : error
        }
        let round = await MainActor.run { Round(resolved.client) }
        do {
            let call = try await begin(round)
            // 来电或拨号已到：取消、换路由、撤销、换钥、重配或文件损坏都在交付之前拒绝并释放。
            try guardActive()
            let again = try Self.resolve(configuration)
            guard again.pin == resolved.pin else { throw Self.drift(resolved.pin, again.pin) }
            guard call.expiresAtMs > configuration.nowMs() else {
                throw TrustedRendezvousError.signaling(.callExpired)
            }
            let session = await round.session(owner: self, pin: resolved.pin, call: call)
            try deliver(session)
            return session
        } catch {
            let release = await round.release()
            finish(release: release)
            if Task.isCancelled { throw TrustedRendezvousError.cancelled }
            if let error = error as? TrustedRendezvousError { throw error }
            if let error = error as? RendezvousError { throw TrustedRendezvousError.signaling(error) }
            throw error
        }
    }

    /// 重新加载本机已有密钥并核对标记，在可信记录里按设备 id 固定目标，再从新建的路由记录实例读取路由。
    /// 任何一步失败都抛固定错误，不返回旧值。
    fileprivate nonisolated static func resolve(_ configuration: Configuration) throws -> Resolved {
        guard TrustedPeerRules.isValidTimeMs(configuration.nowMs()) else {
            throw TrustedRendezvousError.signaling(.clockAnomaly)
        }
        let local: DeviceKeyPublic
        do {
            local = try configuration.key.load()
        } catch DeviceKeyError.notFound {
            throw TrustedRendezvousError.identityMissing
        } catch {
            throw TrustedRendezvousError.identityUnreadable
        }

        let marker: any TrustedPeerStorage
        let recorded: Data?
        do {
            marker = try configuration.markerStorage()
            recorded = try marker.gate.withLock { try marker.load() }
        } catch {
            throw TrustedRendezvousError.markerUnreadable
        }
        guard let recorded else { throw TrustedRendezvousError.markerMissing }
        guard let fingerprint = PairingController.decodeMarker(recorded) else {
            throw TrustedRendezvousError.markerCorrupt
        }
        guard fingerprint == local.fingerprint else { throw TrustedRendezvousError.markerMismatch }

        let peers: TrustedPeerStore
        let record: TrustedPeer?
        do {
            peers = try TrustedPeerStore(storage: try configuration.trustStorage())
            record = try peers.peer(peerID: configuration.peerID)
        } catch {
            throw TrustedRendezvousError.trustStoreUnreadable
        }
        guard let record else { throw TrustedRendezvousError.peerNotFound }
        guard !record.isRevoked else { throw TrustedRendezvousError.peerRevoked }
        let target = RendezvousTarget(peerID: record.peerID, peerFingerprint: record.fingerprint,
                                      pairedAtMs: record.pairedAtMs)
        let signer = PresenceSigner(role: configuration.role, localKey: local, key: configuration.key, peers: peers)

        let store: PairedRouteStore
        let route: String?
        do {
            store = PairedRouteStore(storage: try configuration.routeStorage(), signer: signer,
                                         nowMs: configuration.nowMs)
            route = try store.route(peerID: target.peerID, peerFingerprint: target.peerFingerprint,
                                    pairedAtMs: target.pairedAtMs, endpoint: configuration.endpoint)
        } catch let error as PairedRouteError {
            throw TrustedRendezvousError.routeStore(error)
        } catch let error as TrustedPeerError {
            throw TrustedRendezvousError.routeStore(.storage(error))
        } catch {
            throw TrustedRendezvousError.routeStore(.storage(.corruptStore))
        }
        guard let route else { throw TrustedRendezvousError.routeMissing }
        do {
            let client = try RendezvousClient(endpoint: configuration.endpoint, routeID: route, signer: signer,
                                              target: target, nowMs: configuration.nowMs,
                                              timeoutSeconds: configuration.requestTimeout,
                                              transport: configuration.transport)
            return Resolved(client: client, pin: Pin(route: route, localFingerprint: local.fingerprint, target: target))
        } catch {
            throw TrustedRendezvousError.invalidConfiguration
        }
    }

    /// 重新读到的结果与本轮开始时不同的原因：路由变了，或身份与配对代次变了。
    fileprivate nonisolated static func drift(_ first: Pin, _ now: Pin) -> TrustedRendezvousError {
        first.route != now.route ? .routeChanged : .pairingChanged
    }

    fileprivate func isCurrent(_ session: TrustedRendezvousSession) -> Bool {
        lock.withLock { delivered === session && current == .ready }
    }

    fileprivate func finish(_ session: TrustedRendezvousSession, release: TrustedRendezvousRelease) {
        finish(session: session, release: release)
    }
}

// MARK: - 一轮的信令持有者

/// MainActor 上的一轮：持有本轮唯一的 RendezvousFlow，负责来电、拨号和释放。
@MainActor
private final class Round {
    private let flow: RendezvousFlow

    init(_ client: RendezvousClient) {
        flow = RendezvousFlow(client)
    }

    func standby(_ pause: RendezvousFlow.Pause) async throws -> RendezvousCall {
        try await flow.waitForIncoming(pause: pause)
    }

    func dial() async throws -> RendezvousCall {
        try await flow.dial()
    }

    func session(owner: TrustedRendezvous, pin: TrustedRendezvous.Pin, call: RendezvousCall) -> TrustedRendezvousSession {
        TrustedRendezvousSession(owner: owner, flow: flow, configuration: owner.configuration, pin: pin, call: call)
    }

    /// 挂断当前呼叫（未过期时）并让 Mac 下线。在不受取消影响的任务里执行，保证签名挂断发得出去。
    func release() async -> TrustedRendezvousRelease {
        await Task { @MainActor in await self.flow.endTrustedRound() }.value
    }
}

extension RendezvousFlow {
    /// 结束并关闭一轮：对当前呼叫签名挂断（未过期时），Mac 再签名下线；之后这个 flow 不能再登记。
    /// 下线没有成功确认时返回 offlineUnconfirmed，不把它当作已下线。
    fileprivate func endTrustedRound() async -> TrustedRendezvousRelease {
        do {
            try await finish()
            return .released
        } catch {
            return role == .mac ? .offlineUnconfirmed : .released
        }
    }
}

// MARK: - 交付的会话

/// 一轮已通过交付前复核的呼叫：交给 DirectPeer.connect(flow:call:) 使用。
/// 交接前可以反复调用 recheck()；任何时候调用 close() 结束本轮。
/// 持有关系：入口持有已交付的会话，会话只弱引用入口并自带一份启动参数和本轮固定值；
/// 会话和入口之间没有强引用环，close() 之后入口也不再持有会话。
@MainActor
final class TrustedRendezvousSession {
    /// 本轮唯一的 RendezvousFlow。
    let flow: RendezvousFlow
    /// 本轮呼叫。
    nonisolated let call: RendezvousCall
    /// 本轮开始时固定下来的路由、本机指纹、对端指纹和配对时间。
    nonisolated let pin: TrustedRendezvous.Pin
    private nonisolated let configuration: TrustedRendezvous.Configuration
    private weak var owner: TrustedRendezvous?
    /// close() 一开始就置位：此后 recheck() 一律拒绝。
    private var closing = false
    private var ending: Task<TrustedRendezvousRelease, Never>?
    private var outcome: TrustedRendezvousRelease?

    fileprivate init(owner: TrustedRendezvous, flow: RendezvousFlow, configuration: TrustedRendezvous.Configuration,
                     pin: TrustedRendezvous.Pin, call: RendezvousCall) {
        self.owner = owner
        self.flow = flow
        self.configuration = configuration
        self.pin = pin
        self.call = call
    }

    /// 宿主是否已经完成交接（flow 已认领本轮呼叫）。
    var isHandedOff: Bool { flow.isCurrent(call) }

    /// 交接前复核：重新读密钥、标记、可信记录和路由文件，必须仍是同一本机指纹、同一对端指纹、
    /// 同一配对时间和同一路由；路由文本相同但代次或指纹变了同样拒绝。
    /// 可重复调用；文件、密钥和记录都在 MainActor 之外读取。失败时调用方应 close()。
    nonisolated func recheck() async throws {
        try await recheckPairing()
        guard call.expiresAtMs > configuration.nowMs() else {
            throw TrustedRendezvousError.signaling(.callExpired)
        }
    }

    // A verified direct channel can outlive the negotiation deadline. Only
    // after claim may a manual answer use the pairing without a live lease.
    func recheckMedia() async throws {
        try await recheckPairing()
        guard isHandedOff else { throw TrustedRendezvousError.closed }
    }

    private nonisolated func recheckPairing() async throws {
        let resolved = try TrustedRendezvous.resolve(configuration)
        guard resolved.pin == pin else { throw TrustedRendezvous.drift(pin, resolved.pin) }
        try await confirmCurrent()
    }

    /// 入口仍然持有本会话，且本会话还没有开始关闭。
    private func confirmCurrent() throws {
        guard !closing, let owner, owner.isCurrent(self) else { throw TrustedRendezvousError.closed }
    }

    /// 结束本轮：对当前呼叫签名挂断（未过期时），Mac 再签名下线。可重复调用，只执行一次。
    /// 交接之后由宿主先关闭自己的连接；这里的挂断只负责信令一侧。
    func close() async -> TrustedRendezvousRelease {
        if let outcome { return outcome }
        let task: Task<TrustedRendezvousRelease, Never>
        if let ending {
            task = ending
        } else {
            closing = true
            let created = Task { @MainActor in await self.end() }
            ending = created
            task = created
        }
        let result = await task.value
        outcome = result
        return result
    }

    private func end() async -> TrustedRendezvousRelease {
        let result = await Task { @MainActor in await self.flow.endTrustedRound() }.value
        owner?.finish(self, release: result)
        return result
    }
}
