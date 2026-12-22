import Foundation
import Network
import Combine

// 第一批配对业务层（NATIVE_DELIVERY.md「第一批并行开发接口」）：macOS 与 iOS 共用，界面只读状态、通过控制器操作可信记录。
// - 角色：listen 是 Mac，创建 VCP2 邀请并等待手机；join 是手机，凭邀请连接。临时 VC1 邀请一律不进入配对。
// - 复用 PairingSession、DeviceKey、TrustedPeers：握手、核对码、确认、登记和撤销都在原有模块里完成。
// - 两分钟总期限从 listen/join 调用起算，包含人工核对；到期由本层结束本轮并释放通道。
// - 本层只在用户显式调用后启动监听或连接；初始化和 refresh 不创建密钥、不登记身份、不启动任何服务。
// - 身份保护：只有钥匙串明确缺失、可信记录（含墓碑）为空且没有身份标记时才创建；标记只记本机公钥指纹，
//   只在缺失时首次写入，之后缺钥、指纹变更、读取异常、标记损坏或写入失败都阻断，不换钥、不覆盖。
// - 状态只给固定的中文提示，不含地址、密钥、邀请、核对码或设备标识。
// - 每轮操作是一个 Operation；只有 current 指向的操作才能改变状态，旧回调和旧任务的收尾不能复活已结束的轮次。
//
// 第二批：带登记的配对
// - 信令地址只来自安装包（Bundle.main 的 Info.plist 字段 VCSignalEndpoint）。没有配置时仍是普通配对，接口和行为不变；
//   配置有效时才用 PairingSession.exchangeWithEnrollment 和一个 RouteEnrollment 实例（Mac 的 provider 与两端的 complete
//   用同一个实例），登记使用本轮已核对的同一把设备密钥、同一个可信记录和同一个私有目录。
//   邀请、网络响应和登记结果都不参与决定地址。配置损坏（类型不符、含空白或控制字符、超长、协议名不是小写
//   https://、不是规范的 HTTPS /v1）时在建钥和建连之前直接拒绝，不发起任何登记请求。
// - 对端写入可信记录之后，通道交接或登记失败只说明路由不可用：保留本机配对，提示里不出现"未登记设备"。
//   取消、超时、关闭和重入都按"本轮是否已有新记录入库"给出真实提示，旧轮次的收尾不会覆盖新轮次。
// - 路由可用只表示本地路由记录已保存并回读，不表示在线，也不授予接听或传屏。
// - 移除设备时一并清除它的本地路由；清除失败只提示重试，不会恢复信任。

@MainActor
public final class PairingController: ObservableObject {

    // MARK: 公开状态

    public struct Peer: Identifiable, Hashable, Sendable {
        /// 对端已确认公钥的 SHA-256 指纹，小写十六进制。
        public let id: String
        /// 本地给对方的备注。
        public let name: String
        public let pairedAtMs: Int64
        public let lastConnectedAtMs: Int64?
        var lastConnected: String {
            guard let ms = lastConnectedAtMs else { return "尚无成功通话" }
            return "最近成功 " + Date(timeIntervalSince1970: Double(ms) / 1000)
                .formatted(date: .abbreviated, time: .shortened)
        }
    }

    // Removed devices are only selectable in the explicit re-pairing flow.
    @Published private(set) var removed: [Peer] = []

    @Published public private(set) var peers: [Peer] = []
    @Published public private(set) var busy = false
    /// 仅在监听就绪后非空；任何结束都会清空。
    @Published public private(set) var invitation = ""
    /// 仅在等待本端确认时非空；本端确认或任何结束都会清空。
    @Published public private(set) var code = ""
    @Published public private(set) var status = ""

    /// 监听实际绑定的端口。仅供测试在随机端口上连接；正式构建使用固定端口，邀请文本里不含端口。
    private(set) var listeningPort: NWEndpoint.Port?

    // MARK: 依赖

    struct Dependencies: Sendable {
        typealias Sleeper = @Sendable (TimeInterval) async throws -> Void

        var deviceKey: @Sendable () throws -> DeviceKey
        var trustedStore: @Sendable () throws -> TrustedPeerStore
        var identityMarker: @Sendable () throws -> any TrustedPeerStorage
        var channel: @Sendable (PairingInvite, PairingTransport.Role) -> PairingTransport
        var port: NWEndpoint.Port
        /// 一轮操作的总期限，秒。
        var limit: TimeInterval
        var sleep: Sleeper
        /// 安装包里的信令端点配置。只读安装包，不接受邀请或网络给出的地址。
        var signalEndpoint: @Sendable () -> PackagedEndpoint = { PairingController.packagedEndpoint() }
        /// 可信记录和路由记录所在的私有目录。
        var directory: @Sendable () throws -> URL = { throw TrustedPeerError.storageFailure(0) }
        /// 登记用的当前时间，毫秒。
        var nowMs: @Sendable () -> Int64 = { Int64(PairingHandshake.systemTime()) }
        /// 单次登记请求的时限，秒。
        var requestTimeout: TimeInterval = 5
        /// 登记查询节奏。
        var schedule: RouteEnrollment.Schedule = RouteEnrollment.Schedule(attempts: 6, initialDelayMs: 400,
                                                                           maximumDelayMs: 1_600)
        /// 仅测试用的登记传输替身；不给则用系统的 HTTPS 传输。
        var enrollmentTransport: (any RendezvousTransport)?
        /// 本地路由记录的后端，与可信记录同目录、不同文件。
        var routeStorage: @Sendable () throws -> any TrustedPeerStorage = {
            try PrivateFileTrustedPeerStorage(directory: try liveDirectory(),
                                              fileName: PairedRouteStore.defaultFileName)
        }
    }

    /// 安装包里读到的信令端点配置。
    enum PackagedEndpoint: Sendable, Equatable {
        /// 没有这个字段。
        case absent
        /// 字段是字符串。
        case text(String)
        /// 字段存在但不是字符串。
        case invalid
    }

    /// 本轮采用的信令端点。
    enum SignalConfig: Sendable, Equatable {
        /// 没有配置：普通配对。
        case none
        /// 规范化的 HTTPS /v1 端点：带登记的配对。
        case endpoint(URL)
        /// 配置存在但不合法：拒绝配对，不碰密钥，不建立连接。
        case invalid
    }

    nonisolated static let keyLabel = "com.lortzing.videocall.device-key"
    nonisolated static let signalEndpointKey = "VCSignalEndpoint"
    nonisolated static let directoryName = "VideoCallYourPC"
    nonisolated static let markerFileName = "identity-marker.bin"
    nonisolated static let defaultSleep: Dependencies.Sleeper = { seconds in
        try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
    }

    /// 无参数初始化使用的依赖工厂。测试可替换它来观察初始化是否触碰密钥。
    nonisolated(unsafe) static var live: @Sendable () -> Dependencies = { PairingController.liveDependencies() }

    nonisolated static func liveDependencies() -> Dependencies {
        Dependencies(
            deviceKey: { try DeviceKey(label: keyLabel, store: KeychainDeviceKeyStore()) },
            trustedStore: {
                try TrustedPeerStore(storage: try PrivateFileTrustedPeerStorage(directory: try liveDirectory()))
            },
            identityMarker: {
                try PrivateFileTrustedPeerStorage(directory: try liveDirectory(), fileName: markerFileName)
            },
            channel: { PairingTransport($0, role: $1) },
            port: PairingTransport.port,
            limit: PairingHandshake.defaultTTLMilliseconds / 1000,
            sleep: defaultSleep,
            directory: { try liveDirectory() })
    }

    private nonisolated static func liveDirectory() throws -> URL {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
        return base.appendingPathComponent(directoryName, isDirectory: true)
    }

    private nonisolated static let unsavedNotice = "有撤销尚未保存，重启后可能恢复，请重试"
    /// 配置损坏时的固定提示，与 Android 端一致。
    nonisolated static let invalidConfigNotice = "安装包内的信令地址配置无效，无法配对"

    private let dependencies: Dependencies
    private var store: TrustedPeerStore?
    private var current: Operation?
    /// 当前 status 是否是"撤销尚未保存"的警告。
    private var revocationNotice = false
    @Published private(set) var routeCleanupFailed = false
    var canCleanOrphanRoutes: Bool {
        routeCleanupFailed && toolRecordsReady && peers.isEmpty && !removed.isEmpty
    }

    // Never call revokeAll as a retry. A different process may have paired
    // again since the UI observed the last removal. Compare the route snapshot
    // under its own lock to avoid deleting a newer enrollment.
    func cleanOrphanRoutes() {
        guard canCleanOrphanRoutes else { return }
        do {
            let storage = try dependencies.routeStorage()
            let snapshot = try storage.gate.withLock { try storage.load() }
            let ledger = try trustedStore()
            guard try ledger.trustedPeers().isEmpty, !ledger.hasUnsavedRevocation else {
                refresh()
                return
            }
            try storage.gate.withLock {
                guard try storage.load() == snapshot else { throw PairedRouteError.invalidInput }
                if snapshot != nil { try storage.save(PairedRouteCodec.encode([])) }
            }
            routeCleanupFailed = false
            status = "失效路由已清理"
        } catch { status = "路由清理失败，请重试" }
    }
    func warnMailboxCleanup() {
        if !status.contains("收件箱清理未完成") { status += " · 本机收件箱清理未完成" }
    }
    func warnSuccessNotSaved() { status = "最近成功时间未保存" }
    func routesForCleanup() throws -> Set<String> {
        let routes = try dependencies.routeStorage()
        guard let bytes = try routes.gate.withLock({ try routes.load() }) else { return [] }
        return Set(try PairedRouteCodec.decode(bytes).map(\.peerID))
    }
    func warnRetirement() {
        if !status.contains("服务端撤销未确认") { status += " · 服务端撤销未确认" }
    }
    func warnGrantReview() { status += " · 请复核自动接听授权" }

    // The per-fragment check must not acquire a file lock. The session also
    // checks the persisted pair and the process-wide revocation ledger.
    private var callRecordsReadable = true
    var toolRecordsReady: Bool {
        !busy && callRecordsReadable && !revocationNotice && store?.hasUnsavedRevocation == false
    }
    func permitsCall(to id: String) -> Bool {
        !busy && callRecordsReadable && !revocationNotice && peers.contains { $0.id == id }
    }

    func callDependencies(for id: String) -> Dependencies? {
        guard permitsCall(to: id), store?.hasUnsavedRevocation == false else { return nil }
        return dependencies
    }

    /// 不触碰钥匙串、文件或网络。
    public init() {
        dependencies = Self.live()
    }

    init(dependencies: Dependencies) {
        self.dependencies = dependencies
    }

    // MARK: 公开操作

    /// 重新读取可信设备列表。不创建密钥，不启动服务。
    public func refresh() {
        do {
            let store = try trustedStore()
            var unsaved = false
            if store.hasUnsavedRevocation {
                do { try store.flushPendingRevocation() } catch { unsaved = true }
            }
            try reload(store)
            if !busy {
                // 补写成功后撤掉之前的警告；其余提示不属于这里，不动。
                if unsaved { status = Self.unsavedNotice }
                else if revocationNotice { status = "" }
                revocationNotice = unsaved
                // A failed route cleanup must remain recoverable after a restart.
                if !unsaved, peers.isEmpty, !removed.isEmpty {
                    do {
                        let routes = try dependencies.routeStorage()
                        let value = try routes.gate.withLock { try routes.load() }
                        routeCleanupFailed = try value.map { try !PairedRouteCodec.decode($0).isEmpty } ?? false
                    } catch { routeCleanupFailed = true }
                    if routeCleanupFailed && status.isEmpty { status = "发现失效路由，可重试清理" }
                }
            }
        } catch {
            callRecordsReadable = false
            if !busy { status = "设备记录无法读取" }
        }
    }

    /// Mac：在这个地址上创建配对邀请并等待手机。监听就绪后 invitation 才非空。
    public func listen(address: String, name: String, repairing: Peer? = nil) {
        guard !busy else { return }
        guard TrustedPeerRules.isValidName(name) else {
            status = "请填写有效的备注名称"
            return
        }
        do {
            start(try PairingInvite(address: address), name: name, role: .mac, repairing: repairing)
        } catch {
            status = "地址不可用，请选择本机私网或全局单播地址"
        }
    }

    /// 手机：凭 Mac 给出的 VCP2 邀请连接并开始握手。
    public func join(invitation: String, name: String, repairing: Peer? = nil) {
        guard !busy else { return }
        guard TrustedPeerRules.isValidName(name) else {
            status = "请填写有效的备注名称"
            return
        }
        do {
            start(try PairingInvite(text: invitation), name: name, role: .phone, repairing: repairing)
        } catch PairingTransportError.unsupportedVersion {
            status = "这是临时通话邀请，不能用于配对"
        } catch {
            status = "邀请格式不正确"
        }
    }

    /// 用户核对号码一致后的显式确认。只在等待本端确认时有效，其余时候忽略。
    public func confirm() {
        guard let op = current, op.phase == .confirming, !code.isEmpty else { return }
        let digits = code
        op.phase = .awaitingPeer
        code = ""
        status = "已确认，等待对方确认"
        op.decision.resolve(digits)
    }

    /// 取消、离开页面或退到后台。已保存的配对保留，停止本轮登记。
    public func cancel() {
        guard let op = current else { return }
        op.cancelled = true
        if op.phase == .confirming {
            // 等待确认时先让握手签发拒绝，对端立刻知道；本轮在发送后自行结束。
            code = ""
            status = "正在取消…"
            op.decision.resolve(nil)
            return
        }
        op.decision.fail(CancellationError())
        op.task?.cancel()
        finish(op, Self.interruptedMessage(roundRecord(op), cancelled: true))
    }

    /// Mac 撤销，手机忘记或本地撤销。之后列表不再显示该设备；身份标记不动。
    /// 同时清除这台设备的本地路由。清除失败只提示重试：撤销照常生效，不会因此恢复信任。
    public func remove(id: String) {
        let readable: Bool
        do {
            let store = try trustedStore()
            // 先看是否在可信列表里；已撤销的记录再撤销一次是空操作，用来顺带补写未保存的撤销。
            let known = try store.trustedPeers().contains { $0.peerID == id }
            try store.revoke(peerID: id, atMs: Int64(PairingHandshake.systemTime()))
            try reload(store)
            revocationNotice = false
            status = known ? "已撤销该设备" : "设备不存在或已撤销"
            readable = true
        } catch TrustedPeerError.revocationNotSaved {
            reloadAfterRemoval()
            revocationNotice = true
            status = "撤销未能保存，重启后可能恢复，请重试"
            readable = true
        } catch TrustedPeerError.notFound {
            reloadAfterRemoval()
            status = "设备不存在或已撤销"
            readable = true
        } catch {
            callRecordsReadable = false
            status = "设备记录无法读写，撤销未完成"
            readable = false
        }
        // 记录读不出来时无法确认撤销是否生效，不动路由。编号不合规的设备不可能有路由记录。
        guard readable, TrustedPeerRules.isValidPeerID(id) else { return }
        do {
            _ = try Self.clearRoute(dependencies, peerID: id, peers: { try trustedStore() })
        } catch {
            routeCleanupFailed = true
            status += "，路由清理失败，请重试"
        }
    }

    func rename(_ peer: Peer, to input: String) {
        guard toolRecordsReady, peers.contains(where: { $0.id == peer.id && $0.pairedAtMs == peer.pairedAtMs }) else { return }
        let name = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard TrustedPeerRules.isValidName(name) else { status = "请填写有效的备注名称"; return }
        do {
            let store = try trustedStore()
            try store.rename(peerID: peer.id, to: name, pairedAtMs: peer.pairedAtMs)
            try reload(store)
            status = "设备备注已更新"
        } catch { status = "改名失败，请刷新设备列表后重试" }
    }

    /// Revoke the whole snapshot in one ledger transaction, including pending writes.
    func removeAll() {
        guard !busy else { return }
        callRecordsReadable = false
        do {
            let store = try trustedStore()
            try store.revokeAll(atMs: dependencies.nowMs())
            try reload(store)
            revocationNotice = false
            status = "已撤销所有设备"
        } catch TrustedPeerError.revocationNotSaved {
            reloadAfterRemoval()
            revocationNotice = true
            status = Self.unsavedNotice
        } catch {
            status = "设备记录无法读写，全部撤销未完成"
            return
        }
        do {
            _ = try Self.clearRoute(dependencies, peerID: nil, peers: { try trustedStore() })
            routeCleanupFailed = false
        } catch { routeCleanupFailed = true; status += "，路由清理失败，请重试" }
    }

    // MARK: 一轮操作

    @MainActor
    private final class Operation {
        enum Phase {
            case preparing, listening, connecting, handshaking, confirming, awaitingPeer
            /// 对端已写入可信记录，正在登记路由。
            case enrolling
        }

        let invite: PairingInvite
        let name: String
        let role: PairingTransport.Role
        /// 本轮采用的信令端点；开始时已核对，不会是损坏的配置。
        let signal: SignalConfig
        let repairing: DeviceKeyPublic?
        let decision = Decision()
        let startedAt = Date()
        var phase: Phase = .preparing
        var cancelled = false
        var task: Task<Void, Never>?
        var deadline: Task<Void, Never>?
        var channel: PairingTransport?
        /// 本轮核对过的身份；核对完成之前取消或到期，本轮不可能有设备入库。
        var identity: Identity?

        init(invite: PairingInvite, name: String, role: PairingTransport.Role, signal: SignalConfig, repairing: DeviceKeyPublic?) {
            self.invite = invite
            self.name = name
            self.role = role
            self.signal = signal
            self.repairing = repairing
        }
    }

    /// 本端确认的等待门：confirm 给出号码，cancel 或到期给出拒绝或错误。
    @MainActor
    private final class Decision {
        private var continuation: CheckedContinuation<String?, Error>?
        private var settled: Result<String?, Error>?
        private var cancelled = false

        func wait() async throws -> String? {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    if cancelled {
                        continuation.resume(throwing: CancellationError())
                    } else if let settled {
                        self.settled = nil
                        continuation.resume(with: settled)
                    } else {
                        self.continuation = continuation
                    }
                }
            } onCancel: {
                Task { @MainActor [weak self] in self?.fail(CancellationError()) }
            }
        }

        func resolve(_ value: String?) {
            if let continuation {
                self.continuation = nil
                continuation.resume(returning: value)
            } else if settled == nil {
                settled = .success(value)
            }
        }

        func fail(_ error: Error) {
            cancelled = true
            if let continuation {
                self.continuation = nil
                continuation.resume(throwing: error)
            } else if settled == nil {
                settled = .failure(error)
            }
        }
    }

    private func start(_ invite: PairingInvite, name: String, role: PairingTransport.Role, repairing: Peer?) {
        // 配置先于身份和连接核对：损坏时不创建轮次，不碰密钥，不建立连接。
        let signal = Self.configuredEndpoint(dependencies.signalEndpoint())
        guard signal != .invalid else {
            status = Self.invalidConfigNotice
            return
        }
        var expected: DeviceKeyPublic?
        if let repairing {
            guard toolRecordsReady, removed.contains(repairing),
                  let old = try? trustedStore().peer(peerID: repairing.id), old.isRevoked,
                  old.pairedAtMs == repairing.pairedAtMs else {
                status = "无法确认已撤销设备，请刷新后重试"
                return
            }
            expected = old.key
        }
        let op = Operation(invite: invite, name: name, role: role, signal: signal, repairing: expected)
        let dependencies = self.dependencies
        current = op
        busy = true
        code = ""
        invitation = ""
        listeningPort = nil
        status = "正在准备配对…"
        op.deadline = Task { [weak self] in
            do { try await dependencies.sleep(dependencies.limit) } catch { return }
            self?.expire(op)
        }
        op.task = Task { [weak self] in
            await self?.run(op)
        }
    }

    private func run(_ op: Operation) async {
        do {
            try Task.checkCancellation()
            let dependencies = self.dependencies
            let signal = op.signal
            // 钥匙串、标记和记录文件的读写都不放在主线程。
            let provisionMac = op.role == .mac
            let prepared = try await Task.detached {
                let result = try Self.prepare(dependencies, signal: signal)
                #if os(macOS)
                if provisionMac, let directory = result.directory {
                    // Only the already verified public point is provisioned.
                    // The private key never leaves its original device store.
                    let file = try PrivateFileTrustedPeerStorage(directory: directory, fileName: "signal-owner.pub")
                    try file.gate.withLock {
                        if try file.load() != result.identity.key.x963 { try file.save(result.identity.key.x963) }
                    }
                }
                #endif
                return result
            }.value
            try Task.checkCancellation()
            let identity = prepared.identity
            op.identity = identity

            let channel = dependencies.channel(op.invite, op.role)
            op.channel = channel
            switch op.role {
            case .mac:
                let remaining = dependencies.limit - Date().timeIntervalSince(op.startedAt)
                guard remaining > 0 else { throw PairingTransportError.timedOut }
                try await channel.listen(on: dependencies.port, timeout: remaining) { [weak self] port in
                    Task { @MainActor in self?.listenerDidBind(port, for: op) }
                }
                try Task.checkCancellation()
                op.phase = .handshaking
            case .phone:
                op.phase = .connecting
                status = "正在连接电脑…"
                try channel.connect(port: dependencies.port)
                op.phase = .handshaking
            }

            let deviceKey = identity.deviceKey
            // 只传本轮开始时核对的公钥：签名若来自另一把钥，握手会拒绝，不会静默换钥。
            let signer: PairingHandshake.Signer = { try deviceKey.sign($0) }
            let confirm: (String) async throws -> String? = { [weak self] digits in
                guard let self else { return nil }
                return try await self.ask(digits, op)
            }
            guard case .endpoint(let endpoint) = signal, let directory = prepared.directory else {
                // 没有配置：普通配对，不发起任何登记请求。
                _ = try await PairingSession.exchange(channel, key: identity.key, signer: signer,
                                                       store: identity.store, name: op.name, repairing: op.repairing, confirm: confirm)
                finish(op, "配对完成，已加入设备列表")
                return
            }
            // 登记只用本轮核对的密钥、可信记录和同一个私有目录；地址只来自安装包。
            let enrollment = try RouteEnrollment(role: op.role == .mac ? .mac : .phone, endpoint: endpoint,
                                                 directory: directory, key: deviceKey, localKey: identity.key,
                                                 peers: identity.store, nowMs: dependencies.nowMs,
                                                 requestTimeout: dependencies.requestTimeout,
                                                 schedule: dependencies.schedule,
                                                 transport: dependencies.enrollmentTransport)
            let result = try await PairingSession.exchangeWithEnrollment(
                channel, key: identity.key, signer: signer, store: identity.store, name: op.name,
                repairing: op.repairing, nowMs: dependencies.nowMs, provider: op.role == .mac ? enrollment.provider : nil,
                confirm: confirm)
            // 返回即表示对端已写入可信记录：之后的失败只影响路由，不再撤销配对。
            op.phase = .enrolling
            if current === op, !op.cancelled { status = "配对已保存，正在登记路由…" }
            let outcome = await enrollment.complete(result)
            finish(op, Self.enrollmentMessage(result.handoff, outcome))
        } catch {
            finish(op, Self.message(for: error, cancelled: op.cancelled))
        }
    }

    /// 传输层报告监听已绑定。回调带着自己的轮次：取消、到期或被新轮次取代之后才到的回调找不到自己的轮次，被丢弃。
    private func listenerDidBind(_ port: NWEndpoint.Port, for op: Operation) {
        guard current === op, op.role == .mac,
              op.phase == .preparing || op.phase == .listening else { return }
        op.phase = .listening
        listeningPort = port
        invitation = op.invite.text
        status = "等待手机扫码或粘贴邀请"
    }

    /// 测试用：模拟一次迟到的就绪回调，交给当前轮次；没有进行中的轮次时丢弃。
    func deliverLateListenerReady(_ port: NWEndpoint.Port) {
        guard let op = current else { return }
        listenerDidBind(port, for: op)
    }

    private func ask(_ digits: String, _ op: Operation) async throws -> String? {
        try Task.checkCancellation()
        guard current === op, !op.cancelled else { throw CancellationError() }
        op.phase = .confirming
        code = digits
        status = "请核对号码，双方一致后确认"
        return try await op.decision.wait()
    }

    private func expire(_ op: Operation) {
        guard current === op, !Task.isCancelled else { return }
        op.decision.fail(CancellationError())
        op.task?.cancel()
        finish(op, Self.interruptedMessage(roundRecord(op), cancelled: op.cancelled))
    }

    /// 本轮是否已有新设备写入可信记录。登记之前不会发生，所以只在确认之后才读记录。
    private enum RoundRecord {
        /// 没有新记录。
        case none
        /// 有新记录，仍在可信列表里。
        case saved
        /// 有新记录，但本轮已被用户撤销。
        case revoked
        /// 记录读不出来，无法核对。
        case unknown
    }

    private func roundRecord(_ op: Operation) -> RoundRecord {
        guard op.phase == .awaitingPeer || op.phase == .enrolling, let identity = op.identity else { return .none }
        guard let all = try? identity.store.all() else { return .unknown }
        let fresh = all.filter { !identity.known.contains(Self.recordKey($0)) }
        if fresh.contains(where: { !$0.isRevoked }) { return .saved }
        return fresh.isEmpty ? .none : .revoked
    }

    /// 取消或到期时的提示：如实说明本轮是否已有设备入库。
    nonisolated private static func interruptedMessage(_ record: RoundRecord, cancelled: Bool) -> String {
        switch record {
        case .none: return cancelled ? "已取消配对，未登记设备" : "配对超时，未登记设备"
        case .saved: return cancelled ? "已取消登记，设备已保存，路由不可用" : "登记超时，设备已保存，路由不可用"
        case .revoked: return cancelled ? "已取消配对，设备已撤销" : "配对超时，设备已撤销"
        case .unknown: return cancelled ? "已取消配对，设备记录无法核对" : "配对超时，设备记录无法核对"
        }
    }

    /// 结束一轮。只有 current 指向的轮次能改变状态。列表在每轮结束后都从存储重新读取，
    /// 登记失败（例如已撤销或已在列表中）时显示的也是存储里的真实内容。
    private func finish(_ op: Operation, _ message: String) {
        guard current === op else { return }
        current = nil
        op.deadline?.cancel()
        op.channel?.close()
        busy = false
        code = ""
        invitation = ""
        listeningPort = nil
        status = message
        do { try reload(trustedStore()) } catch { callRecordsReadable = false }
    }

    // MARK: 设备列表

    private func trustedStore() throws -> TrustedPeerStore {
        if let store { return store }
        let created = try dependencies.trustedStore()
        store = created
        return created
    }

    private func reloadAfterRemoval() {
        do { try reload(trustedStore()) }
        catch { callRecordsReadable = false; peers = []; removed = [] }
    }

    func reload(_ store: TrustedPeerStore) throws {
        let records = try store.all().sorted { ($0.pairedAtMs, $0.peerID) < ($1.pairedAtMs, $1.peerID) }
        let row: (TrustedPeer) -> Peer = { Peer(id: $0.peerID, name: $0.name, pairedAtMs: $0.pairedAtMs,
                                               lastConnectedAtMs: $0.lastConnectedAtMs) }
        peers = records.filter { !$0.isRevoked }.map(row)
        removed = records.filter(\.isRevoked).map(row)
        callRecordsReadable = true
    }

    // MARK: 本机身份

    enum IdentityError: Error {
        case missing            // 曾有身份而密钥缺失
        case unreadable         // 密钥存在但读不出，或创建失败
        case mismatch           // 密钥与登记的指纹不同
        case markerCorrupt      // 标记内容不合法
        case markerUnreadable   // 标记读不出
        case markerNotSaved     // 标记写不进
        case storeUnreadable    // 可信记录读不出
    }

    struct Identity: Sendable {
        let key: DeviceKeyPublic
        let deviceKey: DeviceKey
        let store: TrustedPeerStore
        /// 本轮开始时已有的记录（含墓碑）：用来判断本轮是否有新设备入库。
        let known: Set<String>
    }

    /// 配对前在后台完成的工作：核对本机身份。信令配置已在开始时核对过。
    struct Prepared: Sendable {
        let identity: Identity
        /// 配置有效时才解析；登记与可信记录共用这一个目录。
        let directory: URL?
    }

    nonisolated static func prepare(_ dependencies: Dependencies, signal: SignalConfig) throws -> Prepared {
        let identity = try resolveIdentity(dependencies)
        guard case .endpoint = signal else { return Prepared(identity: identity, directory: nil) }
        let directory: URL
        do { directory = try dependencies.directory() } catch { throw IdentityError.storeUnreadable }
        return Prepared(identity: identity, directory: directory)
    }

    nonisolated static func recordKey(_ peer: TrustedPeer) -> String {
        peer.peerID + "@" + String(peer.pairedAtMs)
    }

    /// 只读安装包：没有字段或字段为空字符串表示未配置；非字符串、含空白或控制字符、超长、
    /// 协议名不是小写 https://、不是规范化的 HTTPS /v1 都算配置损坏。判定与 Android 端一致。
    nonisolated static func packagedEndpoint() -> PackagedEndpoint {
        guard let value = Bundle.main.object(forInfoDictionaryKey: signalEndpointKey) else { return .absent }
        guard let text = value as? String else { return .invalid }
        return .text(text)
    }

    /// 仅缺省或空配置使用普通配对。损坏时返回 invalid，由调用方在创建身份或连接前拒绝。
    nonisolated static func configuredEndpoint(_ packaged: PackagedEndpoint) -> SignalConfig {
        switch packaged {
        case .absent: return .none
        case .invalid: return .invalid
        case .text(let text):
            guard !text.isEmpty else { return .none }
            let bytes = text.utf8
            guard bytes.count <= PairedRouteStore.maxEndpointBytes,
                  bytes.allSatisfy({ (0x21...0x7e).contains($0) }),
                  text.hasPrefix("https://"),
                  let components = URLComponents(string: text), let url = components.url,
                  let canonical = try? PairedRouteStore.canonicalEndpoint(url),
                  let endpoint = URL(string: canonical)
            else { return .invalid }
            return .endpoint(endpoint)
        }
    }

    /// 仅在明确选择全部撤销时传 nil。没有路由文件时不读取钥匙串。
    nonisolated static func clearRoute(_ dependencies: Dependencies, peerID: String?,
                                       peers: () throws -> TrustedPeerStore) throws -> Bool {
        let storage = try dependencies.routeStorage()
        guard try storage.gate.withLock({ try storage.load() }) != nil else { return false }
        let key = try dependencies.deviceKey()
        // clear 不签名、不核对身份：这里构造的签名器只用于打开记录，不会被使用。
        let signer = PresenceSigner(role: .mac, localKey: try key.load(), key: key, peers: try peers())
        let routes = PairedRouteStore(storage: storage, signer: signer)
        if let peerID { return try routes.clear(peerID: peerID) }
        try routes.clearAll()
        return true
    }

    /// 配对前核对本机身份。已有合法密钥时只登记一次标记；密钥缺失时只有从未登记过身份、
    /// 且没有任何设备记录（含墓碑）才创建。返回的公钥就是本轮握手固定使用的公钥。
    nonisolated static func resolveIdentity(_ dependencies: Dependencies) throws -> Identity {
        let deviceKey = try dependencies.deviceKey()
        let marker = try dependencies.identityMarker()
        let key: DeviceKeyPublic
        do {
            key = try deviceKey.load()
        } catch DeviceKeyError.notFound {
            guard try readMarker(marker) == .absent else { throw IdentityError.missing }
            let store: TrustedPeerStore
            do { store = try dependencies.trustedStore() } catch { throw IdentityError.storeUnreadable }
            guard try store.all().isEmpty else { throw IdentityError.missing }
            do { key = try deviceKey.create() } catch { throw IdentityError.unreadable }
        } catch {
            throw IdentityError.unreadable
        }
        switch try claimMarker(marker, fingerprint: key.fingerprint) {
        case .fresh: break
        case .absent: throw IdentityError.markerUnreadable   // claimMarker 不会返回它，按读取异常阻断
        case .corrupt: throw IdentityError.markerCorrupt
        case .recorded(let previous):
            guard previous == key.fingerprint else { throw IdentityError.mismatch }
        }
        let store: TrustedPeerStore
        do { store = try dependencies.trustedStore() } catch { throw IdentityError.storeUnreadable }
        let known: Set<String>
        do { known = Set(try store.all().map { recordKey($0) }) } catch { throw IdentityError.storeUnreadable }
        return Identity(key: key, deviceKey: deviceKey, store: store, known: known)
    }

    private enum MarkerState: Equatable {
        case absent
        /// 本次调用在存储门内首次写入的标记。
        case fresh
        case recorded(Data)
        case corrupt
    }

    nonisolated private static let markerHeader = Data("vcypc-identity/1\n".utf8)
    nonisolated private static let markerFooter = Data("\n".utf8)

    nonisolated static func encodeMarker(_ fingerprint: Data) -> Data {
        markerHeader + Data(fingerprint.map { String(format: "%02x", $0) }.joined().utf8) + markerFooter
    }

    /// 只接受完整的小写十六进制指纹，其余一律视为损坏。
    nonisolated static func decodeMarker(_ data: Data) -> Data? {
        let hex = Data(fingerprintHexLength: DeviceKeyPublic.fingerprintLength)
        guard data.count == markerHeader.count + hex.count + markerFooter.count,
              data.prefix(markerHeader.count) == markerHeader,
              data.suffix(markerFooter.count) == markerFooter else { return nil }
        let body = data.dropFirst(markerHeader.count).dropLast(markerFooter.count)
        var bytes = Data()
        for index in stride(from: 0, to: body.count, by: 2) {
            let high = body[body.startIndex + index], low = body[body.startIndex + index + 1]
            // hexValue 只认数字和小写 a–f，大写一律拒绝。
            guard let h = hexValue(high), let l = hexValue(low) else { return nil }
            bytes.append(h << 4 | l)
        }
        return bytes.count == DeviceKeyPublic.fingerprintLength ? bytes : nil
    }

    nonisolated private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x61...0x66: return byte - 0x61 + 10
        default: return nil
        }
    }

    nonisolated private static func readMarker(_ storage: any TrustedPeerStorage) throws -> MarkerState {
        let data: Data?
        do { data = try storage.gate.withLock { try storage.load() } }
        catch { throw IdentityError.markerUnreadable }
        guard let data else { return .absent }
        guard let fingerprint = decodeMarker(data) else { return .corrupt }
        return .recorded(fingerprint)
    }

    private struct MarkerSaveFailed: Error {}

    /// 标记缺失时在存储门内写入一次；已存在时原样读出，绝不覆盖。
    nonisolated private static func claimMarker(_ storage: any TrustedPeerStorage, fingerprint: Data) throws -> MarkerState {
        let encoded = encodeMarker(fingerprint)
        do {
            return try storage.gate.withLock {
                guard let current = try storage.load() else {
                    do { try storage.save(encoded) } catch { throw MarkerSaveFailed() }
                    return .fresh
                }
                guard let recorded = decodeMarker(current) else { return .corrupt }
                return .recorded(recorded)
            }
        } catch is MarkerSaveFailed {
            throw IdentityError.markerNotSaved
        } catch {
            throw IdentityError.markerUnreadable
        }
    }

    // MARK: 提示

    /// 入库之后的提示：路由是否可用。交接或登记失败都保留本机配对；不表示在线，也不授予接听。
    nonisolated private static func enrollmentMessage(_ handoff: PairingSession.Handoff,
                                                      _ outcome: RouteEnrollment.Outcome) -> String {
        let reason: String
        switch outcome {
        case .route: return "配对完成，路由已保存"
        case .unavailable(.noTicket):
            if case .unavailable(let failure) = handoff { reason = handoffReason(failure) }
            else { reason = "未取得登记挑战" }
        case .unavailable(.identityChanged): return "设备记录已变更，路由不可用"
        case .unavailable(let value): reason = enrollmentReason(value)
        }
        return "配对已保存，路由不可用（\(reason)）"
    }

    nonisolated private static func handoffReason(_ failure: PairingSession.HandoffFailure) -> String {
        switch failure {
        case .providerFailed: return "登记挑战获取失败"
        case .providerTimedOut: return "登记挑战获取超时"
        case .sendFailed: return "配对通道中断"
        case .receiveFailed: return "配对通道中断"
        case .timedOut: return "对方未确认收到挑战"
        case .invalidFrame: return "登记挑战无效"
        case .cancelled: return "已取消登记"
        }
    }

    nonisolated private static func enrollmentReason(_ reason: RouteEnrollment.Reason) -> String {
        switch reason {
        case .noTicket: return "未取得登记挑战"
        case .identityChanged: return "设备记录已变更"
        case .expired: return "登记挑战已过期"
        case .cancelled: return "已取消登记"
        case .superseded: return "已有新一轮登记"
        case .timedOut: return "对方尚未同意登记"
        case .rejected: return "登记服务拒绝"
        case .unreachable: return "登记服务不可达"
        case .notSaved: return "路由未能保存"
        }
    }

    /// 固定文案，不含任何输入内容。
    nonisolated private static func message(for error: Error, cancelled: Bool) -> String {
        if cancelled { return "已取消配对，未登记设备" }
        switch error {
        case is CancellationError:
            return "已取消配对，未登记设备"
        case PairingSession.Failure.refused:
            return "对方已拒绝，未登记设备"
        case let error as PairingHandshakeError:
            switch error {
            case .pairing(.expired): return "配对超时，未登记设备"
            case .invalidConfig: return "本机身份校验失败，未登记设备"
            default: return "配对校验失败，未登记设备"
            }
        case let error as PairingTransportError:
            switch error {
            case .timedOut: return "配对超时，未登记设备"
            case .authenticationFailed, .invalidFrame: return "通道认证失败，未登记设备"
            case .closed, .notConnected, .notAuthenticated, .busy, .alreadyAuthenticated, .transportFailure:
                return "连接中断，未登记设备"
            default: return "配对失败，未登记设备"
            }
        case let error as TrustedPeerError:
            switch error {
            case .revoked: return "该设备已撤销，普通配对不能恢复"
            case .alreadyTrusted: return "该设备已在列表中"
            case .keyMismatch: return "设备记录冲突，未登记设备"
            case .peerLimitReached: return "设备数量已达上限"
            case .invalidTime: return "本机时间异常，未登记设备"
            default: return "设备记录无法读写，未登记设备"
            }
        case let error as IdentityError:
            switch error {
            case .missing: return "本机身份缺失，已阻止配对，请恢复原密钥"
            case .unreadable: return "本机身份无法读取，已阻止配对"
            case .mismatch: return "本机身份与登记不一致，已阻止配对"
            case .markerCorrupt: return "本机身份登记损坏，已阻止配对"
            case .markerUnreadable: return "本机身份登记无法读取，已阻止配对"
            case .markerNotSaved: return "无法登记本机身份，已阻止配对"
            case .storeUnreadable: return "设备记录无法读取，已阻止配对"
            }
        case is DeviceKeyError:
            return "本机身份无法读取，已阻止配对"
        default:
            return "配对失败，未登记设备"
        }
    }
}

private extension Data {
    /// 长度为字节数的零串，只用来计算标记的固定长度。
    init(fingerprintHexLength bytes: Int) {
        self.init(repeating: 0, count: bytes * 2)
    }
}
