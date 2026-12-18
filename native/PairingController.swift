import Foundation
import Network
import Combine

// 第一批配对业务层（NATIVE_DELIVERY.md「第一批并行开发接口」）：macOS 与 iOS 共用，界面只读状态、只调六个方法。
// - 角色：listen 是 Mac，创建 VCP2 邀请并等待手机；join 是手机，凭邀请连接。临时 VC1 邀请一律不进入配对。
// - 复用 PairingSession、DeviceKey、TrustedPeers：握手、核对码、确认、登记和撤销都在原有模块里完成。
// - 两分钟总期限从 listen/join 调用起算，包含人工核对；到期由本层结束本轮并释放通道。
// - 本层只在用户显式调用后启动监听或连接；初始化和 refresh 不创建密钥、不登记身份、不启动任何服务。
// - 身份保护：只有钥匙串明确缺失、可信记录（含墓碑）为空且没有身份标记时才创建；标记只记本机公钥指纹，
//   只在缺失时首次写入，之后缺钥、指纹变更、读取异常、标记损坏或写入失败都阻断，不换钥、不覆盖。
// - 状态只给固定的中文提示，不含地址、密钥、邀请、核对码或设备标识。
// - 每轮操作是一个 Operation；只有 current 指向的操作才能改变状态，旧回调和旧任务的收尾不能复活已结束的轮次。

@MainActor
public final class PairingController: ObservableObject {

    // MARK: 公开状态

    public struct Peer: Identifiable, Hashable, Sendable {
        /// 对端已确认公钥的 SHA-256 指纹，小写十六进制。
        public let id: String
        /// 本地给对方的备注。
        public let name: String
    }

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
    }

    nonisolated static let keyLabel = "com.lortzing.videocall.device-key"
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
            sleep: defaultSleep)
    }

    private nonisolated static func liveDirectory() throws -> URL {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
        return base.appendingPathComponent(directoryName, isDirectory: true)
    }

    private nonisolated static let unsavedNotice = "有撤销尚未保存，重启后可能恢复，请重试"

    private let dependencies: Dependencies
    private var store: TrustedPeerStore?
    private var current: Operation?
    /// 当前 status 是否是"撤销尚未保存"的警告。
    private var revocationNotice = false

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
            peers = try Self.list(store)
            if !busy {
                // 补写成功后撤掉之前的警告；其余提示不属于这里，不动。
                if unsaved { status = Self.unsavedNotice }
                else if revocationNotice { status = "" }
                revocationNotice = unsaved
            }
        } catch {
            if !busy { status = "设备记录无法读取" }
        }
    }

    /// Mac：在这个地址上创建配对邀请并等待手机。监听就绪后 invitation 才非空。
    public func listen(address: String, name: String) {
        guard !busy else { return }
        guard TrustedPeerRules.isValidName(name) else {
            status = "请填写有效的备注名称"
            return
        }
        do {
            start(try PairingInvite(address: address), name: name, role: .mac)
        } catch {
            status = "地址不可用，请选择本机私网或全局单播地址"
        }
    }

    /// 手机：凭 Mac 给出的 VCP2 邀请连接并开始握手。
    public func join(invitation: String, name: String) {
        guard !busy else { return }
        guard TrustedPeerRules.isValidName(name) else {
            status = "请填写有效的备注名称"
            return
        }
        do {
            start(try PairingInvite(text: invitation), name: name, role: .phone)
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

    /// 取消、离开页面或退到后台。不会登记任何设备。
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
        finish(op, "已取消配对，未登记设备")
    }

    /// Mac 撤销，手机忘记或本地撤销。之后列表不再显示该设备；身份标记不动。
    public func remove(id: String) {
        do {
            let store = try trustedStore()
            // 先看是否在可信列表里；已撤销的记录再撤销一次是空操作，用来顺带补写未保存的撤销。
            let known = try store.trustedPeers().contains { $0.peerID == id }
            try store.revoke(peerID: id, atMs: Int64(PairingHandshake.systemTime()))
            peers = try Self.list(store)
            revocationNotice = false
            status = known ? "已撤销该设备" : "设备不存在或已撤销"
        } catch TrustedPeerError.revocationNotSaved {
            peers = (try? trustedStore()).flatMap { try? Self.list($0) } ?? []
            revocationNotice = true
            status = "撤销未能保存，重启后可能恢复，请重试"
        } catch TrustedPeerError.notFound {
            peers = (try? trustedStore()).flatMap { try? Self.list($0) } ?? []
            status = "设备不存在或已撤销"
        } catch {
            status = "设备记录无法读写，撤销未完成"
        }
    }

    // MARK: 一轮操作

    @MainActor
    private final class Operation {
        enum Phase { case preparing, listening, connecting, handshaking, confirming, awaitingPeer }

        let invite: PairingInvite
        let name: String
        let role: PairingTransport.Role
        let decision = Decision()
        let startedAt = Date()
        var phase: Phase = .preparing
        var cancelled = false
        var task: Task<Void, Never>?
        var deadline: Task<Void, Never>?
        var channel: PairingTransport?

        init(invite: PairingInvite, name: String, role: PairingTransport.Role) {
            self.invite = invite
            self.name = name
            self.role = role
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

    private func start(_ invite: PairingInvite, name: String, role: PairingTransport.Role) {
        let op = Operation(invite: invite, name: name, role: role)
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
            // 钥匙串、标记和记录文件的读写都不放在主线程。
            let identity = try await Task.detached { try Self.resolveIdentity(dependencies) }.value
            try Task.checkCancellation()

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
            _ = try await PairingSession.exchange(channel, key: identity.key,
                                                   signer: { try deviceKey.sign($0) },
                                                   store: identity.store, name: op.name) { [weak self] digits in
                guard let self else { return nil }
                return try await self.ask(digits, op)
            }
            finish(op, "配对完成，已加入设备列表")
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
        finish(op, op.cancelled ? "已取消配对，未登记设备" : "配对超时，未登记设备")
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
        if let store = try? trustedStore() {
            peers = (try? Self.list(store)) ?? peers
        }
    }

    // MARK: 设备列表

    private func trustedStore() throws -> TrustedPeerStore {
        if let store { return store }
        let created = try dependencies.trustedStore()
        store = created
        return created
    }

    nonisolated private static func list(_ store: TrustedPeerStore) throws -> [Peer] {
        try store.trustedPeers()
            .sorted { ($0.pairedAtMs, $0.peerID) < ($1.pairedAtMs, $1.peerID) }
            .map { Peer(id: $0.peerID, name: $0.name) }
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
        return Identity(key: key, deviceKey: deviceKey, store: store)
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
