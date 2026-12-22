import Foundation
#if canImport(WebRTC)
import WebRTC
#endif

// One call owns one route lookup, one negotiation and one media handoff.
// Neither an online registration nor a signed offer may cause ringing.
@MainActor final class PairedCall: PairedScreenAttempt {
    typealias Connect = @MainActor (TrustedRendezvousSession) async throws -> ScreenConnection
    private let owner: TrustedRendezvous
    private let role: PresenceRole
    private let allowed: @MainActor () -> Bool
    private let open: Connect
    private var session: TrustedRendezvousSession?
    var onDisplay: (() -> Void)?
    func firstDisplay() {
        guard isCurrent, session?.isHandedOff == true else { return }
        let action = onDisplay
        onDisplay = nil
        action?()
    }
    private var started = false
    private var cancelled = false
    #if os(macOS)
    var grant: StandbyGrant?
    var groupOwnsGrant = false
    private var admitted = false
    private(set) var cleanupFailed = false
    var automatic: Bool { grant?.selected != nil && grant?.current == true }
    func monitorGrant() -> Bool { !admitted || grant?.check() == true }
    func authorizeScreen(unlocked: Bool, permitted: Bool) -> Bool {
        guard role == .mac, !admitted, isCurrent, let session, session.isHandedOff,
              let grant, automatic else { return false }
        let target = session.pin.target
        let pair = StandbyGrant.Binding(id: target.peerID, local: session.pin.localFingerprint,
            remote: target.peerFingerprint, pairedAtMs: target.pairedAtMs)
        admitted = grant.admit(pair, callID: session.call.session, context: AccessContext(
            screenCapture: permitted ? .granted : .denied, lock: unlocked ? .unlocked : .unknown))
        return admitted
    }
    #endif

    init(owner: TrustedRendezvous, role: PresenceRole, allowed: @escaping @MainActor () -> Bool,
         open: @escaping Connect) {
        self.owner = owner
        self.role = role
        self.allowed = allowed
        self.open = open
    }

    var isCurrent: Bool {
        #if os(macOS)
        if admitted && !automatic { return false }
        #endif
        return !cancelled && allowed()
    }

    func connect() async throws -> ScreenConnection {
        guard !started, isCurrent, !Task.isCancelled else { throw TrustedRendezvousError.closed }
        started = true
        let round = role == .mac ? try await owner.standby() : try await owner.dial()
        session = round
        try await round.recheck()
        guard isCurrent, !Task.isCancelled else { throw TrustedRendezvousError.cancelled }
        let link = try await open(round)
        do {
            try await validate()
            guard link.isAuthorized else { throw ScreenStreamError.unverified }
            return link
        } catch {
            link.close()
            throw error
        }
    }

    func validate() async throws {
        guard let session, isCurrent else { throw TrustedRendezvousError.closed }
        try await session.recheckMedia()
        #if os(macOS)
        guard monitorGrant() else { throw TrustedRendezvousError.peerRevoked }
        #endif
        guard isCurrent, !Task.isCancelled else { throw TrustedRendezvousError.cancelled }
    }

    func cancel() {
        cancelled = true
        #if os(macOS)
        if !groupOwnsGrant {
            do { try grant?.close() } catch { cleanupFailed = true }
        }
        #endif
        owner.cancel()
    }

    func release() async -> Bool {
        #if os(macOS)
        defer { grant = nil }
        #endif
        if let session { return await session.close() == .released }
        return owner.lastRelease != .offlineUnconfirmed
    }

    func failureMessage(_ error: Error) -> String {
        #if canImport(WebRTC)
        if let failure = error as? DirectPeerFailure {
            switch failure {
            case .expired: return "直连协商已超时"
            case .localDescription, .remoteDescription: return "直连描述未通过校验"
            case .channel: return "数据通道未通过校验"
            case .rejected: return "直连路径未通过校验"
            case .signaling: return "信令协商失败"
            case .busy: return "本次直连已开始"
            case .callMismatch, .closed: return "本次直连已失效"
            case .setup: return "无法建立直连"
            }
        }
        #endif
        switch error {
        case TrustedRendezvousError.routeMissing: return "没有可用的登记路由"
        case TrustedRendezvousError.routeChanged: return "登记路由已变更，请重新呼叫"
        case TrustedRendezvousError.peerRevoked: return "设备已撤销"
        case TrustedRendezvousError.signaling(.transport): return "无法与信令服务通信"
        case TrustedRendezvousError.signaling(.peerOffline): return "对方不在线"
        case TrustedRendezvousError.signaling(.busy): return "对方正在通话"
        case TrustedRendezvousError.signaling(.callExpired): return "呼叫已过期"
        case TrustedRendezvousError.signaling: return "信令协商失败"
        case is TrustedRendezvousError: return "请检查设备配对和本机身份"
        default: return "无法建立已验证的直连"
        }
    }
}

#if canImport(WebRTC)
@MainActor enum PairedRTC {
    static let factory = DirectPeer.makeFactory()
}
#endif

extension Call {
    static var pairedCallUnavailable: String? {
        #if canImport(WebRTC)
        switch PairingController.configuredEndpoint(PairingController.packagedEndpoint()) {
        case .endpoint:
            guard (try? DirectRTC.stunEndpoint(Bundle.main.object(forInfoDictionaryKey: "VCStunEndpoint"))) != nil
            else { return "安装包内的 STUN 配置无效" }
            return nil
        case .invalid: return "安装包内的信令地址配置无效"
        case .none: return "未配置信令服务，仍可使用临时连接"
        }
        #else
        return "此版本未包含 WebRTC，仍可使用临时连接"
        #endif
    }

    #if canImport(WebRTC)
    private enum StandbyError: Error { case invalid }
    private func makeAttempt(_ peerID: String, _ pairing: PairingController) throws -> PairedCall {
        guard let dependencies = pairing.callDependencies(for: peerID) else {
            throw StandbyError.invalid
        }
        guard case .endpoint(let endpoint) = PairingController.configuredEndpoint(dependencies.signalEndpoint()) else {
            throw StandbyError.invalid
        }
        #if os(macOS)
        let role = PresenceRole.mac
        #else
        let role = PresenceRole.phone
        #endif
        let stun = try DirectRTC.stunEndpoint(Bundle.main.object(forInfoDictionaryKey: "VCStunEndpoint"))
        let owner = try TrustedRendezvous(configuration: .init(role: role, peerID: peerID,
            endpoint: endpoint, directory: dependencies.directory(), key: dependencies.deviceKey(),
            requestTimeout: dependencies.requestTimeout, nowMs: dependencies.nowMs,
            transport: dependencies.enrollmentTransport))
        guard let scope = pairing.toolScope(peerID) else { throw StandbyError.invalid }
        let attempt = PairedCall(owner: owner, role: role, allowed: { [weak pairing] in
            pairing?.permitsCall(to: peerID) == true
        }) { round in
            let peer = DirectPeer(flow: round.flow, call: round.call, factory: PairedRTC.factory,
                                  stunHost: stun.host, stunPort: stun.port,
                                  nowMs: dependencies.nowMs)
            return try await peer.connect(scope: scope)
        }
        attempt.onDisplay = { [weak pairing] in pairing?.recordSuccess(id: peerID, scope: scope) }
        return attempt
    }
    #endif

    #if os(macOS)
    struct Selection: Equatable {
        let scope: String
        let grant: StandbyGrant.Record?
    }
    @discardableResult
    func startSelected(_ ids: [String], pairing: PairingController,
                       expected: [String:Selection]? = nil) -> Bool {
        guard !paused, available else { return false }
        guard (2...12).contains(ids.count), Set(ids).count == ids.count else {
            message = "请选择 2 到 12 台不同的手机"
            return false
        }
        #if canImport(WebRTC)
        do {
            let (reservation, first) = try pairing.screenGrant(for: ids[0])
            var entries = [StandbyGroup.Entry]()
            var snapshot = [String:Selection]()
            for id in ids {
                let attempt = try makeAttempt(id, pairing)
                let (grant, binding) = try pairing.screenGrant(for: id)
                guard binding.local == first.local else { throw StandbyError.invalid }
                let original = try grant.preference(binding)
                guard let scope = pairing.toolScope(id) else { throw StandbyError.invalid }
                let observed = Selection(scope: scope, grant: original)
                if let expected, expected[id] != observed { throw StandbyError.invalid }
                snapshot[id] = observed
                entries.append(.init(id: id, attempt: attempt, activate: { [weak pairing] in
                    guard pairing?.toolScope(id) == scope else { throw StandbyError.invalid }
                    // Automatic admission can only use the exact authorization
                    // observed at selection, never a newer grant.
                    if let original, try grant.preference(binding) == original {
                        try reservation.activateReserved(binding, expected: original)
                        attempt.groupOwnsGrant = true
                        attempt.grant = reservation
                        return original.mode != .once
                    }
                    return false
                }))
            }
            let group = try StandbyGroup(entries, endReservation: { try reservation.close() })
            if snapshot.values.contains(where: { $0.grant != nil }) {
                try reservation.reserve()
            }
            guard startPaired(group) else {
                try reservation.close()
                return false
            }
            returnToStandby = { [weak self, weak pairing, group] in
                guard let self, let pairing,
                      group.repeatAllowed, self.available else { return }
                self.startSelected(ids, pairing: pairing, expected: snapshot)
            }
            return true
        } catch {
            message = error is AutoAnswerGuardError
                ? "待机保护已阻止接听，请检查其他实例或复核设备授权"
                : "无法准备所选设备，请核对配对和登记"
            return false
        }
        #else
        message = "此构建不支持已配对设备的在线呼叫"
        return false
        #endif
    }
    #endif

    // The device list supplies only the chosen peer. No endpoint, route,
    // identity material or answer authorization is accepted from a view.
    @discardableResult
    func startPaired(peerID: String, pairing: PairingController) -> Bool {
        guard !paused else { message = "已暂停接收所有来电"; return false }
        guard available else { return false }
        #if canImport(WebRTC)
        do {
            let attempt = try makeAttempt(peerID, pairing)
            #if os(macOS)
            let (grant, binding) = try pairing.screenGrant(for: peerID)
            try grant.arm(binding)
            attempt.grant = grant
            #endif
            let started = startPaired(attempt, peerID: peerID)
            #if os(macOS)
            if started, let previous = grant.selected, previous.mode != .once {
                returnToStandby = { [weak self, weak pairing] in
                    guard let self, let pairing, self.available,
                          let (store, pair) = try? pairing.screenGrant(for: peerID),
                          (try? store.preference(pair)) == previous else { return }
                    self.startPaired(peerID: peerID, pairing: pairing)
                }
            }
            #endif
            if !started { attempt.cancel() }
            return started
        } catch {
            #if os(macOS)
            if error is AutoAnswerGuardError {
                message = "待机保护已阻止接听，请检查其他实例或复核设备授权"
                return false
            }
            #endif
            message = "无法准备已配对设备的直连"
            return false
        }
        #else
        message = "此构建不支持已配对设备的在线呼叫"
        return false
        #endif
    }
}

#if os(macOS)
extension PairingController {
    typealias Retirement = @Sendable () async -> Bool
    func prepareRetirements(_ selected: [Peer]) -> [Retirement] {
        guard !selected.isEmpty else { return [] }
        guard let routed = try? routesForCleanup() else { return [{ false }] }
        return selected.compactMap { peer -> Retirement? in
            guard routed.contains(peer.id) else { return nil }
            guard let dep = callDependencies(for: peer.id),
                  case .endpoint(let endpoint) = Self.configuredEndpoint(dep.signalEndpoint()) else { return { false } }
            do {
                return try TrustedRendezvous.retirement(.init(role: .mac, peerID: peer.id,
                    endpoint: endpoint, directory: dep.directory(), key: dep.deviceKey(),
                    requestTimeout: dep.requestTimeout, nowMs: dep.nowMs, transport: dep.enrollmentTransport),
                    pairedAtMs: peer.pairedAtMs)
            } catch { return { false } }
        }
    }

    func finishRetirements(_ pending: [Retirement]) {
        guard !pending.isEmpty else { return }
        Task { [weak self] in await self?.retireBatch(pending) }
    }

    func retireBatch(_ pending: [Retirement], until deadline: ContinuousClock.Instant = .now + .seconds(30)) async {
        // Never block local revocation. Limit in-flight requests, notify on the
        // first failure, and cancel the batch well before signatures expire.
        await withTaskGroup(of: Bool?.self) { tasks in
            tasks.addTask {
                try? await Task.sleep(until: deadline, clock: .continuous)
                return nil
            }
            defer { tasks.cancelAll() }
            var next = 0, running = 0
            while next < pending.count || running > 0 {
                guard !Task.isCancelled, ContinuousClock.now < deadline else { warnRetirement(); return }
                while running < 4, next < pending.count {
                    let action = pending[next]
                    tasks.addTask {
                        guard !Task.isCancelled, ContinuousClock.now < deadline else { return false }
                        return await action()
                    }
                    next += 1
                    running += 1
                }
                guard let result = await tasks.next(), let result else { warnRetirement(); return }
                if !result { warnRetirement() }
                running -= 1
            }
        }
    }

    func revokePhone(id: String) {
        guard !busy else { return }
        let pending = prepareRetirements(peers.filter { $0.id == id })
        var barrier: StandbyGrant?
        var protected = false
        do {
            let (store, pair) = try screenGrant(for: id)
            try store.beforeRevocation(pair)
            barrier = store
            protected = true
        } catch { /* Still revoke trust when preference storage fails. */ }
        remove(id: id)
        finishRetirements(pending)
        do { try barrier?.close() } catch { protected = false }
        if !protected { warnGrantReview() }
    }

    func screenGrant(for id: String) throws -> (StandbyGrant, StandbyGrant.Binding) {
        guard let dep = callDependencies(for: id) else { throw StandbyGrant.Failure.changed }
        let marker = try dep.identityMarker()
        guard let bytes = try marker.gate.withLock({ try marker.load() }),
              let local = Self.decodeMarker(bytes) else { throw StandbyGrant.Failure.changed }
        let grant = try StandbyGrant(directory: dep.directory(), peers: dep.trustedStore())
        return (grant, try grant.binding(id: id, local: local))
    }
}
#endif
