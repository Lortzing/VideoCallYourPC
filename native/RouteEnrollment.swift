import Foundation

// 已配对路由登记的业务层：把"申请挑战、双方同意、有限退避查询、核对并保存路由"收在一处，
// 供 PairingController 之后调用。不写界面，不接触配对通道，也不修改可信记录。
//
// 流程
//   Mac：把 provider 交给 PairingSession.runWithEnrollment。登记成功后它申请挑战、先 agree，
//        确认对端尚未同意后把挑战作为交接帧发给手机。
//   手机：配对入库后调用 complete，先 agree，再查询。
//   两端：只有本机身份和可信记录仍然有效、挑战未过期、任务未取消时才查询；查询次数和间隔都有上限。
//        拿到路由后再次核对身份和记录代次，保存到 PairedRouteStore 并回读，才返回路由可用。
//
// 边界
//   - 拿到挑战不等于路由可用：没有保存成功的结果一律是 unavailable。
//   - 超时、换钥、撤销、取消、查询失败都不会撤销配对，也不会让旧的回调覆盖新的路由：
//     同一对端的新一轮会让旧一轮作废；保存前还要在可信记录里重新核对代次。
//   - 端点只接受调用方给出的 HTTPS /v1；没有默认端点，也不接受任何明文 HTTP。
//     请求时限和查询节奏都由调用方给出，没有网络默认值。
//   - 结果是固定枚举，不携带挑战、路由、端点或记录内容。
// 仅依赖 Foundation、PairingSession.swift、RendezvousClient.swift、PairedRouteStore.swift 及其间接依赖。

@MainActor
final class RouteEnrollment {
    /// 配置错误，固定枚举。
    enum Failure: Error, Equatable {
        /// 端点不是 HTTPS /v1。
        case invalidEndpoint
        /// 请求时限不在 1 到 30 秒之间。
        case invalidTimeout
        /// 查询节奏不合法。
        case invalidSchedule
        /// 服务端状态与预期不符（Mac 申请挑战时）。
        case unexpected
    }

    /// 查询节奏：最多 attempts 次，两次之间的等待从 initialDelayMs 起逐次加倍，不超过 maximumDelayMs。
    struct Schedule: Sendable, Equatable {
        let attempts: Int
        let initialDelayMs: Int64
        let maximumDelayMs: Int64
    }

    /// 路由不可用的原因，固定枚举。
    enum Reason: String, Sendable, Equatable {
        /// 交接没有拿到挑战。
        case noTicket
        /// 本机身份或可信记录不再有效：换钥、撤销、忘记、重配。
        case identityChanged
        /// 挑战已过期。
        case expired
        /// 任务被取消。
        case cancelled
        /// 同一对端已有新一轮，旧一轮作废。
        case superseded
        /// 查询次数用尽，对端仍未同意。
        case timedOut
        /// 服务端拒绝或响应不合规。
        case rejected
        /// 传输失败或单次请求超时。
        case unreachable
        /// 路由没有通过核对或没有保存成功。
        case notSaved
    }

    enum Outcome: Sendable, Equatable {
        /// 路由已核对、保存并回读。
        case route(String)
        /// 路由不可用；配对本身保留。
        case unavailable(Reason)
    }

    private let role: PresenceRole
    private let endpoint: URL
    private let nowMs: @Sendable () -> Int64
    private let requestTimeout: TimeInterval
    private let schedule: Schedule
    private let transport: (any RendezvousTransport)?
    private let signer: PresenceSigner
    private let store: PairedRouteStore
    /// 每个对端当前的一轮；新一轮让旧一轮作废。
    private var rounds: [String: Int] = [:]

    /// - Parameters:
    ///   - role: 本端角色。Mac 提供 provider；手机在 complete 里先 agree。
    ///   - endpoint: 信令服务的 HTTPS /v1 端点。不接受 HTTP，也不接受回环测试端口。
    ///   - directory: 保存路由记录的私有目录，与可信记录同目录即可，文件名不同。
    ///   - key: 本机已有的 DeviceKey，只读取和签名。
    ///   - localKey: 已固定的本机公钥；每次签名都会核对读到的密钥与它一致。
    ///   - peers: 可信记录；每次签名和保存都会重新核对。
    ///   - nowMs: 注入的当前时间，毫秒。
    ///   - requestTimeout: 单次请求的时限，1 到 30 秒。
    ///   - schedule: 查询节奏。
    ///   - transport: 仅测试用的传输替身；不给则用系统的 HTTPS 传输。
    init(role: PresenceRole, endpoint: URL, directory: URL, key: DeviceKey, localKey: DeviceKeyPublic,
         peers: TrustedPeerStore, nowMs: @escaping @Sendable () -> Int64,
         requestTimeout: TimeInterval, schedule: Schedule,
         transport: (any RendezvousTransport)? = nil) throws {
        guard RendezvousClient.isValidEndpoint(endpoint, testLoopbackPort: nil) else {
            throw Failure.invalidEndpoint
        }
        guard requestTimeout.isFinite,
              (RendezvousRules.minTimeoutSeconds...RendezvousRules.maxTimeoutSeconds).contains(requestTimeout)
        else { throw Failure.invalidTimeout }
        guard (1...32).contains(schedule.attempts), schedule.initialDelayMs >= 0,
              schedule.maximumDelayMs >= schedule.initialDelayMs, schedule.maximumDelayMs <= 5_000
        else { throw Failure.invalidSchedule }
        self.role = role
        self.endpoint = endpoint
        self.nowMs = nowMs
        self.requestTimeout = requestTimeout
        self.schedule = schedule
        self.transport = transport
        let signer = PresenceSigner(role: role, localKey: localKey, key: key, peers: peers)
        self.signer = signer
        store = try PairedRouteStore(directory: directory, signer: signer, nowMs: nowMs)
    }

    /// Mac：交给 PairingSession.runWithEnrollment 的 provider。
    /// 申请挑战并先 agree；确认对端尚未同意、本轮仍在等待后，返回要交接给手机的挑战。
    /// 任何一步失败都抛错，交接按路由不可用处理，配对本身保留。
    var provider: @Sendable (TrustedPeer) async throws -> PairingSession.Ticket {
        { [self] peer in try await macTicket(peer) }
    }

    /// 配对入库之后调用。Mac 直接查询；手机先 agree 再查询。
    /// 只有保存并回读成功才返回 route；其余一律是 unavailable，并说明原因。
    func complete(_ enrollment: PairingSession.Enrollment) async -> Outcome {
        let peer = enrollment.peer
        let round = (rounds[peer.peerID] ?? 0) + 1
        rounds[peer.peerID] = round
        guard let ticket = enrollment.ticket else { return .unavailable(.noTicket) }
        let challenge = EnrollmentChallenge(session: ticket.session, expiresAtMs: ticket.expiresAtMs)
        guard let client = try? enrollmentClient(peer) else { return .unavailable(.rejected) }

        if role == .phone {
            if let reason = blocked(round, peer, ticket) { return .unavailable(reason) }
            do {
                _ = try await within(requestTimeout) { try await client.agree(challenge) }
            } catch {
                return .unavailable(reason(for: error))
            }
        }

        for attempt in 0..<schedule.attempts {
            if let reason = blocked(round, peer, ticket) { return .unavailable(reason) }
            let poll: EnrollmentPoll
            do {
                poll = try await within(requestTimeout) { try await client.poll(challenge) }
            } catch {
                return .unavailable(reason(for: error))
            }
            if case .route(let allocated) = poll {
                return save(allocated, peer: peer, round: round)
            }
            guard attempt + 1 < schedule.attempts else { break }
            let delay = min(schedule.maximumDelayMs, schedule.initialDelayMs << min(attempt, 30))
            let remaining = ticket.expiresAtMs - nowMs()
            guard remaining > 0 else { return .unavailable(.expired) }
            do {
                try await Task.sleep(for: .milliseconds(min(delay, remaining)))
            } catch {
                return .unavailable(.cancelled)
            }
        }
        return .unavailable(.timedOut)
    }

    // MARK: 内部

    private func macTicket(_ peer: TrustedPeer) async throws -> PairingSession.Ticket {
        let client = try enrollmentClient(peer)
        let ticket = try await client.challenge()
        // 先 agree：对端尚未同意时返回 false；随后本端查询应仍是 pending。
        guard try await !client.agree(ticket) else { throw Failure.unexpected }
        guard try await client.poll(ticket) == .pending else { throw Failure.unexpected }
        return PairingSession.Ticket(session: ticket.session, expiresAtMs: ticket.expiresAtMs)
    }

    private func enrollmentClient(_ peer: TrustedPeer) throws -> EnrollmentClient {
        try EnrollmentClient(endpoint: endpoint, signer: signer,
                             target: RendezvousTarget(peerID: peer.peerID, peerFingerprint: peer.fingerprint,
                                                      pairedAtMs: peer.pairedAtMs),
                             nowMs: nowMs, timeoutSeconds: requestTimeout, transport: transport)
    }

    private func isCurrent(_ round: Int, _ peer: TrustedPeer) -> Bool {
        rounds[peer.peerID] == round
    }

    /// 发请求之前的四项检查：这一轮仍然有效、任务未取消、身份和可信记录仍然有效、挑战未过期。
    private func blocked(_ round: Int, _ peer: TrustedPeer, _ ticket: PairingSession.Ticket) -> Reason? {
        guard isCurrent(round, peer) else { return .superseded }
        guard !Task.isCancelled else { return .cancelled }
        guard identityValid(peer) else { return .identityChanged }
        guard PairingSession.isLive(ticket, now: nowMs()) else { return .expired }
        return nil
    }

    /// 重新加载本机身份并核对已固定公钥，再在可信记录里核对这个对端的指纹和配对代次。
    private func identityValid(_ peer: TrustedPeer) -> Bool {
        let now = nowMs()
        guard TrustedPeerRules.isValidTimeMs(now) else { return false }
        return (try? signer.checkedPair(peerID: peer.peerID, fingerprint: peer.fingerprint,
                                       pairedAtMs: peer.pairedAtMs, nowMs: now)) != nil
    }

    /// 收到路由后：这一轮仍然有效、身份和代次仍然有效，才保存并回读。
    private func save(_ allocated: String, peer: TrustedPeer, round: Int) -> Outcome {
        guard isCurrent(round, peer) else { return .unavailable(.superseded) }
        guard !Task.isCancelled else { return .unavailable(.cancelled) }
        guard identityValid(peer) else { return .unavailable(.identityChanged) }
        do {
            try store.save(peerID: peer.peerID, peerFingerprint: peer.fingerprint, pairedAtMs: peer.pairedAtMs,
                           endpoint: endpoint, route: allocated)
            guard try store.route(peerID: peer.peerID, peerFingerprint: peer.fingerprint,
                                  pairedAtMs: peer.pairedAtMs, endpoint: endpoint) == allocated
            else { return .unavailable(.notSaved) }
        } catch let error as PairedRouteError {
            if case .identity = error { return .unavailable(.identityChanged) }
            return .unavailable(.notSaved)
        } catch {
            return .unavailable(.notSaved)
        }
        return .route(allocated)
    }

    private func reason(for error: Error) -> Reason {
        if error is TimedOut { return .unreachable }
        if error is CancellationError || Task.isCancelled { return .cancelled }
        guard let error = error as? RendezvousError else { return .rejected }
        switch error {
        case .transport:
            return .unreachable
        case .presence(let failure):
            switch failure {
            case .peerNotFound, .peerRevoked, .peerKeyChanged, .pairingChanged,
                 .localKeyMissing, .localKeyUnavailable, .localKeyChanged:
                return .identityChanged
            default:
                return .rejected
            }
        case .invalidConfiguration, .invalidRequest, .requestTooLarge, .responseTooLarge, .malformedResponse,
             .rejected, .busy, .peerOffline, .tooManyChallenges, .challengeMismatch,
             .clockAnomaly, .callExpired, .callMismatch, .notAccepted, .notAllowed:
            return .rejected
        case .challengeExpired:
            return .expired
        }
    }

    private struct TimedOut: Error {}

    /// 两个等待中先到的一个；后到的结果丢弃。等待可以被取消。
    private final class First<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var handler: ((Result<Value, Error>) -> Void)?
        private var stored: Result<Value, Error>?
        private var settled = false

        func fire(_ result: Result<Value, Error>) {
            lock.lock()
            guard !settled else {
                lock.unlock()
                return
            }
            settled = true
            stored = result
            let handler = self.handler
            self.handler = nil
            lock.unlock()
            handler?(result)
        }

        func wait() async throws -> Value {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    lock.lock()
                    if let stored {
                        lock.unlock()
                        continuation.resume(with: stored)
                    } else {
                        handler = { continuation.resume(with: $0) }
                        lock.unlock()
                    }
                }
            } onCancel: {
                fire(.failure(CancellationError()))
            }
        }
    }

    /// 在时限内完成；超时或取消后不再等待操作本身，操作任务被取消，迟到的结果被丢弃。
    private func within<T: Sendable>(_ seconds: TimeInterval,
                                     _ operation: @escaping @Sendable () async throws -> T) async throws -> T {
        let first = First<T>()
        let work = Task { () -> Void in
            do { first.fire(.success(try await operation())) }
            catch { first.fire(.failure(error)) }
        }
        let timer = Task { () -> Void in
            do { try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000)) }
            catch { return }
            first.fire(.failure(TimedOut()))
        }
        defer {
            timer.cancel()
            work.cancel()
        }
        return try await first.wait()
    }
}
