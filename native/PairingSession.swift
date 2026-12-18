import Foundation

/// Called after listen/connect. A nil decision means explicit refusal.
/// The confirmation callback runs in its own task while the channel is watched for the peer,
/// so it must dismiss on cancellation and expiry and return promptly once cancelled.
///
/// `run` and `exchange` are the ordinary VCP2 pairing: one handshake, local registration, close.
/// `runWithEnrollment` and `exchangeWithEnrollment` are the opt-in variant: after both sides have
/// confirmed and this side has registered the peer, and before the channel is closed, the Mac
/// obtains one enrollment challenge from the injected provider and sends it as a single frame
/// over the same encrypted pairing channel; the phone receives it. A failed handoff never
/// undoes the registration: the result carries the registered peer and marks the route unavailable.
enum PairingSession {
    enum Failure: Error { case refused, unexpectedStep, invalidTimeout }

    // MARK: 登记交接

    /// 一张登记挑战：64 个小写十六进制字符的会话号和它的期限，毫秒。
    struct Ticket: Sendable, Equatable {
        let session: String
        let expiresAtMs: Int64
    }

    /// 交接失败的原因，固定集合，不携带任何输入内容。
    enum HandoffFailure: String, Sendable, Equatable {
        /// Mac 没有给出 provider，或 provider 抛错。
        case providerFailed
        /// provider 超过时限。
        case providerTimedOut
        /// 帧没有发出去。
        case sendFailed
        /// 通道在帧到达之前关闭或出错。
        case receiveFailed
        /// 等待帧超时。
        case timedOut
        /// 帧格式不对，或期限不在 now < 期限 <= now + 15000 之内。
        case invalidFrame
        /// 本轮任务在交接期间被取消。
        case cancelled
    }

    enum Handoff: Sendable, Equatable {
        case delivered(Ticket)
        case unavailable(HandoffFailure)
    }

    /// 登记交接的结果。peer 已经写入可信记录；交接失败时它仍然有效，保留手动配对。
    struct Enrollment: Sendable, Equatable {
        let peer: TrustedPeer
        let handoff: Handoff

        /// 交接成功的挑战；路由不可用时为空。
        var ticket: Ticket? {
            if case .delivered(let ticket) = handoff { return ticket }
            return nil
        }

        var routeAvailable: Bool { ticket != nil }
    }

    static let enrollmentPrefix = "VCER1"
    /// 挑战期限最长比现在晚这么多毫秒。
    static let enrollmentLifetimeMs: Int64 = 15_000
    /// provider 和等待帧的默认时限，秒。
    static let enrollmentTimeout: TimeInterval = 10

    // MARK: 普通配对

    static func run(_ channel: PairingTransport, key: DeviceKey, store: TrustedPeerStore,
                    name: String, repairing: DeviceKeyPublic? = nil,
                    confirm: @escaping (String) async throws -> String?) async throws -> TrustedPeer {
        defer { channel.close() }
        return try await exchange(channel, key: key.load(), signer: key.sign,
                           store: store, name: name, repairing: repairing, confirm: confirm)
    }

    static func exchange(_ channel: PairingTransport, key: DeviceKeyPublic,
                         signer: @escaping PairingHandshake.Signer, store: TrustedPeerStore,
                         name: String, repairing: DeviceKeyPublic? = nil,
                         confirm: @escaping (String) async throws -> String?) async throws -> TrustedPeer {
        defer { channel.close() }
        return try await withTaskCancellationHandler(operation: {
            try await negotiate(channel, key: key, signer: signer, store: store, name: name,
                                repairing: repairing, confirm: confirm)
        }, onCancel: { channel.close() })
    }

    // MARK: 登记交接配对

    /// 普通配对之后、关闭之前经同一条加密配对通道交接一帧登记挑战。
    /// - Parameters:
    ///   - nowMs: 注入的当前时间，毫秒。交接前后都用它核对期限。
    ///   - provider: 只由 Mac 提供。登记成功后以已登记的对端调用，返回要发送的挑战。
    ///   - timeout: provider 和等待帧的时限，秒。
    /// 握手、确认或登记失败照常抛错（此时没有入库）；入库之后交接失败只标记路由不可用。
    static func runWithEnrollment(_ channel: PairingTransport, key: DeviceKey, store: TrustedPeerStore,
                                  name: String, repairing: DeviceKeyPublic? = nil,
                                  nowMs: @escaping @Sendable () -> Int64,
                                  provider: (@Sendable (TrustedPeer) async throws -> Ticket)? = nil,
                                  timeout: TimeInterval = enrollmentTimeout,
                                  confirm: @escaping (String) async throws -> String?) async throws -> Enrollment {
        defer { channel.close() }
        return try await exchangeWithEnrollment(channel, key: key.load(), signer: key.sign, store: store,
                                                name: name, repairing: repairing, nowMs: nowMs,
                                                provider: provider, timeout: timeout, confirm: confirm)
    }

    static func exchangeWithEnrollment(_ channel: PairingTransport, key: DeviceKeyPublic,
                                       signer: @escaping PairingHandshake.Signer, store: TrustedPeerStore,
                                       name: String, repairing: DeviceKeyPublic? = nil,
                                       nowMs: @escaping @Sendable () -> Int64,
                                       provider: (@Sendable (TrustedPeer) async throws -> Ticket)? = nil,
                                       timeout: TimeInterval = enrollmentTimeout,
                                       confirm: @escaping (String) async throws -> String?) async throws -> Enrollment {
        guard timeout.isFinite, timeout > 0, timeout <= PairingTransport.messageTimeout else {
            throw Failure.invalidTimeout
        }
        defer { channel.close() }
        return try await withTaskCancellationHandler(operation: {
            let state = try await handshake(channel, key: key, signer: signer, repairing: repairing)
            try Task.checkCancellation()
            let trailing = try await settle(state, channel: channel, confirm: confirm, enrollment: true)
            do {
                try Task.checkCancellation()
                guard state.status().state == .verified else { throw Failure.refused }
                let peer = try store.register(state, name: name,
                                              mode: repairing == nil ? .newDevice : .explicitRepair)
                // 已入库：交接失败只标记路由不可用，不抛错，不撤销登记。
                let handoff = await handOff(channel, trailing: trailing, peer: peer, nowMs: nowMs,
                                            provider: provider, timeout: timeout)
                channel.close()
                if let trailing { await trailing.finish() }
                return Enrollment(peer: peer, handoff: handoff)
            } catch {
                channel.close()
                if let trailing { await trailing.finish() }
                throw error
            }
        }, onCancel: { channel.close() })
    }

    // MARK: 握手编排（两种配对共用）

    private static func negotiate(_ channel: PairingTransport, key: DeviceKeyPublic,
                                  signer: @escaping PairingHandshake.Signer, store: TrustedPeerStore,
                                  name: String, repairing: DeviceKeyPublic?,
                                  confirm: @escaping (String) async throws -> String?) async throws -> TrustedPeer {
        let state = try await handshake(channel, key: key, signer: signer, repairing: repairing)
        try Task.checkCancellation()
        _ = try await settle(state, channel: channel, confirm: confirm, enrollment: false)
        try Task.checkCancellation()
        guard state.status().state == .verified else { throw Failure.refused }
        return try store.register(state, name:name, mode:repairing == nil ? .newDevice : .explicitRepair)
    }

    /// 认证并交换 invite、offer、answer、reveal；返回停在确认前的握手状态。
    private static func handshake(_ channel: PairingTransport, key: DeviceKeyPublic,
                                  signer: @escaping PairingHandshake.Signer,
                                  repairing: DeviceKeyPublic?) async throws -> PairingHandshake {
        try await channel.authenticate()
        let state: PairingHandshake
        switch channel.role {
        case .mac:
            state = try PairingHandshake(role:.mac, key:key, signer:signer,
                pairingID:UUID().uuidString, peerKey:repairing)
            try await channel.send(state.invite())
            guard let answer = try state.receive(await channel.receive()) else { throw Failure.unexpectedStep }
            try await channel.send(answer)
            _ = try state.receive(await channel.receive())
        case .phone:
            state = try PairingHandshake(role:.phone, key:key, signer:signer,
                invite:await channel.receive(), peerKey:repairing)
            try await channel.send(state.offer())
            guard let reveal = try state.receive(await channel.receive()) else { throw Failure.unexpectedStep }
            try await channel.send(reveal)
        }
        return state
    }

    // MARK: 确认阶段

    private enum Event: @unchecked Sendable {
        case local(String?)
        case peer(Data)
        case failure(Error)
    }

    private enum Step {
        /// 两条 accept 都还没到。
        case awaitingFirst
        /// 本端已确认，等对端的那一条消息。
        case awaitingPeer
        /// 对端已接受，等本端明确确认。
        case awaitingLocal
    }

    /// 一次性开关：读取者拿到对端第一条消息后停在这里。
    /// open 之后继续读通道（只为发现对端随后断开）；stop 之后直接结束，不再读。
    private final class Watch: @unchecked Sendable {
        private let lock = NSLock()
        private var state = 0
        private var waiter: CheckedContinuation<Bool, Never>?

        func open() { resume(true) }
        func stop() { resume(false) }

        private func resume(_ value: Bool) {
            lock.lock()
            guard state == 0 else {
                lock.unlock()
                return
            }
            state = value ? 1 : 2
            let waiter = self.waiter
            self.waiter = nil
            lock.unlock()
            waiter?.resume(returning: value)
        }

        /// true：继续读；false：已被停止。
        func wait() async -> Bool {
            await withCheckedContinuation { continuation in
                lock.lock()
                if state != 0 {
                    lock.unlock()
                    continuation.resume(returning: state == 1)
                } else {
                    waiter = continuation
                    lock.unlock()
                }
            }
        }
    }

    /// 读取者在对端 accept 之后读到的那一条消息。普通配对不会用它；登记交接时它就是交接帧。
    private final class Tail: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Result<Data, Error>?
        private var waiter: CheckedContinuation<Data, Error>?

        func fire(_ value: Result<Data, Error>) {
            lock.lock()
            guard stored == nil else {
                lock.unlock()
                return
            }
            stored = value
            let waiter = self.waiter
            self.waiter = nil
            lock.unlock()
            waiter?.resume(with: value)
        }

        func take() async throws -> Data {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    lock.lock()
                    if let stored {
                        lock.unlock()
                        continuation.resume(with: stored)
                    } else {
                        waiter = continuation
                        lock.unlock()
                    }
                }
            } onCancel: {
                fire(.failure(CancellationError()))
            }
        }
    }

    /// 确认阶段留下的读取任务：它可能正停在一次读取上（对端先接受的情形），结果交给 next()。
    private final class Trailing: @unchecked Sendable {
        private let task: Task<Void, Never>
        private let tail: Tail

        init(task: Task<Void, Never>, tail: Tail) {
            self.task = task
            self.tail = tail
        }

        func next() async throws -> Data { try await tail.take() }

        /// 通道关闭之后调用：等读取任务退出。
        func finish() async {
            task.cancel()
            _ = await task.result
        }
    }

    /// 等待本端确认的同时监听对端。线协议不变：仍是 reveal 之后两条 accept 交叉，或一条 reject。
    /// - 对端拒绝或连接断开：本轮立即结束，本端确认回调被取消，不登记。
    /// - 对端先接受：确认提示保留，仍要等本端明确确认后才发送 accept；已读到的 accept 不重读，
    ///   读取者继续读通道只为发现对端随后断开。
    /// - 本端先确认：发送 accept，再处理对端的那一条消息；本端已确认时读取者不再预读。
    /// 握手状态只在下面这一个串行循环里读写；从确认阶段起通道只有一个读取者。
    /// 任何出口都会取消并等待本端确认任务结束；confirm 回调被取消后不返回，本方法就无法返回。
    /// 普通配对在成功时关闭通道；登记交接在成功时保留通道，把读取任务交还给调用方。
    private static func settle(_ state: PairingHandshake, channel: PairingTransport,
                               confirm: @escaping (String) async throws -> String?,
                               enrollment: Bool) async throws -> Trailing? {
        let code = try state.checkCode()
        let callback = UncheckedSendable(value: confirm)
        let watch = Watch()
        let tail = Tail()
        let (stream, continuation) = AsyncStream<Event>.makeStream()
        let local = Task { () -> Void in
            do { continuation.yield(.local(try await callback.value(code))) }
            catch { continuation.yield(.failure(error)) }
        }
        let reader = Task { () -> Void in
            do {
                continuation.yield(.peer(try await channel.receive()))
                guard await watch.wait() else { return }
                let frame = try await channel.receive()
                continuation.yield(.failure(Failure.unexpectedStep))
                tail.fire(.success(frame))
            } catch {
                continuation.yield(.failure(error))
                tail.fire(.failure(error))
            }
        }
        continuation.onTermination = { _ in
            local.cancel()
            reader.cancel()
        }
        func abandon() async {
            local.cancel()
            reader.cancel()
            channel.close()
            watch.stop()
            continuation.finish()
            _ = await local.result
            _ = await reader.result
        }
        var step = Step.awaitingFirst
        do {
            try await withTaskCancellationHandler {
                for await event in stream {
                    switch event {
                    case .failure(let error):
                        throw error
                    case .local(let entered):
                        guard step != .awaitingPeer else { throw Failure.unexpectedStep }
                        guard let entered else {
                            try await channel.send(state.reject())
                            throw Failure.refused
                        }
                        try await channel.send(state.confirm(entered))
                        if step == .awaitingLocal { return }
                        step = .awaitingPeer
                    case .peer(let message):
                        guard step != .awaitingLocal else { throw Failure.unexpectedStep }
                        _ = try state.receive(message)
                        if state.status().state == .rejected { throw Failure.refused }
                        if step == .awaitingPeer { return }
                        step = .awaitingLocal
                        watch.open()
                    }
                }
                // 事件流只有在任务被取消时才会空着结束。
                try Task.checkCancellation()
                throw Failure.unexpectedStep
            } onCancel: {
                local.cancel()
                reader.cancel()
                channel.close()
                watch.stop()
            }
        } catch {
            await abandon()
            throw error
        }
        guard enrollment else {
            await abandon()
            return nil
        }
        // 登记交接：通道保持打开。本端已确认时读取者停在开关上，直接结束；
        // 对端先接受时读取者正停在一次读取上，它的结果就是随后可能到达的交接帧。
        local.cancel()
        continuation.finish()
        if step == .awaitingPeer {
            watch.stop()
            _ = await reader.result
            _ = await local.result
            return nil
        }
        _ = await local.result
        return Trailing(task: reader, tail: tail)
    }

    /// 回调本身不是 Sendable；它只在 local 任务里被调用一次。
    private struct UncheckedSendable<Value>: @unchecked Sendable {
        let value: Value
    }

    // MARK: 交接一帧

    private static func handOff(_ channel: PairingTransport, trailing: Trailing?, peer: TrustedPeer,
                                nowMs: @escaping @Sendable () -> Int64,
                                provider: (@Sendable (TrustedPeer) async throws -> Ticket)?,
                                timeout: TimeInterval) async -> Handoff {
        if channel.role == .mac {
            guard let provider else { return .unavailable(.providerFailed) }
            let ticket: Ticket
            do {
                ticket = try await within(timeout) { try await provider(peer) }
            } catch is TimedOut {
                return .unavailable(.providerTimedOut)
            } catch {
                return .unavailable(Task.isCancelled ? .cancelled : .providerFailed)
            }
            let now = nowMs()
            guard now >= 0, isLive(ticket, now: now), let frame = encode(ticket) else {
                return .unavailable(.invalidFrame)
            }
            do { try await channel.send(frame) }
            catch { return .unavailable(Task.isCancelled ? .cancelled : .sendFailed) }
            return .delivered(ticket)
        }
        let frame: Data
        do {
            // 对端先接受时，确认阶段留下的那次读取就是这一帧的读者，不再另起一次读取。
            if let trailing {
                frame = try await within(timeout) { try await trailing.next() }
            } else {
                frame = try await channel.receive(timeout: timeout)
            }
        } catch PairingTransportError.timedOut {
            return .unavailable(.timedOut)
        } catch is TimedOut {
            return .unavailable(.timedOut)
        } catch {
            return .unavailable(Task.isCancelled ? .cancelled : .receiveFailed)
        }
        let now = nowMs()
        guard now >= 0, let ticket = decode(frame), isLive(ticket, now: now) else {
            return .unavailable(.invalidFrame)
        }
        return .delivered(ticket)
    }

    /// 期限必须在 now 之后，且最远不超过 now + 15000 毫秒。
    static func isLive(_ ticket: Ticket, now: Int64) -> Bool {
        now >= 0 && ticket.expiresAtMs > now && ticket.expiresAtMs - now <= enrollmentLifetimeMs
    }

    /// 帧：VCER1|<64 个小写十六进制字符>|<无前导零的正十进制毫秒>，精确 ASCII。
    static func encode(_ ticket: Ticket) -> Data? {
        guard isValidSession(ticket.session), ticket.expiresAtMs > 0 else { return nil }
        let digits = String(ticket.expiresAtMs)
        guard digits.count <= 18, digits.first != "0",
              digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return Data((enrollmentPrefix + "|" + ticket.session + "|" + digits).utf8)
    }

    /// 只接受完整的帧；多余、缺失、大写、前导零、符号或非 ASCII 一律拒绝。
    static func decode(_ frame: Data) -> Ticket? {
        let bytes = Array(frame)
        let head = Array((enrollmentPrefix + "|").utf8)
        let sessionEnd = head.count + 64
        guard bytes.count > sessionEnd + 1, bytes.count <= sessionEnd + 1 + 18,
              bytes.prefix(head.count).elementsEqual(head),
              bytes[sessionEnd] == 0x7c else { return nil }
        let session = bytes[head.count..<sessionEnd]
        guard session.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) else { return nil }
        let digits = bytes[(sessionEnd + 1)...]
        guard let first = digits.first, first != 0x30, digits.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
              let value = Int64(String(decoding: digits, as: UTF8.self)) else { return nil }
        return Ticket(session: String(decoding: session, as: UTF8.self), expiresAtMs: value)
    }

    static func isValidSession(_ value: String) -> Bool {
        let bytes = value.utf8
        guard bytes.count == 64 else { return false }
        return bytes.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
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

    /// 在时限内完成；超时或取消后不再等待操作本身，操作任务被取消。
    private static func within<T: Sendable>(_ seconds: TimeInterval,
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
