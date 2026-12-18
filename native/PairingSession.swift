import Foundation
import CryptoKit

/// Called after listen/connect. A nil decision means explicit refusal.
/// The confirmation callback runs in its own task while the channel is watched for the peer,
/// so it must dismiss on cancellation and expiry and return promptly once cancelled.
///
/// `run` and `exchange` are the ordinary VCP2 pairing: one handshake, both accepts, one signed
/// final confirmation from each side, local registration, close.
/// `runWithEnrollment` and `exchangeWithEnrollment` are the opt-in variant: after registration and
/// before the channel is closed, the Mac obtains one enrollment challenge from the injected provider
/// and sends it as a single frame over the same encrypted pairing channel; the phone validates it and
/// answers with an acknowledgement. A failed handoff never undoes the registration: the result
/// carries the registered peer and marks the route unavailable.
///
/// Registration requires the peer's final confirmation. A peer that only sends its accept (an older
/// build) is refused; there is no downgrade.
enum PairingSession {
    enum Failure: Error { case refused, unexpectedStep, invalidTimeout, invalidConfirmation }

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
        /// 帧格式不对，或期限不在 now < 期限 <= now + 15000 之内；或手机的确认与这一帧不匹配。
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
    /// provider 和手机等待帧的默认时限，秒。
    static let enrollmentTimeout: TimeInterval = 10
    /// 确认帧前缀，含分隔符；帧里只出现这一处。
    static let finalPrefix = "VCFC1|"
    static let finalDomain = "vcypc-final/1"
    /// 等待对端最终确认的时限，秒。
    static let finalConfirmTimeout: TimeInterval = 10
    /// 确认收到挑战的前缀，含分隔符；帧里只出现这一处。
    static let ackPrefix = "VCACK1|"
    /// Mac 等待手机确认收到挑战的时限，秒。
    static let ackTimeout: TimeInterval = 3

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
            let state = try await handshake(channel, key: key, signer: signer, repairing: repairing)
            try Task.checkCancellation()
            let inbox = Inbox(channel: channel)
            do {
                _ = try await settle(state, channel: channel, inbox: inbox, signer: signer, confirm: confirm)
                try Task.checkCancellation()
                guard state.status().state == .verified else { throw Failure.refused }
                let peer = try store.register(state, name: name,
                                              mode: repairing == nil ? .newDevice : .explicitRepair)
                channel.close()
                await inbox.finish()
                return peer
            } catch {
                channel.close()
                await inbox.finish()
                throw error
            }
        }, onCancel: { channel.close() })
    }

    // MARK: 登记交接配对

    /// 普通配对之后、关闭之前经同一条加密配对通道交接一帧登记挑战。
    /// - Parameters:
    ///   - nowMs: 注入的当前时间，毫秒。交接前后都用它核对期限。
    ///   - provider: 只由 Mac 提供。登记成功后以已登记的对端调用，返回要发送的挑战。
    ///   - timeout: provider 和手机等待帧的时限，秒。
    /// 握手、确认、最终确认或登记失败照常抛错（此时没有入库）；入库之后交接失败只标记路由不可用。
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
            let inbox = Inbox(channel: channel)
            do {
                _ = try await settle(state, channel: channel, inbox: inbox, signer: signer, confirm: confirm)
                try Task.checkCancellation()
                guard state.status().state == .verified else { throw Failure.refused }
                let peer = try store.register(state, name: name,
                                              mode: repairing == nil ? .newDevice : .explicitRepair)
                // 已入库：交接失败只标记路由不可用，不抛错，不撤销登记。
                let handoff = await handOff(channel, inbox: inbox, peer: peer, nowMs: nowMs,
                                            provider: provider, timeout: timeout)
                channel.close()
                await inbox.finish()
                return Enrollment(peer: peer, handoff: handoff)
            } catch {
                channel.close()
                await inbox.finish()
                throw error
            }
        }, onCancel: { channel.close() })
    }

    // MARK: 握手编排（两种配对共用）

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

    // MARK: 唯一读者

    /// 确认阶段起的唯一读者：同一时间最多有一次读取任务，发起只在这里。
    /// 任务在被消费之前不会被替换，也不会再起第二个读者；没有队列，不会堆积。
    private final class Inbox: @unchecked Sendable {
        private let channel: PairingTransport
        private let lock = NSLock()
        private var pending: Task<Data, Error>?
        private var closed = false

        init(channel: PairingTransport) { self.channel = channel }

        /// 当前这一次读取：已有就原样返回，没有才发起。
        func read() -> Task<Data, Error> {
            lock.withLock {
                if let pending { return pending }
                let task = Task { [channel] in try await channel.receive() }
                pending = task
                return task
            }
        }

        /// 这一次读取已经由调用方消费，可以发起下一次。
        func consumed() {
            lock.withLock { pending = nil }
        }

        /// 本轮结束：放弃未消费的读取并等它退出。调用前通道须已关闭。
        func finish() async {
            let task: Task<Data, Error>? = lock.withLock {
                closed = true
                let task = pending
                pending = nil
                return task
            }
            task?.cancel()
            if let task { _ = await task.result }
        }
    }

    // MARK: 确认阶段与最终确认

    private enum Event {
        case local(String?)
        case message(Data)
    }

    private enum Step {
        /// 两条 accept 都还没到。
        case awaitingFirst
        /// 对端已接受，等本端明确确认。
        case awaitingLocal
        /// 本端已确认，等对端的 accept。
        case awaitingPeer
        /// 两条 accept 都验过、本端确认帧已发出，等对端的确认帧。
        case awaitingFinal
    }

    /// 等待本端确认、交换两条 accept、再交换最终确认。线协议不变：仍是 reveal 之后两条 accept 交叉，或一条 reject。
    /// - 对端拒绝或连接断开：本轮立即结束，本端确认回调被取消，不登记。
    /// - 对端先接受：确认提示保留，仍要等本端明确确认后才发送 accept；已读到的 accept 不重读，
    ///   期间继续监听只为发现对端随后断开或拒绝。
    /// - 两条 accept 都验过之后各发一帧确认；收到并验过对端的确认才允许登记。
    ///   这时先收到对端在 accept 之后签发的合法拒绝：送进握手状态并拒绝。断开、超时、签名不合法都不登记。
    /// 同一次读取贯穿竞争和随后的阶段：本端先决定时，这次读取留给下一个状态消费，不会丢帧。
    /// 握手状态只在本方法里读写。返回两条 accept 的完整帧：Mac 的在前，手机的在后。
    private static func settle(_ state: PairingHandshake, channel: PairingTransport, inbox: Inbox,
                               signer: @escaping PairingHandshake.Signer,
                               confirm: @escaping (String) async throws -> String?) async throws -> (Data, Data) {
        let code = try state.checkCode()
        let callback = UncheckedSendable(value: confirm)
        let local = Task { try await callback.value(code) }
        var step = Step.awaitingFirst
        var macAccept: Data?
        var phoneAccept: Data?
        func finalMessage() throws -> Data {
            guard let macAccept, let phoneAccept else { throw Failure.unexpectedStep }
            return try finalFrame(role: channel.role, signer: signer, macAccept: macAccept, phoneAccept: phoneAccept)
        }
        do {
            while true {
                let read = inbox.read()
                let event: Event
                switch step {
                case .awaitingFirst, .awaitingLocal:
                    event = try await race(local, read)
                case .awaitingPeer:
                    event = .message(try await within(PairingTransport.messageTimeout) { try await read.value })
                case .awaitingFinal:
                    event = .message(try await within(finalConfirmTimeout) { try await read.value })
                }
                if case .message = event { inbox.consumed() }
                switch event {
                case .local(let entered):
                    guard step == .awaitingFirst || step == .awaitingLocal else {
                        throw Failure.unexpectedStep
                    }
                    guard let entered else {
                        try await channel.send(state.reject())
                        throw Failure.refused
                    }
                    let accept = try state.confirm(entered)
                    if channel.role == .mac { macAccept = accept } else { phoneAccept = accept }
                    try await channel.send(accept)
                    if step == .awaitingLocal {
                        try await channel.send(try finalMessage())
                        step = .awaitingFinal
                    } else {
                        step = .awaitingPeer
                    }
                case .message(let message):
                    switch step {
                    case .awaitingFirst, .awaitingPeer:
                        _ = try state.receive(message)
                        if state.status().state == .rejected { throw Failure.refused }
                        if channel.role == .mac { phoneAccept = message } else { macAccept = message }
                        if step == .awaitingPeer {
                            try await channel.send(try finalMessage())
                            step = .awaitingFinal
                        } else {
                            step = .awaitingLocal
                        }
                    case .awaitingLocal:
                        // 对端已接受、本端还在等确认：只接受合法的拒绝。
                        do { _ = try state.receive(message) } catch { throw Failure.unexpectedStep }
                        guard state.status().state == .rejected else { throw Failure.unexpectedStep }
                        throw Failure.refused
                    case .awaitingFinal:
                        let peerRole: PairingTransport.Role = channel.role == .mac ? .phone : .mac
                        let peerAccept = channel.role == .mac ? phoneAccept : macAccept
                        if let peerAccept, let macAccept, let phoneAccept,
                           verifyFinal(message, peerRole: peerRole, peerAccept: peerAccept,
                                       macAccept: macAccept, phoneAccept: phoneAccept) {
                            local.cancel()
                            _ = await local.result
                            return (macAccept, phoneAccept)
                        }
                        do { _ = try state.receive(message) } catch { throw Failure.invalidConfirmation }
                        guard state.status().state == .rejected else { throw Failure.invalidConfirmation }
                        throw Failure.refused
                    }
                }
            }
        } catch {
            local.cancel()
            _ = await local.result
            throw error
        }
    }

    /// 本端确认与对端下一条消息谁先到取谁。读取任务不被取消：本端先到时它继续等，下一个状态来消费。
    private static func race(_ local: Task<String?, Error>, _ read: Task<Data, Error>) async throws -> Event {
        let first = First<Event>()
        let a = Task { () -> Void in
            do { first.fire(.success(.local(try await local.value))) }
            catch { first.fire(.failure(error)) }
        }
        let b = Task { () -> Void in
            do { first.fire(.success(.message(try await read.value))) }
            catch { first.fire(.failure(error)) }
        }
        defer {
            a.cancel()
            b.cancel()
        }
        return try await first.wait()
    }

    // MARK: 最终确认

    /// 确认帧的签名输入：vcypc-final/1|<发送者角色>|<Mac accept 的 SHA256><phone accept 的 SHA256>。
    /// 两个摘要都是 32 字节原始二进制，覆盖两条 accept 的完整帧，不含传输头。
    static func finalInput(role: PairingTransport.Role, macAccept: Data, phoneAccept: Data) -> Data {
        var input = Data((finalDomain + "|").utf8)
        input.append(Data((role == .mac ? "mac" : "phone").utf8))
        input.append(Data("|".utf8))
        input.append(Data(SHA256.hash(data: macAccept)))
        input.append(Data(SHA256.hash(data: phoneAccept)))
        return input
    }

    /// 确认帧：VCFC1| 后接原始 DER 签名，用当前设备密钥签。
    static func finalFrame(role: PairingTransport.Role, signer: PairingHandshake.Signer,
                           macAccept: Data, phoneAccept: Data) throws -> Data {
        Data(finalPrefix.utf8) + (try signer(finalInput(role: role, macAccept: macAccept, phoneAccept: phoneAccept)))
    }

    /// 用对端 accept 里已验证的公钥验对端的确认帧。
    static func verifyFinal(_ frame: Data, peerRole: PairingTransport.Role, peerAccept: Data,
                            macAccept: Data, phoneAccept: Data) -> Bool {
        let prefix = Data(finalPrefix.utf8)
        guard frame.count > prefix.count, frame.prefix(prefix.count) == prefix else { return false }
        let signature = Data(frame.dropFirst(prefix.count))
        guard (PairingWire.minSignatureBytes...PairingWire.maxSignatureBytes).contains(signature.count),
              let message = try? PairingWire.decode(peerAccept), message.step == .accept
        else { return false }
        return message.key.verify(signature, for: finalInput(role: peerRole, macAccept: macAccept,
                                                             phoneAccept: phoneAccept))
    }

    /// 回调本身不是 Sendable；它只在 local 任务里被调用一次。
    private struct UncheckedSendable<Value>: @unchecked Sendable {
        let value: Value
    }

    // MARK: 交接一帧

    private static func handOff(_ channel: PairingTransport, inbox: Inbox, peer: TrustedPeer,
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
            // 手机确认收到这一帧才算送达；最多等 ackTimeout。
            let expected = ackFrame(for: frame)
            do {
                guard try await within(ackTimeout, { try await inbox.read().value }) == expected else {
                    return .unavailable(.invalidFrame)
                }
            } catch is TimedOut {
                return .unavailable(.timedOut)
            } catch {
                return .unavailable(Task.isCancelled ? .cancelled : .receiveFailed)
            }
            return .delivered(ticket)
        }
        let frame: Data
        do {
            frame = try await within(timeout) { try await inbox.read().value }
        } catch is TimedOut {
            return .unavailable(.timedOut)
        } catch {
            return .unavailable(Task.isCancelled ? .cancelled : .receiveFailed)
        }
        let now = nowMs()
        guard now >= 0, let ticket = decode(frame), isLive(ticket, now: now) else {
            return .unavailable(.invalidFrame)
        }
        do { try await channel.send(ackFrame(for: frame)) }
        catch { return .unavailable(Task.isCancelled ? .cancelled : .sendFailed) }
        return .delivered(ticket)
    }

    /// 手机对收到挑战的确认：VCACK1| 后接这一帧的 SHA256，32 字节原始二进制。
    static func ackFrame(for frame: Data) -> Data {
        Data(ackPrefix.utf8) + Data(SHA256.hash(data: frame))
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
