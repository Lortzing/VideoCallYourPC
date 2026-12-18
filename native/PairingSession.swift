import Foundation

/// Called after listen/connect. A nil decision means explicit refusal.
/// The confirmation callback runs in its own task while the channel is watched for the peer,
/// so it must dismiss on cancellation and expiry and return promptly once cancelled.
enum PairingSession {
    enum Failure: Error { case refused, unexpectedStep }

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
            try Task.checkCancellation()
            try await settle(state, channel: channel, confirm: confirm)
            try Task.checkCancellation()
            guard state.status().state == .verified else { throw Failure.refused }
            return try store.register(state, name:name, mode:repairing == nil ? .newDevice : .explicitRepair)
        }, onCancel: { channel.close() })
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

    /// 等待本端确认的同时监听对端。线协议不变：仍是 reveal 之后两条 accept 交叉，或一条 reject。
    /// - 对端拒绝或连接断开：本轮立即结束，本端确认回调被取消，不登记。
    /// - 对端先接受：确认提示保留，仍要等本端明确确认后才发送 accept；已读到的 accept 不重读，
    ///   读取者继续读通道只为发现对端随后断开。
    /// - 本端先确认：发送 accept，再处理对端的那一条消息。
    /// 握手状态只在下面这一个串行循环里读写；从确认阶段起通道只有一个读取者。
    /// 任何出口都会取消并等待两个任务结束；confirm 回调被取消后不返回，本方法就无法返回。
    private static func settle(_ state: PairingHandshake, channel: PairingTransport,
                               confirm: @escaping (String) async throws -> String?) async throws {
        let code = try state.checkCode()
        let callback = UncheckedSendable(value: confirm)
        let (stream, continuation) = AsyncStream<Event>.makeStream()
        let local = Task { () -> Void in
            do { continuation.yield(.local(try await callback.value(code))) }
            catch { continuation.yield(.failure(error)) }
        }
        let reader = Task { () -> Void in
            do {
                continuation.yield(.peer(try await channel.receive()))
                _ = try await channel.receive()
                continuation.yield(.failure(Failure.unexpectedStep))
            } catch {
                continuation.yield(.failure(error))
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
                    }
                }
                // 事件流只有在任务被取消时才会空着结束。
                try Task.checkCancellation()
                throw Failure.unexpectedStep
            } onCancel: {
                local.cancel()
                reader.cancel()
                channel.close()
            }
        } catch {
            await abandon()
            throw error
        }
        await abandon()
    }

    /// 回调本身不是 Sendable；它只在 local 任务里被调用一次。
    private struct UncheckedSendable<Value>: @unchecked Sendable {
        let value: Value
    }
}
