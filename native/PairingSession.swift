import Foundation

/// Called after listen/connect. A nil decision means explicit refusal.
/// The confirmation callback must dismiss on cancellation and expiry.
enum PairingSession {
    enum Failure: Error { case refused, unexpectedStep }

    static func run(_ channel: PairingTransport, key: DeviceKey, store: TrustedPeerStore,
                    name: String, repairing: DeviceKeyPublic? = nil,
                    confirm: (String) async throws -> String?) async throws -> TrustedPeer {
        defer { channel.close() }
        return try await exchange(channel, key: key.load(), signer: key.sign,
                           store: store, name: name, repairing: repairing, confirm: confirm)
    }

    static func exchange(_ channel: PairingTransport, key: DeviceKeyPublic,
                         signer: @escaping PairingHandshake.Signer, store: TrustedPeerStore,
                         name: String, repairing: DeviceKeyPublic? = nil,
                         confirm: (String) async throws -> String?) async throws -> TrustedPeer {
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
            guard let entered = try await confirm(state.checkCode()) else {
                try await channel.send(state.reject())
                throw Failure.refused
            }
            try Task.checkCancellation()
            try await channel.send(state.confirm(entered))
            _ = try state.receive(await channel.receive())
            try Task.checkCancellation()
            guard state.status().state == .verified else { throw Failure.refused }
            return try store.register(state, name:name, mode:repairing == nil ? .newDevice : .explicitRepair)
        }, onCancel: { channel.close() })
    }
}
