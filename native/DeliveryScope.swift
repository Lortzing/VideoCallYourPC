import Foundation
import CryptoKit

extension PairingController {
    // A local delivery scope, bound to both installations and this exact
    // pairing. It is never sent to the phone, logged or used for admission.
    func toolScope(_ id: String) -> String? {
        guard let dep = callDependencies(for: id),
              let peer = try? dep.trustedStore().peer(peerID: id), !peer.isRevoked,
              let row = peers.first(where: { $0.id == id }), row.pairedAtMs == peer.pairedAtMs,
              let marker = try? dep.identityMarker(),
              let raw = try? marker.gate.withLock({ try marker.load() }),
              let owner = Self.decodeMarker(raw) else { return nil }
        let data = owner + peer.fingerprint + Data(String(peer.pairedAtMs).utf8)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // Called only once the first displayed frame has been acknowledged.
    // A delayed callback cannot update a newer pairing with the same key.
    func recordSuccess(id: String, scope: String) {
        guard let dep = callDependencies(for: id), let row = peers.first(where: { $0.id == id }),
              toolScope(id) == scope else { return }
        do {
            let store = try dep.trustedStore()
            guard let peer = try store.peer(peerID: id), !peer.isRevoked,
                  row.pairedAtMs == peer.pairedAtMs else { return }
            try store.noteConnected(peerID: id, key: peer.key, atMs: dep.nowMs(), pairedAtMs: row.pairedAtMs)
            try reload(store)
        } catch { warnSuccessNotSaved() }
    }
}
