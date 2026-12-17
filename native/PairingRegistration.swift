import Foundation

// Run on the handshake's serial owner. A failed write requires a new handshake.
// The stable local identifier is derived from the authenticated public key,
// never a device name, address, or transient pairing ID.
extension TrustedPeerStore {
    enum Registration { case newDevice, explicitRepair }

    @discardableResult
    func register(_ handshake: PairingHandshake, name: String,
                  mode: Registration = .newDevice) throws -> TrustedPeer {
        guard TrustedPeerRules.isValidName(name) else { throw TrustedPeerError.invalidName }
        let identity = try handshake.take()
        guard handshake.startedAtMs >= 0,
              identity.verifiedAt <= Double(TrustedPeerRules.maxTimeMs) else {
            throw TrustedPeerError.invalidTime
        }
        let id = identity.peerFingerprint.map { String(format:"%02x",$0) }.joined()
        let time = Int64(identity.verifiedAt)
        switch mode {
        case .newDevice:
            return try trust(peerID:id,name:name,key:identity.peerKey,pairedAtMs:time)
        case .explicitRepair:
            return try repair(peerID:id,name:name,key:identity.peerKey,pairedAtMs:time,
                              startedAtMs:Int64(handshake.startedAtMs))
        }
    }
}
