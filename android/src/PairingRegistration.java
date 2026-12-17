package com.lortzing.videocall;

// Consumes exactly one verified handshake. Do not retry a failed save with
// an old identity or promote a revoked device implicitly.
final class PairingRegistration {
    enum Mode { NEW_DEVICE, EXPLICIT_REPAIR }
    private PairingRegistration() {}

    static TrustedPeers.Peer register(TrustedPeers peers, PairingHandshake handshake,
                                      String name, Mode mode)
            throws PairingHandshake.PairingException, TrustedPeersException {
        if (mode == null) throw new IllegalArgumentException();
        PairingHandshake.Identity identity = handshake.take();
        DeviceKeyPublic key = DeviceKeyPublic.parse(identity.peerKey());
        if (handshake.startedAtMs < 0 || identity.verifiedAt() > 4102444800000L)
            throw TrustedPeersException.of(TrustedPeersError.INVALID_TIME,"register");
        if (mode == Mode.EXPLICIT_REPAIR)
            return peers.repair(key,name,identity.verifiedAt(),handshake.startedAtMs);
        return peers.pair(key,name,identity.verifiedAt());
    }
}
