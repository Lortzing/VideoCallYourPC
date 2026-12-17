package com.lortzing.videocall;

import java.io.IOException;

/** Run on the caller's worker thread. Never schedule confirmation on that same thread. */
final class PairingSession {
    private PairingSession() {}

    interface Confirmation {
        // Return null to decline. The host must release the prompt on cancellation or expiry.
        String decide(String localCode) throws InterruptedException;
    }

    static TrustedPeers.Peer run(PairingTransport channel, String invitation, int port,
                                 DeviceKey key, TrustedPeers peers, String name,
                                 DeviceKeyPublic repairing, Confirmation confirmation)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        try {
            DeviceKeyPublic own = key.load();
            channel.connect(invitation, port);
            PairingHandshake state = PairingHandshake.fromInvite(channel.receive(), own.x963(),
                PairingHandshake.signerFor(key), System::currentTimeMillis,
                PairingHandshake.DEFAULT_TTL_MS, repairing == null ? null : repairing.x963());
            channel.send(state.offer());
            channel.send(state.receive(channel.receive()));
            String entered = confirmation.decide(state.checkCode());
            if (entered == null) {
                channel.send(state.reject());
                throw new IOException("pairing declined");
            }
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            channel.send(state.confirm(entered));
            state.receive(channel.receive());
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            return PairingRegistration.register(peers, state, name, repairing == null
                ? PairingRegistration.Mode.NEW_DEVICE : PairingRegistration.Mode.EXPLICIT_REPAIR);
        } finally {
            channel.close();
        }
    }
}
