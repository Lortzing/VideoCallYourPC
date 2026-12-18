package com.lortzing.videocall;

import java.io.*;
import java.nio.charset.StandardCharsets;

public final class PairingSessionCheck {
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in,StandardCharsets.US_ASCII));
        int port = Integer.parseInt(in.readLine());
        String invitation = in.readLine();
        File dir = new File(args[0]);
        if (!dir.mkdir()) throw new IOException();
        DeviceKey key = new DeviceKey("synthetic",new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        DeviceKeyPublic own = key.create();
        if (args[1].equals("late-reject")) {
            try (PairingTransport channel = PairingTransport.loopbackForTest(3000,5000,5000)) {
                channel.connect(invitation,port);
                PairingHandshake state = PairingHandshake.fromInvite(channel.receive(),own.x963(),
                    PairingHandshake.signerFor(key),System::currentTimeMillis);
                channel.send(state.offer());
                channel.send(state.receive(channel.receive()));
                String code = state.checkCode();
                System.out.write(DeviceKeyPublic.sha256(code.getBytes(StandardCharsets.US_ASCII)));
                System.out.flush();
                channel.send(state.confirm(code));
                // Sign the rejection while the other accept is still in flight. Delay delivery
                // until Mac has consumed our accept and reached the final confirmation step.
                byte[] rejection = state.reject();
                if (PairingWire.decode(channel.receive()).step() != PairingWire.Step.ACCEPT)
                    throw new AssertionError();
                byte[] frame = channel.receive();
                if (frame.length <= 6 || !"VCFC1|".equals(new String(frame,0,6,StandardCharsets.US_ASCII)))
                    throw new AssertionError();
                channel.send(rejection);
                try { channel.receive(); throw new AssertionError(); }
                catch (java.net.SocketTimeoutException timeout) { throw timeout; }
                catch (IOException closed) { /* expected */ }
            }
            return;
        }
        boolean success = args[1].equals("confirm");
        boolean[] prompted = {false};
        try {
            PairingSession.run(PairingTransport.loopbackForTest(3000,5000,5000), invitation, port, key,
                new TrustedPeers(dir),"Computer",null,code -> {
                    prompted[0] = true;
                    byte[] digest = DeviceKeyPublic.sha256(code.getBytes(StandardCharsets.US_ASCII));
                    System.out.write(digest,0,digest.length);
                    System.out.flush();
                    if (args[1].equals("mac-declines")) {
                        Thread.sleep(5000);
                        throw new AssertionError("prompt was not cancelled");
                    }
                    if (args[1].equals("phone-declines")) {
                        Thread.sleep(100);
                        return null;
                    }
                    return args[1].equals("reject") ? null : code;
                });
            if (!success) throw new AssertionError();
        } catch (IOException | PairingHandshake.PairingException error) {
            if (success) throw error;
        }
        if (!prompted[0] || new TrustedPeers(dir).list().size() != (success ? 1 : 0))
            throw new AssertionError();
    }
}
