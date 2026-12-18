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
        key.create();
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
