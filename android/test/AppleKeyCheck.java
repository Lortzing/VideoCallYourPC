package com.lortzing.videocall;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.security.MessageDigest;

public final class AppleKeyCheck {
    public static void main(String[] args) throws Exception {
        DataInputStream in = new DataInputStream(System.in);
        DataOutputStream out = new DataOutputStream(System.out);
        DeviceKeyService service = new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend());
        DeviceKeyPublic local = service.create("interop");
        byte[] raw = new byte[65], fingerprint = new byte[32], challenge = new byte[32];
        in.readFully(raw);
        in.readFully(fingerprint);
        DeviceKeyPublic peer = DeviceKeyPublic.parse(raw);
        if (peer == null || !MessageDigest.isEqual(peer.fingerprint(),fingerprint)) throw new AssertionError();
        out.write(local.x963());
        out.write(local.fingerprint());
        for (int i=0;i<16;i++) {
            in.readFully(challenge);
            byte[] signature = new byte[in.readUnsignedByte()];
            in.readFully(signature);
            if (!peer.verify(signature,challenge)) throw new AssertionError();
            challenge[0] ^= 1;
            if (peer.verify(signature,challenge)) throw new AssertionError();
            byte[] reply = service.sign("interop",challenge);
            out.writeByte(reply.length);
            out.write(reply);
        }
        String id = in.readUTF();
        long expires = in.readLong();
        byte[] message = new byte[in.readInt()];
        in.readFully(message);
        byte[] signed = service.sign("interop",SignalInput.encode(peer,local,id,expires,message));
        out.writeByte(signed.length);
        out.write(signed);
        out.flush();
    }
}
