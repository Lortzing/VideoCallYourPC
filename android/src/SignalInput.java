package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

// Android always signs the phone side of the vcdirect/1 envelope.
final class SignalInput {
    private SignalInput() {}
    private static void field(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }
    static byte[] encode(DeviceKeyPublic mac, DeviceKeyPublic phone, String session,
                         long expiresAt, byte[] message) throws IOException {
        if (mac == null || phone == null || mac.equals(phone) || session == null ||
            session.isEmpty() || session.length() > 128 || expiresAt < 0 ||
            expiresAt > 9007199254740991L || message == null ||
            message.length < 1 || message.length > 131072) throw new IOException();
        byte[] id = session.getBytes(StandardCharsets.UTF_8);
        if (id.length > 128 || !session.equals(new String(id,StandardCharsets.UTF_8))) throw new IOException();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        field(out,"vcdirect-sig/1".getBytes(StandardCharsets.UTF_8));
        field(out,"vcdirect/1".getBytes(StandardCharsets.UTF_8));
        field(out,"phone".getBytes(StandardCharsets.UTF_8));
        field(out,mac.fingerprint());
        field(out,phone.fingerprint());
        field(out,id);
        out.writeLong(expiresAt);
        field(out,message);
        return bytes.toByteArray();
    }
}
