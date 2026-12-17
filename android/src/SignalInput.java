package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

// Android always signs the phone side of the vcdirect/1 envelope.
// 带显式角色的重载只供签名描述使用：角色写进签名输入，接收端不从来包选择。
final class SignalInput {
    static final String ROLE_MAC = "mac";
    static final String ROLE_PHONE = "phone";

    private SignalInput() {}
    private static void field(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }
    static byte[] encode(DeviceKeyPublic mac, DeviceKeyPublic phone, String session,
                         long expiresAt, byte[] message) throws IOException {
        return encode(mac, phone, ROLE_PHONE, session, expiresAt, message);
    }

    static byte[] encode(DeviceKeyPublic mac, DeviceKeyPublic phone, String role, String session,
                         long expiresAt, byte[] message) throws IOException {
        if (mac == null || phone == null || mac.equals(phone) || session == null ||
            session.isEmpty() || session.length() > 128 || expiresAt < 0 ||
            expiresAt > 9007199254740991L || message == null ||
            message.length < 1 || message.length > 131072) throw new IOException();
        byte[] id = session.getBytes(StandardCharsets.UTF_8);
        if (id.length > 128 || !session.equals(new String(id,StandardCharsets.UTF_8))) throw new IOException();
        if (!ROLE_MAC.equals(role) && !ROLE_PHONE.equals(role)) throw new IOException();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        field(out,"vcdirect-sig/1".getBytes(StandardCharsets.UTF_8));
        field(out,"vcdirect/1".getBytes(StandardCharsets.UTF_8));
        field(out,role.getBytes(StandardCharsets.UTF_8));
        field(out,mac.fingerprint());
        field(out,phone.fingerprint());
        field(out,id);
        out.writeLong(expiresAt);
        field(out,message);
        return bytes.toByteArray();
    }
}
