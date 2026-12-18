package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Signature;
import java.util.Arrays;

// Independent test peer. The two digests always cover the unmodified signed messages.
final class MacConfirmation {
    private static byte[] join(String prefix, byte[]... fields) {
        byte[] bytes = prefix.getBytes(StandardCharsets.US_ASCII);
        for (byte[] field : fields) {
            int start = bytes.length;
            bytes = Arrays.copyOf(bytes, start + field.length);
            System.arraycopy(field, 0, bytes, start, field.length);
        }
        return bytes;
    }

    static byte[] reply(KeyPair key, byte[] mac, byte[] phone, byte[] frame) throws Exception {
        byte[] a = DeviceKeyPublic.sha256(mac);
        byte[] b = DeviceKeyPublic.sha256(phone);
        if (frame.length <= 6 || !Arrays.equals(Arrays.copyOf(frame,6), join("VCFC1|"))
            || !PairingWire.verify(PairingWire.decode(phone).key(), Arrays.copyOfRange(frame,6,frame.length),
                join("vcypc-final/1|phone|",a,b))) throw new IOException("final confirmation");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key.getPrivate());
        signer.update(join("vcypc-final/1|mac|",a,b));
        return join("VCFC1|", signer.sign());
    }

    static void checkAck(byte[] ticket, byte[] frame) {
        if (!Arrays.equals(frame,join("VCACK1|", DeviceKeyPublic.sha256(ticket))))
            throw new AssertionError("challenge receipt");
    }
}
