package com.lortzing.videocall;

import java.io.*;
import java.nio.charset.StandardCharsets;

// Pipe-only Android signaling partner. The macOS SDK supplies both transports.
public final class SDPPartner {
    private static final DataInputStream in = new DataInputStream(System.in);
    private static final DataOutputStream out = new DataOutputStream(System.out);

    private static byte[] read() throws IOException {
        int size = in.readInt();
        if (size < 1 || size > 131072) throw new IOException();
        byte[] data = new byte[size];
        in.readFully(data);
        return data;
    }

    private static void send(byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    public static void main(String[] args) throws Exception {
        if (System.console() != null) throw new IOException();
        DeviceKey key = new DeviceKey("synthetic",new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        DeviceKeyPublic phone = key.create();
        send(phone.x963());
        DeviceKeyPublic mac = DeviceKeyPublic.parse(read());
        String id = new String(read(),StandardCharsets.US_ASCII);
        long deadline = Long.parseLong(new String(read(),StandardCharsets.US_ASCII));
        SignedDescription state = new SignedDescription(mac,phone,id,deadline,SignedDescription.SYSTEM_CLOCK);
        byte[] offer = read(), signature = read(), damaged = offer.clone();
        damaged[0] ^= 1;
        try { state.receiveOffer(damaged,signature); throw new AssertionError(); }
        catch (SignedDescription.Rejected e) { if (!"bad-signature".equals(e.code())) throw e; }
        SignedDescription.Offer verified = state.receiveOffer(offer,signature);
        try { state.receiveOffer(offer,signature); throw new AssertionError(); }
        catch (SignedDescription.Rejected e) { if (!"unexpected-step".equals(e.code())) throw e; }
        send(verified.sdp().getBytes(StandardCharsets.US_ASCII));
        SignedDescription.Envelope answer = state.signAnswer(key,new String(read(),StandardCharsets.US_ASCII));
        send(answer.message());
        send(answer.signature());
        state.close();
        javax.imageio.ImageIO.setUseCache(false);
        ScreenReceiver receiver = new ScreenReceiver();
        for (int i = 0; i < 3; ++i) {
            byte[] frame;
            do { frame = receiver.receive(read()); } while (frame == null);
            java.awt.image.BufferedImage decoded = javax.imageio.ImageIO.read(new ByteArrayInputStream(frame));
            if (decoded == null || decoded.getWidth() != 640 || decoded.getHeight() != 360) throw new IOException();
            send(java.security.MessageDigest.getInstance("SHA-256").digest(frame));
            send(receiver.displayed());
        }
        receiver.close();
    }
}
