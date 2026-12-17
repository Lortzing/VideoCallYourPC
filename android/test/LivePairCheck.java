package com.lortzing.videocall;

import java.io.*;
import java.security.SecureRandom;
import java.util.Arrays;

// Test-only partner for Swift. No device store, socket, or human confirmation.
public final class LivePairCheck {
    static final DataInputStream in = new DataInputStream(System.in);
    static final DataOutputStream out = new DataOutputStream(System.out);
    static byte[] read() throws Exception {
        int n = in.readInt();
        if (n <= 0 || n > 1024) throw new IOException();
        byte[] data = new byte[n];
        in.readFully(data);
        return data;
    }
    static void send(byte[] data) throws Exception {
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }
    static void mustNotRegister(File dir, PairingHandshake state) throws Exception {
        try {
            PairingRegistration.register(new TrustedPeers(dir),state,"Pending",PairingRegistration.Mode.NEW_DEVICE);
            throw new AssertionError();
        } catch (PairingHandshake.PairingException expected) { }
        if (!new TrustedPeers(dir).list().isEmpty()) throw new AssertionError();
    }
    public static void main(String[] args) throws Exception {
        File dir = new File(args[0]);
        if (!dir.mkdir()) throw new IOException();
        DeviceKey key = new DeviceKey("synthetic",new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        DeviceKeyPublic phone = key.create();
        PairingHandshake state = PairingHandshake.fromInvite(read(),phone.x963(),
            PairingHandshake.signerFor(key),() -> 1000L);
        send(state.offer());
        send(state.receive(read()));
        // This digest is only an assertion in the test harness, never a protocol message.
        send(DeviceKeyPublic.sha256(state.checkCode().getBytes("US-ASCII")));
        mustNotRegister(dir,state);
        if ("reject".equals(args[1])) {
            send(state.reject());
            mustNotRegister(dir,state);
            return;
        }
        send(state.confirm(state.checkCode()));
        state.receive(read());
        DeviceKeyPublic mac = PairingRegistration.register(new TrustedPeers(dir),state,
            "Synthetic Mac",PairingRegistration.Mode.NEW_DEVICE).publicKey();
        try {
            PairingRegistration.register(new TrustedPeers(dir),state,"Repeat",PairingRegistration.Mode.NEW_DEVICE);
            throw new AssertionError();
        } catch (PairingHandshake.PairingException expected) { }
        TrustedPeers reopened = new TrustedPeers(dir);
        DeviceKeyPublic saved = reopened.list().get(0).publicKey();
        if (!saved.equals(mac) || !reopened.isTrusted(saved)) throw new AssertionError();
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        send(challenge);
        if (!saved.verify(read(),challenge)) throw new AssertionError();
        byte[] other = read();
        if (Arrays.equals(challenge,other)) throw new AssertionError();
        send(key.sign(other));
        TrustedPeers.Peer selected = reopened.find(saved);
        Presence.Target target = Presence.target(key,phone.x963(),reopened,selected.fingerprintHex(),
            saved.x963(),selected.pairedAtMs());
        for (Presence.Operation op : new Presence.Operation[]{Presence.Operation.LOOKUP,Presence.Operation.DIAL}) {
            Presence.Envelope signed = Presence.sign(key,reopened,target,op,new String(read(),"US-ASCII"),
                16000L,() -> 1000L);
            send(signed.signature());
            send(signed.message());
        }
        reopened.revoke(saved,2000);
        if (new TrustedPeers(dir).isTrusted(saved)) throw new AssertionError();
    }
}
