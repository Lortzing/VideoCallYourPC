package com.lortzing.videocall;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

// Only bootstrap keys, the enrollment challenge, test server location and synchronization bytes
// travel through the pipe. Neither the route, SDP nor the dial id can use this path.
public final class LiveDial {
    private static void ready() throws IOException { System.out.write(1); System.out.flush(); }
    private static void waitPeer() throws IOException { if (System.in.read() != 1) throw new IOException(); }
    public static void main(String[] args) throws Exception {
        if (System.console() != null) throw new IOException();
        Path dir = Files.createTempDirectory("dial-peer");
        try { test(dir); } finally {
            try (java.util.stream.Stream<Path> files = Files.walk(dir)) {
                files.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }
    static void test(Path dir) throws Exception {
        DeviceKey key = new DeviceKey("synthetic",new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        DeviceKeyPublic phone = key.create();
        System.out.write(phone.x963());
        System.out.flush();
        DataInputStream in = new DataInputStream(System.in);
        byte[] raw = new byte[65];
        in.readFully(raw);
        DeviceKeyPublic mac = DeviceKeyPublic.parse(raw);
        TrustedPeers peers = new TrustedPeers(dir.toFile());
        long pairedAt = System.currentTimeMillis()-10000;
        TrustedPeers.Peer record = peers.pair(mac,"Mac",pairedAt);
        Presence.Target target = Presence.target(key,phone.x963(),peers,record.fingerprintHex(),raw,pairedAt);
        RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(in.readUTF(),true);
        String session = in.readUTF();
        long expiresAt = Long.parseLong(in.readUTF());
        RendezvousClient.Enrollment enrollment = RendezvousClient.enrollment(endpoint,
            RendezvousClient.presenceEnrollmentSigner(key,peers,target,Presence.SYSTEM_CLOCK), Presence.SYSTEM_CLOCK);
        RendezvousClient.Enrollment.Result accepted = enrollment.agree(session,expiresAt);
        if (accepted.state() != RendezvousClient.Enrollment.State.AGREED || !accepted.complete()) throw new IOException();
        RendezvousClient.Enrollment.Result enrolled = enrollment.poll(session,expiresAt);
        if (enrolled.state() != RendezvousClient.Enrollment.State.ROUTE) throw new IOException();
        // The HTTPS name is a synthetic storage key only. Transport stays on loopback.
        new PairedRouteStore(dir.toFile(),key,phone.x963(),peers)
            .save(target,"https://Signal.test:443/v1",enrolled.route());
        ready();
        waitPeer();
        for (int round = 0; round < 2; ++round) {
            String route = new PairedRouteStore(dir.toFile(),key,phone.x963(),peers)
                .load(target,"https://signal.test/v1");
            if (!enrolled.route().equals(route)) throw new IOException();
            RendezvousDial dial = new RendezvousDial(endpoint,route,key,peers,target,Presence.SYSTEM_CLOCK);
            if (dial.dial() != RendezvousClient.Kind.DIALED) throw new IOException();
            SignedDescription verifier = dial.verifier();
            if (dial.pollOffer() != null) throw new IOException();
            ready();
            waitPeer();
            if (round == 1) {
                try { dial.pollOffer(); throw new AssertionError(); } catch (IOException expected) {}
                ready();
                break;
            }
            RendezvousClient.UnverifiedDescription remote = dial.pollOffer();
            String offer = verifier.receiveOffer(remote.unverifiedMessage(),remote.unverifiedSignature()).sdp();
            dial.answer(verifier.signAnswer(key,offer.replace("setup:actpass","setup:active")));
            dial.claim();
            if (!dial.isCurrent()) throw new IOException();
            ready();
            waitPeer();
            dial.hangup();
            if (dial.isCurrent()) throw new IOException();
            ready();
            waitPeer();
        }
    }
}
