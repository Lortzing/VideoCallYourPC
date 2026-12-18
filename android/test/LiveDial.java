package com.lortzing.videocall;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

// Only a synthetic invitation, ports, server location, comparison digest and synchronization bytes
// travel through the pipe. No enrollment challenge, route, SDP or dial id can use this path.
public final class LiveDial {
    private static void ready() throws IOException { System.out.write(1); System.out.flush(); }
    private static void waitPeer() throws IOException { if (System.in.read() != 1) throw new IOException(); }
    public static void main(String[] args) throws Exception {
        if (System.console() != null) throw new IOException();
        Path dir = Files.createTempDirectory("dial-peer");
        try { test(dir,args.length == 1 && args[0].equals("--controllers")); } finally {
            try (java.util.stream.Stream<Path> files = Files.walk(dir)) {
                files.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }
    private static void pair(Path dir, DeviceKey key, String invitation, int port, String loop) throws Exception {
        java.util.concurrent.BlockingQueue<PairingController.State> updates =
            new java.util.concurrent.LinkedBlockingQueue<>();
        PairingController.Expiry expiry = new PairingController.Expiry() {
            // The parent bounds the entire test, including both dials.
            public Ticket schedule(long ms, Runnable task) { return () -> {}; }
            public void close() {}
        };
        PairingController controller = new PairingController(dir.toFile(),updates::add,() -> key,
            () -> PairingTransport.loopbackForTest(3000,5000,15000),expiry,port,
            () -> "https://Signal.test:443/v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            (endpoint,folder,device,own,records,clock) ->
                new RouteEnrollment(loop,true,endpoint,folder,device,own,records,clock),Presence.SYSTEM_CLOCK);
        try {
            controller.join(invitation,"Mac");
            boolean confirmed = false;
            while (true) {
                PairingController.State state = updates.poll(18,java.util.concurrent.TimeUnit.SECONDS);
                if (state == null) throw new IOException();
                if (!confirmed && !state.code.isEmpty()) {
                    System.out.write(DeviceKeyPublic.sha256(state.code.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                    System.out.flush();
                    waitPeer();
                    controller.confirm();
                    confirmed = true;
                }
                if (!state.busy) {
                    if (!confirmed || state.peers.size() != 1 || !"配对完成".equals(state.status))
                        throw new IOException();
                    return;
                }
            }
        } finally { controller.close(); }
    }
    static void test(Path dir, boolean controllers) throws Exception {
        DeviceKey key = new DeviceKey("synthetic",new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        DeviceKeyPublic phone = key.create();
        DataInputStream in = new DataInputStream(System.in);
        String loop = in.readUTF();
        RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(loop,true);
        String invitation = in.readUTF();
        int port = in.readUnsignedShort();
        String allocated = null;
        if (controllers) {
            pair(dir,key,invitation,port,loop);
        } else {
            TrustedPeers peers = new TrustedPeers(dir.toFile());
            PairingSession.Handoff paired = PairingSession.runWithEnrollment(
                PairingTransport.loopbackForTest(3000,5000,15000),invitation,port,key,peers,"Mac",null,code -> {
                    byte[] digest = DeviceKeyPublic.sha256(code.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                    System.out.write(digest,0,digest.length);
                    System.out.flush();
                    return code;
                },System::currentTimeMillis);
            if (paired.ticket() == null) throw new IOException();
            // Only the test adapter uses a loopback transport with a synthetic HTTPS storage key.
            RouteEnrollment.Result enrolled = new RouteEnrollment(loop,true,"https://Signal.test:443/v1",
                dir.toFile(),key,phone.x963(),peers,Presence.SYSTEM_CLOCK).enroll(paired);
            if (enrolled.route() == null) throw new IOException();
            allocated = enrolled.route();
        }
        TrustedPeers peers = new TrustedPeers(dir.toFile());
        if (peers.list().size() != 1) throw new IOException();
        TrustedPeers.Peer record = peers.list().get(0);
        Presence.Target target = Presence.target(key,phone.x963(),peers,record.fingerprintHex(),
            record.publicKey().x963(),record.pairedAtMs());
        ready();
        waitPeer();
        for (int round = 0; round < 2; ++round) {
            String route = new PairedRouteStore(dir.toFile(),key,phone.x963(),peers)
                .load(target,"https://signal.test/v1");
            if (route == null || (!controllers && !allocated.equals(route))) throw new IOException();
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
