package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Runs against both variants. No Android runtime, native SDK, sockets, or credentials. */
public final class PairedCallsCheck {
    private static void check(boolean value) {
        if (!value) throw new AssertionError("paired calls invariant");
    }

    private static void waitFor(CountDownLatch latch) {
        try {
            check(latch.await(3, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            throw new AssertionError();
        }
    }

    private static final class Session implements ScreenSession {
        int closes;
        public void close() { closes++; }
        public byte[] frame() { throw new AssertionError(); }
        public void ack() { throw new AssertionError(); }
    }

    private static final class Attempt implements PairedCalls.Dial {
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch cancelled = new CountDownLatch(1);
        PairedCalls.Listener delivery;
        PairedCalls owner;
        int cancels;
        public void start(String peerId, PairedCalls.Listener listener) {
            check("selected".equals(peerId));
            delivery = listener;
            started.countDown();
        }
        public void cancel() {
            if (owner != null) check(!Thread.holdsLock(owner));
            cancels++;
            cancelled.countDown();
        }
    }

    private static final class Result implements PairedCalls.Listener {
        final CountDownLatch done = new CountDownLatch(1);
        int events;
        ScreenSession session;
        String failure;
        public void ready(ScreenSession session) {
            this.session = session;
            events++;
            done.countDown();
        }
        public void failed(String message) {
            failure = message;
            events++;
            done.countDown();
        }
    }

    public static void main(String[] args) {
        check(PairedCalls.available(null) == "rtc".equals(args[0]));
        SignalConfig.Stun disabled = SignalConfig.parseStun(new byte[0]);
        check(disabled.host == null && disabled.port == 0);
        SignalConfig.Stun stun = SignalConfig.parseStun("stun:one.example.test:65535".getBytes(StandardCharsets.US_ASCII));
        check("one.example.test".equals(stun.host) && stun.port == 65535);
        for (String invalid : new String[] { "turn:one.test:3478", "stuns:one.test:3478", "stun:127.0.0.1:3478",
                "stun:[::1]:3478", "stun:One.test:3478", "stun:user@one.test:3478", "stun:one.test:3478/",
                "stun:one.test:3478?transport=tcp", "stun:one.test:3478\n", "stun:one.test:1 ", "stun:one.test:0",
                "stun:one.test:0001", "stun:one.test:65536", "stun:one.test.:1", "stun:one.t1:1", "stun:..test:1",
                "stun:localhost:1", "stun:a.localhost:1", "stun:one.local:1", "stun:one.internal:1",
                "stun:home.arpa:1", "stun:a.home.arpa:1", "stun:one.test", "stun:one.test:1:1" }) {
            try {
                SignalConfig.parseStun(invalid.getBytes(StandardCharsets.US_ASCII));
                throw new AssertionError("accepted invalid STUN asset");
            } catch (IllegalArgumentException expected) {}
        }
        for (String invalid : new String[] { "", "http://example.test/v1", "HTTPS://example.test/v1",
                "https://user@example.test/v1", "https://example.test/v1?x", "https://example.test/v1\n" }) {
            check(SignalConfig.endpoint(invalid.getBytes(StandardCharsets.US_ASCII)) == null);
        }
        check(SignalConfig.endpoint(new byte[2049]) == null);
        check("https://example.test/v1".equals(SignalConfig.endpoint(
            "https://EXAMPLE.test:443/v1".getBytes(StandardCharsets.US_ASCII))));

        // Cancellation during SDK setup must prevent dialing even if setup completes later.
        CountDownLatch opening = new CountDownLatch(1), resume = new CountDownLatch(1);
        PairedCalls pending = new PairedCalls();
        Result skipped = new Result();
        Attempt late = new Attempt();
        late.owner = pending;
        Thread caller = Thread.currentThread();
        pending.start("selected", skipped, () -> {
            check(Thread.currentThread() != caller);
            opening.countDown();
            waitFor(resume);
            return late;
        });
        waitFor(opening);
        pending.cancel();
        resume.countDown();
        waitFor(late.cancelled);
        check(late.delivery == null && skipped.events == 0);

        for (boolean cancel : new boolean[] { true, false }) {
            PairedCalls calls = new PairedCalls();
            Attempt dial = new Attempt();
            dial.owner = calls;
            Result result = new Result();
            calls.start("selected", result, () -> dial);
            waitFor(dial.started);
            if (cancel) calls.close();
            Session received = new Session();
            dial.delivery.ready(received);
            dial.delivery.failed("late failure");
            calls.cancel();
            calls.close();
            check(result.failure == null && result.events == (cancel ? 0 : 1));
            check(result.session == (cancel ? null : received));
            check(dial.cancels == (cancel ? 1 : 0) && received.closes == (cancel ? 1 : 0));
            try {
                calls.start("selected", result, () -> dial);
                throw new AssertionError();
            } catch (IllegalStateException expected) {}
        }
        Attempt failed = new Attempt();
        Result rejected = new Result();
        new PairedCalls().start("selected", rejected, () -> failed);
        waitFor(failed.started);
        failed.delivery.failed("offline");
        Session orphan = new Session();
        failed.delivery.ready(orphan);
        check(rejected.events == 1 && "offline".equals(rejected.failure) && orphan.closes == 1);

        Attempt unclaimed = new Attempt();
        new PairedCalls().start("selected", new PairedCalls.Listener() {
            public void ready(ScreenSession session) { throw new IllegalStateException(); }
            public void failed(String message) { throw new AssertionError(); }
        }, () -> unclaimed);
        waitFor(unclaimed.started);
        Session notDelivered = new Session();
        unclaimed.delivery.ready(notDelivered);
        check(notDelivered.closes == 1);

        for (PairedCalls.Opener opener : new PairedCalls.Opener[] {
                () -> null, () -> { throw new IOException("private"); },
                () -> { throw new UnsatisfiedLinkError("private"); } }) {
            Result refused = new Result();
            new PairedCalls().start("selected", refused, opener);
            waitFor(refused.done);
            check(refused.events == 1 && refused.failure != null && !refused.failure.contains("private"));
        }
        System.out.println("Android paired calls: configuration, cancellation and session handoff passed");
    }
}
