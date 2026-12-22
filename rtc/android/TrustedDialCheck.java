package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

// Android 后台拨号业务（TrustedDial）的离线 JVM 合成检查。
//
// 只用临时目录、内存密钥、注入时钟、注入的拨号替身，以及 127.0.0.1 随机端口上的 /v1 桩：
// 不创建真实 PeerConnection，不加载原生代码，不访问真实 Keystore、设备、外网或 UI。
// 输出只有固定的场景名和通过情况，不打印路由标识、设备指纹、会话、签名、密钥、SDP、候选或响应内容。
//
// 已存路由（产品入口）另用真实的 PairedRouteStore：路由写进临时目录，拨号时由业务层自己读取，
// 端点只用合成 HTTPS /v1 文本，不建立任何网络连接，也不经过真实 TLS。
//
// 编译与运行（SDK 取自已校验的 .local/rtc/150.7871.10/maven.aar）：
//   bash .local/phase4/android/run.sh
public final class TrustedDialCheck {
    private static final long WAIT_MS = 15000L;
    private static final long PAIRED_AT = 1_700_000_000_000L;
    private static final String ROUTE = repeat("a", 64);
    private static final String OTHER_ROUTE = repeat("b", 64);
    /** 产品入口的已配置端点：合成 HTTPS /v1 文本，只用于路由记录核对，不连接。 */
    private static final String ENDPOINT = "https://signal.example.test/v1";
    private static final String LOCAL_HOST = "candidate:1 1 udp 2130706431 192.0.2.1 51000 typ host";
    private static final String REMOTE_HOST = "candidate:1 1 udp 2130706431 192.0.2.2 52000 typ host";
    private static final String OFFER_SDP = sdp("actpass", REMOTE_HOST);
    private static final String ANSWER_SDP = sdp("active", LOCAL_HOST);
    private static final SecureRandom RANDOM = new SecureRandom();

    private interface Scenario {
        void run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        String[] names = {
            "configuration",
            "success",
            "kinds",
            "failures",
            "record-changes",
            "identity",
            "cancel-and-close",
            "commit-boundary",
            "real-dial",
            "constants",
            "stored-configuration",
            "stored-success",
            "stored-resume",
            "stored-refusals",
            "stored-races",
            "stored-reload",
            "stored-isolation",
            "public-surface",
        };
        Scenario[] scenarios = {
            TrustedDialCheck::configuration,
            TrustedDialCheck::success,
            TrustedDialCheck::kinds,
            TrustedDialCheck::failures,
            TrustedDialCheck::recordChanges,
            TrustedDialCheck::identity,
            TrustedDialCheck::cancelAndClose,
            TrustedDialCheck::commitBoundary,
            TrustedDialCheck::realDial,
            TrustedDialCheck::constants,
            TrustedDialCheck::storedConfiguration,
            TrustedDialCheck::storedSuccess,
            TrustedDialCheck::storedResume,
            TrustedDialCheck::storedRefusals,
            TrustedDialCheck::storedRaces,
            TrustedDialCheck::storedReload,
            TrustedDialCheck::storedIsolation,
            TrustedDialCheck::publicSurface,
        };
        int failed = 0;
        for (int index = 0; index < scenarios.length; index++) {
            try {
                scenarios[index].run();
                System.out.println("ok   " + names[index]);
            } catch (AssertionError error) {
                failed++;
                System.out.println("FAIL " + names[index] + ": " + error.getMessage());
            } catch (Exception error) {
                failed++;
                System.out.println("FAIL " + names[index] + ": " + error.getClass().getSimpleName());
            }
        }
        if (dialThreadsAlive() != 0) {
            failed++;
            System.out.println("FAIL thread-hygiene: dial threads still alive");
        }
        System.out.println(failed == 0 ? "trusted dial checks passed"
            : "trusted dial checks failed: " + failed);
        if (failed != 0) System.exit(1);
    }

    // MARK: - 场景

    /** 显式注入的参数不合法时直接拒绝；start 的参数和重复 start 也拒绝。 */
    private static void configuration() throws Exception {
        Fixture f = Fixture.create();
        try {
            Recorder recorder = new Recorder();
            FakeCall call = new FakeCall();
            call.kind = RendezvousClient.Kind.OFFLINE;
            // 兼容入口：缺少显式注入的参数直接拒绝，不接触 Keystore。
            rejects(() -> new TrustedDial(f.dir, null, ROUTE, null, null, 0), "compat endpoint");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, "short", null, null, 0), "compat route");
            rejects(() -> new TrustedDial(null, f.endpoint, ROUTE, null, null, 0), "compat directory");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, ROUTE, null, "stun.example.com", 3478), "compat factory");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, ROUTE, null, "not a host", 3478), "compat stun host");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, ROUTE, null, "stun.example.com", 0), "compat stun port");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, ROUTE, null, "stun.example.com", 70000), "compat stun range");
            rejects(() -> new TrustedDial(f.dir, f.endpoint, ROUTE, null, null, 3478), "compat stun host missing");
            // 包内注入入口同样校验 STUN 和其余注入项。
            rejects(() -> new TrustedDial(f.dir, () -> f.key, f.endpoint, ROUTE, null, "stun.example.com", 0,
                f.clock, factory(call)), "stun port");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, f.endpoint, ROUTE, null, "localhost", 3478,
                f.clock, factory(call)), "stun host");
            rejects(() -> f.dial(null), "call factory");
            rejects(() -> new TrustedDial(f.dir, null, f.endpoint, ROUTE, null, null, 0, f.clock, factory(call)), "identity source");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, null, ROUTE, null, null, 0, f.clock, factory(call)), "endpoint");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, f.endpoint, ROUTE.toUpperCase(Locale.US), null, null, 0, f.clock, factory(call)), "route case");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, f.endpoint, ROUTE, null, null, 0, null, factory(call)), "clock");
            // 合法的 STUN 只做配置校验，不建立连接。
            TrustedDial stun = new TrustedDial(f.dir, () -> f.key, f.endpoint, ROUTE, null,
                "stun.example.com", 3478, f.clock, factory(call));
            stun.close();

            TrustedDial dial = f.dial(factory(call));
            rejects(() -> dial.start(null, recorder), "null id");
            rejects(() -> dial.start(f.id, null), "null listener");
            dial.start(f.id, recorder);
            rejects(() -> dial.start(f.id, recorder), "second start");
            equal(TrustedDial.Code.OFFLINE, code(recorder.await()), "configured dial still runs");
            dial.close();
            check(!dial.toString().contains(ROUTE) && !dial.toString().contains(f.id)
                && !dial.toString().contains(f.dir.getPath()), "toString carries no injected values");
        } finally {
            f.close();
        }
    }

    /** 接通后把会话交给界面，之后的取消和关闭不影响它。 */
    private static void success() throws Exception {
        Fixture f = Fixture.create();
        try {
            FakeCall call = new FakeCall();
            Recorder recorder = new Recorder();
            TrustedDial dial = f.dial(factory(call));
            dial.start(f.id, recorder);
            Object result = recorder.await();
            check(result == call.session, "ready delivers the session");
            equal(0, call.session.closes, "handed session stays open");
            equal(0, call.closeCalls, "handed call is not closed");
            equal(0, call.cancelCalls, "handed call is not cancelled");
            equal(0, recorder.failedCount.get(), "no failure after ready");
            equal("trusted-dial", recorder.readyThread, "callback runs on the dial worker");
            dial.cancel();
            dial.close();
            dial.close();
            equal(0, call.session.closes, "cancel and close after hand-off leave the session alone");
            equal(0, call.cancelCalls, "cancel after hand-off does not touch the call");
            check(result instanceof FakeSession && ((FakeSession) result).open, "session is open");
        } finally {
            f.close();
        }
    }

    /** 电脑不在线、忙线、拨号失败：固定种类，关闭，不交给界面。 */
    private static void kinds() throws Exception {
        Fixture f = Fixture.create();
        try {
            Object[][] rows = {
                {RendezvousClient.Kind.OFFLINE, TrustedDial.Code.OFFLINE},
                {RendezvousClient.Kind.BUSY, TrustedDial.Code.BUSY},
                {RendezvousClient.Kind.FAILED, TrustedDial.Code.DIAL_FAILED},
            };
            for (Object[] row : rows) {
                FakeCall call = new FakeCall();
                call.kind = (RendezvousClient.Kind) row[0];
                Outcome outcome = run(f, factory(call), f.id);
                equal(row[1], outcome.code(), "kind mapping");
                equal(0, outcome.recorder.readyCount.get(), "no session handed");
                equal(1, call.closeCalls, "call closed");
                equal(0, call.answerCalls, "no negotiation without a call");
            }
        } finally {
            f.close();
        }
    }

    /** 拨号和协商阶段的失败：固定种类，关闭，不交给界面。 */
    private static void failures() throws Exception {
        Fixture f = Fixture.create();
        try {
            FakeCall expired = new FakeCall();
            expired.dialError = new IOException("expired");
            expectFailure(f, expired, TrustedDial.Code.EXPIRED, "expired");

            FakeCall changed = new FakeCall();
            changed.dialError = new IOException("pairing changed");
            expectFailure(f, changed, TrustedDial.Code.PAIRING_CHANGED, "pairing changed");

            FakeCall unavailable = new FakeCall();
            unavailable.dialError = new IOException("pairing unavailable");
            expectFailure(f, unavailable, TrustedDial.Code.STORE_UNAVAILABLE, "pairing unavailable");

            FakeCall key = new FakeCall();
            key.dialError = new IOException("key unavailable");
            expectFailure(f, key, TrustedDial.Code.IDENTITY_UNAVAILABLE, "key unavailable");

            FakeCall transport = new FakeCall();
            transport.dialError = new IOException("connection reset");
            expectFailure(f, transport, TrustedDial.Code.DIAL_FAILED, "transport failure");

            FakeCall runtime = new FakeCall();
            runtime.dialRuntime = new IllegalStateException("synthetic");
            expectFailure(f, runtime, TrustedDial.Code.DIAL_FAILED, "runtime failure while dialing");

            FakeCall rejected = new FakeCall();
            rejected.answerError = new IOException("answer rejected");
            expectFailure(f, rejected, TrustedDial.Code.NEGOTIATION_FAILED, "answer rejected");

            FakeCall offer = new FakeCall();
            offer.answerRuntime = new DirectPeer.Rejected("invalid-sdp");
            expectFailure(f, offer, TrustedDial.Code.NEGOTIATION_FAILED, "offer rejected");

            FakeCall interrupted = new FakeCall();
            interrupted.answerInterrupt = new InterruptedException();
            expectFailure(f, interrupted, TrustedDial.Code.NEGOTIATION_FAILED, "interrupted negotiation");

            FakeCall closed = new FakeCall();
            closed.session.open = false;
            expectFailure(f, closed, TrustedDial.Code.NEGOTIATION_FAILED, "session already closed");

            FakeCall stale = new FakeCall();
            stale.current = false;
            expectFailure(f, stale, TrustedDial.Code.NEGOTIATION_FAILED, "call no longer current");

            // 界面没有接住会话：会话被关闭，不留在后台。
            FakeCall dropped = new FakeCall();
            Recorder recorder = new Recorder() {
                @Override
                public void ready(ScreenSession session) {
                    super.ready(session);
                    throw new IllegalStateException("synthetic listener failure");
                }
            };
            TrustedDial dial = f.dial(factory(dropped));
            dial.start(f.id, recorder);
            recorder.await();
            settle();
            equal(1, dropped.session.closes, "unclaimed session is closed");
            equal(1, dropped.closeCalls, "unclaimed call is closed");
            dial.close();
        } finally {
            f.close();
        }
    }

    /** 拨号期间撤销、换钥、忘记、改名、记录损坏、身份变化：细化种类，关闭，不交给界面。 */
    private static void recordChanges() throws Exception {
        Fixture f = Fixture.create();
        try {
            // 每种变化用独立的夹具：{期望, 时机(1 拨号中, 2 协商中, 3 拨号中且拨号报错), 变化, 拨号错误, 标签}
            Object[][] rows = {
                {TrustedDial.Code.REVOKED, 1, (Consumer<Fixture>) TrustedDialCheck::revoke, null, "revoked before hand-off"},
                {TrustedDial.Code.REVOKED, 3, (Consumer<Fixture>) TrustedDialCheck::revoke, "pairing changed", "revoked while dialing"},
                {TrustedDial.Code.PEER_CHANGED, 2, (Consumer<Fixture>) TrustedDialCheck::repair, null, "re-paired before hand-off"},
                {TrustedDial.Code.UNKNOWN_DEVICE, 2, (Consumer<Fixture>) TrustedDialCheck::forget, null, "forgotten before hand-off"},
                {TrustedDial.Code.PAIRING_CHANGED, 2, (Consumer<Fixture>) TrustedDialCheck::rename, null, "record written before hand-off"},
                {TrustedDial.Code.STORE_UNAVAILABLE, 2, (Consumer<Fixture>) TrustedDialCheck::corrupt, null, "store unreadable before hand-off"},
                {TrustedDial.Code.IDENTITY_CHANGED, 2, (Consumer<Fixture>) fresh -> fresh.keys.replace(), null, "local key replaced before hand-off"},
                {TrustedDial.Code.IDENTITY_MISSING, 2, (Consumer<Fixture>) fresh -> fresh.keys.clear(), null, "local key lost before hand-off"},
                {TrustedDial.Code.IDENTITY_CHANGED, 3, (Consumer<Fixture>) fresh -> fresh.keys.replace(), "pairing unavailable", "key change reported as unavailable"},
                {TrustedDial.Code.IDENTITY_MARKER_MISSING, 2, (Consumer<Fixture>) TrustedDialCheck::deleteMarker, null, "marker deleted before hand-off"},
                {TrustedDial.Code.IDENTITY_CHANGED, 2, (Consumer<Fixture>) TrustedDialCheck::replaceMarker, null, "marker replaced before hand-off"},
                {TrustedDial.Code.IDENTITY_MARKER_INVALID, 2, (Consumer<Fixture>) TrustedDialCheck::corruptMarker, null, "marker corrupted before hand-off"},
            };
            for (Object[] row : rows) {
                Fixture fresh = Fixture.create();
                try {
                    FakeCall call = new FakeCall();
                    @SuppressWarnings("unchecked")
                    Consumer<Fixture> change = (Consumer<Fixture>) row[2];
                    Runnable hook = () -> change.accept(fresh);
                    int stage = (Integer) row[1];
                    if (stage == 1 || stage == 3) call.dialHook = hook;
                    else call.answerHook = hook;
                    if (row[3] != null) call.dialError = new IOException((String) row[3]);
                    expectFailure(fresh, call, (TrustedDial.Code) row[0], (String) row[4]);
                } finally {
                    fresh.close();
                }
            }

            // 发起之前就有的问题：不创建拨号。
            AtomicInteger created = new AtomicInteger();
            TrustedDial.CallFactory counting = (endpoint, route, key, peers, target, clock, peerFactory, host, port) -> {
                created.incrementAndGet();
                return new FakeCall();
            };
            equal(TrustedDial.Code.UNKNOWN_DEVICE, run(f, counting, repeat("b", 64)).code(), "unknown id");
            for (String bad : new String[] {"abc", f.id.toUpperCase(Locale.US), f.id.substring(1), f.id + "0",
                "g" + f.id.substring(1), " " + f.id}) {
                equal(TrustedDial.Code.INVALID_REQUEST, run(f, counting, bad).code(), "invalid id");
            }
            equal(TrustedDial.Code.REVOKED, run(f, counting, f.id, () -> revoke(f)).code(), "revoked before start");
            equal(0, created.get(), "no call for a refused start");
            equal(TrustedDial.Code.STORE_UNAVAILABLE, run(f, counting, f.id, () -> corrupt(f)).code(), "corrupt store");
            equal(0, created.get(), "no call for an unreadable store");

            Fixture missing = new Fixture(f.dir, new File(f.dir, "missing"), f.keys, f.key, f.phone, f.macPair, f.mac,
                f.clock, f.endpoint);
            try {
                equal(TrustedDial.Code.STORE_UNAVAILABLE, run(missing, counting, f.id).code(), "missing directory");
            } finally {
                missing.close();
            }
            equal(0, created.get(), "no call for an unreadable store");
        } finally {
            f.close();
        }
    }

    /** 身份只加载不创建；标记与 PairingController 同格式，存在时必须与密钥一致。 */
    private static void identity() throws Exception {
        Fixture f = Fixture.create();
        try {
            AtomicInteger created = new AtomicInteger();
            TrustedDial.CallFactory counting = (endpoint, route, key, peers, target, clock, peerFactory, host, port) -> {
                created.incrementAndGet();
                return new FakeCall();
            };
            // 密钥丢失：报告缺失，从不创建，也不写标记。
            f.keys.clear();
            byte[] marker = Files.readAllBytes(new File(f.dir, TrustedDial.IDENTITY_FILE).toPath());
            equal(TrustedDial.Code.IDENTITY_MISSING, run(f, counting, f.id).code(), "missing key");
            equal(DeviceKeyMatch.MISSING, f.keys.state(), "missing key stays missing");
            equal(1, f.keys.generates, "missing key is never created");
            check(Arrays.equals(marker, Files.readAllBytes(new File(f.dir, TrustedDial.IDENTITY_FILE).toPath())),
                "marker is not rewritten");
            equal(0, created.get(), "no call without an identity");

            // 密钥不可读。
            Fixture unreadable = Fixture.create();
            try {
                unreadable.keys.loadFault = DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, 4, "publicKey");
                equal(TrustedDial.Code.IDENTITY_UNAVAILABLE, run(unreadable, counting, unreadable.id).code(), "unreadable key");
                equal(1, unreadable.keys.generates, "unreadable key is never created");
            } finally {
                unreadable.close();
            }

            // 标记与密钥不符、标记损坏、标记读不出。
            Fixture mismatch = Fixture.create();
            try {
                mismatch.writeMarker(repeat("00", 32));
                equal(TrustedDial.Code.IDENTITY_CHANGED, run(mismatch, counting, mismatch.id).code(), "marker mismatch");
            } finally {
                mismatch.close();
            }
            Fixture broken = Fixture.create();
            try {
                Files.write(new File(broken.dir, TrustedDial.IDENTITY_FILE).toPath(), "broken".getBytes(StandardCharsets.US_ASCII));
                equal(TrustedDial.Code.IDENTITY_MARKER_INVALID, run(broken, counting, broken.id).code(), "corrupt marker");
                Files.write(new File(broken.dir, TrustedDial.IDENTITY_FILE).toPath(), new byte[0]);
                equal(TrustedDial.Code.IDENTITY_MARKER_INVALID, run(broken, counting, broken.id).code(), "empty marker");
                File path = new File(broken.dir, TrustedDial.IDENTITY_FILE);
                check(path.delete() && path.mkdir(), "marker path becomes a directory");
                equal(TrustedDial.Code.IDENTITY_MARKER_INVALID, run(broken, counting, broken.id).code(), "unreadable marker");
            } finally {
                broken.close();
            }
            equal(0, created.get(), "no call for a refused identity");

            // 标记缺席而密钥可读、记录也在：仍然拒绝，不拨号，也不补建标记。
            Fixture unmarked = Fixture.create();
            try {
                File path = new File(unmarked.dir, TrustedDial.IDENTITY_FILE);
                check(path.delete(), "marker removed");
                int before = created.get();
                equal(TrustedDial.Code.IDENTITY_MARKER_MISSING, run(unmarked, counting, unmarked.id).code(),
                    "missing marker refuses the dial");
                equal(before, created.get(), "missing marker creates no call");
                check(!path.exists(), "dial never creates the marker");
            } finally {
                unmarked.close();
            }
            equal(0, created.get(), "no call for a refused identity");
        } finally {
            f.close();
        }
    }

    /** 取消和关闭：进行中的拨号被关闭；之后不再开始任何回调。 */
    private static void cancelAndClose() throws Exception {
        Fixture f = Fixture.create();
        try {
            // 拨号中取消。
            FakeCall dialing = new FakeCall();
            dialing.blockDial = true;
            Recorder recorder = new Recorder();
            TrustedDial dial = f.dial(factory(dialing));
            dial.start(f.id, recorder);
            check(dialing.dialEntered.await(WAIT_MS, TimeUnit.MILLISECONDS), "dial started");
            dial.cancel();
            settle();
            equal(0, recorder.callbacks(), "no callback after cancel while dialing");
            equal(1, dialing.cancelCalls, "call cancelled once");
            equal(1, dialing.closeCalls, "call closed");
            equal(0, dialing.answerCalls, "no negotiation after cancel");
            dial.cancel();
            dial.close();
            equal(1, dialing.cancelCalls, "cancel is idempotent");

            // 协商中取消。
            FakeCall answering = new FakeCall();
            answering.blockAnswer = true;
            Recorder second = new Recorder();
            TrustedDial other = f.dial(factory(answering));
            other.start(f.id, second);
            check(answering.answerEntered.await(WAIT_MS, TimeUnit.MILLISECONDS), "negotiation started");
            other.cancel();
            settle();
            equal(0, second.callbacks(), "no callback after cancel while negotiating");
            equal(1, answering.closeCalls, "call closed after cancel");
            equal(0, answering.session.closes, "no session existed");
            other.close();

            // 会话已建立、尚未提交交付时取消：关闭会话，不回调。
            FakeCall ready = new FakeCall();
            CountDownLatch handOff = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            ready.session.onOpen = () -> {
                handOff.countDown();
                try {
                    release.await(WAIT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            };
            Recorder third = new Recorder();
            TrustedDial last = f.dial(factory(ready));
            last.start(f.id, third);
            check(handOff.await(WAIT_MS, TimeUnit.MILLISECONDS), "about to hand off");
            last.cancel();
            release.countDown();
            awaitClosed(ready);
            equal(0, third.callbacks(), "no callback when cancelled before the commit");
            equal(1, ready.session.closes, "session closed on cancel");
            equal(1, ready.closeCalls, "call closed on cancel");
            last.close();

            // 启动后立即取消。
            FakeCall immediate = new FakeCall();
            immediate.blockDial = true;
            Recorder fourth = new Recorder();
            TrustedDial quick = f.dial(factory(immediate));
            quick.start(f.id, fourth);
            quick.cancel();
            settle();
            equal(0, fourth.callbacks(), "no callback when cancelled right after start");
            // 取消可能落在拨号替身建好之前：建好了就必须被关闭，没建好就一个都不该出现。
            check(immediate.dialCalls == 0 || immediate.closeCalls == 1,
                "call closed when cancelled right after start");
            quick.close();

            // 关闭：不再开始任何回调。
            FakeCall closing = new FakeCall();
            closing.blockDial = true;
            Recorder fifth = new Recorder();
            TrustedDial shut = f.dial(factory(closing));
            shut.start(f.id, fifth);
            check(closing.dialEntered.await(WAIT_MS, TimeUnit.MILLISECONDS), "dial started before close");
            shut.close();
            settle();
            equal(0, fifth.callbacks(), "no callback after close");
            equal(1, closing.closeCalls, "call closed on close");
            equal(0, fifth.results.size(), "no result after close");
        } finally {
            f.close();
        }
    }

    /**
     * 回调与取消、关闭的串行边界，可重复：
     * - 取消或关闭落在提交之前（由替身卡在最后一步检查里）时不回调，并释放拨号与会话；
     * - 回调已提交之后，取消或关闭立即返回、不打断后台线程、不再产生第二个回调、也不关闭已交付的会话。
     */
    private static void commitBoundary() throws Exception {
        Fixture f = Fixture.create();
        try {
            for (int round = 0; round < 20; round++) {
                for (boolean close : new boolean[] {false, true}) {
                    String who = close ? "close" : "cancel";
                    // ready 提交之前：取消或关闭发生在最后一次有效性检查里。
                    FakeCall ready = new FakeCall();
                    TrustedDial[] readyHolder = new TrustedDial[1];
                    ready.currentHook = () -> {
                        if (close) readyHolder[0].close();
                        else readyHolder[0].cancel();
                    };
                    Recorder readyRecorder = new Recorder();
                    TrustedDial readyDial = f.dial(factory(ready));
                    readyHolder[0] = readyDial;
                    readyDial.start(f.id, readyRecorder);
                    awaitClosed(ready);
                    equal(0, readyRecorder.callbacks(), who + " before the ready commit: no callback");
                    equal(1, ready.closeCalls, who + " before the ready commit: call closed once");
                    equal(1, ready.session.closes, who + " before the ready commit: session released");
                    equal(1, ready.cancelCalls, who + " before the ready commit: call cancelled once");
                    readyDial.close();

                    // failed 提交之前：取消或关闭发生在关闭拨号的那一步里。
                    FakeCall failed = new FakeCall();
                    failed.kind = RendezvousClient.Kind.OFFLINE;
                    TrustedDial[] failedHolder = new TrustedDial[1];
                    failed.closeHook = () -> {
                        if (close) failedHolder[0].close();
                        else failedHolder[0].cancel();
                    };
                    Recorder failedRecorder = new Recorder();
                    TrustedDial failedDial = f.dial(factory(failed));
                    failedHolder[0] = failedDial;
                    failedDial.start(f.id, failedRecorder);
                    awaitClosed(failed);
                    equal(0, failedRecorder.callbacks(), who + " before the failed commit: no callback");
                    equal(1, failed.closeCalls, who + " before the failed commit: call closed once");
                    equal(0, failed.session.closes, who + " before the failed commit: no session existed");
                    failedDial.close();
                }
            }

            // 回调已提交：回调里自己取消或关闭，不死锁、不打断、不重复、不关闭会话。
            for (boolean close : new boolean[] {false, true}) {
                FakeCall call = new FakeCall();
                TrustedDial[] holder = new TrustedDial[1];
                boolean[] interrupted = {true};
                Recorder recorder = new Recorder() {
                    @Override
                    public void ready(ScreenSession session) {
                        super.ready(session);
                        if (close) holder[0].close();
                        else holder[0].cancel();
                        interrupted[0] = Thread.currentThread().isInterrupted();
                    }
                };
                TrustedDial dial = f.dial(factory(call));
                holder[0] = dial;
                dial.start(f.id, recorder);
                check(recorder.await() == call.session, "committed ready is delivered");
                settle();
                equal(1, recorder.readyCount.get(), "committed ready is delivered once");
                equal(0, recorder.failedCount.get(), "no failure after a committed ready");
                check(!interrupted[0], "cancel or close inside ready does not interrupt the worker");
                equal(0, call.session.closes, "committed session is not closed");
                equal(0, call.closeCalls, "committed call is not closed");

                FakeCall offline = new FakeCall();
                offline.kind = RendezvousClient.Kind.OFFLINE;
                TrustedDial[] failedHolder = new TrustedDial[1];
                boolean[] failedInterrupted = {true};
                Recorder failedRecorder = new Recorder() {
                    @Override
                    public void failed(TrustedDial.Failure failure) {
                        super.failed(failure);
                        if (close) failedHolder[0].close();
                        else failedHolder[0].cancel();
                        failedInterrupted[0] = Thread.currentThread().isInterrupted();
                    }
                };
                TrustedDial failedDial = f.dial(factory(offline));
                failedHolder[0] = failedDial;
                failedDial.start(f.id, failedRecorder);
                equal(TrustedDial.Code.OFFLINE, code(failedRecorder.await()), "committed failure is delivered");
                settle();
                equal(1, failedRecorder.failedCount.get(), "committed failure is delivered once");
                equal(0, failedRecorder.readyCount.get(), "no ready after a committed failure");
                check(!failedInterrupted[0], "cancel or close inside failed does not interrupt the worker");
                equal(1, offline.closeCalls, "call was closed before the failure callback");
            }

            // 回调进行中，另一个线程取消或关闭：立即返回，不等回调；回调照常完成。
            for (boolean close : new boolean[] {false, true}) {
                FakeCall call = new FakeCall();
                CountDownLatch started = new CountDownLatch(1);
                CountDownLatch release = new CountDownLatch(1);
                CountDownLatch finished = new CountDownLatch(1);
                boolean[] interrupted = {false};
                Recorder recorder = new Recorder() {
                    @Override
                    public void ready(ScreenSession session) {
                        super.ready(session);
                        started.countDown();
                        try {
                            release.await(WAIT_MS, TimeUnit.MILLISECONDS);
                        } catch (InterruptedException cancelled) {
                            interrupted[0] = true;
                            Thread.currentThread().interrupt();
                        }
                        finished.countDown();
                    }
                };
                TrustedDial dial = f.dial(factory(call));
                dial.start(f.id, recorder);
                check(started.await(WAIT_MS, TimeUnit.MILLISECONDS), "ready callback started");
                if (close) dial.close();
                else dial.cancel();
                check(!finished.await(50, TimeUnit.MILLISECONDS), "cancel or close returns while the callback is in flight");
                release.countDown();
                check(finished.await(WAIT_MS, TimeUnit.MILLISECONDS), "in-flight callback completes");
                settle();
                check(!interrupted[0], "in-flight callback is not interrupted");
                equal(1, recorder.readyCount.get(), "in-flight ready is delivered once");
                equal(0, recorder.failedCount.get(), "no failure after an in-flight ready");
                equal(0, call.session.closes, "in-flight session is not closed");
                equal(0, call.closeCalls, "in-flight call is not closed");
            }
        } finally {
            f.close();
        }
    }

    /** 真实 RendezvousDial 对 127.0.0.1 上的 /v1 桩：在线、忙线、离线、接通、到期、撤销、换钥、取消。 */
    private static void realDial() throws Exception {
        // 电脑不在线、忙线：同一个桩即可，失败不写任何记录。
        Fixture f = Fixture.create();
        Stub stub = new Stub();
        try {
            FakeV1 fake = new FakeV1(f);
            stub.responder = fake::reply;
            RendezvousClient.Endpoint endpoint = RendezvousClient.endpoint(stub.url(), true);
            fake.online = false;
            equal(TrustedDial.Code.OFFLINE, real(f, endpoint, fake, "none").code(), "offline");
            fake.online = true;
            fake.busy = true;
            equal(TrustedDial.Code.BUSY, real(f, endpoint, fake, "none").code(), "busy");
        } finally {
            stub.close();
            f.close();
        }

        // 接通：桩签发 Mac 的 offer，替身 answer 完成签名回答与 claim，交付会话。
        realCase("connect");
        // 拨通后到期、拨号期间撤销、换钥：各用独立的夹具。
        equal(TrustedDial.Code.EXPIRED, code(realCase("expired")), "expired after dialing");
        equal(TrustedDial.Code.REVOKED, code(realCase("revoked")), "revoked after dialing");
        equal(TrustedDial.Code.IDENTITY_CHANGED, code(realCase("key-changed")), "key changed after dialing");
        // 协商完成、交付之前标记被删除：不交付，会话被关闭。
        equal(TrustedDial.Code.IDENTITY_MARKER_MISSING, code(realCase("marker-deleted")), "marker deleted before hand-off");

        // 拨号途中取消：两秒内结束，并尽力发出签名挂断。
        Fixture fresh = Fixture.create();
        Stub other = new Stub();
        try {
            FakeV1 slow = new FakeV1(fresh);
            slow.dialDelayMs = 600;
            other.responder = slow::reply;
            RendezvousClient.Endpoint slowEndpoint = RendezvousClient.endpoint(other.url(), true);
            FakeSession session = new FakeSession();
            Recorder recorder = new Recorder();
            TrustedDial dial = fresh.dial(slowEndpoint, (e, r, key, peers, target, clock, factory, host, port) ->
                TrustedDial.live(new RendezvousDial(e, r, key, peers, target, clock), key, factory, host, port,
                    scripted(fresh, slow, session, "none")));
            dial.start(fresh.id, recorder);
            check(slow.dialPresence.await(WAIT_MS, TimeUnit.MILLISECONDS), "dial reached the stub");
            long started = System.nanoTime();
            dial.cancel();
            // 桩还要 600ms 才回拨号结果；取消之后两秒内必须走完并发出签名挂断。
            long deadline = System.currentTimeMillis() + 2000L;
            while (slow.hangups.get() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10L);
            check((System.nanoTime() - started) / 1_000_000L < 2000L, "cancel during a real dial exits within two seconds");
            check(slow.hangups.get() >= 1, "cancel sends a signed hangup");
            settle();
            equal(0, recorder.callbacks(), "no callback after cancel during a real dial");
            dial.close();
        } finally {
            other.close();
            fresh.close();
        }

        // 失败对象只含固定种类。
        TrustedDial.Failure failure = new TrustedDial.Failure(TrustedDial.Code.BUSY);
        equal("trusted-dial: busy", failure.getMessage(), "failure message is fixed");
        equal("TrustedDial.Failure[BUSY]", failure.toString(), "failure toString is fixed");
        check(!failure.toString().contains(ROUTE) && !failure.toString().contains(f.id), "failure carries no identifiers");
    }

    /** 一次独立的真实拨号场景；connect 模式必须交付会话。 */
    private static Object realCase(String mode) throws Exception {
        Fixture f = Fixture.create();
        Stub stub = new Stub();
        try {
            FakeV1 fake = new FakeV1(f);
            if ("connect".equals(mode) || "marker-deleted".equals(mode)) fake.offerSdp = OFFER_SDP;
            stub.responder = fake::reply;
            Outcome outcome = real(f, RendezvousClient.endpoint(stub.url(), true), fake, mode);
            Object result = outcome.result;
            if ("marker-deleted".equals(mode)) {
                equal(1, outcome.session.closes, "session closed when the marker vanished");
                check(fake.answers.get() >= 1, "negotiation had completed before the marker vanished");
            }
            if ("connect".equals(mode)) {
                check(result instanceof FakeSession, "connected call hands off the session" + describe(result));
                equal(0, ((FakeSession) result).closes, "connected session stays open");
                check(fake.answers.get() >= 1, "phone answer reached the stub");
                FakeSession connected = (FakeSession)result;
                equal(0L, new TrustedPeers(f.dir).find(f.mac).lastSuccessAtMs(), "claim is not display");
                connected.dial.firstDisplayedAck();
                long at = new TrustedPeers(f.dir).find(f.mac).lastSuccessAtMs();
                equal(f.clock.now, at, "first displayed ACK recorded");
                f.clock.now++;
                connected.dial.firstDisplayedAck();
                equal(at, new TrustedPeers(f.dir).find(f.mac).lastSuccessAtMs(), "recorded once");
                check(connected.dial.isCurrent() && connected.resume.getAsBoolean(), "own ACK preserves call");
                rename(f);
                check(!connected.dial.isCurrent() && !connected.resume.getAsBoolean(), "external write blocks call");
            }
            return result;
        } finally {
            stub.close();
            f.close();
        }
    }

    /** 与 PairingController 的身份标签、标记文件名和标记格式保持一致（PairingController 不在类路径时跳过）。 */
    private static void constants() throws Exception {
        Class<?> controller;
        try {
            controller = Class.forName("com.lortzing.videocall.PairingController");
        } catch (ClassNotFoundException absent) {
            System.out.println("note constants: PairingController not on the classpath, cross-check skipped");
            return;
        }
        equal(field(controller, "IDENTITY_LABEL"), TrustedDial.IDENTITY_LABEL, "identity label");
        equal(field(controller, "IDENTITY_FILE"), TrustedDial.IDENTITY_FILE, "identity marker file");
        equal(field(controller, "IDENTITY_MAGIC"), field(TrustedDial.class, "IDENTITY_MAGIC"), "identity marker format");
        equal(field(controller, "IDENTITY_BYTES"), field(TrustedDial.class, "IDENTITY_BYTES"), "identity marker length");
    }

    // MARK: - 已存路由（产品入口）

    /** 产品入口只接受非秘密参数：私有目录、已配置的 HTTPS /v1 端点、工厂和 STUN；路由无从传入。 */
    private static void storedConfiguration() throws Exception {
        Fixture f = Fixture.create();
        try {
            FakeCall call = new FakeCall();
            // 正式入口：端点必须是 HTTPS /v1，工厂和 STUN 必须显式给出；构造不读文件、不接触 Keystore。
            rejects(() -> new TrustedDial(f.dir, (String) null, null, null, 0), "stored endpoint");
            rejects(() -> new TrustedDial(f.dir, ENDPOINT, null, null, 0), "stored factory");
            rejects(() -> new TrustedDial(f.dir, ENDPOINT, null, "stun.example.com", 0), "stored stun port");
            rejects(() -> new TrustedDial(f.dir, ENDPOINT, null, "not a host", 3478), "stored stun host");
            rejects(() -> new TrustedDial(f.dir, ENDPOINT, null, null, 3478), "stored stun host missing");
            rejects(() -> new TrustedDial(f.dir, "http://127.0.0.1:9/v1", null, null, 0), "stored plaintext loopback");
            rejects(() -> new TrustedDial(f.dir, "https://signal.example.test/v2", null, null, 0), "stored path");
            rejects(() -> new TrustedDial(f.dir, "https://user:secret@signal.example.test/v1", null, null, 0), "stored credentials");
            rejects(() -> new TrustedDial(f.dir, "https://signal.example.test/v1?x=1", null, null, 0), "stored query");
            rejects(() -> new TrustedDial(f.dir, "https://signal.example.test/v1#part", null, null, 0), "stored fragment");
            rejects(() -> new TrustedDial(f.dir, "https://signal.example.test:0/v1", null, null, 0), "stored port");
            // 包内注入入口同样校验。
            rejects(() -> new TrustedDial(f.dir, () -> f.key, (String) null, null, null, 0, f.clock, factory(call)), "stored injected endpoint");
            rejects(() -> new TrustedDial(null, () -> f.key, ENDPOINT, null, null, 0, f.clock, factory(call)), "stored directory");
            rejects(() -> new TrustedDial(f.dir, null, ENDPOINT, null, null, 0, f.clock, factory(call)), "stored identity source");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, ENDPOINT, null, null, 0, null, factory(call)), "stored clock");
            rejects(() -> new TrustedDial(f.dir, () -> f.key, ENDPOINT, null, null, 0, f.clock, null), "stored call factory");

            // 没有路由记录时构造成功，拨号才拒绝；拒绝的拨号不创建任何文件。
            TrustedDial dial = f.stored(factory(call));
            check(!new File(f.dir, PairedRouteStore.FILE_NAME).exists(), "construction reads no route file");
            Recorder recorder = new Recorder();
            rejects(() -> dial.start(null, recorder), "stored null id");
            rejects(() -> dial.start(f.id, null), "stored null listener");
            dial.start(f.id, recorder);
            rejects(() -> dial.start(f.id, recorder), "stored second start");
            equal(TrustedDial.Code.ROUTE_MISSING, code(recorder.await()), "no stored route refuses the dial");
            dial.close();
            equal(0, call.dialCalls, "no call for a refused dial");
            check(f.files().equals(Arrays.asList(TrustedDial.IDENTITY_FILE, TrustedPeers.FILE_NAME)),
                "refused dial writes nothing");
            check(!carries(dial.toString(), f.secrets()), "toString carries no identifiers");
        } finally {
            f.close();
        }
    }

    /** 合成成功：业务层自己从同目录读到已存路由并用它拨号；接通后取消和关闭都不影响会话。 */
    private static void storedSuccess() throws Exception {
        Fixture f = Fixture.create();
        try {
            f.saveRoute(ENDPOINT, ROUTE);
            byte[] before = f.routeBytes();
            FakeCall call = new FakeCall();
            Spy spy = new Spy(call);
            Recorder recorder = new Recorder();
            TrustedDial dial = f.stored(spy.factory());
            dial.start(f.id, recorder);
            Object result = recorder.await();
            check(result == call.session, "stored route delivers the session");
            equal(1, spy.created.get(), "one call created");
            equal(1, spy.routes.size(), "one route handed to the call");
            equal(ROUTE, spy.routes.get(0), "the call received the stored route");
            equal(ENDPOINT, endpointUrl(spy.endpoint), "the call received the canonical configured endpoint");
            equal("trusted-dial", recorder.readyThread, "callback runs on the dial worker");
            equal(0, call.closeCalls, "handed call is not closed");
            equal(0, call.cancelCalls, "handed call is not cancelled");
            equal(0, recorder.failedCount.get(), "no failure after ready");
            dial.cancel();
            dial.close();
            equal(0, call.session.closes, "cancel and close after hand-off leave the session alone");
            equal(0, call.closeCalls, "close after hand-off does not touch the call");
            check(Arrays.equals(before, f.routeBytes()), "dialing never rewrites the route file");
            check(f.files().equals(Arrays.asList(TrustedDial.IDENTITY_FILE, PairedRouteStore.FILE_NAME,
                TrustedPeers.FILE_NAME)), "dialing leaves no extra files");
        } finally {
            f.close();
        }

        // 端点按规范化形式比较：大小写、默认端口 443 的写法不同仍是同一个端点；其他端口保留。
        Fixture g = Fixture.create();
        try {
            g.saveRoute("HTTPS://Signal.Example.TEST:443/v1", ROUTE);
            Spy upper = new Spy(new FakeCall());
            StoredOutcome first = stored(g, g.id, "https://SIGNAL.example.test/v1", upper);
            check(first.result instanceof FakeSession, "equivalent endpoint spelling connects");
            equal(ROUTE, upper.routes.get(0), "equivalent endpoint spelling finds the route");
            equal(ENDPOINT, endpointUrl(upper.endpoint), "the call receives the canonical endpoint");

            g.saveRoute("https://signal.example.test:8443/v1", OTHER_ROUTE);
            Spy missing = new Spy(new FakeCall());
            equal(TrustedDial.Code.ROUTE_MISSING, stored(g, g.id, ENDPOINT, missing).code(), "other port is another endpoint");
            equal(0, missing.created.get(), "no call for another endpoint");
            Spy other = new Spy(new FakeCall());
            StoredOutcome second = stored(g, g.id, "https://signal.example.test:8443/v1", other);
            check(second.result instanceof FakeSession, "saved port connects");
            equal(OTHER_ROUTE, other.routes.get(0), "saved port finds its own route");
            equal("https://signal.example.test:8443/v1", endpointUrl(other.endpoint), "non-default port is kept");
        } finally {
            g.close();
        }
    }

    /** 拨号之前的各失败：缺失、端点不符、撤销、换钥、重配、标记缺失、文件损坏，都不创建拨号。 */
    private static void storedRefusals() throws Exception {
        // 没有路由记录；只有另一台电脑的路由。
        Fixture missing = Fixture.create();
        try {
            expectStored(missing, null, TrustedDial.Code.ROUTE_MISSING, "no route file");
            check(!new File(missing.dir, PairedRouteStore.FILE_NAME).exists(), "missing route file is never created");
            String otherId = missing.saveOtherRoute(OTHER_ROUTE);
            expectStored(missing, null, TrustedDial.Code.ROUTE_MISSING, "route of another device");
            Spy other = new Spy(new FakeCall());
            StoredOutcome outcome = stored(missing, otherId, ENDPOINT, other);
            check(outcome.result instanceof FakeSession, "the device that owns the route connects");
            equal(OTHER_ROUTE, other.routes.get(0), "the device that owns the route gets it");
        } finally {
            missing.close();
        }

        // 端点不符。
        Fixture port = Fixture.create();
        try {
            port.saveRoute("https://signal.example.test:8443/v1", ROUTE);
            expectStored(port, null, TrustedDial.Code.ROUTE_MISSING, "endpoint mismatch");
        } finally {
            port.close();
        }

        // 撤销；撤销后重配；撤销并清掉路由。
        Fixture revoked = Fixture.create();
        try {
            revoked.saveRoute(ENDPOINT, ROUTE);
            byte[] before = revoked.routeBytes();
            expectStored(revoked, () -> revoke(revoked), TrustedDial.Code.REVOKED, "revoked");
            check(Arrays.equals(before, revoked.routeBytes()), "revoked dial does not clear the route file");
        } finally {
            revoked.close();
        }
        Fixture repaired = Fixture.create();
        try {
            repaired.saveRoute(ENDPOINT, ROUTE);
            // 重配后当前配对时间已变：旧配对登记的路由不再可用，按没有可用路由拒绝。
            expectStored(repaired, () -> repair(repaired), TrustedDial.Code.ROUTE_MISSING, "repaired");
        } finally {
            repaired.close();
        }
        Fixture dropped = Fixture.create();
        try {
            dropped.saveRoute(ENDPOINT, ROUTE);
            expectStored(dropped, () -> { revoke(dropped); dropped.forgetRoute(); }, TrustedDial.Code.REVOKED, "revoked and cleared");
            check(!new String(dropped.routeBytes(), StandardCharsets.US_ASCII).contains(ROUTE),
                "cleared route is gone from the file");
        } finally {
            dropped.close();
        }

        // 换钥、丢钥、标记不符、标记缺失。
        Fixture changed = Fixture.create();
        try {
            changed.saveRoute(ENDPOINT, ROUTE);
            expectStored(changed, () -> changed.keys.replace(), TrustedDial.Code.IDENTITY_CHANGED, "key replaced");
        } finally {
            changed.close();
        }
        Fixture lost = Fixture.create();
        try {
            lost.saveRoute(ENDPOINT, ROUTE);
            int generates = lost.keys.generates;
            expectStored(lost, () -> lost.keys.clear(), TrustedDial.Code.IDENTITY_MISSING, "key missing");
            equal(generates, lost.keys.generates, "missing key is never created");
        } finally {
            lost.close();
        }
        Fixture unmarked = Fixture.create();
        try {
            unmarked.saveRoute(ENDPOINT, ROUTE);
            expectStored(unmarked, () -> deleteMarker(unmarked), TrustedDial.Code.IDENTITY_MARKER_MISSING, "marker missing");
            expectStored(unmarked, () -> replaceMarker(unmarked), TrustedDial.Code.IDENTITY_CHANGED, "marker mismatch");
        } finally {
            unmarked.close();
        }

        // 记录不可读、路由文件损坏、版本不受支持、路径被占用、目录对其他用户可写。
        Fixture broken = Fixture.create();
        try {
            broken.saveRoute(ENDPOINT, ROUTE);
            expectStored(broken, () -> corrupt(broken), TrustedDial.Code.STORE_UNAVAILABLE, "unreadable trust store");
        } finally {
            broken.close();
        }
        Fixture corrupt = Fixture.create();
        try {
            corrupt.saveRoute(ENDPOINT, ROUTE);
            corruptRoute(corrupt);
            byte[] before = corrupt.routeBytes();
            expectStored(corrupt, null, TrustedDial.Code.ROUTE_STORE_CORRUPT, "corrupt route file");
            check(Arrays.equals(before, corrupt.routeBytes()), "corrupt route file is not rewritten");
        } finally {
            corrupt.close();
        }
        Fixture unsupported = Fixture.create();
        try {
            unsupported.saveRoute(ENDPOINT, ROUTE);
            expectStored(unsupported, () -> writeUnsupportedRoute(unsupported), TrustedDial.Code.ROUTE_STORE_UNAVAILABLE, "unsupported route version");
        } finally {
            unsupported.close();
        }
        Fixture occupied = Fixture.create();
        try {
            occupied.saveRoute(ENDPOINT, ROUTE);
            expectStored(occupied, () -> occupyRoute(occupied), TrustedDial.Code.ROUTE_STORE_UNAVAILABLE, "unreadable route file");
        } finally {
            occupied.close();
        }
        Fixture shared = Fixture.create();
        try {
            shared.saveRoute(ENDPOINT, ROUTE);
            check(shared.dir.setWritable(true, false), "directory becomes writable for others");
            try {
                expectStored(shared, null, TrustedDial.Code.ROUTE_STORE_UNAVAILABLE, "shared directory");
            } finally {
                shared.dir.setWritable(false, false);
            }
        } finally {
            shared.close();
        }

        // 请求本身不合法、未知设备。
        Fixture unknown = Fixture.create();
        try {
            unknown.saveRoute(ENDPOINT, ROUTE);
            expectStored(unknown, null, TrustedDial.Code.INVALID_REQUEST, "invalid id", "not-an-id");
            expectStored(unknown, null, TrustedDial.Code.UNKNOWN_DEVICE, "unknown id", repeat("c", 64));
            expectStored(unknown, null, TrustedDial.Code.INVALID_REQUEST, "uppercase id", unknown.id.toUpperCase(Locale.US));
        } finally {
            unknown.close();
        }
    }

    private static void storedResume() throws Exception {
        for (Consumer<Fixture> change : Arrays.<Consumer<Fixture>>asList(
                TrustedDialCheck::deleteMarker, TrustedDialCheck::replaceMarker, TrustedDialCheck::corruptMarker,
                f -> f.keys.replace(), f -> f.keys.clear(), TrustedDialCheck::revoke, TrustedDialCheck::repair,
                TrustedDialCheck::rename, Fixture::forgetRoute, f -> f.replaceRoute(OTHER_ROUTE),
                TrustedDialCheck::corruptRoute)) {
            Fixture f = Fixture.create();
            try {
                f.saveRoute(ENDPOINT, ROUTE);
                FakeCall call = new FakeCall();
                StoredOutcome outcome = stored(f, f.id, ENDPOINT, new Spy(call));
                check(outcome.result == call.session && call.resumeCheck.getAsBoolean(),
                    "unchanged stored route and original identity allow resume after handoff");
                change.accept(f);
                check(!call.resumeCheck.getAsBoolean(), "changed stored state must block resume");
                equal(1, outcome.recorder.callbacks(), "no new handoff during resume checks");
                call.session.close();
            } finally {
                f.close();
            }
        }
    }

    /** 拨号期间的竞态：路由、信任、身份或标记变化时，交付之前一律拒绝并关闭本轮；取消边界不变。 */
    private static void storedRaces() throws Exception {
        // 拨号进行中（替身停在拨号里）发生的变化；每个场景用独立的夹具，互不影响。
        expectRace(null, null, "unchanged");
        expectRace(g -> g.replaceRoute(OTHER_ROUTE), TrustedDial.Code.ROUTE_CHANGED, "route replaced");
        expectRace(Fixture::forgetRoute, TrustedDial.Code.ROUTE_MISSING, "route cleared");
        expectRace(TrustedDialCheck::corruptRoute, TrustedDial.Code.ROUTE_STORE_CORRUPT, "route file corrupted");
        expectRace(TrustedDialCheck::revoke, TrustedDial.Code.REVOKED, "revoked");
        expectRace(TrustedDialCheck::forget, TrustedDial.Code.UNKNOWN_DEVICE, "forgotten");
        expectRace(TrustedDialCheck::repair, TrustedDial.Code.PEER_CHANGED, "repaired");
        expectRace(TrustedDialCheck::rename, TrustedDial.Code.PAIRING_CHANGED, "renamed");
        expectRace(g -> g.keys.replace(), TrustedDial.Code.IDENTITY_CHANGED, "key replaced");
        expectRace(TrustedDialCheck::deleteMarker, TrustedDial.Code.IDENTITY_MARKER_MISSING, "marker deleted");
        // 路由被改写后又改回同一条：交付之前读到的仍是拨号时的那一条。
        expectRace(g -> { g.replaceRoute(OTHER_ROUTE); g.replaceRoute(ROUTE); }, null, "route restored");

        Fixture f = Fixture.create();
        try {
            f.saveRoute(ENDPOINT, ROUTE);
            // 协商完成、交付提交之前取消：没有回调，会话和拨号各关闭一次。
            FakeCall ready = new FakeCall();
            Spy readySpy = new Spy(ready);
            Recorder silent = new Recorder();
            CountDownLatch aboutToHandOff = new CountDownLatch(1);
            // 停在交付前的最后一步，等取消到达后再继续：取消先于提交。
            ready.session.onOpen = () -> {
                aboutToHandOff.countDown();
                while (ready.cancelCalls == 0) Thread.yield();
            };
            TrustedDial beforeCommit = f.stored(readySpy.factory());
            beforeCommit.start(f.id, silent);
            check(aboutToHandOff.await(WAIT_MS, TimeUnit.MILLISECONDS), "about to hand off");
            beforeCommit.cancel();
            awaitClosed(ready);
            equal(0, silent.callbacks(), "no callback when cancelled before the commit");
            equal(1, ready.session.closes, "session closed on cancel");
            equal(1, ready.closeCalls, "call closed on cancel");
            beforeCommit.close();

            // 拨号中取消：没有回调，本轮被取消并关闭，不再协商。
            FakeCall dialing = new FakeCall();
            dialing.blockDial = true;
            Spy dialingSpy = new Spy(dialing);
            Recorder none = new Recorder();
            TrustedDial stopping = f.stored(dialingSpy.factory());
            stopping.start(f.id, none);
            check(dialing.dialEntered.await(WAIT_MS, TimeUnit.MILLISECONDS), "dial started");
            stopping.cancel();
            stopping.cancel();
            settle();
            equal(0, none.callbacks(), "no callback after cancel while dialing");
            equal(1, dialing.cancelCalls, "call cancelled once");
            equal(1, dialing.closeCalls, "call closed");
            equal(0, dialing.answerCalls, "no negotiation after cancel");
            dialing.release.countDown();
            stopping.close();

            // 刚启动就取消：无论后台线程走到哪一步都没有回调；已创建的拨号恰好关闭一次。
            for (int attempt = 0; attempt < 8; attempt++) {
                FakeCall quick = new FakeCall();
                quick.blockDial = true;
                Spy quickSpy = new Spy(quick);
                Recorder quiet = new Recorder();
                TrustedDial immediate = f.stored(quickSpy.factory());
                immediate.start(f.id, quiet);
                immediate.cancel();
                settle();
                equal(0, quiet.callbacks(), "no callback when cancelled right after start");
                check(quickSpy.created.get() == 0 || quick.closeCalls == 1, "a created call is closed exactly once");
                quick.release.countDown();
                immediate.close();
            }
        } finally {
            f.close();
        }
    }

    /** 每次拨号都重新读取：上一轮的路由不会被复用；并发拨号各自读到同一条已存路由。 */
    private static void storedReload() throws Exception {
        Fixture f = Fixture.create();
        try {
            f.saveRoute(ENDPOINT, ROUTE);
            Spy first = new Spy(new FakeCall());
            check(stored(f, f.id, ENDPOINT, first).result instanceof FakeSession, "first dial connects");
            equal(ROUTE, first.routes.get(0), "first dial uses the first route");
            f.replaceRoute(OTHER_ROUTE);
            Spy second = new Spy(new FakeCall());
            check(stored(f, f.id, ENDPOINT, second).result instanceof FakeSession, "second dial connects");
            equal(OTHER_ROUTE, second.routes.get(0), "second dial re-reads the route");

            int count = 4;
            ExecutorService pool = Executors.newFixedThreadPool(count);
            try {
                List<Future<StoredOutcome>> futures = new ArrayList<Future<StoredOutcome>>();
                for (int index = 0; index < count; index++) {
                    futures.add(pool.submit(() -> stored(f, f.id, ENDPOINT, new Spy(new FakeCall()))));
                }
                for (Future<StoredOutcome> future : futures) {
                    StoredOutcome outcome = future.get(WAIT_MS, TimeUnit.MILLISECONDS);
                    check(outcome.result instanceof FakeSession, "concurrent dial connects");
                    equal(OTHER_ROUTE, outcome.spy.routes.get(0), "concurrent dial reads the stored route");
                    equal(1, outcome.spy.created.get(), "concurrent dial creates one call");
                }
            } finally {
                pool.shutdownNow();
            }
        } finally {
            f.close();
        }
    }

    /** 状态、错误和回调只含固定种类，不含路由、端点、指纹和目录。 */
    private static void storedIsolation() throws Exception {
        Fixture f = Fixture.create();
        try {
            f.saveRoute(ENDPOINT, ROUTE);
            String[] secrets = f.secrets();
            Spy offline = new Spy(new FakeCall());
            offline.call.kind = RendezvousClient.Kind.OFFLINE;
            StoredOutcome outcome = stored(f, f.id, ENDPOINT, offline);
            equal(TrustedDial.Code.OFFLINE, outcome.code(), "offline through the stored route");
            equal(1, offline.created.get(), "offline still created the call");
            equal(ROUTE, offline.routes.get(0), "offline used the stored route");
            check(outcome.result instanceof TrustedDial.Failure, "offline is a failure");
            check(!carries(outcome.result.toString(), secrets), "callback failure carries no identifiers");
            check(!carries(((TrustedDial.Failure) outcome.result).getMessage(), secrets), "callback message carries no identifiers");
            check(((TrustedDial.Failure) outcome.result).getCause() == null, "callback failure has no cause");

            TrustedDial.Code[] codes = {
                TrustedDial.Code.ROUTE_MISSING,
                TrustedDial.Code.ROUTE_CHANGED,
                TrustedDial.Code.ROUTE_STORE_CORRUPT,
                TrustedDial.Code.ROUTE_STORE_UNAVAILABLE,
            };
            for (TrustedDial.Code code : codes) {
                TrustedDial.Failure failure = new TrustedDial.Failure(code);
                equal("trusted-dial: " + code.name().toLowerCase(Locale.US), failure.getMessage(), "fixed message");
                equal("TrustedDial.Failure[" + code + "]", failure.toString(), "fixed toString");
                check(failure.getCause() == null, "failure has no cause");
                check(!carries(failure.getMessage(), secrets) && !carries(failure.toString(), secrets),
                    "failure carries no identifiers");
            }
            check(f.files().equals(Arrays.asList(TrustedDial.IDENTITY_FILE, PairedRouteStore.FILE_NAME,
                TrustedPeers.FILE_NAME)), "failed dial leaves no extra files");
        } finally {
            f.close();
        }
    }

    // MARK: - 对外可见的构造器

    /** 只有产品构造器是 public：显式 route 的兼容入口和注入入口都只在包内可见，包外无法传入路由。 */
    private static void publicSurface() throws Exception {
        List<String> exposed = new ArrayList<String>();
        for (Constructor<?> constructor : TrustedDial.class.getDeclaredConstructors()) {
            if (Modifier.isPublic(constructor.getModifiers())) exposed.add(signature(constructor));
        }
        check(exposed.size() == 1, "exactly one public constructor");
        equal("java.io.File,java.lang.String,org.webrtc.PeerConnectionFactory,java.lang.String,int",
            exposed.get(0), "the only public constructor is the product entry");
        // 兼容入口仍然存在，但既不是 public，也不是 protected 或 private。
        check(packagePrivate(TrustedDial.class.getDeclaredConstructor(File.class, RendezvousClient.Endpoint.class,
            String.class, org.webrtc.PeerConnectionFactory.class, String.class, int.class)),
            "explicit route entry is package-private");
    }

    private static boolean packagePrivate(Constructor<?> constructor) {
        int modifiers = constructor.getModifiers();
        return !Modifier.isPublic(modifiers) && !Modifier.isProtected(modifiers) && !Modifier.isPrivate(modifiers);
    }

    /** 构造器的参数类型名，逗号分隔；不含任何值。 */
    private static String signature(Constructor<?> constructor) {
        StringBuilder text = new StringBuilder();
        for (Class<?> type : constructor.getParameterTypes()) {
            if (text.length() > 0) text.append(',');
            text.append(type.getName());
        }
        return text.toString();
    }

    // MARK: - 已存路由的运行与断言

    /** 一次已存路由拨号：id、端点、记录工厂；before 在 start 之前执行。 */
    private static StoredOutcome stored(Fixture f, String id, String endpoint, Spy spy, Runnable before)
            throws Exception {
        Recorder recorder = new Recorder();
        TrustedDial dial = f.stored(endpoint, spy.factory());
        if (before != null) before.run();
        dial.start(id, recorder);
        Object result = recorder.await();
        dial.close();
        return new StoredOutcome(recorder, result, spy);
    }

    private static StoredOutcome stored(Fixture f, String id, String endpoint, Spy spy) throws Exception {
        return stored(f, id, endpoint, spy, null);
    }

    /** 拨号之前的拒绝：固定种类，不创建拨号，不协商。 */
    private static void expectStored(Fixture f, Runnable before, TrustedDial.Code expected, String label)
            throws Exception {
        expectStored(f, before, expected, label, f.id);
    }

    private static void expectStored(Fixture f, Runnable before, TrustedDial.Code expected, String label, String id)
            throws Exception {
        Spy spy = new Spy(new FakeCall());
        StoredOutcome outcome = stored(f, id, ENDPOINT, spy, before);
        equal(expected, outcome.code(), label);
        equal(0, outcome.recorder.readyCount.get(), label + ": no session handed");
        equal(0, spy.created.get(), label + ": no call created");
        equal(0, spy.call.dialCalls, label + ": nothing dialed");
    }

    /**
     * 拨号进行中发生变化：替身停在拨号里，变化发生后再放行。
     * 期望为 null 时必须交付会话，否则必须以固定种类拒绝并关闭本轮。每个场景用独立的夹具。
     */
    private static void expectRace(Consumer<Fixture> during, TrustedDial.Code expected, String label)
            throws Exception {
        Fixture f = Fixture.create();
        try {
            f.saveRoute(ENDPOINT, ROUTE);
            FakeCall call = new FakeCall();
            call.blockDial = true;
            Spy spy = new Spy(call);
            Recorder recorder = new Recorder();
            TrustedDial dial = f.stored(spy.factory());
            dial.start(f.id, recorder);
            check(call.dialEntered.await(WAIT_MS, TimeUnit.MILLISECONDS), label + ": dial started");
            if (during != null) during.accept(f);
            call.release.countDown();
            Object result = recorder.await();
            dial.close();
            equal(1, spy.created.get(), label + ": one call created");
            equal(ROUTE, spy.routes.get(0), label + ": the call used the stored route");
            if (expected == null) {
                check(result == call.session, label + ": session delivered");
                equal(0, call.session.closes, label + ": handed session stays open");
                equal(0, call.closeCalls, label + ": handed call is not closed");
                return;
            }
            equal(expected, code(result), label);
            equal(0, recorder.readyCount.get(), label + ": no session handed");
            equal(1, recorder.failedCount.get(), label + ": one failure");
            equal(1, call.closeCalls, label + ": call closed once");
            equal(1, call.session.closes, label + ": session closed");
        } finally {
            f.close();
        }
    }

    /** 文本里出现任何一个敏感值就返回 true。 */
    private static boolean carries(String text, String[] secrets) {
        if (text == null) return false;
        for (String secret : secrets) {
            if (secret != null && !secret.isEmpty() && text.contains(secret)) return true;
        }
        return false;
    }

    /** 拨号用的端点地址（测试专用反射，只读）。 */
    private static String endpointUrl(RendezvousClient.Endpoint endpoint) throws Exception {
        if (endpoint == null) throw new AssertionError("no endpoint was handed to the call");
        java.lang.reflect.Field field = RendezvousClient.Endpoint.class.getDeclaredField("url");
        field.setAccessible(true);
        return ((java.net.URL) field.get(endpoint)).toString();
    }

    private static void corruptRoute(Fixture f) {
        try {
            byte[] content = f.routeBytes();
            // 改动路由标识里的一个字符：字段仍然合法，但整体校验和不再相符。
            content[content.length - 80] = (byte) (content[content.length - 80] == 'a' ? 'b' : 'a');
            Files.write(new File(f.dir, PairedRouteStore.FILE_NAME).toPath(), content);
        } catch (IOException error) {
            throw new IllegalStateException("corrupt route");
        }
    }

    /** 校验和正确、版本号为 2 的记录文件：版本不受支持。 */
    private static void writeUnsupportedRoute(Fixture f) {
        try {
            byte[] body = "videocall-paired-routes\t2\ngeneration\t1\nroutes\t0\nend\n".getBytes(StandardCharsets.UTF_8);
            String digest = hex(MessageDigest.getInstance("SHA-256").digest(body));
            byte[] tail = ("sha256\t" + digest + "\n").getBytes(StandardCharsets.US_ASCII);
            byte[] content = Arrays.copyOf(body, body.length + tail.length);
            System.arraycopy(tail, 0, content, body.length, tail.length);
            Files.write(new File(f.dir, PairedRouteStore.FILE_NAME).toPath(), content);
        } catch (IOException | java.security.NoSuchAlgorithmException error) {
            throw new IllegalStateException("unsupported route");
        }
    }

    /** 把路由文件换成目录：路径存在但读不出。 */
    private static void occupyRoute(Fixture f) {
        File path = new File(f.dir, PairedRouteStore.FILE_NAME);
        if (!path.delete() || !path.mkdir()) throw new IllegalStateException("occupy route");
    }

    // MARK: - 运行与断言

    private static Outcome run(Fixture f, TrustedDial.CallFactory calls, String id) throws Exception {
        return run(f, calls, id, null);
    }

    private static Outcome run(Fixture f, TrustedDial.CallFactory calls, String id, Runnable before) throws Exception {
        Recorder recorder = new Recorder();
        TrustedDial dial = f.dial(calls);
        if (before != null) before.run();
        dial.start(id, recorder);
        Object result = recorder.await();
        dial.close();
        return new Outcome(recorder, result);
    }

    private static Outcome real(Fixture f, RendezvousClient.Endpoint endpoint, FakeV1 fake, String mode) throws Exception {
        FakeSession session = new FakeSession();
        Recorder recorder = new Recorder();
        TrustedDial dial = f.dial(endpoint, (e, r, key, peers, target, clock, factory, host, port) ->
            TrustedDial.live(new RendezvousDial(e, r, key, peers, target, clock), key, factory, host, port,
                scripted(f, fake, session, mode)));
        dial.start(f.id, recorder);
        Object result = recorder.await();
        dial.close();
        return new Outcome(recorder, result, session);
    }

    /** ScreenChannel.answer 的替身：不加载原生代码，只驱动 RendezvousDial 的信令步骤。 */
    private static TrustedDial.Answer scripted(Fixture f, FakeV1 fake, FakeSession session, String mode) {
        return (dial, key, factory, host, port, resumeCheck) -> {
            switch (mode) {
                case "connect":
                    SignedDescription verifier = dial.verifier();
                    RendezvousClient.UnverifiedDescription offer;
                    while ((offer = dial.pollOffer()) == null) Thread.sleep(50);
                    verifier.receiveOffer(offer.unverifiedMessage(), offer.unverifiedSignature());
                    dial.answer(verifier.signAnswer(key, ANSWER_SDP));
                    dial.claim();
                    session.dial = dial;
                    session.resume = resumeCheck;
                    return session;
                case "expired":
                    f.clock.now = fake.callExpiresAt + 1;
                    dial.pollOffer();
                    throw new AssertionError("expired call must not answer");
                case "revoked":
                    revoke(f);
                    dial.pollOffer();
                    throw new AssertionError("revoked pairing must not answer");
                case "key-changed":
                    f.keys.replace();
                    dial.pollOffer();
                    throw new AssertionError("changed key must not answer");
                case "marker-deleted":
                    SignedDescription verified = dial.verifier();
                    RendezvousClient.UnverifiedDescription remote;
                    while ((remote = dial.pollOffer()) == null) Thread.sleep(50);
                    verified.receiveOffer(remote.unverifiedMessage(), remote.unverifiedSignature());
                    dial.answer(verified.signAnswer(key, ANSWER_SDP));
                    dial.claim();
                    deleteMarker(f);
                    return session;
                default:
                    throw new AssertionError("no negotiation expected");
            }
        };
    }

    private static void expectFailure(Fixture f, FakeCall call, TrustedDial.Code expected, String label) throws Exception {
        Outcome outcome = run(f, factory(call), f.id);
        equal(expected, outcome.code(), label);
        equal(0, outcome.recorder.readyCount.get(), label + ": no session handed");
        equal(1, call.closeCalls, label + ": call closed");
        if (call.answered) equal(1, call.session.closes, label + ": session closed");
    }

    /** 只带出固定种类的诊断，不含任何输入。 */
    private static String describe(Object result) {
        return result instanceof TrustedDial.Failure ? " (" + ((TrustedDial.Failure) result).code() + ")" : "";
    }

    private static TrustedDial.Code code(Object result) {
        if (!(result instanceof TrustedDial.Failure)) throw new AssertionError("expected a failure");
        return ((TrustedDial.Failure) result).code();
    }

    private static void check(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
    }

    private static void equal(Object expected, Object actual, String label) {
        if (Objects.equals(expected, actual)) return;
        // 只对数值、布尔和枚举补上实际值；字符串和对象一律不带出，避免泄漏输入。
        boolean safe = (expected == null || expected instanceof Number || expected instanceof Boolean
            || expected instanceof Enum) && (actual == null || actual instanceof Number
            || actual instanceof Boolean || actual instanceof Enum);
        throw new AssertionError(safe ? label + " (expected " + expected + ", got " + actual + ")" : label);
    }

    private static void rejects(Runnable action, String label) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        } catch (IllegalStateException expected) {
            return;
        }
        throw new AssertionError(label + ": not rejected");
    }

    /** 等失败路径关闭拨号，再留一点时间确认没有迟到的回调。 */
    private static void awaitClosed(FakeCall call) throws InterruptedException {
        long deadline = System.currentTimeMillis() + WAIT_MS;
        while (call.closeCalls == 0 && System.currentTimeMillis() < deadline) Thread.sleep(5L);
        if (call.closeCalls == 0) throw new AssertionError("call was not closed");
        Thread.sleep(30L);
    }

    private static void settle() throws InterruptedException {
        Thread.sleep(300L);
    }

    private static int dialThreadsAlive() throws InterruptedException {
        for (int attempt = 0; attempt < 20; attempt++) {
            int alive = 0;
            for (Thread thread : Thread.getAllStackTraces().keySet()) {
                if (thread.isAlive() && thread.getName().startsWith("trusted-dial")) alive++;
            }
            if (alive == 0) return 0;
            Thread.sleep(100L);
        }
        return 1;
    }

    private static Object field(Class<?> owner, String name) throws Exception {
        java.lang.reflect.Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }

    private static void revoke(Fixture f) {
        try {
            new TrustedPeers(f.dir).revoke(f.mac, f.clock.now);
        } catch (TrustedPeersException error) {
            throw new IllegalStateException("revoke");
        }
    }

    private static void repair(Fixture f) {
        try {
            TrustedPeers store = new TrustedPeers(f.dir);
            store.revoke(f.mac, f.clock.now);
            store.repair(f.mac, "Mac", f.clock.now + 1);
        } catch (TrustedPeersException error) {
            throw new IllegalStateException("repair");
        }
    }

    private static void forget(Fixture f) {
        try {
            new TrustedPeers(f.dir).forget(f.mac);
        } catch (TrustedPeersException error) {
            throw new IllegalStateException("forget");
        }
    }

    private static void rename(Fixture f) {
        try {
            new TrustedPeers(f.dir).rename(f.mac, "Other");
        } catch (TrustedPeersException error) {
            throw new IllegalStateException("rename");
        }
    }

    private static void deleteMarker(Fixture f) {
        if (!new File(f.dir, TrustedDial.IDENTITY_FILE).delete()) throw new IllegalStateException("delete marker");
    }

    private static void replaceMarker(Fixture f) {
        f.writeMarker(repeat("00", 32));
    }

    private static void corruptMarker(Fixture f) {
        try {
            Files.write(new File(f.dir, TrustedDial.IDENTITY_FILE).toPath(), "broken".getBytes(StandardCharsets.US_ASCII));
        } catch (IOException error) {
            throw new IllegalStateException("corrupt marker");
        }
    }

    private static void corrupt(Fixture f) {
        try {
            Files.write(new File(f.dir, TrustedPeers.FILE_NAME).toPath(), "broken".getBytes(StandardCharsets.US_ASCII));
        } catch (IOException error) {
            throw new IllegalStateException("corrupt");
        }
    }

    // MARK: - 替身

    /** 总是给出同一条拨号替身的工厂。 */
    private static TrustedDial.CallFactory factory(TrustedDial.Call call) {
        return (endpoint, route, key, peers, target, clock, peerFactory, stunHost, stunPort) -> call;
    }

    private static final class Outcome {
        final Recorder recorder;
        final Object result;
        /** 真实拨号场景里替身 answer 建立的会话；其余场景为 null。 */
        final FakeSession session;

        Outcome(Recorder recorder, Object result) {
            this(recorder, result, null);
        }

        Outcome(Recorder recorder, Object result, FakeSession session) {
            this.recorder = recorder;
            this.result = result;
            this.session = session;
        }

        TrustedDial.Code code() {
            return TrustedDialCheck.code(result);
        }
    }

    /** 一次已存路由拨号的结果。 */
    private static final class StoredOutcome {
        final Recorder recorder;
        final Object result;
        final Spy spy;

        StoredOutcome(Recorder recorder, Object result, Spy spy) {
            this.recorder = recorder;
            this.result = result;
            this.spy = spy;
        }

        TrustedDial.Code code() {
            return TrustedDialCheck.code(result);
        }
    }

    /** 记录拨号工厂收到的路由和端点；始终给出同一条替身。 */
    private static final class Spy {
        final FakeCall call;
        final AtomicInteger created = new AtomicInteger();
        final List<String> routes = Collections.synchronizedList(new ArrayList<String>());
        volatile RendezvousClient.Endpoint endpoint;

        Spy(FakeCall call) {
            this.call = call;
        }

        TrustedDial.CallFactory factory() {
            return (e, r, key, peers, target, clock, peerFactory, stunHost, stunPort) -> {
                created.incrementAndGet();
                routes.add(r);
                endpoint = e;
                return call;
            };
        }
    }

    private static class Recorder implements TrustedDial.Listener {
        final BlockingQueue<Object> results = new LinkedBlockingQueue<Object>();
        final AtomicInteger readyCount = new AtomicInteger();
        final AtomicInteger failedCount = new AtomicInteger();
        volatile String readyThread;

        @Override
        public void ready(ScreenSession session) {
            readyCount.incrementAndGet();
            readyThread = Thread.currentThread().getName();
            results.offer(session);
        }

        @Override
        public void failed(TrustedDial.Failure failure) {
            failedCount.incrementAndGet();
            results.offer(failure);
        }

        Object await() throws InterruptedException {
            Object result = results.poll(WAIT_MS, TimeUnit.MILLISECONDS);
            if (result == null) throw new AssertionError("no result from the dial");
            return result;
        }

        int callbacks() {
            return readyCount.get() + failedCount.get();
        }
    }

    /** 内存密钥替身：只在本进程内，替换或清空模拟换钥与丢钥。 */
    private static final class Keys implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<String, KeyPair>();
        private final Object lock = new Object();
        /** generate() 的累计调用次数；夹具创建时为 1，拨号不应再增加。 */
        volatile int generates;
        volatile DeviceKeyException loadFault;
        volatile DeviceKeyException signFault;

        private static byte[] tag() {
            try {
                return DeviceKeyLabel.tag(TrustedDial.IDENTITY_LABEL);
            } catch (DeviceKeyException error) {
                throw new IllegalStateException("tag");
            }
        }

        @Override
        public DeviceKeyMatch lookup(byte[] tag) {
            synchronized (lock) {
                return keys.containsKey(DeviceKeyLabel.aliasFor(tag)) ? DeviceKeyMatch.SINGLE : DeviceKeyMatch.MISSING;
            }
        }

        @Override
        public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
            synchronized (lock) {
                if (loadFault != null) throw loadFault;
                KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
                if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "publicKey");
                DeviceKeyPublic parsed = DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
                if (parsed == null) throw DeviceKeyException.of(DeviceKeyError.INVALID_PUBLIC_KEY, "publicKey");
                return parsed;
            }
        }

        @Override
        public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
            synchronized (lock) {
                if (keys.containsKey(DeviceKeyLabel.aliasFor(tag))) {
                    throw DeviceKeyException.of(DeviceKeyError.ALREADY_EXISTS, "generate");
                }
                KeyPair pair = softwareKey();
                keys.put(DeviceKeyLabel.aliasFor(tag), pair);
                generates++;
                return DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
            }
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            synchronized (lock) {
                if (signFault != null) throw signFault;
                KeyPair pair = keys.get(DeviceKeyLabel.aliasFor(tag));
                if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "sign");
                try {
                    Signature signer = Signature.getInstance("SHA256withECDSA");
                    signer.initSign(pair.getPrivate());
                    signer.update(data);
                    return signer.sign();
                } catch (java.security.GeneralSecurityException error) {
                    throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, "sign");
                }
            }
        }

        void replace() {
            synchronized (lock) {
                keys.put(DeviceKeyLabel.aliasFor(tag()), softwareKey());
            }
        }

        void clear() {
            synchronized (lock) {
                keys.clear();
            }
        }

        DeviceKeyMatch state() {
            return lookup(tag());
        }
    }

    private static final class FakeClock implements Presence.Clock {
        volatile long now = PAIRED_AT + 60_000L;

        @Override
        public long nowMs() {
            return now;
        }
    }

    /** 注入的会话：记录是否被关闭；可在交付前最后一刻挡住后台线程。 */
    private static final class FakeSession implements ScreenSession {
        RendezvousDial dial;
        java.util.function.BooleanSupplier resume;
        volatile boolean open = true;
        volatile int closes;
        volatile Runnable onOpen;

        @Override
        public boolean isOpen() {
            Runnable hook = onOpen;
            onOpen = null;
            if (hook != null) hook.run();
            return open;
        }

        @Override
        public byte[] frame() throws Exception {
            throw new IOException();
        }

        @Override
        public void ack() {
        }

        @Override
        public void close() {
            closes++;
            open = false;
        }
    }

    /** 注入的拨号替身：按脚本返回种类、会话或固定文本的失败，可阻塞以便测试取消。 */
    private static final class FakeCall implements TrustedDial.Call {
        RendezvousClient.Kind kind = RendezvousClient.Kind.DIALED;
        IOException dialError;
        IOException answerError;
        InterruptedException answerInterrupt;
        RuntimeException dialRuntime;
        RuntimeException answerRuntime;
        final FakeSession session = new FakeSession();
        volatile boolean current = true;
        boolean blockDial;
        boolean blockAnswer;
        Runnable dialHook;
        Runnable answerHook;
        /** isCurrent() 里的接缝：交付提交之前的最后一步。 */
        Runnable currentHook;
        /** close() 里的接缝：失败回调提交之前的最后一步。 */
        Runnable closeHook;
        final CountDownLatch dialEntered = new CountDownLatch(1);
        final CountDownLatch answerEntered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        volatile int dialCalls;
        volatile int answerCalls;
        volatile int cancelCalls;
        volatile int closeCalls;
        volatile boolean answered;
        volatile java.util.function.BooleanSupplier resumeCheck;

        @Override
        public RendezvousClient.Kind dial() throws IOException {
            dialCalls++;
            dialEntered.countDown();
            if (blockDial && !awaitRelease()) throw new IOException("timeout");
            if (dialHook != null) dialHook.run();
            if (dialError != null) throw dialError;
            if (dialRuntime != null) throw dialRuntime;
            return kind;
        }

        @Override
        public ScreenSession answer(java.util.function.BooleanSupplier resumeCheck) throws IOException, InterruptedException {
            this.resumeCheck = resumeCheck;
            answerCalls++;
            answerEntered.countDown();
            if (blockAnswer && !awaitRelease()) throw new IOException("timeout");
            if (answerHook != null) answerHook.run();
            if (answerError != null) throw answerError;
            if (answerInterrupt != null) throw answerInterrupt;
            if (answerRuntime != null) throw answerRuntime;
            answered = true;
            return session;
        }

        private boolean awaitRelease() throws IOException {
            try {
                return release.await(WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException interrupted) {
                throw new InterruptedFailure();
            }
        }

        @Override
        public boolean isCurrent() {
            Runnable hook = currentHook;
            if (hook != null) hook.run();
            return current;
        }

        @Override
        public void cancel() {
            cancelCalls++;
        }

        @Override
        public void close() {
            closeCalls++;
            Runnable hook = closeHook;
            if (hook != null) hook.run();
            if (answered) session.close();
        }
    }

    /** InterruptedException 不能从 dial() 抛出；用等价的固定文本失败代替。 */
    private static final class InterruptedFailure extends IOException {
        private static final long serialVersionUID = 1L;
    }

    private static final class Fixture implements Closeable {
        final File root;
        final File dir;
        final Keys keys;
        final DeviceKey key;
        final DeviceKeyPublic phone;
        final KeyPair macPair;
        final DeviceKeyPublic mac;
        final FakeClock clock;
        final RendezvousClient.Endpoint endpoint;
        final String id;

        Fixture(File root, File dir, Keys keys, DeviceKey key, DeviceKeyPublic phone, KeyPair macPair,
                DeviceKeyPublic mac, FakeClock clock, RendezvousClient.Endpoint endpoint) {
            this.root = root;
            this.dir = dir;
            this.keys = keys;
            this.key = key;
            this.phone = phone;
            this.macPair = macPair;
            this.mac = mac;
            this.clock = clock;
            this.endpoint = endpoint;
            this.id = hex(mac.fingerprint());
        }

        static Fixture create() throws Exception {
            File root = Files.createTempDirectory("trusted-dial-check-").toFile();
            File dir = new File(root, "private");
            check(dir.mkdir(), "private directory");
            Keys keys = new Keys();
            DeviceKey key = new DeviceKey(TrustedDial.IDENTITY_LABEL, new DeviceKeyService(keys));
            DeviceKeyPublic phone = key.create();
            KeyPair macPair = softwareKey();
            DeviceKeyPublic mac = DeviceKeyPublic.parse(x963((ECPublicKey) macPair.getPublic()));
            new TrustedPeers(dir).pair(mac, "Mac", PAIRED_AT);
            Fixture fixture = new Fixture(root, dir, keys, key, phone, macPair, mac, new FakeClock(),
                RendezvousClient.endpoint("http://127.0.0.1:9/v1", true));
            fixture.writeMarker(hex(phone.fingerprint()));
            return fixture;
        }

        void writeMarker(String fingerprint) {
            try {
                Files.write(new File(dir, TrustedDial.IDENTITY_FILE).toPath(),
                    ("vcypc-identity/1\n" + fingerprint + "\n").getBytes(StandardCharsets.US_ASCII));
            } catch (IOException error) {
                throw new IllegalStateException("marker");
            }
        }

        /** 产品入口的包内形式：端点是合成 HTTPS /v1 文本，路由只来自同目录的记录。 */
        TrustedDial stored(String endpoint, TrustedDial.CallFactory calls) {
            return new TrustedDial(dir, () -> key, endpoint, null, null, 0, clock, calls);
        }

        TrustedDial stored(TrustedDial.CallFactory calls) {
            return stored(ENDPOINT, calls);
        }

        /** 像登记流程那样把路由写进同目录的记录：按当前可信记录固定目标后保存。 */
        void saveRoute(String endpoint, String route) throws Exception {
            TrustedPeers peers = new TrustedPeers(dir);
            Presence.Target target = Presence.target(key, phone.x963(), peers, id, mac.x963(), PAIRED_AT);
            new PairedRouteStore(dir, key, phone.x963(), peers).save(target, endpoint, route);
        }

        /** 重新登记：同一对端改存另一条路由。 */
        void replaceRoute(String route) {
            try {
                saveRoute(ENDPOINT, route);
            } catch (Exception error) {
                throw new IllegalStateException("replace route");
            }
        }

        /** 清除该对端的路由（忘记或撤销时的清理）。 */
        void forgetRoute() {
            try {
                new PairedRouteStore(dir, key, phone.x963(), new TrustedPeers(dir)).forget(mac);
            } catch (TrustedPeersException | PairedRouteStore.Failure error) {
                throw new IllegalStateException("forget route");
            }
        }

        /** 另一台电脑配对并登记路由；返回它的 id。 */
        String saveOtherRoute(String route) throws Exception {
            KeyPair pair = softwareKey();
            DeviceKeyPublic other = DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
            String otherId = hex(other.fingerprint());
            TrustedPeers peers = new TrustedPeers(dir);
            peers.pair(other, "Other", PAIRED_AT + 1);
            Presence.Target target = Presence.target(key, phone.x963(), peers, otherId, other.x963(), PAIRED_AT + 1);
            new PairedRouteStore(dir, key, phone.x963(), peers).save(target, ENDPOINT, route);
            return otherId;
        }

        /** 路由记录文件的字节；文件不存在时返回 null。 */
        byte[] routeBytes() throws IOException {
            File path = new File(dir, PairedRouteStore.FILE_NAME);
            return path.isFile() ? Files.readAllBytes(path.toPath()) : null;
        }

        /** 目录里的文件名，升序。 */
        List<String> files() {
            String[] names = dir.list();
            List<String> sorted = new ArrayList<String>(names == null ? 0 : names.length);
            if (names != null) Collections.addAll(sorted, names);
            Collections.sort(sorted);
            return sorted;
        }

        /** 不得出现在状态、错误或回调里的值。 */
        String[] secrets() {
            return new String[] {ROUTE, OTHER_ROUTE, ENDPOINT, "signal.example.test", id, dir.getPath()};
        }

        TrustedDial dial(TrustedDial.CallFactory calls) {
            return dial(endpoint, calls);
        }

        TrustedDial dial(RendezvousClient.Endpoint endpoint, TrustedDial.CallFactory calls) {
            return new TrustedDial(dir, () -> key, endpoint, ROUTE, null, null, 0, clock, calls);
        }

        @Override
        public void close() {
            delete(root);
        }
    }

    // MARK: - 127.0.0.1 上的 /v1 桩

    private static final class Reply {
        final int status;
        final String json;

        private Reply(int status, String json) {
            this.status = status;
            this.json = json;
        }

        static Reply ok(String json) {
            return new Reply(200, json);
        }

        static Reply error(String code) {
            return new Reply(400, "{\"error\":\"" + code + "\"}");
        }
    }

    private interface Responder {
        Reply reply(String method, String path, Map<String, String> headers, byte[] body);
    }

    /** 只监听 127.0.0.1 随机端口的最小 HTTP/1.1 桩，逐个连接处理，不记录请求内容。 */
    private static final class Stub implements Closeable {
        private final ServerSocket server;
        private final Thread thread;
        private volatile boolean closed;
        volatile Responder responder;

        Stub() throws IOException {
            server = new ServerSocket(0, 8, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
            thread = new Thread(this::serve, "trusted-dial-stub");
            thread.setDaemon(true);
            thread.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getLocalPort() + "/v1";
        }

        private void serve() {
            while (!closed) {
                Socket socket = null;
                try {
                    socket = server.accept();
                    socket.setSoTimeout(5000);
                    Map<String, String> headers = new LinkedHashMap<String, String>();
                    String[] requestLine = read(socket.getInputStream(), headers);
                    byte[] body = new byte[Integer.parseInt(headers.get("content-length"))];
                    int total = 0;
                    while (total < body.length) {
                        int count = socket.getInputStream().read(body, total, body.length - total);
                        if (count < 0) throw new EOFException();
                        total += count;
                    }
                    Responder current = responder;
                    Reply reply = current == null ? Reply.error("rejected")
                        : current.reply(requestLine[0], requestLine[1], headers, body);
                    write(socket.getOutputStream(), reply);
                } catch (IOException | RuntimeException ignored) {
                    // 连接中断或对端提前关闭：与本检查无关。
                } finally {
                    if (socket != null) {
                        try {
                            socket.close();
                        } catch (IOException ignored) {
                            // 同上。
                        }
                    }
                }
            }
        }

        private static String[] read(InputStream input, Map<String, String> headers) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            while (matched < 4) {
                int value = input.read();
                if (value < 0) throw new EOFException();
                head.write(value);
                char expected = matched % 2 == 0 ? '\r' : '\n';
                matched = value == expected ? matched + 1 : (value == '\r' ? 1 : 0);
                if (head.size() > 16384) throw new IOException();
            }
            String[] lines = new String(head.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n");
            String[] requestLine = lines[0].split(" ");
            if (requestLine.length < 2) throw new IOException();
            for (int index = 1; index < lines.length; index++) {
                int colon = lines[index].indexOf(':');
                if (colon > 0) {
                    headers.put(lines[index].substring(0, colon).trim().toLowerCase(Locale.US),
                        lines[index].substring(colon + 1).trim());
                }
            }
            if (headers.get("content-length") == null) throw new IOException();
            return requestLine;
        }

        private static void write(OutputStream output, Reply reply) throws IOException {
            byte[] body = reply.json.getBytes(StandardCharsets.UTF_8);
            String head = "HTTP/1.1 " + reply.status + (reply.status == 200 ? " OK" : " Error") + "\r\n"
                + "Content-Type: application/json\r\nContent-Length: " + body.length + "\r\n"
                + "Connection: close\r\n\r\n";
            output.write(head.getBytes(StandardCharsets.ISO_8859_1));
            output.write(body);
            output.flush();
        }

        @Override
        public void close() {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
                // 检查结束。
            }
            thread.interrupt();
        }
    }

    /**
     * /v1 替身：每次挑战一次性使用；登记和描述都按 vcdirect-sig/1 独立重算签名输入后验签。
     * online、busy、offerSdp 和 dialDelayMs 由场景设置。
     */
    private static final class FakeV1 {
        private final Fixture fixture;
        private final Map<String, Object[]> pending = new HashMap<String, Object[]>();
        private long until;
        volatile boolean online = true;
        volatile boolean busy;
        volatile String offerSdp;
        volatile long dialDelayMs;
        volatile String callSession;
        volatile long callExpiresAt;
        final CountDownLatch dialPresence = new CountDownLatch(1);
        final AtomicInteger answers = new AtomicInteger();
        final AtomicInteger hangups = new AtomicInteger();

        FakeV1(Fixture fixture) {
            this.fixture = fixture;
            this.until = fixture.clock.now + 90_000L;
        }

        void clearCall() {
            callSession = null;
            callExpiresAt = 0;
        }

        Reply reply(String method, String path, Map<String, String> headers, byte[] body) {
            try {
                if (!"POST".equals(method) || !"/v1".equals(path)) return Reply.error("rejected");
                Object parsed = RendezvousWire.parseAny(body);
                if (!(parsed instanceof Map)) return Reply.error("rejected");
                @SuppressWarnings("unchecked")
                Map<String, Object> root = (Map<String, Object>) parsed;
                if (!ROUTE.equals(RendezvousWire.string(root, "id"))) return Reply.error("rejected");
                String action = RendezvousWire.string(root, "action");
                if ("challenge".equals(action)) {
                    RendezvousWire.fields(parsed, "id", "action", "operation");
                    String operation = RendezvousWire.string(root, "operation");
                    if (!"lookup".equals(operation) && !"dial".equals(operation)) return Reply.error("rejected");
                    String session = randomId();
                    long expiresAt = fixture.clock.now + Presence.CHALLENGE_TTL_MS;
                    pending.put(session, new Object[] {operation, expiresAt});
                    return Reply.ok("{\"session\":\"" + session + "\",\"role\":\"phone\",\"action\":\"" + operation
                        + "\",\"expiresAt\":" + expiresAt + "}");
                }
                RendezvousWire.fields(parsed, "id", "action", "packet");
                Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(root, "packet"),
                    "protocol", "session", "role", "expiresAt", "signature", "message");
                if (!"vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))
                    || !"phone".equals(RendezvousWire.string(packet, "role"))) {
                    return Reply.error("rejected");
                }
                String session = RendezvousWire.string(packet, "session");
                long expiresAt = RendezvousWire.integer(packet, "expiresAt");
                byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
                byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
                if ("presence".equals(action)) {
                    Object[] ticket = pending.remove(session);
                    if (ticket == null || (Long) ticket[1] != expiresAt || expiresAt <= fixture.clock.now) {
                        return Reply.error("rejected");
                    }
                    String operation = (String) ticket[0];
                    if (!Arrays.equals(message, ("vcdirect-presence/1/" + operation).getBytes(StandardCharsets.US_ASCII))) {
                        return Reply.error("rejected");
                    }
                    if (!verify("phone", session, expiresAt, message, signature)) return Reply.error("rejected");
                    if ("lookup".equals(operation)) return Reply.ok(pollBody());
                    dialPresence.countDown();
                    long delay = dialDelayMs;
                    if (delay > 0) Thread.sleep(delay);
                    if (!online) return Reply.error("offline");
                    if (busy) return Reply.error("busy");
                    callSession = randomId();
                    callExpiresAt = Math.min(until, fixture.clock.now + 30000L);
                    return Reply.ok("{\"session\":\"" + callSession + "\",\"expiresAt\":" + callExpiresAt + "}");
                }
                if ("signal".equals(action)) {
                    // 描述投递不带挑战：只核对本通会话和手机角色的签名。
                    if (callSession == null || !callSession.equals(session) || callExpiresAt != expiresAt) {
                        return Reply.error("rejected");
                    }
                    if (!verify("phone", session, expiresAt, message, signature)) return Reply.error("rejected");
                    if (new String(message, StandardCharsets.US_ASCII).contains("\"type\":\"hangup\"")) {
                        hangups.incrementAndGet();
                        clearCall();
                    } else {
                        answers.incrementAndGet();
                    }
                    return Reply.ok("{\"accepted\":true}");
                }
                return Reply.error("rejected");
            } catch (RendezvousWire.WireException | IOException | InterruptedException error) {
                if (error instanceof InterruptedException) Thread.currentThread().interrupt();
                return Reply.error("rejected");
            }
        }

        private String pollBody() {
            long now = fixture.clock.now;
            if (callSession != null && now >= callExpiresAt) clearCall();
            boolean isOnline = online && until > now;
            String call = "null";
            if (callSession != null) {
                String packet = "null";
                String sdp = offerSdp;
                if (sdp != null) {
                    try {
                        byte[] message = SignedDescription.message(sdp, SignedDescription.SEQUENCE, callSession);
                        byte[] input = SignalInput.encode(fixture.mac, fixture.phone, SignalInput.ROLE_MAC,
                            callSession, callExpiresAt, message);
                        packet = "{\"protocol\":\"vcdirect/1\",\"session\":\"" + callSession
                            + "\",\"role\":\"mac\",\"expiresAt\":" + callExpiresAt + ",\"signature\":\""
                            + base64(signWith(fixture.macPair, input)) + "\",\"message\":\"" + base64(message) + "\"}";
                    } catch (IOException error) {
                        throw new IllegalStateException("offer");
                    }
                }
                call = "{\"session\":\"" + callSession + "\",\"expiresAt\":" + callExpiresAt + ",\"packet\":" + packet + "}";
            }
            return "{\"online\":" + isOnline + ",\"expiresAt\":" + (isOnline ? until : 0) + ",\"call\":" + call + "}";
        }

        /** 独立于被测代码的 vcdirect-sig/1 编码。 */
        private boolean verify(String role, String session, long expiresAt, byte[] message, byte[] signature)
                throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            field(out, "vcdirect-sig/1".getBytes(StandardCharsets.UTF_8));
            field(out, "vcdirect/1".getBytes(StandardCharsets.UTF_8));
            field(out, role.getBytes(StandardCharsets.UTF_8));
            field(out, fixture.mac.fingerprint());
            field(out, fixture.phone.fingerprint());
            field(out, session.getBytes(StandardCharsets.UTF_8));
            out.writeLong(expiresAt);
            field(out, message);
            return "phone".equals(role) && fixture.phone.verify(signature, bytes.toByteArray());
        }

        private static void field(DataOutputStream out, byte[] value) throws IOException {
            out.writeInt(value.length);
            out.write(value);
        }

        private static String randomId() {
            byte[] raw = new byte[32];
            RANDOM.nextBytes(raw);
            return hex(raw);
        }
    }

    // MARK: - 工具

    private static String sdp(String setup, String... candidates) {
        StringBuilder text = new StringBuilder();
        text.append("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n");
        text.append("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n");
        text.append("a=ice-ufrag:synthetic\r\na=ice-pwd:syntheticpassword\r\n");
        text.append("a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f\r\n");
        text.append("a=setup:").append(setup).append("\r\na=mid:0\r\na=sctp-port:5000\r\n");
        for (String candidate : candidates) text.append("a=").append(candidate).append("\r\n");
        return text.toString();
    }

    private static KeyPair softwareKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("key");
        }
    }

    private static byte[] signWith(KeyPair pair, byte[] data) {
        try {
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(pair.getPrivate());
            signer.update(data);
            return signer.sign();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("sign");
        }
    }

    private static byte[] x963(ECPublicKey key) {
        BigInteger x = key.getW().getAffineX();
        BigInteger y = key.getW().getAffineY();
        if (x.signum() < 0 || y.signum() < 0 || x.bitLength() > 256 || y.bitLength() > 256) {
            throw new IllegalStateException("coordinate");
        }
        byte[] out = new byte[DeviceKeyPublic.X963_LENGTH];
        out[0] = 0x04;
        copyFixed(x.toByteArray(), out, 1);
        copyFixed(y.toByteArray(), out, 33);
        return out;
    }

    private static void copyFixed(byte[] value, byte[] target, int offset) {
        int length = value.length;
        if (length > 32) System.arraycopy(value, length - 32, target, offset, 32);
        else System.arraycopy(value, 0, target, offset + 32 - length, length);
    }

    private static String base64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    private static String repeat(String value, int count) {
        StringBuilder text = new StringBuilder(value.length() * count);
        for (int index = 0; index < count; index++) text.append(value);
        return text.toString();
    }

    private static void delete(File file) {
        File[] files = file.listFiles();
        if (files != null) {
            for (File child : files) {
                if (child.isDirectory()) delete(child);
                else if (!child.delete()) child.deleteOnExit();
            }
        }
        if (!file.delete()) file.deleteOnExit();
    }
}
