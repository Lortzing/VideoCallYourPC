package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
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
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

// 手机配对业务层（PairingController + PairingSession + RouteEnrollment）的 JVM 合成回归。
// 带登记的用例只用回环 /v1 替身：配置的 HTTPS 名称仅作路由记录的存储键，从不请求。
// 只用临时目录、内存密钥、合成邀请和回环连接；不访问真实 Keystore、真实设备或网络，
// 不输出邀请、核对码、密钥、指纹和记录内容，只报告固定的检查名和通过情况。
//
// 运行（android.jar 只在编译时需要，用来检查真实 Keystore 适配层的引用）：
//   javac --release 8 -classpath .local/direct/android-35/android.jar:android/third_party/zxing/core-3.5.4.jar \
//     -d .local/phase1-android/classes android/src/{Direct,DeviceKey,TrustedPeers,Pairing*,InvitationQR,AndroidKeyStoreBackend}.java \
//     android/test/{DeviceKeyCheck,MacConfirmation,PairingControllerCheck}.java
//   java -Djdk.net.hosts.file=/dev/null -cp .local/phase1-android/classes:android/third_party/zxing/core-3.5.4.jar \
//     com.lortzing.videocall.PairingControllerCheck
public final class PairingControllerCheck {
    private static final long WAIT_MS = 15000L;
    private static final String LOOPBACK_V4 = "127.0.0.1";
    private static final String LOOPBACK_V6 = "::1";

    private static final String DONE = "配对完成";
    private static final String CANCELLED = "已取消，未保存";
    private static final String TIMEOUT = "配对超时，未保存";
    private static final String MAC_REJECTED = "电脑已取消配对，未保存";
    private static final String CONFIRMING = "已确认，正在完成配对…";
    private static final String REMOVED = "已移除这台电脑";
    private static final String REMOVED_ROUTE_LEFT = "已移除这台电脑，本地路由未能清理";
    private static final String SAVED_NO_ROUTE = "配对已保存，路由不可用";
    private static final String SAVED_PENDING = "配对已保存，路由登记未完成";
    private static final String SAVED_CANCELLED = "配对已保存，路由登记已取消";
    private static final String SAVED_CANCELLING = "配对已保存，正在取消路由登记…";
    private static final String SAVED_ENROLLING = "配对已保存，正在登记路由…";
    private static final String SAVED_TIMEOUT = "配对已保存，路由登记已超时";
    private static final String RECORD_CHANGED = "配对记录已变化，路由未登记";
    private static final String CONFIG_INVALID = "安装包内的信令地址配置无效，无法配对";
    private static final String CONFIG_UNREADABLE = "无法读取安装包内的信令地址配置，无法配对";
    private static final String NOT_SAVED = "未保存";
    private static final String ALREADY_PAIRED = "这台电脑已在配对列表中";
    /** 合成的安装包配置：只作路由记录的存储键，测试从不请求这个地址。 */
    private static final String CONFIG = "https://signal.example.test/v1";
    private static final String CONFIG_ALT = "https://Signal.Example.Test:443/v1";
    private static final String CONFIG_HOST = "signal.example.test";
    private static final String SESSION = hex(random(32));
    private static final String ROUTE = hex(random(32));

    private interface Scenario {
        void run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        String[] names = {
            "production-constructor",
            "pair-confirm-restart-forget-v4",
            "pair-confirm-restart-forget-v6",
            "cancel",
            "timeout",
            "after-confirm",
            "close",
            "close-during-reload",
            "refusals",
            "identity",
            "peer-aborts-while-prompting",
            "confirm-orders",
            "rollback",
            "peer-leaves-after-accepting",
            "normal-close-after-both-confirmed",
            "session-late-confirmation",
            "config-default-plain",
            "config-invalid-offline",
            "enrolled-success-v4",
            "enrolled-success-v6",
            "enrolled-failures",
            "enrolled-cancel",
            "enrolled-timeout-close",
            "enrolled-remove",
            "route-undo",
            "reentry-order",
            "withheld-handoff-cancel",
            "withheld-handoff-close",
            "withheld-handoff-deadline",
        };
        Scenario[] scenarios = {
            PairingControllerCheck::productionConstructor,
            () -> pairConfirmRestartForget(LOOPBACK_V4),
            () -> pairConfirmRestartForget(LOOPBACK_V6),
            PairingControllerCheck::cancel,
            PairingControllerCheck::timeout,
            PairingControllerCheck::afterConfirm,
            PairingControllerCheck::close,
            PairingControllerCheck::closeDuringReload,
            PairingControllerCheck::refusals,
            PairingControllerCheck::identity,
            PairingControllerCheck::peerAbortsWhilePrompting,
            PairingControllerCheck::confirmOrders,
            PairingControllerCheck::rollback,
            PairingControllerCheck::peerLeavesAfterAccepting,
            PairingControllerCheck::normalCloseAfterBothConfirmed,
            PairingControllerCheck::sessionLateConfirmation,
            PairingControllerCheck::configDefaultPlain,
            PairingControllerCheck::configInvalidOffline,
            () -> enrolledSuccess(LOOPBACK_V4),
            () -> enrolledSuccess(LOOPBACK_V6),
            PairingControllerCheck::enrolledFailures,
            PairingControllerCheck::enrolledCancel,
            PairingControllerCheck::enrolledTimeoutClose,
            PairingControllerCheck::enrolledRemove,
            PairingControllerCheck::routeUndo,
            PairingControllerCheck::reentryOrder,
            () -> withheldHandoff("cancel"),
            () -> withheldHandoff("close"),
            () -> withheldHandoff("deadline"),
        };
        // 可选参数：只运行名称里含有该文本的用例。
        String only = args.length > 0 ? args[0] : "";
        int failed = 0;
        for (int index = 0; index < scenarios.length; index++) {
            if (!names[index].contains(only)) continue;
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
        // 每轮的监听线程、登记线程和工作线程都必须在用例结束后回收。
        Thread.sleep(2500L);
        try {
            equal(0, watchersAlive(), "no pairing watch thread survives the run");
        } catch (AssertionError error) {
            failed++;
            System.out.println("FAIL threads: " + error.getMessage());
        }
        System.out.println(failed == 0 ? "pairing controller checks passed"
            : "pairing controller checks failed: " + failed);
        if (failed != 0) System.exit(1);
    }

    // MARK: - 场景

    /** 正式入口：构造、refresh 都不接触 Keystore、不建钥、不写标记。 */
    private static void productionConstructor() throws Exception {
        File dir = temp();
        try {
            Recorder recorder = new Recorder();
            PairingController controller = new PairingController(dir, recorder);
            controller.refresh();
            PairingController.State state = recorder.await(peers(0));
            check(!state.busy && state.code.isEmpty(), "production initial state");
            check(!new File(dir, PairingController.IDENTITY_FILE).exists(), "production refresh writes no marker");
            controller.close();
            controller.refresh();
            controller.join("VCP2|127.0.0.1|AAAA", "电脑");
            settle(recorder);
            equal(1, recorder.count.get(), "no callback after close");
        } finally {
            delete(dir);
        }
    }

    /** 导入 → 核对 → 确认 → 入库 → 重启列出 → 忘记 → 再次普通配对。 */
    private static void pairConfirmRestartForget(String address) throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        Mac mac = new Mac(address, "accept", null);
        try {
            PairingController controller = controller(dir, recorder, backend, expiry, mac.port());
            controller.refresh();
            PairingController.State state = recorder.await(peers(0));
            check(!state.busy && state.code.isEmpty() && state.status.isEmpty(), "initial state");
            check(backend.lookup(tag()) == DeviceKeyMatch.MISSING, "refresh creates no identity");
            check(!new File(dir, PairingController.IDENTITY_FILE).exists(), "refresh writes no marker");

            controller.join(mac.invitation, " 书房电脑 ");
            state = recorder.await(prompt());
            check(state.busy, "busy while prompting");
            equal(mac.takeCode(), state.code, "both sides derive the same code");
            check(state.status.contains("核对"), "compare hint");
            check(state.peers.isEmpty(), "nothing listed before confirmation");
            check(expiry.scheduled(), "deadline armed");
            equal(0, diskCount(dir), "nothing saved before confirmation");

            controller.confirm();
            state = recorder.await(done(1));
            equal(DONE, state.status, "done status");
            check(!state.busy && state.code.isEmpty(), "idle after completion");
            equal(mac.id(), state.peers.get(0).id, "peer id is the mac fingerprint");
            equal("书房电脑", state.peers.get(0).name, "peer name");
            equal(1, diskCount(dir), "one record on disk");
            check(!expiry.scheduled(), "deadline disarmed");
            mac.expect("phone-accepted");
            equal(mac.id(), state.peers.get(0).getId(), "peer id getter");
            equal("书房电脑", state.peers.get(0).getName(), "peer name getter");
            check(state.getPeers().size() == 1 && !state.isBusy() && state.getCode().isEmpty()
                && DONE.equals(state.getStatus()), "state getters");
            try {
                state.peers.add(new PairingController.Peer("x", "y"));
                throw new AssertionError("state list is mutable");
            } catch (UnsupportedOperationException expected) {
                // 不可变。
            }
            check(markerMatches(dir, backend), "marker holds the local fingerprint");
            controller.close();

            // 重启：同一目录、同一身份，重新列出。
            Recorder again = new Recorder();
            ManualExpiry later = new ManualExpiry();
            PairingController restarted = controller(dir, again, backend, later, mac.port());
            restarted.refresh();
            state = again.await(peers(1));
            equal(mac.id(), state.peers.get(0).id, "restart lists the same peer");
            equal("书房电脑", state.peers.get(0).name, "restart keeps the name");
            PairingController.Peer initial = state.peers.get(0);
            restarted.rename(initial, "  新备注  ");
            state = again.await(status("电脑备注已更新"));
            equal("新备注", state.peers.get(0).name, "rename persisted");
            equal(initial.pairedAtMs, state.peers.get(0).pairedAtMs, "rename preserves pairing time");
            equal(0L, state.peers.get(0).lastSuccessAtMs, "pairing is not display success");
            check(backend.lookup(tag()) == DeviceKeyMatch.SINGLE, "restart keeps the identity");

            // 忘记：记录删除，列表隐藏，身份标记保留。
            restarted.remove(mac.id());
            state = again.await(status(REMOVED));
            check(state.peers.isEmpty(), "forgotten peer hidden");
            equal(0, diskCount(dir), "record deleted");
            check(new File(dir, PairingController.IDENTITY_FILE).exists(), "forgetting keeps the marker");
            restarted.remove("0000000000000000000000000000000000000000000000000000000000000000");
            again.await(status("未找到这台电脑"));
            restarted.close();

            // 忘记之后，同一台电脑可以用普通配对重新登记。
            Mac second = new Mac(address, "accept", mac.key);
            try {
                Recorder third = new Recorder();
                PairingController controller3 = controller(dir, third, backend, new ManualExpiry(), second.port());
                controller3.join(second.invitation, "  书房电脑  ");
                third.await(prompt());
                controller3.confirm();
                state = third.await(done(1));
                equal(mac.id(), state.peers.get(0).id, "re-paired after forgetting");
                equal("书房电脑", state.peers.get(0).name, "name is trimmed");
                PairingController.Peer newer = state.peers.get(0);
                controller3.forget(initial);
                third.await(status("未找到这台电脑"));
                equal(1, diskCount(dir), "stale forget blocked");
                controller3.revokeForRepair(newer);
                state = third.await(s -> !s.busy && !s.revoked.isEmpty());
                check(state.peers.isEmpty(), "revoked unavailable for dialing");
                controller3.close();
                try (Mac nextMac = new Mac(address, "accept", mac.key)) {
                    Recorder finalEvents = new Recorder();
                    PairingController next = controller(dir, finalEvents, backend, new ManualExpiry(), nextMac.port());
                    next.join(nextMac.invitation, "重新配对", state.revoked.get(0));
                    finalEvents.await(prompt());
                    next.confirm();
                    PairingController.State actual = finalEvents.await(done(1));
                    equal(mac.id(), actual.peers.get(0).id, "explicit repair pins original key");
                    check(actual.peers.get(0).pairedAtMs > newer.pairedAtMs, "repair changes epoch");
                    next.forgetAll(actual);
                    finalEvents.await(status("已移除全部电脑"));
                    equal(0, diskCount(dir), "all forgotten");
                    next.close();
                }
            } finally {
                second.close();
            }
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }
    }

    /** 取消：等待确认时、连接阶段，以及迟到的确认和期限都不能登记。 */
    private static void cancel() throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        Mac mac = new Mac(LOOPBACK_V4, "late", null);
        try {
            PairingController controller = controller(dir, recorder, backend, expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            controller.cancel();
            PairingController.State state = recorder.await(status(CANCELLED));
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "cancelled state");
            // 电脑随后才醒来：先读到拒绝，再发出迟到的 accept；迟到的确认和期限也都不能复活本轮。
            mac.release();
            mac.expect("rejected");
            controller.confirm();
            expiry.fire();
            settle(recorder);
            equal(0, diskCount(dir), "cancel saves nothing");
            check(!recorder.sawStatus(DONE), "cancel never reports completion");
            controller.close();
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // 连接阶段取消：电脑只接受 TCP，不发任何消息。
        File quiet = temp();
        Mac mute = new Mac(LOOPBACK_V4, "mute", null);
        try {
            Recorder recorder2 = new Recorder();
            ManualExpiry expiry2 = new ManualExpiry();
            PairingController controller = controller(quiet, recorder2, new DeviceKeyCheck.InMemoryBackend(), expiry2, mute.port());
            controller.join(mute.invitation, "电脑");
            mute.expect("muted");
            controller.cancel();
            PairingController.State state = recorder2.await(status(CANCELLED));
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "cancelled before any code");
            check(!recorder2.sawCode(), "no code after an early cancel");
            mute.expect("closed");
            equal(0, diskCount(quiet), "early cancel saves nothing");
            controller.close();
            check(mute.failure == null, "mac double failed");
        } finally {
            mute.close();
            delete(quiet);
        }
    }

    /** 两分钟总期限：等待确认时、连接阶段、确认后等待电脑时到期都不登记。 */
    private static void timeout() throws Exception {
        // 等待确认时到期。
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            expiry.fire();
            PairingController.State state = recorder.await(status(TIMEOUT));
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "timed out state");
            mac.expect("rejected");
            controller.confirm();
            settle(recorder);
            equal(0, diskCount(dir), "timeout at the prompt saves nothing");
            controller.close();
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // 连接阶段到期。
        File quiet = temp();
        Mac mute = new Mac(LOOPBACK_V4, "mute", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(quiet, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, mute.port());
            controller.join(mute.invitation, "电脑");
            mute.expect("muted");
            expiry.fire();
            recorder.await(status(TIMEOUT));
            mute.expect("closed");
            equal(0, diskCount(quiet), "timeout while connecting saves nothing");
            controller.close();
            check(mute.failure == null, "mac double failed");
        } finally {
            mute.close();
            delete(quiet);
        }

        // 确认之后、等待电脑确认时到期；电脑随后才发的 accept 不算数。
        File held = temp();
        Mac hold = new Mac(LOOPBACK_V4, "hold", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(held, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, hold.port());
            controller.join(hold.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            check(expiry.scheduled(), "deadline stays armed after confirmation");
            expiry.fire();
            recorder.await(status(TIMEOUT));
            hold.release();
            settle(recorder);
            equal(0, diskCount(held), "timeout after confirmation saves nothing");
            check(!recorder.sawStatus(DONE), "timeout never reports completion");
            controller.close();
            check(hold.failure == null, "mac double failed");
        } finally {
            hold.close();
            delete(held);
        }
    }

    /** 确认之后：取消仍然放弃本轮；电脑拒绝或校验失败不保存。 */
    private static void afterConfirm() throws Exception {
        // 取消晚于确认、登记尚未完成：本轮放弃，电脑随后才发的 accept 不算数。
        File dir = temp();
        Mac hold = new Mac(LOOPBACK_V4, "hold", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, hold.port());
            controller.join(hold.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            controller.cancel();
            recorder.await(status(CANCELLED));
            hold.release();
            settle(recorder);
            check(!recorder.sawStatus(DONE), "cancel after confirmation never completes");
            equal(0, diskCount(dir), "cancel after confirmation saves nothing");
            controller.close();
            check(hold.failure == null, "mac double failed");
        } finally {
            hold.close();
            delete(dir);
        }

        // 电脑在本机确认后拒绝。
        File refused = temp();
        Mac late = new Mac(LOOPBACK_V4, "reject-after", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(refused, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, late.port());
            controller.join(late.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            late.release();
            recorder.await(status(MAC_REJECTED));
            settle(recorder);
            equal(0, diskCount(refused), "mac rejection saves nothing");
            controller.close();
            check(late.failure == null, "mac double failed");
        } finally {
            late.close();
            delete(refused);
        }

        // 电脑在收到邀请后立即拒绝（手机还没发出 offer）：不显示核对码，不保存。
        File early = temp();
        Mac quick = new Mac(LOOPBACK_V4, "reject-early", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(early, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, quick.port());
            controller.join(quick.invitation, "电脑");
            recorder.await(status(MAC_REJECTED));
            settle(recorder);
            check(!recorder.sawCode(), "no code after an early rejection");
            check(!recorder.sawStatus(DONE), "early rejection never reports completion");
            equal(0, diskCount(early), "early rejection saves nothing");
            controller.close();
            check(quick.failure == null, "mac double failed");
        } finally {
            quick.close();
            delete(early);
        }
    }

    /** 固定顺序：publish 已开始读盘，close 返回，读盘才完成。 */
    private static void closeDuringReload() throws Exception {
        File dir = temp();
        BlockingQueue<Thread> readers = new LinkedBlockingQueue<>();
        Semaphore resume = new Semaphore(0);
        File delayed = new File(dir.getPath()) {
            @Override public boolean isDirectory() {
                readers.offer(Thread.currentThread());
                // 模拟 shutdownNow 的中断无法提前结束的文件操作。
                resume.acquireUninterruptibly();
                return super.isDirectory();
            }
        };
        Recorder recorder = new Recorder();
        PairingController controller = new PairingController(delayed, recorder);
        Thread closer = new Thread(controller::close);
        try {
            controller.refresh();
            Thread reader = readers.poll(WAIT_MS, TimeUnit.MILLISECONDS);
            check(reader != null, "refresh entered reload");
            closer.start();
            closer.join(2000L);
            check(!closer.isAlive(), "close does not wait for reload");
            resume.release();
            reader.join(WAIT_MS);
            check(!reader.isAlive(), "state worker exits after reload");
            equal(0, recorder.count.get(), "no callback when close completes during reload");
        } finally {
            resume.release();
            controller.close();
            delete(dir);
        }
    }

    /** 关闭：不再接受新任务，不再回调；未确认的配对放弃。 */
    private static void close() throws Exception {
        // 等待确认时关闭。
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "late", null);
        Mac other = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            controller.close();
            int seen = recorder.count.get();
            controller.confirm();
            controller.cancel();
            controller.refresh();
            controller.join(other.invitation, "电脑");
            controller.remove("0000");
            expiry.fire();
            mac.release();
            settle(recorder);
            equal(seen, recorder.count.get(), "no callback after close");
            equal(0, diskCount(dir), "close at the prompt saves nothing");
            check(!other.connected, "no connection after close");
            check(mac.failure == null && other.failure == null, "mac double failed");
        } finally {
            mac.close();
            other.close();
            delete(dir);
        }

        // 确认之后关闭：进行中的配对立即放弃，不通知界面。
        File held = temp();
        Mac hold = new Mac(LOOPBACK_V4, "hold", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(held, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, hold.port());
            controller.join(hold.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            controller.close();
            int seen = recorder.count.get();
            hold.release();
            settle(recorder);
            equal(seen, recorder.count.get(), "no callback after close with a confirmed pairing");
            equal(0, diskCount(held), "close after confirmation saves nothing");
            check(hold.failure == null, "mac double failed");
        } finally {
            hold.close();
            delete(held);
        }
    }

    /** 入口拒绝、忙时忽略、已配对、已撤销、不可达。 */
    private static void refusals() throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        Recorder recorder = new Recorder();
        ManualExpiry expiry = new ManualExpiry();
        KeyPair macKey = softwareKey();
        Mac first = null;
        Mac again = null;
        Mac revoked = null;
        try {
            // 入口拒绝：不建立连接，不创建身份，不写标记。
            ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
            int deadPort = probe.getLocalPort();
            probe.close();
            PairingController controller = controller(dir, recorder, backend, expiry, deadPort);
            controller.join("VC1|127.0.0.1|" + base64(new byte[32]), "电脑");
            recorder.await(status("这是临时通话邀请，请在通话页使用"));
            controller.join("not an invitation", "电脑");
            recorder.await(status("配对邀请无效"));
            controller.join("VCP2|127.0.0.1|AAAA", "电脑");
            recorder.await(status("配对邀请无效"));
            controller.join("VCP2|example.com|" + base64(new byte[32]), "电脑");
            recorder.await(status("配对邀请无效"));
            controller.join("  ", "电脑");
            recorder.await(status("请粘贴或导入电脑的配对邀请"));
            controller.join("VCP2|127.0.0.1|" + base64(new byte[32]), "bad\nname");
            recorder.await(status("请填写有效的电脑备注"));
            controller.join("VCP2|127.0.0.1|" + base64(new byte[32]), "   ");
            recorder.await(status("请填写有效的电脑备注"));
            controller.join("VCP2|127.0.0.1|" + base64(new byte[32]), null);
            recorder.await(status("请填写有效的电脑备注"));
            settle(recorder);
            check(backend.lookup(tag()) == DeviceKeyMatch.MISSING, "refused joins create no identity");
            check(!new File(dir, PairingController.IDENTITY_FILE).exists(), "refused joins write no marker");

            // 不可达：端口上没有电脑。
            controller.join("VCP2|127.0.0.1|" + base64(new byte[32]), "电脑");
            recorder.await(status("无法连接电脑，请确认电脑正在等待配对"));
            equal(0, diskCount(dir), "unreachable saves nothing");
            controller.close();

            // 忙时再次 join 被忽略，不建立第二条连接。
            first = new Mac(LOOPBACK_V4, "accept", macKey);
            Mac spare = new Mac(LOOPBACK_V4, "accept", macKey);
            PairingController pairing = controller(dir, recorder, backend, new ManualExpiry(), first.port());
            pairing.join(first.invitation, "电脑");
            PairingController.State prompting = recorder.await(prompt());
            pairing.join(spare.invitation, "另一台");
            settle(recorder);
            check(!spare.connected, "second join while busy is ignored");
            check(recorder.last().busy && recorder.last().code.equals(prompting.code), "busy state unchanged");
            pairing.confirm();
            recorder.await(done(1));
            pairing.close();
            spare.close();
            check(first.failure == null && spare.failure == null, "mac double failed");

            // 已配对的电脑再次普通配对：不新增、不覆盖。
            again = new Mac(LOOPBACK_V4, "accept", macKey);
            attempt(dir, recorder, backend, again, "改名", "这台电脑已在配对列表中");
            equal(1, diskCount(dir), "already paired stays one record");
            equal("电脑", new TrustedPeers(dir).list().get(0).name(), "already paired keeps the original name");

            // 已撤销的记录：列表隐藏，普通配对不能复活。
            TrustedPeers store = new TrustedPeers(dir);
            store.revoke(store.list().get(0).publicKey(), System.currentTimeMillis());
            revoked = new Mac(LOOPBACK_V4, "accept", macKey);
            PairingController afterRevoke = controller(dir, recorder, backend, new ManualExpiry(), revoked.port());
            afterRevoke.refresh();
            recorder.await(peers(0));
            afterRevoke.join(revoked.invitation, "电脑");
            recorder.await(prompt());
            afterRevoke.confirm();
            recorder.await(status("这台电脑的配对已被撤销，需要重新配对"));
            settle(recorder);
            check(new TrustedPeers(dir).list().get(0).isRevoked(), "revoked record stays revoked");
            check(!recorder.sawPeers(1), "revoked record never reappears");
            afterRevoke.close();
            check(again.failure == null && revoked.failure == null, "mac double failed");
        } finally {
            if (first != null) first.close();
            if (again != null) again.close();
            if (revoked != null) revoked.close();
            delete(dir);
        }
    }

    /** 一次完整的导入 → 确认，结果是指定的提示。 */
    private static void attempt(File dir, Recorder recorder, DeviceKeyCheck.InMemoryBackend backend, Mac mac,
                                String name, String expected) throws Exception {
        PairingController controller = controller(dir, recorder, backend, new ManualExpiry(), mac.port());
        controller.join(mac.invitation, name);
        recorder.await(prompt());
        controller.confirm();
        recorder.await(status(expected));
        settle(recorder);
        controller.close();
    }

    /** 首次身份规则：标记、墓碑、缺钥、指纹不符、损坏、写入失败、读取异常。 */
    private static void identity() throws Exception {
        // 首次配对取消后丢钥：有标记，不再创建。
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend first = new DeviceKeyCheck.InMemoryBackend();
        Mac mac = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, first, expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            check(first.lookup(tag()) == DeviceKeyMatch.SINGLE, "join creates the first identity");
            controller.cancel();
            recorder.await(status(CANCELLED));
            controller.close();

            DeviceKeyCheck.InMemoryBackend lost = new DeviceKeyCheck.InMemoryBackend();
            Recorder again = new Recorder();
            PairingController restarted = controller(dir, again, lost, new ManualExpiry(), mac.port());
            restarted.join(mac.invitation, "电脑");
            again.await(status("本机身份缺失，无法配对"));
            settle(again);
            check(lost.lookup(tag()) == DeviceKeyMatch.MISSING, "lost identity is not replaced");
            equal(0, diskCount(dir), "lost identity pairs nothing");
            restarted.close();
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // 空列表下换钥：记录已全部忘记，标记仍在，缺钥时仍然阻断。
        File empty = temp();
        DeviceKeyCheck.InMemoryBackend before = new DeviceKeyCheck.InMemoryBackend();
        Mac paired = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(empty, recorder, before, new ManualExpiry(), paired.port());
            controller.join(paired.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            controller.remove(paired.id());
            recorder.await(status(REMOVED));
            controller.close();

            DeviceKeyCheck.InMemoryBackend lost = new DeviceKeyCheck.InMemoryBackend();
            Recorder again = new Recorder();
            PairingController restarted = controller(empty, again, lost, new ManualExpiry(), paired.port());
            restarted.join(paired.invitation, "电脑");
            again.await(status("本机身份缺失，无法配对"));
            check(lost.lookup(tag()) == DeviceKeyMatch.MISSING, "empty list does not allow a new identity");
            equal(0, diskCount(empty), "empty list replacement pairs nothing");
            restarted.close();
            check(paired.failure == null, "mac double failed");
        } finally {
            paired.close();
            delete(empty);
        }

        // 已有合法密钥但没有标记：首次登记标记，配对照常。
        File fresh = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        Mac register = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(fresh, recorder, backend, new ManualExpiry(), register.port());
            controller.join(register.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            controller.close();
            check(markerMatches(fresh, backend), "existing key registers its marker once");

            // 标记与密钥指纹不符、标记损坏：阻断，不覆盖标记。
            byte[] original = Files.readAllBytes(new File(fresh, PairingController.IDENTITY_FILE).toPath());
            Files.write(new File(fresh, PairingController.IDENTITY_FILE).toPath(), markerFor(repeat("00", 32)));
            Recorder mismatch = new Recorder();
            PairingController blocked = controller(fresh, mismatch, backend, new ManualExpiry(), register.port());
            blocked.join(register.invitation, "电脑");
            mismatch.await(status("本机身份与登记不符，无法配对"));
            check(Arrays.equals(markerFor(repeat("00", 32)),
                Files.readAllBytes(new File(fresh, PairingController.IDENTITY_FILE).toPath())),
                "mismatched marker is not overwritten");
            Files.write(new File(fresh, PairingController.IDENTITY_FILE).toPath(), "broken".getBytes(StandardCharsets.US_ASCII));
            blocked.join(register.invitation, "电脑");
            mismatch.await(status("本机身份登记已损坏，无法配对"));
            check(Arrays.equals("broken".getBytes(StandardCharsets.US_ASCII),
                Files.readAllBytes(new File(fresh, PairingController.IDENTITY_FILE).toPath())),
                "corrupt marker is not overwritten");
            Files.write(new File(fresh, PairingController.IDENTITY_FILE).toPath(), original);
            equal(1, diskCount(fresh), "blocked joins change nothing");
            blocked.close();
            check(register.failure == null, "mac double failed");
        } finally {
            register.close();
            delete(fresh);
        }

        // 身份读取异常：阻断，不创建。
        File broken = temp();
        DeviceKeyCheck.InMemoryBackend unreadable = new DeviceKeyCheck.InMemoryBackend();
        Mac refused = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(broken, recorder, unreadable, new ManualExpiry(), refused.port());
            controller.join(refused.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            controller.close();
            unreadable.loadFault = DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, 4, "publicKey");
            Mac blocked = new Mac(LOOPBACK_V4, "accept", refused.key);
            try {
                Recorder again = new Recorder();
                PairingController restarted = controller(broken, again, unreadable, new ManualExpiry(), blocked.port());
                restarted.join(blocked.invitation, "电脑");
                again.await(status("本机身份不可用，无法配对"));
                settle(again);
                check(!blocked.connected, "unreadable identity never connects");
                check(!again.sawCode(), "unreadable identity never prompts");
                equal(1, diskCount(broken), "unreadable identity changes nothing");
                restarted.close();
                check(blocked.failure == null, "mac double failed");
            } finally {
                blocked.close();
            }
            check(refused.failure == null, "mac double failed");
        } finally {
            refused.close();
            delete(broken);
        }

        // 标记写入失败：阻断。首次创建后写入失败时密钥已存在，下一次只补登记标记。
        File blocked = temp();
        DeviceKeyCheck.InMemoryBackend created = new DeviceKeyCheck.InMemoryBackend();
        Mac later = new Mac(LOOPBACK_V4, "accept", null);
        try {
            File marker = new File(blocked, PairingController.IDENTITY_FILE);
            File temp = new File(blocked, PairingController.IDENTITY_TEMP);
            check(temp.mkdir(), "occupy the marker temp name");
            File keep = new File(temp, "keep");
            check(keep.createNewFile(), "make the marker temp name undeletable");
            Recorder recorder = new Recorder();
            PairingController controller = controller(blocked, recorder, created, new ManualExpiry(), later.port());
            controller.join(later.invitation, "电脑");
            recorder.await(status("无法登记本机身份，未配对"));
            check(!marker.exists(), "no marker after a failed write");
            check(!later.connected, "failed marker write never connects");
            check(created.lookup(tag()) == DeviceKeyMatch.SINGLE, "first identity was created");
            check(keep.delete() && temp.delete(), "release the marker temp name");

            controller.join(later.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            check(markerMatches(blocked, created), "marker registered on the next join");
            controller.close();
            check(later.failure == null, "mac double failed");
        } finally {
            later.close();
            delete(blocked);
        }

        // 有记录（含墓碑）、无标记、缺钥：不创建。
        File tomb = temp();
        Mac gone = new Mac(LOOPBACK_V4, "accept", null);
        try {
            DeviceKeyCheck.InMemoryBackend earlier = new DeviceKeyCheck.InMemoryBackend();
            Recorder recorder = new Recorder();
            PairingController controller = controller(tomb, recorder, earlier, new ManualExpiry(), gone.port());
            controller.join(gone.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            controller.close();
            TrustedPeers store = new TrustedPeers(tomb);
            store.revoke(store.list().get(0).publicKey(), System.currentTimeMillis());
            check(new File(tomb, PairingController.IDENTITY_FILE).delete(), "remove the marker");
            DeviceKeyCheck.InMemoryBackend lost = new DeviceKeyCheck.InMemoryBackend();
            Recorder again = new Recorder();
            PairingController restarted = controller(tomb, again, lost, new ManualExpiry(), gone.port());
            restarted.join(gone.invitation, "电脑");
            again.await(status("本机身份缺失，无法配对"));
            check(lost.lookup(tag()) == DeviceKeyMatch.MISSING, "tombstones block identity creation");
            restarted.close();
            check(gone.failure == null, "mac double failed");
        } finally {
            gone.close();
            delete(tomb);
        }
    }

    /** 本端不操作时对端拒绝或断开：两秒内退出提示，不入库，迟到的点击无效。 */
    private static void peerAbortsWhilePrompting() throws Exception {
        // 对端拒绝。
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "reject-on-release", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            long started = System.nanoTime();
            mac.release();
            PairingController.State state = recorder.await(status(MAC_REJECTED));
            check(within(started, 2000L), "peer rejection leaves the prompt within two seconds");
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "rejected while prompting");
            // 迟到的点击、迟到的期限都不能改变结果。
            controller.confirm();
            expiry.fire();
            settle(recorder);
            equal(0, diskCount(dir), "peer rejection while prompting saves nothing");
            check(!recorder.sawStatus(DONE) && !recorder.sawStatus(CANCELLED), "peer rejection is reported once");
            check(recorder.last().code.isEmpty() && !recorder.last().busy, "late click does not reopen the prompt");
            controller.close();
            equal(0, watchersAlive(), "peer rejection releases the watch thread");
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // 对端断开。
        File dropped = temp();
        Mac hangup = new Mac(LOOPBACK_V4, "hangup-on-release", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dropped, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, hangup.port());
            controller.join(hangup.invitation, "电脑");
            recorder.await(prompt());
            long started = System.nanoTime();
            hangup.release();
            PairingController.State state = recorder.await(status("连接中断，未保存"));
            check(within(started, 2000L), "peer disconnect leaves the prompt within two seconds");
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "disconnected while prompting");
            controller.confirm();
            expiry.fire();
            settle(recorder);
            equal(0, diskCount(dropped), "peer disconnect while prompting saves nothing");
            check(!recorder.sawStatus(DONE), "peer disconnect never completes");
            check(recorder.last().code.isEmpty() && !recorder.last().busy, "late click does not reopen the prompt");
            controller.close();
            equal(0, watchersAlive(), "peer disconnect releases the watch thread");
            check(hangup.failure == null, "mac double failed");
        } finally {
            hangup.close();
            delete(dropped);
        }
    }

    /** 两种确认顺序和同时确认都成功；对端先接受时本端不操作也仍在等待。 */
    private static void confirmOrders() throws Exception {
        // 对端先接受：本端不操作时保持提示，确认后完成；accept 只读一次。
        File first = temp();
        Mac early = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(first, recorder, new DeviceKeyCheck.InMemoryBackend(), new ManualExpiry(), early.port());
            controller.join(early.invitation, "电脑");
            PairingController.State prompting = recorder.await(prompt());
            settle(recorder);
            check(recorder.last().busy && recorder.last().code.equals(prompting.code), "peer accept does not close the prompt");
            equal(0, diskCount(first), "peer accept alone saves nothing");
            controller.confirm();
            recorder.await(done(1));
            early.expect("phone-accepted");
            equal(1, diskCount(first), "peer first then local confirmation");
            controller.close();
            check(early.failure == null, "mac double failed");
        } finally {
            early.close();
            delete(first);
        }

        // 本端先确认：对端随后接受才完成。
        File second = temp();
        Mac hold = new Mac(LOOPBACK_V4, "hold", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(second, recorder, new DeviceKeyCheck.InMemoryBackend(), new ManualExpiry(), hold.port());
            controller.join(hold.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            settle(recorder);
            equal(0, diskCount(second), "local confirmation alone saves nothing");
            hold.release();
            recorder.await(done(1));
            equal(1, diskCount(second), "local first then peer confirmation");
            controller.close();
            check(hold.failure == null, "mac double failed");
        } finally {
            hold.close();
            delete(second);
        }

        // 同时确认：两边各自放行，accept 在途交叉；重复多轮覆盖两种先后。
        for (int round = 0; round < 12; round++) {
            File dir = temp();
            Mac race = new Mac(LOOPBACK_V4, "accept-on-release", null);
            try {
                Recorder recorder = new Recorder();
                PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), new ManualExpiry(), race.port());
                controller.join(race.invitation, "电脑");
                recorder.await(prompt());
                race.release();
                controller.confirm();
                recorder.await(done(1));
                race.expect("phone-accepted");
                equal(1, diskCount(dir), "simultaneous confirmation");
                controller.close();
                check(race.failure == null, "mac double failed");
            } finally {
                race.close();
                delete(dir);
            }
        }
    }

    /** 撤回本轮登记：只删本轮写入的那一条，别的轮次、已撤销的记录和读不出的记录都不动。 */
    private static void rollback() throws Exception {
        File dir = temp();
        try {
            TrustedPeers store = new TrustedPeers(dir);
            DeviceKeyPublic first = DeviceKeyPublic.parse(DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic()));
            DeviceKeyPublic second = DeviceKeyPublic.parse(DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic()));
            TrustedPeers.Peer one = store.pair(first, "A", 1000L);
            TrustedPeers.Peer two = store.pair(second, "B", 2000L);
            File elsewhere = temp();
            try {
                // 另一份记录里的设备：本目录没有它，回滚什么都不改。
                TrustedPeers.Peer foreign = new TrustedPeers(elsewhere).pair(
                    DeviceKeyPublic.parse(DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic())),
                    "C", 1500L);
                check(!PairingController.rollback(dir, foreign), "rollback of an unknown round changes nothing");
                equal(2, diskCount(dir), "unknown round keeps both records");
            } finally {
                delete(elsewhere);
            }

            check(PairingController.rollback(dir, two), "rollback removes this round's record");
            equal(1, diskCount(dir), "only this round's record is removed");
            equal(one.fingerprintHex(), new TrustedPeers(dir).list().get(0).fingerprintHex(), "other record stays");

            // 同一把钥匙后来重新配对：旧轮次的回滚不能删掉新记录。
            TrustedPeers reopened = new TrustedPeers(dir);
            reopened.revoke(first, 3000L);
            reopened.repair(first, "A2", 4000L);
            check(!PairingController.rollback(dir, one), "rollback of an older round keeps the newer record");
            equal("A2", new TrustedPeers(dir).list().get(0).name(), "newer record is intact");

            // 已撤销的记录不因回滚而删除。
            new TrustedPeers(dir).revoke(first, 5000L);
            check(!PairingController.rollback(dir, one), "rollback keeps a revoked record");
            check(new TrustedPeers(dir).list().get(0).isRevoked(), "revoked record stays revoked");

            // 记录读不出时回滚只报告失败，不改文件。
            byte[] content = Files.readAllBytes(new File(dir, TrustedPeers.FILE_NAME).toPath());
            Files.write(new File(dir, TrustedPeers.FILE_NAME).toPath(), "broken".getBytes(StandardCharsets.US_ASCII));
            check(!PairingController.rollback(dir, one), "rollback reports failure on an unreadable store");
            check(Arrays.equals("broken".getBytes(StandardCharsets.US_ASCII),
                Files.readAllBytes(new File(dir, TrustedPeers.FILE_NAME).toPath())), "unreadable store is untouched");
            Files.write(new File(dir, TrustedPeers.FILE_NAME).toPath(), content);
        } finally {
            delete(dir);
        }
    }

    /** 电脑先确认、随后在本机未操作时断开或拒绝：两秒内退出提示，迟到的确认不登记。 */
    private static void peerLeavesAfterAccepting() throws Exception {
        // 电脑先接受，然后断开。
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "accept-then-hangup", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(dir, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, mac.port());
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            mac.expect("accept-sent");
            settle(recorder);
            check(recorder.last().busy && !recorder.last().code.isEmpty(), "peer accept alone keeps the prompt");
            long started = System.nanoTime();
            mac.release();
            PairingController.State state = recorder.await(status("连接中断，未保存"));
            check(within(started, 2000L), "peer disconnect after accepting leaves the prompt within two seconds");
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "disconnected after the peer accepted");
            // 迟到的点击、迟到的期限都不能登记。
            controller.confirm();
            expiry.fire();
            settle(recorder);
            equal(0, diskCount(dir), "late confirmation after the peer left saves nothing");
            check(!recorder.sawStatus(DONE) && !recorder.sawStatus(CANCELLED), "peer disconnect is reported once");
            check(recorder.last().code.isEmpty() && !recorder.last().busy, "late click does not reopen the prompt");
            controller.close();
            equal(0, watchersAlive(), "peer disconnect after accepting releases the watch thread");
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // 电脑先接受，然后拒绝。
        File refused = temp();
        Mac decline = new Mac(LOOPBACK_V4, "accept-then-reject", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            PairingController controller = controller(refused, recorder, new DeviceKeyCheck.InMemoryBackend(), expiry, decline.port());
            controller.join(decline.invitation, "电脑");
            recorder.await(prompt());
            decline.expect("accept-sent");
            settle(recorder);
            long started = System.nanoTime();
            decline.release();
            PairingController.State state = recorder.await(status(MAC_REJECTED));
            check(within(started, 2000L), "peer rejection after accepting leaves the prompt within two seconds");
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "rejected after the peer accepted");
            controller.confirm();
            expiry.fire();
            settle(recorder);
            equal(0, diskCount(refused), "late confirmation after the peer rejected saves nothing");
            check(!recorder.sawStatus(DONE), "peer rejection after accepting never completes");
            check(recorder.last().code.isEmpty() && !recorder.last().busy, "late click does not reopen the prompt");
            controller.close();
            equal(0, watchersAlive(), "peer rejection after accepting releases the watch thread");
            check(decline.failure == null, "mac double failed");
        } finally {
            decline.close();
            delete(refused);
        }
    }

    /** 双方都确认之后电脑保存并立即关闭：这是正常断开，必须完成登记。 */
    private static void normalCloseAfterBothConfirmed() throws Exception {
        // 电脑先接受，本机确认后电脑完成最终确认就关闭。
        File first = temp();
        Mac early = new Mac(LOOPBACK_V4, "accept-then-close", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(first, recorder, new DeviceKeyCheck.InMemoryBackend(), new ManualExpiry(), early.port());
            controller.join(early.invitation, "电脑");
            recorder.await(prompt());
            early.expect("accept-sent");
            controller.confirm();
            recorder.await(done(1));
            early.expect("phone-accepted");
            settle(recorder);
            equal(DONE, recorder.last().status, "normal close after both confirmed stays completed");
            equal(1, diskCount(first), "normal close after both confirmed keeps the record");
            controller.close();
            equal(0, watchersAlive(), "normal close releases the watch thread");
            check(early.failure == null, "mac double failed");
        } finally {
            early.close();
            delete(first);
        }

        // 本机先确认，电脑最终确认后立即关闭。
        File second = temp();
        Mac hold = new Mac(LOOPBACK_V4, "hold-then-close", null);
        try {
            Recorder recorder = new Recorder();
            PairingController controller = controller(second, recorder, new DeviceKeyCheck.InMemoryBackend(), new ManualExpiry(), hold.port());
            controller.join(hold.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(CONFIRMING));
            hold.release();
            recorder.await(done(1));
            settle(recorder);
            equal(DONE, recorder.last().status, "close right after the peer accepted stays completed");
            equal(1, diskCount(second), "close right after the peer accepted keeps the record");
            controller.close();
            equal(0, watchersAlive(), "close right after the peer accepted releases the watch thread");
            check(hold.failure == null, "mac double failed");
        } finally {
            hold.close();
            delete(second);
        }
    }

    /**
     * PairingSession 层：mac-declines 立即拒绝不卡住；宿主忽略打断、迟到给出确认时仍不登记。
     * decide 用注入替身，不经过控制器。
     */
    private static void sessionLateConfirmation() throws Exception {
        // mac-declines：宿主像正式界面一样可被打断，对端拒绝后两秒内以 PAIRING_REJECTED 结束。
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "reject-on-release", null);
        try {
            long[] started = {0L};
            try {
                PairingSession.run(PairingTransport.loopbackForTest(3000, 5000, 10000), mac.invitation, mac.port(),
                    syntheticKey(), new TrustedPeers(dir), "Computer", null, code -> {
                        mac.release();
                        started[0] = System.nanoTime();
                        Thread.sleep(5000);
                        throw new AssertionError("prompt was not cancelled");
                    });
                throw new AssertionError("mac rejection must not complete");
            } catch (PairingHandshake.PairingException error) {
                equal(PairingHandshake.Code.PAIRING_REJECTED, error.code(), "mac rejection is reported as rejected");
            }
            check(within(started[0], 2000L), "mac rejection releases decide within two seconds");
            equal(0, diskCount(dir), "mac rejection registers nothing");
            equal(0, watchersAlive(), "mac rejection releases the watch thread");
            check(mac.failure == null, "mac double failed");
        } finally {
            mac.close();
            delete(dir);
        }

        // mac-declines 立即拒绝：电脑不等手机提示就拒绝，反复多轮。拒绝可能落在提示出现之前，
        // 也可能落在 decide() 期间；两种情况都必须在两秒内结束、不登记、不残留监听线程。
        for (int round = 0; round < 40; round++) {
            File quick = temp();
            Mac now = new Mac(LOOPBACK_V4, "reject-now", null);
            try {
                int[] early = {0};
                long started = System.nanoTime();
                try {
                    PairingSession.run(PairingTransport.loopbackForTest(3000, 5000, 10000), now.invitation, now.port(),
                        syntheticKey(), new TrustedPeers(quick), "Computer", null, code -> {
                            if (Thread.currentThread().isInterrupted()) early[0]++;
                            Thread.sleep(5000);
                            throw new AssertionError("prompt was not cancelled");
                        });
                    throw new AssertionError("immediate mac rejection must not complete");
                } catch (PairingHandshake.PairingException error) {
                    equal(PairingHandshake.Code.PAIRING_REJECTED, error.code(), "immediate mac rejection is reported as rejected");
                }
                check(within(started, 2000L), "immediate mac rejection finishes within two seconds");
                equal(0, diskCount(quick), "immediate mac rejection registers nothing");
                equal(0, watchersAlive(), "immediate mac rejection releases the watch thread");
                check(now.failure == null, "mac double failed");
                earlyRejections += early[0];
            } finally {
                now.close();
                delete(quick);
            }
        }

        // 迟到的确认：宿主忽略打断，稍后仍返回核对码；对端已经拒绝，不登记。
        File refused = temp();
        Mac decline = new Mac(LOOPBACK_V4, "reject-on-release", null);
        try {
            boolean[] interrupted = {false};
            try {
                PairingSession.run(PairingTransport.loopbackForTest(3000, 5000, 10000), decline.invitation, decline.port(),
                    syntheticKey(), new TrustedPeers(refused), "Computer", null, code -> {
                        decline.release();
                        try {
                            Thread.sleep(5000);
                        } catch (InterruptedException cancelled) {
                            interrupted[0] = true;
                            Thread.interrupted();
                        }
                        return code;
                    });
                throw new AssertionError("late confirmation after rejection must not complete");
            } catch (PairingHandshake.PairingException error) {
                equal(PairingHandshake.Code.PAIRING_REJECTED, error.code(), "late confirmation sees the rejection");
            }
            check(interrupted[0], "decide was cancelled before the late confirmation");
            equal(0, diskCount(refused), "late confirmation after rejection registers nothing");
            equal(0, watchersAlive(), "late confirmation after rejection releases the watch thread");
            check(decline.failure == null, "mac double failed");
        } finally {
            decline.close();
            delete(refused);
        }

        // 迟到的确认：对端先接受再断开，宿主忽略打断、稍后仍返回核对码；不登记。
        File left = temp();
        Mac hangup = new Mac(LOOPBACK_V4, "accept-then-hangup", null);
        try {
            boolean[] interrupted = {false};
            try {
                PairingSession.run(PairingTransport.loopbackForTest(3000, 5000, 10000), hangup.invitation, hangup.port(),
                    syntheticKey(), new TrustedPeers(left), "Computer", null, code -> {
                        hangup.release();
                        try {
                            Thread.sleep(5000);
                        } catch (InterruptedException cancelled) {
                            interrupted[0] = true;
                            Thread.interrupted();
                        }
                        return code;
                    });
                throw new AssertionError("late confirmation after the peer left must not complete");
            } catch (IOException disconnected) {
                // 对端已断开。
            }
            check(interrupted[0], "decide was cancelled before the late confirmation");
            equal(0, diskCount(left), "late confirmation after the peer left registers nothing");
            equal(0, watchersAlive(), "late confirmation after the peer left releases the watch thread");
            check(hangup.failure == null, "mac double failed");
        } finally {
            hangup.close();
            delete(left);
        }
    }

    /** 立即拒绝落在提示出现之前的轮数，只作统计，不作断言（取决于线程调度）。 */
    private static int earlyRejections;

    private static DeviceKey syntheticKey() throws DeviceKeyException {
        DeviceKey key = new DeviceKey("synthetic", new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
        key.create();
        return key;
    }

    // MARK: - 断言与等待

    private interface Condition {
        boolean matches(PairingController.State state);
    }

    private static Condition prompt() {
        return state -> !state.code.isEmpty();
    }

    private static Condition peers(int count) {
        return state -> state.peers.size() == count;
    }

    private static Condition status(String text) {
        return state -> text.equals(state.status);
    }

    private static Condition done(int count) {
        return state -> !state.busy && state.peers.size() == count && DONE.equals(state.status);
    }

    private static void check(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
    }

    private static void equal(Object expected, Object actual, String label) {
        if (!Objects.equals(expected, actual)) throw new AssertionError(label);
    }

    /** 仍在运行的 PairingSession 监听线程数；每轮配对结束后必须归零。 */
    private static int watchersAlive() {
        int alive = 0;
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.isAlive() && thread.getName().startsWith("vcypc-pairing-watch")) alive++;
        }
        return alive;
    }

    private static boolean within(long startedNanos, long millis) {
        return (System.nanoTime() - startedNanos) / 1_000_000L < millis;
    }

    private static void settle(Recorder recorder) throws InterruptedException {
        Thread.sleep(250L);
        recorder.drain();
    }

    private static final class Recorder implements PairingController.Listener {
        private final BlockingQueue<PairingController.State> queue = new LinkedBlockingQueue<PairingController.State>();
        private final AtomicInteger count = new AtomicInteger();
        private volatile PairingController.State last;
        private volatile boolean sawCode;
        private volatile boolean sawDone;
        private volatile boolean sawPair;
        private final List<PairingController.State> seen =
            Collections.synchronizedList(new ArrayList<PairingController.State>());

        @Override
        public void changed(PairingController.State state) {
            count.incrementAndGet();
            seen.add(state);
            last = state;
            if (!state.code.isEmpty()) sawCode = true;
            if (DONE.equals(state.status)) sawDone = true;
            if (!state.peers.isEmpty()) sawPair = true;
            queue.offer(state);
        }

        PairingController.State await(Condition condition) throws InterruptedException {
            long deadline = System.currentTimeMillis() + WAIT_MS;
            while (true) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    PairingController.State state = last;
                    throw new AssertionError("timed out waiting for a state; last status="
                        + (state == null ? "none" : state.status) + ", busy=" + (state != null && state.busy)
                        + ", peers=" + (state == null ? -1 : state.peers.size()));
                }
                PairingController.State state = queue.poll(remaining, TimeUnit.MILLISECONDS);
                if (state != null && condition.matches(state)) return state;
            }
        }

        void drain() {
            queue.clear();
        }

        PairingController.State last() {
            return last;
        }

        boolean sawCode() {
            return sawCode;
        }

        boolean sawStatus(String text) {
            return text.equals(last.status);
        }

        boolean sawPeers(int count) {
            return sawPair && last.peers.size() == count;
        }

        /** 是否出现过提示恰好等于 text 的状态。 */
        boolean sawAnyStatus(String text) {
            synchronized (seen) {
                for (PairingController.State state : seen) {
                    if (text.equals(state.status)) return true;
                }
            }
            return false;
        }

        /** 是否出现过提示里含有 text 的状态。 */
        boolean sawText(String text) {
            synchronized (seen) {
                for (PairingController.State state : seen) {
                    if (state.status.contains(text)) return true;
                }
            }
            return false;
        }

        int indexOfStatus(String text) {
            synchronized (seen) {
                for (int index = 0; index < seen.size(); index++) {
                    if (text.equals(seen.get(index).status)) return index;
                }
            }
            return -1;
        }

        int lastIndexOfStatus(String text) {
            synchronized (seen) {
                for (int index = seen.size() - 1; index >= 0; index--) {
                    if (text.equals(seen.get(index).status)) return index;
                }
            }
            return -1;
        }

        int indexOfBusy() {
            synchronized (seen) {
                for (int index = 0; index < seen.size(); index++) {
                    if (seen.get(index).busy) return index;
                }
            }
            return -1;
        }
    }

    private static final class ManualExpiry implements PairingController.Expiry {
        private Runnable pending;
        private boolean cancelled;
        private boolean closed;

        @Override
        public Ticket schedule(long delayMs, Runnable task) {
            if (closed) throw new IllegalStateException("schedule after close");
            if (delayMs != PairingController.TOTAL_TTL_MS) throw new AssertionError("unexpected deadline");
            pending = task;
            cancelled = false;
            return new Ticket() {
                @Override
                public void cancel() {
                    cancelled = true;
                }
            };
        }

        @Override
        public void close() {
            closed = true;
        }

        boolean scheduled() {
            return pending != null && !cancelled;
        }

        void fire() {
            Runnable task = pending;
            if (task != null && !cancelled) task.run();
        }

        /** 期限任务已经开始执行、随后才被取消的情形：任务照常运行一次。 */
        void fireRegardless() {
            Runnable task = pending;
            if (task != null) task.run();
        }
    }

    // MARK: - 安装包配置与路由登记

    /** 空文件和文件不存在都是未配置：保持普通配对；构造和 refresh 不读配置。 */
    private static void configDefaultPlain() throws Exception {
        for (int variant = 0; variant < 2; variant++) {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            Mac mac = new Mac(LOOPBACK_V4, "accept", null);
            try {
                final int kind = variant;
                final int[] reads = {0};
                PairingController.EndpointSource source = () -> {
                    reads[0]++;
                    if (kind == 0) return new byte[0];
                    throw new java.io.FileNotFoundException("SignalEndpoint.txt");
                };
                PairingController controller = new PairingController(dir, recorder,
                    () -> new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend)),
                    () -> PairingTransport.loopbackForTest(3000, 5000, 10000), expiry, mac.port(), source,
                    (endpoint, directory, key, localPublicKey, peers, clock) -> {
                        throw new AssertionError("plain pairing must not enroll");
                    }, new TestClock());
                controller.refresh();
                recorder.await(peers(0));
                equal(0, reads[0], "refresh does not read the packaged configuration");
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                equal(1, reads[0], "the configuration is read once per join");
                controller.confirm();
                PairingController.State state = recorder.await(done(1));
                equal(DONE, state.status, "plain pairing completes");
                mac.expect("phone-accepted");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "plain pairing writes no route");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                mac.close();
                delete(dir);
            }
        }
    }

    /** 配置损坏或读不出来：拒绝配对，不连接、不建身份、不登记。 */
    private static void configInvalidOffline() throws Exception {
        String[][] invalid = {
            {"plain-http", "http://127.0.0.1:9/v1"},
            {"other-scheme", "ftp://signal.example.test/v1"},
            {"scheme-case", "HTTPS://signal.example.test/v1"},
            {"no-scheme", "signal.example.test/v1"},
            {"scheme-only", "https:/signal.example.test/v1"},
            {"protocol-relative", "//signal.example.test/v1"},
            {"wrong-path", "https://signal.example.test/v2"},
            {"no-path", "https://signal.example.test"},
            {"path-suffix", "https://signal.example.test/v1/"},
            {"dot-path", "https://signal.example.test/v1/../v1"},
            {"credentials", "https://user:secret@signal.example.test/v1"},
            {"query", "https://signal.example.test/v1?x=1"},
            {"fragment", "https://signal.example.test/v1#f"},
            {"newline", "https://signal.example.test/v1\n"},
            {"trailing-space", "https://signal.example.test/v1 "},
            {"leading-space", " https://signal.example.test/v1"},
            {"nul", "https://signal.example.test/v1\0"},
            {"port-zero", "https://signal.example.test:0/v1"},
            {"port-range", "https://signal.example.test:99999/v1"},
            {"percent-host", "https://signal.example.test%2f/v1"},
            {"ipv6-brackets", "https://[::1/v1"},
            {"non-ascii", "https://信号.example.test/v1"},
        };
        for (String[] entry : invalid) {
            final byte[] content = entry[1].getBytes(StandardCharsets.UTF_8);
            configRefused(entry[0], () -> content, CONFIG_INVALID);
        }
        // 大写协议名：打包脚本不会产生，按损坏处理。
        final byte[] oversized = ("https://" + repeat("a", 2100) + ".test/v1").getBytes(StandardCharsets.US_ASCII);
        configRefused("oversized", () -> oversized, CONFIG_INVALID);
        configRefused("read-failure", () -> {
            throw new IOException("unreadable");
        }, CONFIG_UNREADABLE);
        configRefused("read-crash", () -> {
            throw new IllegalStateException("broken reader");
        }, CONFIG_UNREADABLE);
        configRefused("read-null", () -> null, CONFIG_UNREADABLE);
    }

    private static void configRefused(String label, PairingController.EndpointSource source, String expected)
            throws Exception {
        File dir = temp();
        Mac mac = new Mac(LOOPBACK_V4, "accept", null);
        try {
            Recorder recorder = new Recorder();
            ManualExpiry expiry = new ManualExpiry();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            PairingController controller = new PairingController(dir, recorder,
                () -> new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend)),
                () -> PairingTransport.loopbackForTest(3000, 5000, 10000), expiry, mac.port(), source,
                (endpoint, directory, key, localPublicKey, peers, clock) -> {
                    throw new AssertionError("a refused configuration must not enroll");
                }, new TestClock());
            controller.join(mac.invitation, "电脑");
            PairingController.State state = recorder.await(status(expected));
            check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "refused state");
            check(!mac.connected, "no connection is made");
            check(backend.lookup(tag()) == DeviceKeyMatch.MISSING, "no identity is created");
            check(!new File(dir, PairingController.IDENTITY_FILE).exists(), "no identity marker");
            check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route record");
            controller.confirm();
            controller.cancel();
            expiry.fire();
            settle(recorder);
            equal(expected, recorder.last().status, "late calls change nothing");
            controller.close();
            check(mac.failure == null, "mac double failed");
        } catch (AssertionError error) {
            throw new AssertionError(label + ": " + error.getMessage());
        } finally {
            mac.close();
            delete(dir);
        }
    }

    /** 有配置：确认 → 保存 → 交接挑战 → 登记 → 路由写盘；状态只报配对完成。 */
    private static void enrolledSuccess(String address) throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        TestClock clock = new TestClock();
        Mac mac = new Mac(address, "enroll", null);
        StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
        try {
            stub.openRound(SESSION, deadline(clock), ROUTE);
            mac.handoff(SESSION, deadline(clock));
            final String[] opened = {null};
            PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                () -> CONFIG_ALT.getBytes(StandardCharsets.US_ASCII), clock,
                (endpoint, directory, key, localPublicKey, peers, clockArg) -> {
                    opened[0] = endpoint;
                    return new RouteEnrollment(stub.url(), true, endpoint, directory, key, localPublicKey, peers,
                        clockArg);
                });
            controller.refresh();
            recorder.await(peers(0));
            controller.join(mac.invitation, " 书房电脑 ");
            PairingController.State state = recorder.await(prompt());
            equal(mac.takeCode(), state.code, "both sides derive the same code");
            controller.confirm();
            state = recorder.await(done(1));
            equal(DONE, state.status, "done status");
            mac.expect("acked");
            equal(CONFIG, opened[0], "the endpoint is canonical before it is used");
            equal(1, stub.agrees.get(), "one agree");
            equal(1, stub.polls.get(), "one poll");
            equal(mac.id(), state.peers.get(0).id, "peer id is the mac fingerprint");
            TrustedPeers.Peer saved = new TrustedPeers(dir).list().get(0);
            equal(ROUTE, storedRoute(dir, backend, saved, CONFIG), "the route from the handoff is stored");
            check(!expiry.scheduled(), "deadline disarmed once saved");
            check(!recorder.sawText(CONFIG_HOST) && !recorder.sawText(ROUTE) && !recorder.sawText(SESSION)
                && !recorder.sawText(mac.id()) && !recorder.sawText("http") && !recorder.sawText("v1"),
                "status never shows the endpoint, route, session or fingerprint");
            // 登记完成之后的取消没有效果。
            controller.cancel();
            settle(recorder);
            equal(DONE, recorder.last().status, "cancel after completion has no effect");
            equal(ROUTE, storedRoute(dir, backend, saved, CONFIG), "the route survives a late cancel");
            controller.close();
            check(mac.failure == null, "mac double failed");
        } finally {
            stub.close();
            mac.close();
            delete(dir);
        }
    }

    /** 登记失败的各种原因：配对保留，状态区分路由不可用，路由不写盘。 */
    private static void enrolledFailures() throws Exception {
        // 电脑在最终确认后直接关闭，没有交接到挑战。
        StubV1 silent = enrolledRound("no-handoff", "accept-then-close", 0L, null, false, null, SAVED_NO_ROUTE);
        equal(0, silent.requests.get(), "no-handoff: nothing is sent");
        // 电脑保持连接但始终不发交接帧：有限等待后放弃登记，配对保留。
        StubV1 quiet = enrolledRound("silent-peer", "accept", 0L, null, false, null, SAVED_NO_ROUTE, 2000);
        equal(0, quiet.requests.get(), "silent-peer: nothing is sent");
        // 交接帧的期限已过期：手机不采用，也不发请求。
        StubV1 expired = enrolledRound("expired-handoff", "enroll", -20000L, null, false, null, SAVED_NO_ROUTE);
        equal(0, expired.requests.get(), "expired-handoff: nothing is sent");
        // 电脑一侧始终没有同意：有限次轮询后仍未完成。
        StubV1 pending = enrolledRound("pending", "enroll", 0L, stub -> stub.macAgreed = false, false, null,
            SAVED_PENDING);
        equal(RouteEnrollment.POLL_DELAYS_MS.length, pending.polls.get(), "pending: polls are bounded");
        // /v1 明确拒绝。
        StubV1 rejected = enrolledRound("rejected", "enroll", 0L,
            stub -> stub.override = body -> Reply.status(400, "{\"error\":\"rejected\"}"), false, null,
            SAVED_NO_ROUTE);
        equal(1, rejected.requests.get(), "rejected: one request");
        // 服务不可达。
        enrolledRound("unreachable", "enroll", 0L, null, true, null, SAVED_NO_ROUTE);
        // 路由记录文件损坏：写不进去，原文件不动。
        enrolledRound("store-unavailable", "enroll", 0L, null, false, dir -> {
            try {
                Files.write(new File(dir, PairedRouteStore.FILE_NAME).toPath(),
                    "broken".getBytes(StandardCharsets.US_ASCII));
            } catch (IOException error) {
                throw new IllegalStateException(error);
            }
        }, SAVED_NO_ROUTE);
    }

    /**
     * 一轮带登记的配对，登记结果由电脑模式和替身决定。ticketOffsetMs 为 0 时交接帧期限正常，
     * 其他值在正常期限上偏移；stopStub 在配对前关掉替身；prepare 在开始前改动目录。
     * 返回替身，供调用方核对请求次数。
     */
    private static StubV1 enrolledRound(String label, String macMode, long ticketOffsetMs,
                                         java.util.function.Consumer<StubV1> setup, boolean stopStub,
                                         java.util.function.Consumer<File> prepare, String expected)
            throws Exception {
        return enrolledRound(label, macMode, ticketOffsetMs, setup, stopStub, prepare, expected, 10000);
    }

    /** readTimeoutMs 是配对通道的读超时：电脑迟迟不发下一帧时，手机在这个时间内放弃等待。 */
    private static StubV1 enrolledRound(String label, String macMode, long ticketOffsetMs,
                                         java.util.function.Consumer<StubV1> setup, boolean stopStub,
                                         java.util.function.Consumer<File> prepare, String expected,
                                         int readTimeoutMs) throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        TestClock clock = new TestClock();
        Mac mac = new Mac(LOOPBACK_V4, macMode, null);
        StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
        try {
            stub.openRound(SESSION, deadline(clock), ROUTE);
            mac.handoff(SESSION, deadline(clock) + ticketOffsetMs);
            if (setup != null) setup.accept(stub);
            if (prepare != null) prepare.accept(dir);
            if (stopStub) stub.close();
            PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock, readTimeoutMs);
            controller.join(mac.invitation, "电脑");
            recorder.await(prompt());
            controller.confirm();
            PairingController.State state = recorder.await(status(expected));
            check(!state.busy && state.code.isEmpty(), label + ": idle after the outcome");
            equal(1, state.peers.size(), label + ": the pairing is kept");
            equal(1, diskCount(dir), label + ": one record on disk");
            check(!recorder.sawText(NOT_SAVED), label + ": a saved pairing is never reported as unsaved");
            if (prepare == null) {
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), label + ": no route is stored");
            } else {
                check(Arrays.equals("broken".getBytes(StandardCharsets.US_ASCII),
                    Files.readAllBytes(new File(dir, PairedRouteStore.FILE_NAME).toPath())),
                    label + ": the damaged route record is untouched");
            }
            if (!macMode.equals("enroll") || ticketOffsetMs != 0L) {
                check(!mac.acked, label + ": no receipt without a usable handoff");
            } else {
                check(mac.acked, label + ": the handoff was acknowledged");
            }
            controller.close();
            check(mac.failure == null, label + ": mac double failed");
            return stub;
        } finally {
            stub.close();
            mac.close();
            delete(dir);
        }
    }

    /** 带登记的取消：确认前、交接等待中、登记开始前、退避中、路由在路上、完成后。 */
    private static void enrolledCancel() throws Exception {
        // 等待确认时取消：不保存，不登记。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.cancel();
                PairingController.State state = recorder.await(status(CANCELLED));
                check(!state.busy && state.code.isEmpty() && state.peers.isEmpty(), "cancel at the prompt");
                mac.expect("rejected");
                equal(0, diskCount(dir), "cancel at the prompt saves nothing");
                check(!new TrustedPeers(dir).isTrusted(DeviceKeyPublic.parse(mac.x963)),
                    "cancel at the prompt leaves no trusted record");
                equal(0, stub.requests.get(), "cancel at the prompt enrolls nothing");
                check(!recorder.sawAnyStatus(SAVED_ENROLLING), "cancel at the prompt never reports a saved pairing");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 配对已保存、登记尚未开始时取消：不发任何登记请求。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                mac.handoff(SESSION, deadline(clock));
                CountDownLatch opened = new CountDownLatch(1);
                CountDownLatch proceed = new CountDownLatch(1);
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), clock,
                    (endpoint, directory, key, localPublicKey, peers, clockArg) -> {
                        opened.countDown();
                        try {
                            if (!proceed.await(WAIT_MS, TimeUnit.MILLISECONDS)) {
                                throw new IllegalStateException("not released");
                            }
                        } catch (InterruptedException host) {
                            Thread.currentThread().interrupt();
                            throw new IllegalStateException(host);
                        }
                        return new RouteEnrollment(stub.url(), true, endpoint, directory, key, localPublicKey,
                            peers, clockArg);
                    });
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                check(opened.await(WAIT_MS, TimeUnit.MILLISECONDS), "enrollment opens after the pairing is saved");
                controller.cancel();
                recorder.await(status(SAVED_CANCELLING));
                proceed.countDown();
                PairingController.State state = recorder.await(status(SAVED_CANCELLED));
                check(!state.busy && state.peers.size() == 1, "cancel before the round starts keeps the pairing");
                equal(1, diskCount(dir), "cancel before the round starts keeps the record");
                equal(0, stub.requests.get(), "cancel before the round starts sends nothing");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route is stored");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 退避等待中取消：立即结束，配对保留，路由不存。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                stub.macAgreed = false;
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                awaitTrue(() -> stub.polls.get() >= 1, "the first poll");
                long started = System.nanoTime();
                controller.cancel();
                PairingController.State state = recorder.await(status(SAVED_CANCELLED));
                check(within(started, 2000L), "cancel during enrollment takes effect promptly");
                check(recorder.sawAnyStatus(SAVED_CANCELLING), "cancel during enrollment is acknowledged");
                check(!state.busy && state.peers.size() == 1, "cancel during enrollment keeps the pairing");
                equal(1, diskCount(dir), "cancel during enrollment keeps the record");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route is stored");
                expiry.fire();
                settle(recorder);
                equal(SAVED_CANCELLED, recorder.last().status, "the deadline no longer applies once saved");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 登记线程被宿主打断：按取消处理，配对保留，路由不存。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                stub.macAgreed = false;
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                awaitTrue(() -> stub.polls.get() >= 1, "the first poll");
                Thread worker = null;
                for (Thread thread : Thread.getAllStackTraces().keySet()) {
                    if (thread.isAlive() && thread.getName().equals("vc-pairing-join")) worker = thread;
                }
                check(worker != null, "the join worker is running");
                worker.interrupt();
                PairingController.State state = recorder.await(status(SAVED_CANCELLED));
                check(!state.busy && state.peers.size() == 1, "an interrupted enrollment keeps the pairing");
                equal(1, diskCount(dir), "an interrupted enrollment keeps the record");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "an interrupted enrollment stores no route");
                check(!recorder.sawText(NOT_SAVED), "an interrupted enrollment never reports the pairing as unsaved");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 路由已经在路上时取消：迟到的路由不写盘，也不盖住下一轮的路由。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac first = new Mac(LOOPBACK_V4, "enroll", null);
            Mac second = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(first.x963), backend);
            StubV1 other = new StubV1(clock, DeviceKeyPublic.parse(second.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                stub.holdSession = SESSION;
                stub.hold = new CountDownLatch(1);
                first.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, first.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(first.invitation, "第一台");
                recorder.await(prompt());
                controller.confirm();
                awaitTrue(() -> stub.holding, "the route response is held");
                controller.cancel();
                stub.hold.countDown();
                PairingController.State state = recorder.await(status(SAVED_CANCELLED));
                check(!state.busy && state.peers.size() == 1, "late route: the pairing is kept");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "late route: nothing is stored");

                // 新的一轮（另一台电脑）照常登记；旧一轮的路由没有出现，也没有盖住新的。
                other.openRound(SESSION, deadline(clock), ROUTE);
                second.handoff(SESSION, deadline(clock));
                PairingController next = configured(dir, recorder, backend, expiry, second.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), other, clock);
                next.join(second.invitation, "第二台");
                recorder.await(prompt());
                next.confirm();
                state = recorder.await(done(2));
                second.expect("acked");
                equal("PairedRouteStore[1 routes]", routeSummary(dir, backend), "only the newer round has a route");
                for (TrustedPeers.Peer peer : new TrustedPeers(dir).list()) {
                    String stored = storedRoute(dir, backend, peer, CONFIG);
                    if (peer.fingerprintHex().equals(second.id())) equal(ROUTE, stored, "the newer route is stored");
                    else equal(null, stored, "the cancelled round stored nothing");
                }
                next.close();
                check(first.failure == null && second.failure == null, "mac double failed");
            } finally {
                stub.close();
                other.close();
                first.close();
                second.close();
                delete(dir);
            }
        }
    }

    /** 带登记的期限与关闭：提交点之前不保存，提交点之后只影响路由。 */
    private static void enrolledTimeoutClose() throws Exception {
        // 保存之后到期：期限不再撤回已保存的配对，登记照常完成。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                stub.holdSession = SESSION;
                stub.hold = new CountDownLatch(1);
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                recorder.await(status(SAVED_ENROLLING));
                check(!expiry.scheduled(), "the deadline is disarmed once the pairing is saved");
                awaitTrue(() -> stub.holding, "the route response is held");
                expiry.fire();
                settle(recorder);
                equal(1, diskCount(dir), "a deadline after persistence keeps the saved pairing");
                stub.hold.countDown();
                PairingController.State state = recorder.await(done(1));
                equal(DONE, state.status, "the enrollment completes after a late deadline");
                equal(ROUTE, storedRoute(dir, backend, new TrustedPeers(dir).list().get(0), CONFIG),
                    "the route is stored after a late deadline");
                controller.close();
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 登记期间关闭：不再回调；配对保留，路由不存。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                stub.macAgreed = false;
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                awaitTrue(() -> stub.polls.get() >= 1, "the first poll");
                controller.close();
                int seen = recorder.count.get();
                controller.confirm();
                controller.cancel();
                controller.refresh();
                expiry.fire();
                Thread.sleep(500L);
                recorder.drain();
                equal(seen, recorder.count.get(), "no callback after close during enrollment");
                equal(1, diskCount(dir), "close during enrollment keeps the saved pairing");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "close during enrollment stores no route");
                check(!recorder.sawText(NOT_SAVED), "close during enrollment never reports the pairing as unsaved");
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 配对已保存、登记尚未开始时关闭：不发任何登记请求。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                mac.handoff(SESSION, deadline(clock));
                CountDownLatch opened = new CountDownLatch(1);
                CountDownLatch proceed = new CountDownLatch(1);
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), clock,
                    (endpoint, directory, key, localPublicKey, peers, clockArg) -> {
                        opened.countDown();
                        try {
                            if (!proceed.await(WAIT_MS, TimeUnit.MILLISECONDS)) {
                                throw new IllegalStateException("not released");
                            }
                        } catch (InterruptedException host) {
                            Thread.currentThread().interrupt();
                            throw new IllegalStateException(host);
                        }
                        return new RouteEnrollment(stub.url(), true, endpoint, directory, key, localPublicKey,
                            peers, clockArg);
                    });
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                check(opened.await(WAIT_MS, TimeUnit.MILLISECONDS), "enrollment opens after the pairing is saved");
                controller.close();
                int seen = recorder.count.get();
                proceed.countDown();
                Thread.sleep(500L);
                recorder.drain();
                equal(seen, recorder.count.get(), "no callback after close before the round starts");
                equal(1, diskCount(dir), "close before the round starts keeps the saved pairing");
                equal(0, stub.requests.get(), "close before the round starts sends nothing");
                check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route is stored");
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }

        // 提交点之前关闭（配对尚未写盘）：仍不保存，不登记。
        {
            File dir = temp();
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            ManualExpiry expiry = new ManualExpiry();
            Recorder recorder = new Recorder();
            TestClock clock = new TestClock();
            Mac mac = new Mac(LOOPBACK_V4, "hold", null);
            StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
            try {
                stub.openRound(SESSION, deadline(clock), ROUTE);
                mac.handoff(SESSION, deadline(clock));
                PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                    () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
                controller.join(mac.invitation, "电脑");
                recorder.await(prompt());
                controller.confirm();
                recorder.await(status(CONFIRMING));
                equal(0, diskCount(dir), "nothing is written before both sides confirm");
                controller.close();
                int seen = recorder.count.get();
                mac.release();
                Thread.sleep(500L);
                recorder.drain();
                equal(seen, recorder.count.get(), "no callback after close before persistence");
                equal(0, diskCount(dir), "close before persistence saves nothing");
                equal(0, stub.requests.get(), "close before persistence enrolls nothing");
                check(!recorder.sawAnyStatus(SAVED_ENROLLING), "close before persistence never reports a saved pairing");
                check(mac.failure == null, "mac double failed");
            } finally {
                stub.close();
                mac.close();
                delete(dir);
            }
        }
    }

    /**
     * 假电脑在最终确认之后暂扣交接帧（VCER1）。配对写盘并重开可信记录确认已可信之后，
     * 取消、关闭或期限到点：通道立即关闭，不发登记请求，不留路由，已保存的设备保留。
     * action 取 cancel、close、deadline。
     */
    private static void withheldHandoff(String action) throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        TestClock clock = new TestClock();
        Mac mac = new Mac(LOOPBACK_V4, "enroll-withhold", null);
        StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
        try {
            stub.openRound(SESSION, deadline(clock), ROUTE);
            mac.handoff(SESSION, deadline(clock));
            PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
            controller.join(mac.invitation, "书房电脑");
            recorder.await(prompt());
            controller.confirm();

            // 写盘成功即提交：控制器已报「已保存」，电脑还扣着交接帧，通道仍然开着。
            recorder.await(status(SAVED_ENROLLING));
            mac.expect("final-sent");
            check(!mac.sawClose, "the channel is still open while the handoff frame is withheld");
            check(!mac.acked, "no handoff frame has been sent");
            // 重开可信记录：设备已在盘上且可信。
            DeviceKeyPublic macKey = DeviceKeyPublic.parse(mac.x963);
            TrustedPeers reopened = new TrustedPeers(dir);
            check(reopened.isTrusted(macKey), "the reopened store trusts the mac");
            equal(1, reopened.list().size(), "the reopened store has one record");
            equal("书房电脑", reopened.find(macKey).name(), "the reopened record keeps the name");
            equal(0, stub.requests.get(), "nothing is sent before the handoff frame arrives");
            check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route before the handoff frame arrives");

            long started = System.nanoTime();
            int seen = recorder.count.get();
            if (action.equals("cancel")) {
                controller.cancel();
                recorder.await(status(SAVED_CANCELLED));
                check(recorder.sawAnyStatus(SAVED_CANCELLING), "cancel is acknowledged");
            } else if (action.equals("close")) {
                controller.close();
            } else {
                // 期限任务已经开始执行、随后才被取消：仍按到期处理，但只停止登记。
                expiry.fireRegardless();
                recorder.await(status(SAVED_TIMEOUT));
            }
            mac.expect("channel-closed");
            check(mac.sawClose && mac.closeAt - started < 2_000_000_000L, "the channel is closed at once");
            check(!mac.acked, "no handoff frame is sent or acknowledged");
            Thread.sleep(300L);
            recorder.drain();
            equal(seen + (action.equals("close") ? 0 : 2), recorder.count.get(),
                "only the stop and the outcome are reported, nothing afterwards");
            equal(0, stub.requests.get(), "nothing is sent to the signaling service");
            check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route is left");
            TrustedPeers after = new TrustedPeers(dir);
            check(after.isTrusted(macKey), "the saved device is kept");
            equal(1, after.list().size(), "the saved record is kept");
            equal("书房电脑", after.find(macKey).name(), "the saved record keeps the name");
            check(!recorder.sawText(NOT_SAVED), "the saved pairing is never reported as unsaved");
            check(!recorder.sawAnyStatus(DONE), "a stopped enrollment never reports completion");
            if (!action.equals("close")) {
                PairingController.State last = recorder.last();
                check(!last.busy && last.peers.size() == 1, "idle with the saved device listed");
                equal(mac.id(), last.peers.get(0).id, "the listed device is the mac");
                controller.close();
            }
            check(mac.failure == null, "mac double failed");
        } finally {
            stub.close();
            mac.close();
            delete(dir);
        }
    }

    /** 移除后清理本地路由；清理失败不恢复信任；旧路由不随重新配对复活。 */
    private static void enrolledRemove() throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        TestClock clock = new TestClock();
        Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
        StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
        try {
            stub.openRound(SESSION, deadline(clock), ROUTE);
            mac.handoff(SESSION, deadline(clock));
            PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
            controller.join(mac.invitation, "书房电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(done(1));
            equal("PairedRouteStore[1 routes]", routeSummary(dir, backend), "one route before removal");
            PairingController.Peer selected = recorder.last().peers.get(0);
            PairingController.Availability availability = controller.lookup(selected, (address, route, signer) -> {
                check(route.equals(ROUTE), "lookup uses stored route");
                try {
                    signer.sign(Presence.Operation.LOOKUP, SESSION, clock.nowMs() + 5000);
                } catch (PresenceException error) { throw new AssertionError("lookup signature"); }
                try {
                    signer.sign(Presence.Operation.DIAL, SESSION, clock.nowMs() + 5000);
                    throw new AssertionError("cannot dial from list refresh");
                } catch (PresenceException expected) {}
                return PairingController.Availability.result(RendezvousClient.Kind.ONLINE,
                    clock.nowMs() + 1000, clock.nowMs());
            });
            check(availability.expires == clock.nowMs() + 1000, "authenticated lookup lease");
            check(PairingController.Availability.result(RendezvousClient.Kind.ONLINE, 10, 10)
                == PairingController.Availability.OFFLINE, "expired lease");
            check(PairingController.Availability.result(RendezvousClient.Kind.FAILED, 0, 10)
                == PairingController.Availability.UNKNOWN, "do not guess offline");
            check(PairingController.Availability.result(RendezvousClient.Kind.FAILED, RendezvousClient.Reason.REJECTED,
                0, 0, 10) == PairingController.Availability.UNAVAILABLE, "query rejection is not revocation");
            PairingController.Availability pending = PairingController.Availability.result(
                RendezvousClient.Kind.PENDING_CALL, RendezvousClient.Reason.NONE, 500, 300, 100);
            check(pending.expires == 300 && pending.afterExpiry(300).equals(PairingController.Availability.UNAVAILABLE.label),
                "pending status cannot outlive negotiation or imply an expired lease");
            check(PairingController.Availability.result(RendezvousClient.Kind.PENDING_CALL, RendezvousClient.Reason.NONE,
                200, 300, 100).expires == 200, "pending status cannot outlive lease");
            check(PairingController.Availability.result(RendezvousClient.Kind.PENDING_CALL, RendezvousClient.Reason.NONE,
                500, 300, 300) == PairingController.Availability.UNAVAILABLE, "reject late pending status");

            // 未知指纹：不动任何记录。
            controller.remove("0000");
            recorder.await(status("未找到这台电脑"));
            equal("PairedRouteStore[1 routes]", routeSummary(dir, backend), "unknown id keeps the route");

            controller.remove(mac.id());
            PairingController.State state = recorder.await(status(REMOVED));
            check(!state.busy && state.peers.isEmpty(), "removed state");
            equal(0, diskCount(dir), "the record is gone");
            equal("PairedRouteStore[0 routes]", routeSummary(dir, backend), "the local route is cleaned");
            check(controller.lookup(selected, (a, r, s) -> { throw new AssertionError("lookup after forget"); })
                == PairingController.Availability.INVALID, "stale lookup blocked");
            controller.close();

            // 同一把钥匙重新普通配对：旧路由不能复活。
            Mac again = new Mac(LOOPBACK_V4, "accept", mac.key);
            try {
                Recorder plain = new Recorder();
                PairingController next = controller(dir, plain, backend, new ManualExpiry(), again.port());
                next.join(again.invitation, "书房电脑");
                plain.await(prompt());
                next.confirm();
                plain.await(done(1));
                equal(1, diskCount(dir), "the new pairing is saved");
                equal(null, storedRoute(dir, backend, new TrustedPeers(dir).list().get(0), CONFIG),
                    "the old route does not come back with the new pairing");
                next.close();
                check(again.failure == null, "mac double failed");
            } finally {
                again.close();
            }
        } finally {
            stub.close();
            mac.close();
            delete(dir);
        }

        // 路由记录损坏：清理失败，只报告失败，不恢复信任。
        File broken = temp();
        DeviceKeyCheck.InMemoryBackend brokenBackend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry brokenExpiry = new ManualExpiry();
        Recorder brokenRecorder = new Recorder();
        TestClock brokenClock = new TestClock();
        Mac brokenMac = new Mac(LOOPBACK_V4, "enroll", null);
        StubV1 brokenStub = new StubV1(brokenClock, DeviceKeyPublic.parse(brokenMac.x963), brokenBackend);
        try {
            brokenStub.openRound(SESSION, deadline(brokenClock), ROUTE);
            brokenMac.handoff(SESSION, deadline(brokenClock));
            PairingController controller = configured(broken, brokenRecorder, brokenBackend, brokenExpiry,
                brokenMac.port(), () -> CONFIG.getBytes(StandardCharsets.US_ASCII), brokenStub, brokenClock);
            controller.join(brokenMac.invitation, "书房电脑");
            brokenRecorder.await(prompt());
            controller.confirm();
            brokenRecorder.await(done(1));
            Files.write(new File(broken, PairedRouteStore.FILE_NAME).toPath(),
                "broken".getBytes(StandardCharsets.US_ASCII));
            controller.remove(brokenMac.id());
            PairingController.State state = brokenRecorder.await(status(REMOVED_ROUTE_LEFT));
            check(state.peers.isEmpty(), "failed cleanup still removes the peer");
            equal(0, diskCount(broken), "failed cleanup keeps the record removed");
            check(Arrays.equals("broken".getBytes(StandardCharsets.US_ASCII),
                Files.readAllBytes(new File(broken, PairedRouteStore.FILE_NAME).toPath())),
                "failed cleanup leaves the damaged file untouched");
            controller.refresh();
            settle(brokenRecorder);
            check(brokenRecorder.last().peers.isEmpty(), "refresh does not bring the peer back");
            equal(0, diskCount(broken), "failed cleanup never restores trust");
            controller.close();
            check(brokenMac.failure == null, "mac double failed");
        } finally {
            brokenStub.close();
            brokenMac.close();
            delete(broken);
        }

        // 登记期间（路由应答还在路上）移除这台电脑：路由不保留，移除结果不被说成已保存。
        File during = temp();
        DeviceKeyCheck.InMemoryBackend duringBackend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry duringExpiry = new ManualExpiry();
        Recorder duringRecorder = new Recorder();
        TestClock duringClock = new TestClock();
        Mac duringMac = new Mac(LOOPBACK_V4, "enroll", null);
        StubV1 duringStub = new StubV1(duringClock, DeviceKeyPublic.parse(duringMac.x963), duringBackend);
        try {
            duringStub.openRound(SESSION, deadline(duringClock), ROUTE);
            duringStub.holdSession = SESSION;
            duringStub.hold = new CountDownLatch(1);
            duringMac.handoff(SESSION, deadline(duringClock));
            PairingController controller = configured(during, duringRecorder, duringBackend, duringExpiry,
                duringMac.port(), () -> CONFIG.getBytes(StandardCharsets.US_ASCII), duringStub, duringClock);
            controller.join(duringMac.invitation, "书房电脑");
            duringRecorder.await(prompt());
            controller.confirm();
            awaitTrue(() -> duringStub.holding, "the route response is held");
            controller.remove(duringMac.id());
            duringRecorder.await(status(REMOVED));
            duringStub.hold.countDown();
            PairingController.State state = duringRecorder.await(status(RECORD_CHANGED));
            check(!state.busy && state.peers.isEmpty(), "removal during enrollment: the peer stays removed");
            equal(0, diskCount(during), "removal during enrollment: the record stays removed");
            check(!new File(during, PairedRouteStore.FILE_NAME).exists(),
                "removal during enrollment: no route is kept for a removed peer");
            check(!duringRecorder.sawText(NOT_SAVED),
                "removal during enrollment: the saved pairing is never reported as unsaved");
            controller.close();
            check(duringMac.failure == null, "mac double failed");
        } finally {
            duringStub.close();
            duringMac.close();
            delete(during);
        }
    }

    /** 撤回路由只动本轮这一代配对的记录。 */
    private static void routeUndo() throws Exception {
        File dir = temp();
        try {
            DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
            DeviceKey key = new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend));
            DeviceKeyPublic own = key.create();
            TrustedPeers store = new TrustedPeers(dir);
            DeviceKeyPublic first = DeviceKeyPublic.parse(
                DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic()));
            DeviceKeyPublic second = DeviceKeyPublic.parse(
                DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) softwareKey().getPublic()));
            TrustedPeers.Peer one = store.pair(first, "A", 1000L);
            TrustedPeers.Peer two = store.pair(second, "B", 2000L);
            String routeA = hex(random(32));
            String routeB = hex(random(32));

            // 别的记录、别的端点：不动。
            saveRoute(dir, key, own, one, CONFIG, routeA);
            saveRoute(dir, key, own, two, CONFIG, routeB);
            check(PairingController.dropRoute(dir, key, own.x963(), one, CONFIG, routeA),
                "withdrawing this round's route succeeds");
            equal("PairedRouteStore[1 routes]", routeSummary(dir, backend), "only this round's route is removed");
            equal(routeB, loadRoute(dir, key, own, two, CONFIG), "the other route stays");

            // 同一代配对、但路由已由别处更新：不碰。
            saveRoute(dir, key, own, one, CONFIG, routeB);
            check(PairingController.dropRoute(dir, key, own.x963(), one, CONFIG, routeA),
                "a stale route value is not withdrawn");
            equal(routeB, loadRoute(dir, key, own, one, CONFIG), "a newer route for the same pairing is kept");

            // 同一把钥匙后来重新配对：旧轮次的撤回不能删掉新路由。
            TrustedPeers reopened = new TrustedPeers(dir);
            reopened.revoke(first, 3000L);
            TrustedPeers.Peer renewed = reopened.repair(first, "A2", 4000L);
            saveRoute(dir, key, own, renewed, CONFIG, routeA);
            check(PairingController.dropRoute(dir, key, own.x963(), one, CONFIG, routeA),
                "withdrawing an older round succeeds");
            equal(routeA, loadRoute(dir, key, own, renewed, CONFIG), "the newer generation's route is intact");
            equal("A2", new TrustedPeers(dir).find(first).name(), "the newer record is intact");

            // 对端已忘记：残留记录不可用，直接清掉。
            new TrustedPeers(dir).forget(second);
            check(PairingController.dropRoute(dir, key, own.x963(), two, CONFIG, routeB),
                "withdrawing for a forgotten peer succeeds");
            equal("PairedRouteStore[1 routes]", routeSummary(dir, backend), "the forgotten peer's route is removed");

            // 记录读不出时只报告失败，不改文件。
            byte[] content = Files.readAllBytes(new File(dir, PairedRouteStore.FILE_NAME).toPath());
            Files.write(new File(dir, PairedRouteStore.FILE_NAME).toPath(),
                "broken".getBytes(StandardCharsets.US_ASCII));
            check(!PairingController.dropRoute(dir, key, own.x963(), one, CONFIG, routeA),
                "withdrawal reports failure on an unreadable route record");
            check(Arrays.equals("broken".getBytes(StandardCharsets.US_ASCII),
                Files.readAllBytes(new File(dir, PairedRouteStore.FILE_NAME).toPath())),
                "unreadable route record is untouched");
            Files.write(new File(dir, PairedRouteStore.FILE_NAME).toPath(), content);
        } finally {
            delete(dir);
        }
    }

    /** 重入：旧一轮的结局先于新一轮的提示；旧一轮的结果不会盖住新一轮。 */
    private static void reentryOrder() throws Exception {
        File dir = temp();
        DeviceKeyCheck.InMemoryBackend backend = new DeviceKeyCheck.InMemoryBackend();
        ManualExpiry expiry = new ManualExpiry();
        Recorder recorder = new Recorder();
        TestClock clock = new TestClock();
        // 同一台电脑先后两轮：第一轮保存但登记被拒，第二轮因已在列表中而结束。
        Mac mac = new Mac(LOOPBACK_V4, "enroll", null);
        StubV1 stub = new StubV1(clock, DeviceKeyPublic.parse(mac.x963), backend);
        try {
            mac.serve(2);
            stub.openRound(SESSION, deadline(clock), ROUTE);
            stub.override = body -> Reply.status(400, "{\"error\":\"rejected\"}");
            mac.handoff(SESSION, deadline(clock));
            PairingController controller = configured(dir, recorder, backend, expiry, mac.port(),
                () -> CONFIG.getBytes(StandardCharsets.US_ASCII), stub, clock);
            controller.join(mac.invitation, "书房电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(SAVED_NO_ROUTE));
            int oldOutcome = recorder.indexOfStatus(SAVED_NO_ROUTE);

            // 上一轮刚结束就发起下一轮：旧一轮的结局排在新一轮的第一个状态之前，且只出现一次。
            controller.join(mac.invitation, "书房电脑");
            recorder.await(prompt());
            controller.confirm();
            recorder.await(status(ALREADY_PAIRED));
            settle(recorder);
            int lastOld = recorder.lastIndexOfStatus(SAVED_NO_ROUTE);
            int firstNewBusy = -1;
            synchronized (recorder.seen) {
                for (int index = oldOutcome + 1; index < recorder.seen.size(); index++) {
                    if (recorder.seen.get(index).busy) {
                        firstNewBusy = index;
                        break;
                    }
                }
            }
            check(oldOutcome >= 0 && firstNewBusy > oldOutcome, "the new round reports a busy state after the old outcome");
            check(lastOld == oldOutcome, "the old round reports its outcome once, before the new round");
            equal(ALREADY_PAIRED, recorder.last().status, "the new round ends with its own outcome");
            equal(1, diskCount(dir), "only the first pairing is saved");
            equal(1, stub.requests.get(), "the second round never enrolls");
            check(!new File(dir, PairedRouteStore.FILE_NAME).exists(), "no route from either round");
            controller.close();
            check(mac.failure == null, "mac double failed");
        } finally {
            stub.close();
            mac.close();
            delete(dir);
        }
    }

    private static void saveRoute(File dir, DeviceKey key, DeviceKeyPublic own, TrustedPeers.Peer peer,
                                  String endpoint, String route) throws Exception {
        TrustedPeers peers = new TrustedPeers(dir);
        new PairedRouteStore(dir, key, own.x963(), peers).save(Presence.target(key, own.x963(), peers,
            peer.fingerprintHex(), peer.publicKey().x963(), peer.pairedAtMs()), endpoint, route);
    }

    private static String loadRoute(File dir, DeviceKey key, DeviceKeyPublic own, TrustedPeers.Peer peer,
                                    String endpoint) throws Exception {
        TrustedPeers peers = new TrustedPeers(dir);
        return new PairedRouteStore(dir, key, own.x963(), peers).load(Presence.target(key, own.x963(), peers,
            peer.fingerprintHex(), peer.publicKey().x963(), peer.pairedAtMs()), endpoint);
    }

    private static PairingController configured(File dir, Recorder recorder,
                                                DeviceKeyCheck.InMemoryBackend backend, ManualExpiry expiry,
                                                int port, PairingController.EndpointSource source, StubV1 stub,
                                                Presence.Clock clock) {
        return configured(dir, recorder, backend, expiry, port, source, stub, clock, 10000);
    }

    private static PairingController configured(File dir, Recorder recorder,
                                                DeviceKeyCheck.InMemoryBackend backend, ManualExpiry expiry,
                                                int port, PairingController.EndpointSource source, StubV1 stub,
                                                Presence.Clock clock, int readTimeoutMs) {
        return configured(dir, recorder, backend, expiry, port, source, clock, readTimeoutMs,
            (endpoint, directory, key, localPublicKey, peers, clockArg) ->
                new RouteEnrollment(stub.url(), true, endpoint, directory, key, localPublicKey, peers, clockArg));
    }

    private static PairingController configured(File dir, Recorder recorder,
                                                DeviceKeyCheck.InMemoryBackend backend, ManualExpiry expiry,
                                                int port, PairingController.EndpointSource source,
                                                Presence.Clock clock,
                                                PairingController.EnrollmentSource enrollments) {
        return configured(dir, recorder, backend, expiry, port, source, clock, 10000, enrollments);
    }

    private static PairingController configured(File dir, Recorder recorder,
                                                DeviceKeyCheck.InMemoryBackend backend, ManualExpiry expiry,
                                                int port, PairingController.EndpointSource source,
                                                Presence.Clock clock, int readTimeoutMs,
                                                PairingController.EnrollmentSource enrollments) {
        return new PairingController(dir, recorder,
            () -> new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend)),
            () -> PairingTransport.loopbackForTest(3000, 5000, readTimeoutMs), expiry, port, source, enrollments,
            clock);
    }

    private static long deadline(TestClock clock) {
        return clock.value + PairingSession.ENROLL_TTL_MS;
    }

    private static String storedRoute(File dir, DeviceKeyCheck.InMemoryBackend backend, TrustedPeers.Peer saved,
                                      String endpoint) throws Exception {
        DeviceKey key = new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend));
        DeviceKeyPublic own = key.load();
        return loadRoute(dir, key, own, saved, endpoint);
    }

    private static String routeSummary(File dir, DeviceKeyCheck.InMemoryBackend backend) throws Exception {
        DeviceKey key = new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend));
        DeviceKeyPublic own = key.load();
        return new PairedRouteStore(dir, key, own.x963(), new TrustedPeers(dir)).toString();
    }

    private static boolean onDisk(File dir, int count) {
        try {
            return diskCount(dir) == count;
        } catch (TrustedPeersException error) {
            return false;
        }
    }

    private static void awaitTrue(java.util.function.BooleanSupplier condition, String label)
            throws InterruptedException {
        long until = System.currentTimeMillis() + WAIT_MS;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > until) throw new AssertionError("timed out waiting for " + label);
            Thread.sleep(10L);
        }
    }

    /** 注入时钟：固定在测试开始时，不随真实时间前进。 */
    private static final class TestClock implements Presence.Clock {
        volatile long value = 1_700_000_000_000L;

        @Override
        public long nowMs() {
            return value;
        }
    }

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

        static Reply status(int status, String json) {
            return new Reply(status, json);
        }
    }

    /**
     * 回环 /v1 替身：按 direct/enrollment.js 的 agree、poll 验签并应答。轮次由测试打开；
     * macAgreed 表示电脑一侧是否已同意；override 可以让请求直接被拒绝；holdSession 让 poll 的
     * 路由应答停在 hold 上，直到测试放行。不打印会话号、路由、指纹或请求体。
     */
    private static final class StubV1 implements Closeable {
        private final ServerSocket server;
        private final Thread thread;
        private final Presence.Clock clock;
        private final DeviceKeyPublic mac;
        private final DeviceKeyCheck.InMemoryBackend backend;
        /** session → {期限, 手机是否已同意, 路由}。 */
        private final Map<String, Object[]> rounds = new ConcurrentHashMap<String, Object[]>();
        final AtomicInteger requests = new AtomicInteger();
        final AtomicInteger agrees = new AtomicInteger();
        final AtomicInteger polls = new AtomicInteger();
        volatile boolean macAgreed = true;
        volatile Function<byte[], Reply> override;
        volatile String holdSession;
        volatile CountDownLatch hold;
        volatile boolean holding;
        private volatile boolean closed;

        StubV1(Presence.Clock clock, DeviceKeyPublic mac, DeviceKeyCheck.InMemoryBackend backend)
                throws IOException {
            this.clock = clock;
            this.mac = mac;
            this.backend = backend;
            server = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::serve, "vcypc-enroll-stub");
            thread.setDaemon(true);
            thread.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getLocalPort() + "/v1";
        }

        void openRound(String session, long expiresAt, String route) {
            rounds.put(session, new Object[] {expiresAt, Boolean.FALSE, route});
        }

        @Override
        public void close() {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
                // 测试结束。
            }
        }

        private void serve() {
            while (!closed) {
                final Socket socket;
                try {
                    socket = server.accept();
                } catch (IOException closed) {
                    return;
                }
                Thread worker = new Thread(() -> handle(socket), "vcypc-enroll-stub-conn");
                worker.setDaemon(true);
                worker.start();
            }
        }

        private void handle(Socket socket) {
            try (Socket client = socket) {
                client.setSoTimeout(10000);
                byte[] body = readRequest(client.getInputStream());
                requests.incrementAndGet();
                Reply reply = override == null ? null : override.apply(body);
                if (reply == null) reply = dispatch(body);
                OutputStream output = client.getOutputStream();
                byte[] content = reply.json.getBytes(StandardCharsets.UTF_8);
                StringBuilder head = new StringBuilder("HTTP/1.1 ").append(reply.status)
                    .append(reply.status == 200 ? " OK" : " Error").append("\r\nContent-Type: application/json\r\n")
                    .append("Content-Length: ").append(content.length).append("\r\nConnection: close\r\n\r\n");
                output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
                output.write(content);
                output.flush();
            } catch (Exception ignored) {
                // 对端提前关闭或测试结束。
            }
        }

        private static byte[] readRequest(InputStream input) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            while (matched < 4) {
                int value = input.read();
                if (value < 0) throw new IOException();
                head.write(value);
                char expected = matched % 2 == 0 ? '\r' : '\n';
                matched = value == expected ? matched + 1 : (value == '\r' ? 1 : 0);
                if (head.size() > 16384) throw new IOException();
            }
            String[] lines = new String(head.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n");
            int size = 0;
            for (int index = 1; index < lines.length; index++) {
                int colon = lines[index].indexOf(':');
                if (colon > 0 && lines[index].substring(0, colon).trim().toLowerCase(Locale.US)
                    .equals("content-length")) {
                    size = Integer.parseInt(lines[index].substring(colon + 1).trim());
                }
            }
            if (size < 0 || size > 262144) throw new IOException();
            byte[] body = new byte[size];
            new DataInputStream(input).readFully(body);
            return body;
        }

        @SuppressWarnings("unchecked")
        private Reply dispatch(byte[] body) throws Exception {
            Map<String, Object> root = (Map<String, Object>) RendezvousWire.parseAny(body);
            RendezvousWire.fields(root, "op", "packet");
            String op = RendezvousWire.string(root, "op");
            if (!"enroll-agree".equals(op) && !"enroll-poll".equals(op)) return rejected();
            Map<String, Object> packet = RendezvousWire.fields(RendezvousWire.value(root, "packet"),
                "protocol", "session", "role", "expiresAt", "signature", "message");
            String session = RendezvousWire.string(packet, "session");
            long expiresAt = RendezvousWire.integer(packet, "expiresAt");
            byte[] signature = RendezvousWire.unbase64(RendezvousWire.string(packet, "signature"));
            byte[] message = RendezvousWire.unbase64(RendezvousWire.string(packet, "message"));
            if (!"vcdirect/1".equals(RendezvousWire.string(packet, "protocol"))
                || !"phone".equals(RendezvousWire.string(packet, "role"))) {
                return rejected();
            }
            if (expiresAt <= clock.nowMs()) return rejected();
            Object[] round = rounds.get(session);
            if (round == null || (Long) round[0] != expiresAt) return rejected();
            boolean agree = "enroll-agree".equals(op);
            String expected = "vcdirect-enroll/1/" + (agree ? "agree" : "poll");
            if (!Arrays.equals(message, expected.getBytes(StandardCharsets.US_ASCII))) return rejected();
            if (!verify(session, expiresAt, message, signature)) return rejected();
            synchronized (round) {
                boolean agreed = (Boolean) round[1];
                if (agree) {
                    agrees.incrementAndGet();
                    if (agreed) return rejected();
                    round[1] = Boolean.TRUE;
                    return Reply.ok("{\"agreed\":true,\"complete\":" + macAgreed + "}");
                }
                polls.incrementAndGet();
                if (!agreed) return rejected();
            }
            if (!macAgreed) return Reply.ok("{\"pending\":true}");
            if (session.equals(holdSession)) {
                CountDownLatch latch = hold;
                if (latch != null) {
                    holding = true;
                    latch.await(WAIT_MS, TimeUnit.MILLISECONDS);
                    holding = false;
                }
            }
            return Reply.ok("{\"route\":\"" + round[2] + "\"}");
        }

        /** 独立于被测代码的 vcdirect-sig/1 编码，按 direct/signed-session.js 的字段顺序重写一遍。 */
        private boolean verify(String session, long expiresAt, byte[] message, byte[] signature)
                throws Exception {
            DeviceKeyPublic phone = DeviceKeyPublic.parse(backend.publicKey(tag()).x963());
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            field(out, "vcdirect-sig/1".getBytes(StandardCharsets.US_ASCII));
            field(out, "vcdirect/1".getBytes(StandardCharsets.US_ASCII));
            field(out, "phone".getBytes(StandardCharsets.US_ASCII));
            field(out, mac.fingerprint());
            field(out, phone.fingerprint());
            field(out, session.getBytes(StandardCharsets.US_ASCII));
            out.writeLong(expiresAt);
            field(out, message);
            return phone.verify(signature, bytes.toByteArray());
        }

        private static void field(DataOutputStream out, byte[] value) throws IOException {
            out.writeInt(value.length);
            out.write(value);
        }

        private static Reply rejected() {
            return Reply.status(400, "{\"error\":\"rejected\"}");
        }
    }

    // MARK: - 合成电脑（Mac 角色，仅用于回环测试）

    /**
     * 模式：
     *   accept        收到 reveal 后立即发 accept，再等手机的 accept。
     *   hold          先等手机的 accept，收到 release() 后才发 accept。
     *   late          不等手机，收到 release() 后直接发 accept（用于迟到的 accept）。
     *   reject-after  等到手机的 accept 后发 reject。
     *   reject-early  发完 invite 立即发 reject。
     *   reject-on-release   收到 release() 后发 reject（手机还在等待本机确认）。
     *   hangup-on-release   收到 release() 后直接断开连接。
     *   accept-on-release   收到 release() 后立即发 accept。
     *   reject-now     收到 reveal 后立即发 reject，不等 release()（mac-declines 立即拒绝）。
     *   accept-then-hangup   立即发 accept，收到 release() 后断开（手机还在等待本机确认）。
     *   accept-then-reject   立即发 accept，收到 release() 后发 reject。
     *   accept-then-close    立即发 accept，完成最终确认后立即关闭（双方确认后的正常断开）。
     *   hold-then-close      等到手机的 accept，收到 release() 后发 accept 并在最终确认后关闭。
     *   mute          只完成通道认证，之后不发任何消息，直到连接关闭。
     *   enroll        同 accept，最终确认后发一帧 VCER1 交接帧并核对 VCACK1。
     *   enroll-withhold   同 enroll，但最终确认后暂扣交接帧，一直读到手机关闭通道为止。
     */
    private static final class Mac implements Closeable {
        final ServerSocket server;
        final KeyPair key;
        final byte[] x963;
        final String invitation;
        final BlockingQueue<String> codes = new LinkedBlockingQueue<String>();
        final BlockingQueue<String> events = new LinkedBlockingQueue<String>();
        final CountDownLatch release = new CountDownLatch(1);
        volatile String ticketSession;
        volatile long ticketDeadline;
        volatile boolean acked;
        /** enroll-withhold：观察到手机关闭通道的时刻（纳秒），以及是否观察到。 */
        volatile boolean sawClose;
        volatile long closeAt;
        volatile boolean connected;
        volatile Throwable failure;
        private final String mode;
        private int connections = 1;
        private final byte[] transportKey = new byte[32];
        private final SecureRandom rng = new SecureRandom();
        private final Thread thread;
        private volatile Socket socket;

        Mac(String address, String mode, KeyPair reuse) throws Exception {
            this.mode = mode;
            byte[] literal = address.indexOf(':') >= 0 ? loopbackV6() : new byte[] {127, 0, 0, 1};
            server = new ServerSocket(0, 4, InetAddress.getByAddress(literal));
            server.setSoTimeout((int) WAIT_MS);
            key = reuse != null ? reuse : softwareKey();
            x963 = DeviceKeyCheck.InMemoryBackend.x963((ECPublicKey) key.getPublic());
            rng.nextBytes(transportKey);
            invitation = "VCP2|" + address + "|" + base64(transportKey);
            thread = new Thread(this::serve, "synthetic-mac");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        String id() {
            return hex(DeviceKeyPublic.sha256(x963));
        }

        void release() {
            release.countDown();
        }

        /** 依次接受这么多次连接；每次都重新走一遍握手。 */
        void serve(int count) {
            connections = count;
        }

        /** 最终确认之后要发出的登记交接帧：VCER1|会话|期限。 */
        void handoff(String session, long deadline) {
            ticketSession = session;
            ticketDeadline = deadline;
        }

        String takeCode() throws InterruptedException {
            String code = codes.poll(WAIT_MS, TimeUnit.MILLISECONDS);
            if (code == null) throw new AssertionError("mac produced no code");
            return code;
        }

        void expect(String event) throws InterruptedException {
            long deadline = System.currentTimeMillis() + WAIT_MS;
            while (true) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) throw new AssertionError("mac event not seen: " + event);
                String seen = events.poll(remaining, TimeUnit.MILLISECONDS);
                if (event.equals(seen)) return;
                if ("failed".equals(seen)) throw new AssertionError("mac double failed");
            }
        }

        @Override
        public void close() {
            try {
                server.close();
            } catch (IOException ignored) {
                // 测试结束。
            }
            Socket open = socket;
            if (open != null) {
                try {
                    open.close();
                } catch (IOException ignored) {
                    // 测试结束。
                }
            }
            thread.interrupt();
        }

        private void serve() {
            try {
                for (int round = 0; round < connections; round++) {
                    macAccept = null;
                    phoneAccept = null;
                    Socket accepted = server.accept();
                    socket = accepted;
                    connected = true;
                    accepted.setTcpNoDelay(true);
                    accepted.setSoTimeout((int) WAIT_MS);
                    MacFraming framing = new MacFraming(accepted, rng);
                    byte[] bootstrap = Direct.Framing.hkdf(transportKey, new byte[32],
                        "VideoCallYourPC/pair/2/bootstrap");
                    framing.useKey(bootstrap);
                    byte[] challenge = new byte[32];
                    rng.nextBytes(challenge);
                    framing.send(challenge);
                    byte[] transcript = framing.read(64, 64);
                    if (!MessageDigest.isEqual(Arrays.copyOfRange(transcript, 0, 32), challenge)) {
                        throw new IllegalStateException("challenge mismatch");
                    }
                    framing.send(Arrays.copyOfRange(transcript, 32, 64));
                    framing.useKey(Direct.Framing.hkdf(bootstrap, transcript, "VideoCallYourPC/pair/2/session"));
                    if (mode.equals("mute")) {
                        events.offer("muted");
                        framing.read(1, 1024);
                        throw new IOException("closed");
                    }
                    handshake(accepted, framing);
                }
            } catch (IOException closed) {
                events.offer("closed");
            } catch (Throwable error) {
                failure = error;
                events.offer("failed");
            }
        }

        private void handshake(Socket accepted, MacFraming framing) throws Exception {
            String pairing = "pair-" + hex(random(8));
            byte[] nonce = random(32);
            byte[] commitment = PairingWire.commitment(PairingWire.PROTOCOL, pairing, PairingWire.Role.MAC, x963, nonce);
            byte[] head = PairingWire.zeroHead();
            byte[] invite = signed(pairing, PairingWire.Step.INVITE, commitment, null, head);
            head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(invite)));
            framing.send(invite);
            if (mode.equals("reject-early")) {
                framing.send(signed(pairing, PairingWire.Step.REJECT, commitment, null, head));
                drain(framing);
                return;
            }

            PairingWire.Message offer = receive(framing);
            require(offer, PairingWire.Step.OFFER, head);
            byte[] phoneKey = offer.key();
            byte[] phoneCommitment = offer.commitment();
            head = PairingWire.transcript(head, PairingWire.signingInput(offer));
            byte[] answer = signed(pairing, PairingWire.Step.ANSWER, commitment, nonce, head);
            framing.send(answer);
            head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(answer)));

            PairingWire.Message reveal = receive(framing);
            require(reveal, PairingWire.Step.REVEAL, head);
            byte[] phoneNonce = reveal.nonce();
            if (!Arrays.equals(PairingWire.commitment(PairingWire.PROTOCOL, pairing, PairingWire.Role.PHONE,
                phoneKey, phoneNonce), phoneCommitment)) {
                throw new IllegalStateException("phone commitment");
            }
            head = PairingWire.transcript(head, PairingWire.signingInput(reveal));
            codes.offer(PairingWire.checkCode(PairingWire.PROTOCOL, pairing, x963, phoneKey, commitment,
                phoneCommitment, nonce, phoneNonce, head));

            if (mode.equals("accept") || mode.equals("enroll") || mode.equals("enroll-withhold")) {
                framing.send(signed(pairing, PairingWire.Step.ACCEPT, commitment, null, head));
            } else if (mode.equals("reject-now")) {
                framing.send(signed(pairing, PairingWire.Step.REJECT, commitment, null, head));
            } else if (mode.equals("accept-then-hangup") || mode.equals("accept-then-reject")
                    || mode.equals("accept-then-close")) {
                framing.send(signed(pairing, PairingWire.Step.ACCEPT, commitment, null, head));
                events.offer("accept-sent");
                if (mode.equals("accept-then-close")) {
                    require(receive(framing), PairingWire.Step.ACCEPT, head);
                    events.offer("phone-accepted");
                    finish(framing);
                    accepted.close();
                    return;
                }
                awaitRelease();
                if (mode.equals("accept-then-hangup")) {
                    accepted.close();
                    return;
                }
                framing.send(signed(pairing, PairingWire.Step.REJECT, commitment, null, head));
            } else if (mode.equals("hold-then-close")) {
                require(receive(framing), PairingWire.Step.ACCEPT, head);
                events.offer("phone-accepted");
                awaitRelease();
                framing.send(signed(pairing, PairingWire.Step.ACCEPT, commitment, null, head));
                finish(framing);
                accepted.close();
                return;
            } else if (mode.equals("hold") || mode.equals("reject-after")) {
                require(receive(framing), PairingWire.Step.ACCEPT, head);
                events.offer("phone-accepted");
                awaitRelease();
                framing.send(signed(pairing,
                    mode.equals("hold") ? PairingWire.Step.ACCEPT : PairingWire.Step.REJECT, commitment, null, head));
            } else if (mode.equals("reject-on-release") || mode.equals("hangup-on-release")
                    || mode.equals("accept-on-release")) {
                awaitRelease();
                if (mode.equals("hangup-on-release")) {
                    accepted.close();
                    return;
                }
                framing.send(signed(pairing,
                    mode.equals("accept-on-release") ? PairingWire.Step.ACCEPT : PairingWire.Step.REJECT,
                    commitment, null, head));
            } else if (mode.equals("late")) {
                awaitRelease();
                // 先收下手机已经发出的拒绝，再发出迟到的 accept。
                accepted.setSoTimeout(500);
                try {
                    while (true) note(receive(framing));
                } catch (java.net.SocketTimeoutException nothingPending) {
                    // 没有待收的消息。
                }
                accepted.setSoTimeout((int) WAIT_MS);
                try {
                    framing.send(signed(pairing, PairingWire.Step.ACCEPT, commitment, null, head));
                } catch (IOException alreadyClosed) {
                    // 手机已关闭通道。
                }
            } else {
                throw new IllegalStateException("unknown mode");
            }
            drain(framing);
        }

        private void awaitRelease() throws InterruptedException {
            if (!release.await(WAIT_MS, TimeUnit.MILLISECONDS)) throw new IllegalStateException("not released");
        }

        private byte[] macAccept, phoneAccept;

        private void finish(MacFraming framing) throws Exception {
            framing.send(MacConfirmation.reply(key,macAccept,phoneAccept,framing.read(1,1024)));
        }

        private void drain(MacFraming framing) throws Exception {
            if (macAccept != null) {
                if (phoneAccept == null) note(receive(framing));
                if (phoneAccept != null) {
                    finish(framing);
                    if (mode.equals("enroll")) {
                        handoff(framing);
                        return;
                    }
                    if (mode.equals("enroll-withhold")) {
                        events.offer("final-sent");
                        // 暂扣交接帧：不发任何帧，只等手机关闭通道。
                        try {
                            framing.read(1, 1024);
                            events.offer("unexpected-frame");
                        } catch (java.net.SocketTimeoutException stillOpen) {
                            events.offer("withhold-timeout");
                        } catch (java.io.EOFException | java.net.SocketException closed) {
                            sawClose = true;
                            closeAt = System.nanoTime();
                            events.offer("channel-closed");
                        }
                        return;
                    }
                }
            }
            while (true) note(receive(framing));
        }

        /** 发交接帧并核对回执；手机提前关闭时这里按连接中断收场，不算电脑侧失败。 */
        private void handoff(MacFraming framing) throws Exception {
            if (ticketSession == null) throw new IllegalStateException("no handoff frame configured");
            byte[] ticket = ("VCER1|" + ticketSession + "|" + ticketDeadline)
                .getBytes(StandardCharsets.US_ASCII);
            framing.send(ticket);
            events.offer("ticket-sent");
            MacConfirmation.checkAck(ticket, framing.read(1, 1024));
            acked = true;
            events.offer("acked");
        }

        private void note(PairingWire.Message message) {
            if (message.role() != PairingWire.Role.PHONE) throw new IllegalStateException("unexpected role");
            if (message.step() == PairingWire.Step.ACCEPT) events.offer("phone-accepted");
            else if (message.step() == PairingWire.Step.REJECT) events.offer("rejected");
        }

        private PairingWire.Message receive(MacFraming framing) throws Exception {
            PairingWire.Message message = PairingWire.decode(framing.read(1, 1024));
            if (!PairingWire.verify(message)) throw new IllegalStateException("bad signature");
            if (message.step() == PairingWire.Step.ACCEPT) phoneAccept = PairingWire.encode(message);
            return message;
        }

        private void require(PairingWire.Message message, PairingWire.Step step, byte[] head) {
            if (message.role() != PairingWire.Role.PHONE || message.step() != step
                    || !PairingWire.sameBytes(message.previous(), head)
                    || PairingWire.sameBytes(message.key(), x963)) {
                throw new IllegalStateException("unexpected message");
            }
        }

        private byte[] signed(String pairing, PairingWire.Step step, byte[] commitment, byte[] nonce, byte[] previous)
                throws Exception {
            PairingWire.Message unsigned = new PairingWire.Message(PairingWire.PROTOCOL, pairing,
                PairingWire.Role.MAC, step, x963, commitment, nonce, previous, null);
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(key.getPrivate());
            signer.update(PairingWire.signingInput(unsigned));
            byte[] signed = PairingWire.encode(unsigned.withSignature(signer.sign()));
            if (step == PairingWire.Step.ACCEPT) macAccept = signed;
            return signed;
        }
    }

    /**
     * 电脑角色的加密分帧，只用于本测试。线格式与 Direct.Framing 相同，方向位按发送方角色区分：
     * 电脑发出为 1，手机发出为 0（Direct.Framing 固定按手机角色工作）。
     */
    private static final class MacFraming {
        private final SecureRandom rng;
        private final java.io.DataInputStream input;
        private final java.io.DataOutputStream output;
        private byte[] key;
        private long sent;
        private long received;

        MacFraming(Socket socket, SecureRandom rng) throws IOException {
            this.rng = rng;
            this.input = new java.io.DataInputStream(socket.getInputStream());
            this.output = new java.io.DataOutputStream(socket.getOutputStream());
        }

        void useKey(byte[] key) {
            this.key = key.clone();
        }

        private javax.crypto.Cipher cipher(int mode, byte[] nonce) throws java.security.GeneralSecurityException {
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new javax.crypto.spec.SecretKeySpec(key, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, nonce));
            boolean incoming = mode == javax.crypto.Cipher.DECRYPT_MODE;
            cipher.updateAAD(java.nio.ByteBuffer.allocate(10).put((byte) 1).put((byte) (incoming ? 0 : 1))
                .putLong(incoming ? received++ : sent++).array());
            return cipher;
        }

        byte[] read(int min, int max) throws IOException {
            int size = input.readInt();
            if (size < min + 28 || size > max + 28) throw new IOException();
            byte[] nonce = new byte[12];
            byte[] data = new byte[size - 12];
            input.readFully(nonce);
            input.readFully(data);
            try {
                return cipher(javax.crypto.Cipher.DECRYPT_MODE, nonce).doFinal(data);
            } catch (java.security.GeneralSecurityException | RuntimeException error) {
                throw new IOException();
            }
        }

        void send(byte[] bytes) throws IOException {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            byte[] data;
            try {
                data = cipher(javax.crypto.Cipher.ENCRYPT_MODE, nonce).doFinal(bytes);
            } catch (java.security.GeneralSecurityException error) {
                throw new IOException();
            }
            output.writeInt(12 + data.length);
            output.write(nonce);
            output.write(data);
            output.flush();
        }
    }

    // MARK: - 工具

    private static PairingController controller(File dir, Recorder recorder, DeviceKeyCheck.InMemoryBackend backend,
                                                ManualExpiry expiry, int port) {
        return new PairingController(dir, recorder,
            () -> new DeviceKey(PairingController.IDENTITY_LABEL, new DeviceKeyService(backend)),
            () -> PairingTransport.loopbackForTest(3000, 5000, 10000), expiry, port);
    }

    private static int diskCount(File dir) throws TrustedPeersException {
        return new TrustedPeers(dir).list().size();
    }

    private static byte[] tag() throws DeviceKeyException {
        return DeviceKeyLabel.tag(PairingController.IDENTITY_LABEL);
    }

    private static boolean markerMatches(File dir, DeviceKeyCheck.InMemoryBackend backend) throws Exception {
        byte[] fingerprint = backend.publicKey(tag()).fingerprint();
        return Arrays.equals(markerFor(hex(fingerprint)), Files.readAllBytes(new File(dir, PairingController.IDENTITY_FILE).toPath()));
    }

    private static byte[] markerFor(String fingerprint) {
        return ("vcypc-identity/1\n" + fingerprint + "\n").getBytes(StandardCharsets.US_ASCII);
    }

    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static byte[] loopbackV6() {
        byte[] literal = new byte[16];
        literal[15] = 1;
        return literal;
    }

    private static byte[] random(int size) {
        byte[] value = new byte[size];
        new SecureRandom().nextBytes(value);
        return value;
    }

    private static String repeat(String value, int count) {
        StringBuilder text = new StringBuilder(value.length() * count);
        for (int index = 0; index < count; index++) text.append(value);
        return text.toString();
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

    private static File temp() throws IOException {
        return Files.createTempDirectory("vc-pairing-check-").toFile();
    }

    private static void delete(File dir) {
        File[] files = dir.listFiles();
        if (files != null) {
            for (File file : files) {
                if (file.isDirectory()) delete(file);
                else if (!file.delete()) file.deleteOnExit();
            }
        }
        if (!dir.delete()) dir.deleteOnExit();
    }
}
