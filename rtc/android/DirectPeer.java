package com.lortzing.videocall;

import java.io.Closeable;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;
import org.webrtc.CandidatePairChangeEvent;
import org.webrtc.DataChannel;
import org.webrtc.IceCandidate;
import org.webrtc.MediaConstraints;
import org.webrtc.MediaStream;
import org.webrtc.PeerConnection;
import org.webrtc.PeerConnectionFactory;
import org.webrtc.RTCStatsCollectorCallback;
import org.webrtc.RtpReceiver;
import org.webrtc.RtpTransceiver;
import org.webrtc.SdpObserver;
import org.webrtc.SessionDescription;

// N05 手机端 SDK 协商器：一次签名 offer 换一次签名 answer，之后只维护一条数据通道。
//
// 顺序固定：SignedDescription.receiveOffer 先用原始字节验签，通过后才检查 SDP 形状、
// 登记远端描述并创建连接；setRemoteDescription、createAnswer、setLocalDescription 之后
// 等 ICE 收集完成，再把最终本地描述登记到 DirectRTC 并交给 SignedDescription.signAnswer。
// 全程非 trickle：增量候选不转发、不入闸，候选只随两份签名描述交换。
//
// 媒体一律禁止：不添加任何轨道或收发器，offer 或 answer 出现第二个 m= 行或非
// m=application 行即拒绝，SDK 报告新增轨道、远端新建通道或需要重新协商即结束。
// 数据通道不创建，只接收 Mac 在 offer 里声明的那一条；收到第二条即结束。
//
// 每次传数据前都向 SDK 重新请求统计，经 DirectRTC 核对双方候选和 DTLS；不通过即关闭。
// 收包先限大小再进有界队列，由串行线程逐条核验新统计后才交给 Listener；关闭后一律拒绝。
//
// 所有 SDK 调用都提交给本实例唯一的串行线程；SDK 回调只置标志、登记和唤醒，从不同步释放。
// close() 可在任意线程调用（包括 SDK 回调线程）：先置关闭标志，再把释放任务排到串行线程，
// 不中断任何已排队任务；awaitClosed 可等待释放完成。
//
// 失败一律抛出只含固定代码的 Rejected，错误里不含 SDP、候选、签名、会话或 SDK 原文。
// Java 8 语法，兼容 Android；除 org.webrtc 的纯 Java 值类型外不依赖 android.*，可在普通
// JVM 上用假连接测试（不创建真实 PeerConnection，不加载原生代码，不访问网络）。
public final class DirectPeer implements Closeable, PeerConnection.Observer {

    public enum State {
        /** 尚未收到通过验证的 offer。 */
        NEW,
        /** offer 已验签并登记，正在生成 answer。 */
        OFFER_VERIFIED,
        /** answer 已签名，可以等待并使用 Mac 声明的数据通道。 */
        ANSWERED,
        CLOSED
    }

    /** 拒绝。消息固定为 "direct-peer: " 加代码；嵌套的签名描述和 ICE 策略代码原样保留。 */
    public static final class Rejected extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String code;

        Rejected(String code) {
            super("direct-peer: " + code);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /**
     * 本协商器用到的连接能力。没有添加轨道、收发器、媒体流或增量候选的方法，
     * 因此这些操作在结构上不可达。
     */
    interface Connection {
        void setRemoteDescription(SessionDescription description, SdpObserver observer);

        void createAnswer(SdpObserver observer, MediaConstraints constraints);

        void setLocalDescription(SessionDescription description, SdpObserver observer);

        SessionDescription getLocalDescription();

        void getStats(RTCStatsCollectorCallback callback);

        void close();

        void dispose();
    }

    interface ConnectionFactory {
        /** SDK 无法创建连接时返回 null。 */
        Connection create(PeerConnection.RTCConfiguration configuration, PeerConnection.Observer observer);
    }

    /** onMessage 在串行线程上回调，onClosed 可能在 SDK 线程上回调。不得阻塞或同步反调。 */
    public interface Listener {
        void onMessage(byte[] data, boolean binary);

        /** Runs on the worker after a fresh path check, never on an SDK callback thread. */
        default boolean permitResume() { return false; }
        default void onPathChanged() {}

        /** code 与 Rejected.code() 取值相同。 */
        void onClosed(String code);
    }

    /** 超时与时钟。 */
    public static final class Options {
        private long negotiateMillis = 20_000;
        private long statsMillis = 3_000;
        private LongSupplier statsClock = System::nanoTime;

        /** receiveOffer 的总时限，毫秒。 */
        public Options negotiateTimeout(long millis) {
            if (millis < 1) throw new IllegalArgumentException("invalid-timeout");
            negotiateMillis = millis;
            return this;
        }

        /** 每次统计核对和 send 的总时限，毫秒。 */
        public Options statsTimeout(long millis) {
            if (millis < 1) throw new IllegalArgumentException("invalid-timeout");
            statsMillis = millis;
            return this;
        }

        /** DirectRTC 的单调时钟，只供测试注入。 */
        Options statsClock(LongSupplier clock) {
            statsClock = Objects.requireNonNull(clock);
            return this;
        }
    }

    /** 单条收包上限。 */
    static final int MAX_RECEIVE_BYTES = 262_144;
    /** 排队等待核验的收包条数上限。 */
    static final int MAX_RECEIVE_QUEUE =
        (ScreenReceiver.MAX_FRAME_BYTES + ScreenReceiver.CHUNK_BYTES - 1) / ScreenReceiver.CHUNK_BYTES;
    // One complete M reply may arrive in a burst alongside regular controls.
    static final int MAX_TOOL_QUEUE = 32 + (ToolWire.MP3_LIMIT + 14999) / 15000;
    /** 排队等待核验的收包总字节上限。 */
    static final long MAX_RECEIVE_QUEUE_BYTES = 4L * 1024 * 1024;

    private static final AtomicInteger THREADS = new AtomicInteger();

    private final ConnectionFactory factory;
    private final DeviceKey localKey;
    private final SignedDescription signed;
    private final PeerConnection.RTCConfiguration configuration;
    private final DirectRTC gate;
    private final long negotiateNanos;
    private final long statsNanos;
    private final ExecutorService serial;
    // The serial worker may itself be blocked on stats. Expiry must be independent.
    private static final long GRACE = TimeUnit.SECONDS.toNanos(8);
    private final ScheduledExecutorService timer;
    private final LongSupplier clock;
    private ScheduledFuture<?> expiry;
    private long until;
    private boolean connected;
    private boolean checkingResume;
    private long pathVersion;
    private Waiter<Boolean> checking;

    private final Object lifecycle = new Object();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final CountDownLatch released = new CountDownLatch(1);
    private final Object gatherLock = new Object();
    private final Set<Waiter<?>> pending = Collections.newSetFromMap(new ConcurrentHashMap<Waiter<?>, Boolean>());
    private final Object inboxLock = new Object();
    private final ArrayDeque<Packet> inbox = new ArrayDeque<Packet>();
    private final AtomicBoolean draining = new AtomicBoolean();
    private long inboxBytes;
    private int queuedTools;

    private volatile State state = State.NEW;
    private volatile String closeCode;
    private volatile Connection connection;
    private volatile DataChannel channel;
    private volatile Listener listener;
    private volatile List<String> localCandidates = Collections.emptyList();
    private volatile List<String> remoteCandidates = Collections.emptyList();
    private boolean gathered;
    private Waiter<Void> gatherWaiter;

    /** 调用方注入已初始化的工厂、本机 DeviceKey 和本次会话的 SignedDescription。 */
    public DirectPeer(PeerConnectionFactory factory, DeviceKey localKey, SignedDescription signed,
                      String stunHost, int stunPort) {
        this(factory, localKey, signed, stunHost, stunPort, new Options());
    }

    public DirectPeer(PeerConnectionFactory factory, DeviceKey localKey, SignedDescription signed,
                      String stunHost, int stunPort, Options options) {
        this(new SdkFactory(factory), localKey, signed, stunHost, stunPort, options);
    }

    DirectPeer(ConnectionFactory factory, DeviceKey localKey, SignedDescription signed,
               String stunHost, int stunPort, Options options) {
        if (factory == null || localKey == null || signed == null || options == null) {
            throw new IllegalArgumentException("invalid-config");
        }
        this.factory = factory;
        this.localKey = localKey;
        this.signed = signed;
        // 仅 STUN：服务器列表完全来自 DirectRTC，这里只固定与数据通道相容的传输选项。
        this.configuration = DirectRTC.configuration(stunHost, stunPort);
        this.configuration.sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN;
        this.configuration.bundlePolicy = PeerConnection.BundlePolicy.MAXBUNDLE;
        this.configuration.continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_ONCE;
        this.configuration.iceTransportsType = PeerConnection.IceTransportsType.ALL;
        this.gate = new DirectRTC(options.statsClock);
        this.clock = options.statsClock;
        this.negotiateNanos = options.negotiateMillis * 1_000_000L;
        this.statsNanos = options.statsMillis * 1_000_000L;
        final int id = THREADS.incrementAndGet();
        this.timer = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "direct-deadline-" + id);
            thread.setDaemon(true);
            return thread;
        });
        this.serial = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "direct-peer-" + id);
            thread.setDaemon(true);
            return thread;
        });
    }

    // MARK: - 对外接口

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    public State state() {
        return state;
    }

    /** 关闭原因；尚未关闭时为 null。 */
    public String closeCode() {
        return closeCode;
    }

    String directPath() { return gate.verifiedTypes(); }

    /** Mac 声明的数据通道标签；尚未收到时为 null。 */
    public String channelLabel() {
        DataChannel current = channel;
        return current == null ? null : current.label();
    }

    /**
     * 接收 Mac 的签名 offer，返回签名 answer。
     * 未通过验证的 offer 不改变状态，也不创建连接；已验证后任何失败都结束本次协商。
     */
    public SignedDescription.Envelope receiveOffer(byte[] message, byte[] signature) {
        return call(negotiateNanos, () -> negotiate(message, signature));
    }

    /** 用一份新的本地统计核对双方候选和 DTLS；不通过即关闭。 */
    public void verifyDirect() {
        call(statsNanos, this::current);
    }

    /**
     * 在唯一的数据通道上发送一份数据。发送前重新核对路径；不通过即关闭。
     * 通道尚未到达或尚未打开、SDK 暂时无法接收都只拒绝这一次，不结束会话。
     */
    public void send(byte[] data, boolean binary) {
        send(data, binary, () -> true);
    }

    void send(byte[] data, boolean binary, java.util.function.BooleanSupplier valid) {
        if (data == null || data.length == 0 || data.length > MAX_RECEIVE_BYTES) throw new Rejected("invalid-data");
        if (paused()) throw new Rejected("reconnecting");
        call(statsNanos, () -> {
            deliver(data, binary, valid);
            return null;
        });
    }

    /**
     * 结束：置关闭标志并把释放任务排到串行线程，不等待。重复调用无效。
     * 关闭后收包一律丢弃，receiveOffer、send、verifyDirect 一律拒绝。
     */
    @Override
    public void close() {
        close("closed");
    }

    /** 等待释放任务完成：数据通道、连接已关闭并释放，串行线程已退出。超时返回 false。 */
    public boolean awaitClosed(long millis) {
        try {
            return released.await(millis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    // MARK: - 协商

    private SignedDescription.Envelope negotiate(byte[] message, byte[] signature) {
        live();
        if (state != State.NEW) throw new Failure("unexpected-step", false);
        final String remote;
        try {
            // 先验签：通过之前没有任何字节到达 WebRTC。
            remote = signed.receiveOffer(message, signature).sdp();
        } catch (SignedDescription.Rejected error) {
            throw new Failure(error.code(), false);
        }
        requireDataChannelOnly(remote, true);
        gate.description(ICENegotiation.Side.REMOTE,
            new SessionDescription(SessionDescription.Type.OFFER, remote));
        advance(State.OFFER_VERIFIED);

        final Deadline deadline = new Deadline(negotiateNanos);
        final Connection pc = open();
        Sdp remoteSet = new Sdp(false, "set-remote-failed");
        pc.setRemoteDescription(new SessionDescription(SessionDescription.Type.OFFER, remote), remoteSet);
        await(remoteSet.waiter(), deadline);

        live();
        Sdp answer = new Sdp(true, "create-answer-failed");
        pc.createAnswer(answer, new MediaConstraints());
        SessionDescription created = await(answer.waiter(), deadline);
        if (created == null || created.type != SessionDescription.Type.ANSWER || created.description == null) {
            throw new Failure("create-answer-failed", true);
        }

        live();
        Sdp localSet = new Sdp(false, "set-local-failed");
        pc.setLocalDescription(created, localSet);
        await(localSet.waiter(), deadline);

        // 非 trickle：等收集完成，取带齐候选的最终本地描述。
        live();
        awaitGathered(deadline);
        live();
        SessionDescription local = pc.getLocalDescription();
        if (local == null || local.type != SessionDescription.Type.ANSWER || local.description == null) {
            throw new Failure("missing-local-description", true);
        }
        requireDataChannelOnly(local.description, false);
        // 双侧描述都交给 DirectRTC 校验并登记，之后才签名。
        gate.description(ICENegotiation.Side.LOCAL, local);
        remoteCandidates = candidates(remote);
        localCandidates = candidates(local.description);

        final SignedDescription.Envelope envelope;
        try {
            envelope = signed.signAnswer(localKey, local.description);
        } catch (SignedDescription.Rejected error) {
            throw new Failure(error.code(), true);
        }
        advance(State.ANSWERED);
        return envelope;
    }

    private Connection open() {
        synchronized (lifecycle) {
            if (closed.get()) throw new Failure(closeCode, true);
            Connection pc = factory.create(configuration, this);
            if (pc == null) throw new Failure("connection-unavailable", true);
            connection = pc;
            return pc;
        }
    }

    private void awaitGathered(Deadline deadline) {
        final Waiter<Void> waiter;
        synchronized (gatherLock) {
            if (gathered) return;
            waiter = new Waiter<Void>();
            gatherWaiter = waiter;
        }
        await(waiter, deadline);
    }

    /** 等待期间可被 close 唤醒；关闭后不再发起 SDK 调用。 */
    private <T> T await(Waiter<T> waiter, Deadline deadline) {
        pending.add(waiter);
        try {
            return waiter.await(deadline);
        } finally {
            pending.remove(waiter);
        }
    }

    private void live() {
        if (closed.get()) throw new Failure(closeCode, true);
    }

    /** 只有一条 m=application 数据通道段；任何音视频段或第二个 m= 行都拒绝。 */
    private static void requireDataChannelOnly(String sdp, boolean offer) {
        int sections = 0, fingerprints = 0, setups = 0, ports = 0, candidates = 0;
        if (!sdp.startsWith("v=0\r\n") || !sdp.endsWith("\r\n")) throw new Failure("invalid-sdp", true);
        for (String line : sdp.substring(0, sdp.length() - 2).split("\r\n", -1)) {
            if (!line.matches("[a-z]=[ -~]+")) throw new Failure("invalid-sdp", true);
            if (line.startsWith("m=")) {
                if (++sections > 1 || !line.matches("m=application [1-9][0-9]{0,4} UDP/DTLS/SCTP webrtc-datachannel"))
                    throw new Failure("media-not-allowed", true);
            } else if (line.startsWith("a=fingerprint:")) {
                if (++fingerprints > 1 || !line.matches("a=fingerprint:sha-256 ([0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}"))
                    throw new Failure("invalid-sdp", true);
            } else if (line.startsWith("a=setup:")) {
                if (++setups > 1 || !line.matches(offer ? "a=setup:actpass" : "a=setup:(active|passive)"))
                    throw new Failure("invalid-sdp", true);
            } else if (line.startsWith("a=sctp-port:")) {
                if (++ports > 1 || !line.matches("a=sctp-port:[1-9][0-9]{0,4}"))
                    throw new Failure("invalid-sdp", true);
            } else if (line.startsWith("a=candidate:")) candidates++;
        }
        if (sections != 1) throw new Failure("no-data-channel", true);
        if (fingerprints != 1 || setups != 1 || ports != 1 || candidates == 0)
            throw new Failure("invalid-sdp", true);
    }

    /** SDP 里已宣布的候选文本，只用于从统计报告里恢复已宣布的端点。 */
    private static List<String> candidates(String sdp) {
        List<String> found = new ArrayList<String>();
        for (String line : sdp.split("\r\n|\n|\r", -1)) {
            if (line.startsWith("a=candidate:")) found.add(line.substring(2));
        }
        return Collections.unmodifiableList(found);
    }

    // MARK: - 传数据

    private boolean current() {
        checkPath(false);
        return true;
    }

    private long checkPath(boolean restoring) {
        if (state != State.ANSWERED) throw new Failure("unexpected-step", false);
        live();
        Connection pc = connection;
        if (pc == null) throw new Failure(closeCode, true);
        final Deadline deadline = new Deadline(statsNanos);
        Waiter<Boolean> waiter = new Waiter<Boolean>();
        // 与 DirectRTC.checkCurrent 相同：先建回调再请求统计，报告交给这个回调。
        final RTCStatsCollectorCallback callback;
        final long version;
        synchronized (this) {
            live();
            if (paused() && (!restoring || !connected)) throw new Failure("reconnecting", false);
            checking = waiter;
            version = pathVersion;
            callback = gate.statsCheck(localCandidates, remoteCandidates, waiter::complete);
        }
        boolean valid;
        try {
            pc.getStats(callback);
            valid = Boolean.TRUE.equals(await(waiter, deadline));
        } finally {
            synchronized (this) { checking = null; }
        }
        synchronized (this) {
            live();
            if (paused() && version != pathVersion) throw new Failure("reconnecting", false);
            if (!valid || version != pathVersion) throw new Failure("path-not-direct", true);
        }
        return version;
    }

    private void deliver(byte[] data, boolean binary, java.util.function.BooleanSupplier valid) {
        if (state != State.ANSWERED) throw new Failure("unexpected-step", false);
        DataChannel dc = channel;
        if (dc == null) throw new Failure("no-channel", false);
        if (dc.state() != DataChannel.State.OPEN) throw new Failure("channel-not-open", false);
        long version = checkPath(false);
        synchronized (this) {
            if (closed.get() || channel != dc) throw new Failure(closeCode, true);
            if (paused() || pathVersion != version) throw new Failure("reconnecting", false);
        }
        if (!valid.getAsBoolean()) return;
        if (!dc.send(new DataChannel.Buffer(ByteBuffer.wrap(data.clone()), binary))) {
            throw new Failure("send-failed", false);
        }
    }

    // MARK: - 收包

    /** 收包先进有界队列；核验通过前不交给 Listener。 */
    private void receive(DataChannel.Buffer buffer) {
        if (closed.get() || buffer == null || buffer.data == null || listener == null) return;
        int size = buffer.data.remaining();
        if (size > MAX_RECEIVE_BYTES) {
            close("receive-too-large");
            return;
        }
        ByteBuffer copy = buffer.data.duplicate();
        byte[] data = new byte[size];
        copy.get(data);
        Packet packet = new Packet(data, buffer.binary);
        if (packet.tool() && size > ToolWire.MAX_PACKET) {
            close("receive-too-large");
            return;
        }
        if (packet.source() && paused()) return;
        final boolean overflow;
        synchronized (inboxLock) {
            // 关闭后立即拒绝：不能把收包重新加回已清空的队列。
            if (closed.get()) return;
            // A maximum-size JPEG can arrive interleaved with bounded tool records.
            overflow = (packet.tool() ? queuedTools >= MAX_TOOL_QUEUE : inbox.size() - queuedTools >= MAX_RECEIVE_QUEUE)
                || inboxBytes + size > MAX_RECEIVE_QUEUE_BYTES;
            if (!overflow) {
                inbox.addLast(packet);
                if (packet.tool()) queuedTools++;
                inboxBytes += size;
            }
        }
        if (overflow) {
            close("receive-overflow");
            return;
        }
        scheduleDrain();
    }

    private void scheduleDrain() {
        if (closed.get() || paused()) return;
        if (!draining.compareAndSet(false, true)) return;
        try {
            serial.execute(this::drain);
        } catch (RejectedExecutionException rejected) {
            draining.set(false);
        }
    }

    /** 每次只核验并交付一条，交付后重新排队，让出发送和协商。 */
    private void drain() {
        try {
            // Keep the head until the check commits. A disconnect must not drop
            // a fragment or free queue capacity for an unbounded backlog.
            synchronized (inboxLock) { if (inbox.isEmpty()) return; }
            long version = checkPath(false);
            final Packet packet;
            synchronized (this) {
                if (closed.get() || paused() || version != pathVersion) return;
                synchronized (inboxLock) {
                    packet = inbox.removeFirst();
                    if (packet.tool()) queuedTools--;
                    inboxBytes -= packet.data.length;
                }
            }
            Listener current = listener;
            if (current == null) return;
            try {
                current.onMessage(packet.data, packet.binary);
            } catch (RuntimeException error) {
                close("listener-failed");
            }
        } catch (Failure failure) {
            if (!"reconnecting".equals(failure.code)) close(failure.code);
        } catch (DirectICE.Rejected error) {
            close(error.code());
        } catch (RuntimeException error) {
            close("sdk-error");
        } finally {
            draining.set(false);
            if (!closed.get()) {
                synchronized (inboxLock) {
                    if (inbox.isEmpty()) return;
                }
                scheduleDrain();
            }
        }
    }

    // MARK: - 串行执行

    private <T> T call(long timeoutNanos, Callable<T> body) {
        if (closed.get()) throw new Rejected(closeCode);
        final Future<T> future;
        try {
            future = serial.submit(body);
        } catch (RejectedExecutionException rejected) {
            throw new Rejected(closeCode);
        }
        // 关闭后不再执行排队中的调用；不中断，任务自己看到关闭标志后退出。
        if (closed.get()) future.cancel(false);
        try {
            return future.get(timeoutNanos, TimeUnit.NANOSECONDS);
        } catch (TimeoutException expired) {
            future.cancel(false);
            return failed(closed.get() ? closeCode : "timeout");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return failed(closed.get() ? closeCode : "interrupted");
        } catch (CancellationException cancelled) {
            return failed(closeCode);
        } catch (ExecutionException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof Failure) {
                Failure failure = (Failure) cause;
                return failed(closed.get() ? closeCode : failure.code, failure.fatal);
            }
            if (cause instanceof DirectICE.Rejected) {
                return failed(closed.get() ? closeCode : ((DirectICE.Rejected) cause).code(), true);
            }
            return failed(closed.get() ? closeCode : "sdk-error", true);
        }
    }

    private <T> T failed(String code) {
        return failed(code, true);
    }

    private <T> T failed(String code, boolean fatal) {
        if (fatal) close(code);
        throw new Rejected(code);
    }

    private synchronized void advance(State next) {
        if (closed.get()) throw new Failure(closeCode, true);
        state = next;
    }

    /**
     * 只置标志并排队释放：不在调用线程上触碰数据通道或连接，因此可以在 SDK 回调里调用。
     * 已排队任务照常运行（都会立刻看到关闭标志），释放任务排在它们之后且不被中断。
     */
    private void close(String code) {
        synchronized (this) {
            if (closed.get()) return;
            closeCode = code;
            closed.set(true);
            state = State.CLOSED;
            if (expiry != null) expiry.cancel(false);
            expiry = null;
            if (checking != null) checking.fail(code);
            notifyAll();
        }
        timer.shutdown();
        gate.close();
        signed.close();
        for (Waiter<?> waiter : pending) waiter.fail(code);
        synchronized (gatherLock) {
            if (gatherWaiter != null) gatherWaiter.fail(code);
        }
        synchronized (inboxLock) {
            inbox.clear();
            queuedTools = 0;
            inboxBytes = 0;
        }
        serial.execute(this::cleanup);
        Listener current = listener;
        if (current != null) quiet(() -> current.onClosed(code));
    }

    /** 串行线程上的唯一释放路径。shutdown 不中断任何任务。 */
    private void cleanup() {
        final Connection pc;
        final DataChannel dc;
        synchronized (lifecycle) {
            pc = connection;
            connection = null;
            dc = channel;
            channel = null;
        }
        if (dc != null) {
            quiet(dc::unregisterObserver);
            quiet(dc::close);
            quiet(dc::dispose);
        }
        if (pc != null) {
            quiet(pc::close);
            quiet(pc::dispose);
        }
        serial.shutdown();
        released.countDown();
    }

    private static void quiet(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | Error ignored) {
            // 释放路径上的失败不替换原始关闭原因。
        }
    }

    // MARK: - SDK 事件

    private synchronized boolean paused() { return expiry != null; }

    /** Zero when transferable or closed. Observe the deadline even if the timer was delayed. */
    long reconnectMillis() {
        synchronized (this) {
            if (!paused()) return 0;
            long left = until - clock.getAsLong();
            if (left > 0) return 1 + (left - 1) / 1_000_000L;
        }
        close("reconnect-timeout");
        return 0;
    }

    /** Background screen reader only. Close and expiry wake it even if no packet arrives. */
    synchronized void awaitResumed() throws InterruptedException {
        while (paused()) wait();
        if (closed.get()) throw new Rejected(closeCode);
    }

    private void pathChanged() {
        Listener current = listener;
        if (current != null) quiet(current::onPathChanged);
    }

    private synchronized void scheduleResume() {
        if (closed.get() || !paused() || !connected || checkingResume) return;
        checkingResume = true;
        serial.execute(this::resume);
    }

    private void resume() {
        try {
            if (reconnectMillis() == 0) return;
            long version = checkPath(true);
            if (reconnectMillis() == 0) return;
            Listener current = listener;
            if (current == null || !current.permitResume()) {
                close("revoked");
                return;
            }
            synchronized (this) {
                if (closed.get() || !connected || version != pathVersion) return;
                if (until - clock.getAsLong() > 0) {
                    expiry.cancel(false);
                    expiry = null;
                    notifyAll();
                }
            }
            if (paused()) {
                reconnectMillis();
                return;
            }
            pathChanged();
            scheduleDrain();
        } catch (Failure failure) {
            if (!"reconnecting".equals(failure.code)) close(failure.code);
        } catch (RuntimeException error) {
            close("resume-failed");
        } finally {
            synchronized (this) {
                checkingResume = false;
                scheduleResume();
            }
        }
    }

    @Override
    public void onSignalingChange(PeerConnection.SignalingState state) {
        if (state == PeerConnection.SignalingState.CLOSED) close("closed");
    }

    @Override
    public void onIceConnectionChange(PeerConnection.IceConnectionState ice) {
        if (ice == null || ice == PeerConnection.IceConnectionState.FAILED) {
            close("ice-failed");
            return;
        }
        if (ice == PeerConnection.IceConnectionState.CLOSED) {
            close("closed");
            return;
        }
        boolean lost = false;
        synchronized (this) {
            if (closed.get()) return;
            gate.state(ice);
            boolean ready = ice == PeerConnection.IceConnectionState.CONNECTED
                || ice == PeerConnection.IceConnectionState.COMPLETED;
            if (!ready && connected && state == State.ANSWERED) {
                pathVersion++;
                if (!paused()) {
                    lost = true;
                    synchronized (inboxLock) {
                        // Discard pending sound before any later path can resume.
                        java.util.Iterator<Packet> pending = inbox.iterator();
                        while (pending.hasNext()) {
                            Packet item = pending.next();
                            if (item.source()) {
                                pending.remove();
                                inboxBytes -= item.data.length;
                                queuedTools--;
                            }
                        }
                    }
                    until = clock.getAsLong() + GRACE;
                    expiry = timer.schedule(this::reconnectMillis, GRACE, TimeUnit.NANOSECONDS);
                }
                if (checking != null) checking.complete(false);
            }
            connected = ready;
            scheduleResume();
        }
        if (lost) pathChanged();
    }

    @Override
    public void onIceConnectionReceivingChange(boolean receiving) {
    }

    @Override
    public void onIceGatheringChange(PeerConnection.IceGatheringState state) {
        if (state != PeerConnection.IceGatheringState.COMPLETE) return;
        synchronized (gatherLock) {
            gathered = true;
            if (gatherWaiter != null) gatherWaiter.complete(null);
        }
    }

    /** 非 trickle：本地候选随签名 answer 发出，增量候选不转发。 */
    @Override
    public void onIceCandidate(IceCandidate candidate) {
    }

    @Override
    public void onIceCandidatesRemoved(IceCandidate[] candidates) {
    }

    @Override
    public void onSelectedCandidatePairChanged(CandidatePairChangeEvent event) {
        if (closed.get() || state != State.ANSWERED) return;
        // 两份描述登记之前的事件无法评估：丢弃且不排队，之后只从新统计里恢复。
        try {
            synchronized (this) {
                gate.selected(event);
                pathVersion++;
                if (paused() && checking != null) checking.complete(false);
            }
        } catch (DirectICE.Rejected error) {
            close(error.code());
        }
    }

    @Override
    public void onAddStream(MediaStream stream) {
        close("media-not-allowed");
    }

    @Override
    public void onRemoveStream(MediaStream stream) {
    }

    @Override
    public void onDataChannel(DataChannel dataChannel) {
        if (closed.get()) return;
        final boolean adopt;
        synchronized (lifecycle) {
            adopt = !closed.get() && dataChannel != null && channel == null && state == State.ANSWERED;
            if (adopt) channel = dataChannel;
        }
        if (!adopt) {
            close("unexpected-data-channel");
            return;
        }
        try {
            dataChannel.registerObserver(channelObserver);
        } catch (RuntimeException error) {
            close("sdk-error");
        }
    }

    @Override
    public void onRenegotiationNeeded() {
        close("renegotiation-not-allowed");
    }

    @Override
    public void onAddTrack(RtpReceiver receiver, MediaStream[] streams) {
        close("media-not-allowed");
    }

    @Override
    public void onRemoveTrack(RtpReceiver receiver) {
    }

    @Override
    public void onTrack(RtpTransceiver transceiver) {
        close("media-not-allowed");
    }

    private final DataChannel.Observer channelObserver = new DataChannel.Observer() {
        @Override
        public void onBufferedAmountChange(long amount) {
        }

        @Override
        public void onStateChange() {
            if (closed.get()) return;
            DataChannel dc = channel;
            if (dc == null) return;
            DataChannel.State current = dc.state();
            if (current == DataChannel.State.CLOSING || current == DataChannel.State.CLOSED) {
                close("channel-closed");
            }
        }

        @Override
        public void onMessage(DataChannel.Buffer buffer) {
            receive(buffer);
        }
    };

    // MARK: - 等待与时限

    private static final class Packet {
        final byte[] data;
        final boolean binary;

        Packet(byte[] data, boolean binary) {
            this.data = data;
            this.binary = binary;
        }
        boolean tool() { return binary && data.length >= 2 && data[0] == 0x31; }
        boolean source() { return tool() && data[1] == 'D'; }
    }

    private static final class Failure extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final String code;
        final boolean fatal;

        Failure(String code, boolean fatal) {
            super("direct-peer: " + code);
            this.code = code;
            this.fatal = fatal;
        }
    }

    private static final class Deadline {
        private final long end;

        Deadline(long nanos) {
            end = System.nanoTime() + nanos;
        }

        long remaining() {
            return Math.max(0L, end - System.nanoTime());
        }
    }

    /** 一次性结果：完成、失败或超时，之后的写入无效。 */
    private static final class Waiter<T> {
        private final CountDownLatch latch = new CountDownLatch(1);
        private T value;
        private String failure;
        private boolean done;

        synchronized void complete(T value) {
            if (done) return;
            done = true;
            this.value = value;
            latch.countDown();
        }

        synchronized void fail(String code) {
            if (done) return;
            done = true;
            failure = code;
            latch.countDown();
        }

        T await(Deadline deadline) {
            try {
                if (!latch.await(deadline.remaining(), TimeUnit.NANOSECONDS)) throw new Failure("timeout", true);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new Failure("interrupted", true);
            }
            synchronized (this) {
                if (failure != null) throw new Failure(failure, true);
                return value;
            }
        }
    }

    /** createAnswer 返回描述；set* 只返回成功。SDK 的原因文本不进入错误。 */
    private static final class Sdp implements SdpObserver {
        private final Waiter<SessionDescription> waiter = new Waiter<SessionDescription>();
        private final boolean create;
        private final String failure;

        Sdp(boolean create, String failure) {
            this.create = create;
            this.failure = failure;
        }

        @Override
        public void onCreateSuccess(SessionDescription description) {
            if (create) waiter.complete(description);
        }

        @Override
        public void onSetSuccess() {
            if (!create) waiter.complete(null);
        }

        @Override
        public void onCreateFailure(String reason) {
            waiter.fail(failure);
        }

        @Override
        public void onSetFailure(String reason) {
            waiter.fail(failure);
        }

        Waiter<SessionDescription> waiter() {
            return waiter;
        }
    }

    // MARK: - 真实 SDK 适配

    private static final class SdkFactory implements ConnectionFactory {
        private final PeerConnectionFactory factory;

        SdkFactory(PeerConnectionFactory factory) {
            if (factory == null) throw new IllegalArgumentException("invalid-config");
            this.factory = factory;
        }

        @Override
        public Connection create(PeerConnection.RTCConfiguration configuration, PeerConnection.Observer observer) {
            PeerConnection pc = factory.createPeerConnection(configuration, observer);
            return pc == null ? null : new SdkConnection(pc);
        }
    }

    private static final class SdkConnection implements Connection {
        private final PeerConnection pc;

        SdkConnection(PeerConnection pc) {
            this.pc = pc;
        }

        @Override
        public void setRemoteDescription(SessionDescription description, SdpObserver observer) {
            pc.setRemoteDescription(observer, description);
        }

        @Override
        public void createAnswer(SdpObserver observer, MediaConstraints constraints) {
            pc.createAnswer(observer, constraints);
        }

        @Override
        public void setLocalDescription(SessionDescription description, SdpObserver observer) {
            pc.setLocalDescription(observer, description);
        }

        @Override
        public SessionDescription getLocalDescription() {
            return pc.getLocalDescription();
        }

        @Override
        public void getStats(RTCStatsCollectorCallback callback) {
            pc.getStats(callback);
        }

        @Override
        public void close() {
            pc.close();
        }

        @Override
        public void dispose() {
            pc.dispose();
        }
    }
}
