package com.lortzing.videocall;

import java.io.File;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

// 手机「配对」业务层（第一批）。界面只调用这里的同步方法，所有耗时操作都在后台线程：
// 文件读写、连接、握手、等待人工核对都不占用 UI 线程。状态通过 Listener.changed 推送，
// 回调在后台单线程上按发生顺序发出，界面负责 runOnUiThread 并丢弃已关闭实例的回调。
//
// 边界：
// - 只处理 VCP2 首次配对：join 交给 PairingSession（PairingTransport + PairingHandshake +
//   PairingRegistration），普通配对永远不会复活已撤销的记录；显式重配只接受用户选中的原公钥。
//   VC1 临时通话邀请在入口处就被拒绝，不会进入配对通道。
// - 两端都明确确认才入库。本机确认之前，cancel、超时、close 都会让本轮握手发出拒绝或断开连接，
//   不保存。确认之后、登记完成之前取消或到期同样不保存：PairingSession 登记返回后的提交检查
//   与放弃标记在同一把锁里，先到先得；恰好已经登记的，撤回本轮写入的那一条记录。
// - 等待本机确认期间对端拒绝或断开，由 PairingSession 的监听线程立即取消本地提示，不入库。
// - 两分钟总期限从 join 开始计算，包含人工核对；到期即放弃本轮，不保存。
// - 身份：构造和 refresh 都不创建密钥。只有用户主动 join 且邀请、备注都有效时才先读取本机密钥；
//   明确缺失、且没有「曾用身份」标记、可信记录可读且没有任何记录（含墓碑）时才创建。标记是私有
//   目录里一个独立的原子文件，只写本机公钥指纹，格式与 Apple 侧一致。标记存在后，缺钥、指纹不符、
//   读取异常、标记损坏、写入失败一律阻断，不换钥、不覆盖。忘记设备不删除标记。
// - 状态只含安全的中文提示，不含邀请、核对码、密钥、指纹、地址或异常文本。
// - close 之后不再接受新任务，也不再发出回调；进行中的配对立即放弃。
//
// 第二批（可选的路由登记）：
// - 信令地址只来自安装包内的配置（EndpointSource，生产读取 assets/SignalEndpoint.txt），只在用户
//   发起 join 时于后台线程读取；构造和 refresh 都不读配置、不建密钥、不联网。配置为空或文件不存在
//   时保持第一批的普通配对（PairingSession.run），接口和行为不变。配置有效（HTTPS /v1，规范化后
//   交给 RouteEnrollment 的正式构造器）才走带登记的配对：同一把本机密钥、同一份可信记录、同一个
//   私有目录。配置非空但损坏、含凭据、不是 HTTPS /v1，或读不出来时拒绝配对，不建立任何连接。
//   服务地址从不来自邀请或网络。
// - 提交点就是配对记录写盘成功的那一刻（PairingSession 的写盘通知），不等交接帧或登记返回。
//   提交点之后取消、关闭或到期只影响路由：配对保留、通道立即关闭、不留路由，状态明确区分
//   「路由不可用」，绝不把已保存的记录说成未保存，也绝不暗示在线或接听授权。
//   提交点之前取消、到期、关闭仍不保存，并只撤回本轮写入的那一条记录。
// - 路由登记期间取消或关闭：登记立即作废；已经写入的本轮路由会被撤回，且只撤回本轮这一代配对的
//   路由，不碰重新配对后的新记录。旧一轮的结果不会写进记录，也不会盖住新路由。
// - remove 在忘记设备之后清理它的本地路由；清理失败只报告失败，不恢复信任。
// Java 8 语法，不依赖 android.*（真实 Keystore 适配只在显式 join 时加载），可在普通 JVM 上测试。
public final class PairingController implements AutoCloseable {
    /** 本机 P256 身份在 Keystore 里的标签。 */
    static final String IDENTITY_LABEL = "video-call-your-pc.device";
    /** 「曾用身份」标记文件：只含本机公钥指纹，与可信设备记录分开保存。 */
    static final String IDENTITY_FILE = "identity-marker.bin";
    static final String IDENTITY_TEMP = IDENTITY_FILE + ".tmp";
    /** 两分钟总期限，从 join 开始计算，包含人工核对。 */
    static final long TOTAL_TTL_MS = PairingHandshake.DEFAULT_TTL_MS;

    private static final String IDENTITY_MAGIC = "vcypc-identity/1\n";
    private static final int IDENTITY_BYTES = IDENTITY_MAGIC.length() + 64 + 1;
    private static final Object IDENTITY_LOCK = new Object();

    private static final String STATUS_CONNECTING = "正在连接电脑…";
    private static final String STATUS_COMPARE = "请核对电脑上的六位数字，一致后再确认";
    private static final String STATUS_CONFIRMING = "已确认，正在完成配对…";
    private static final String STATUS_DONE = "配对完成";
    private static final String STATUS_CANCELLED = "已取消，未保存";
    private static final String STATUS_TIMEOUT = "配对超时，未保存";
    private static final String STATUS_FAILED = "配对失败，未保存";
    /** 已保存，路由不可用（没有交接到挑战、被拒绝、服务不可达、记录写不进去、身份变化）。 */
    private static final String STATUS_SAVED_NO_ROUTE = "配对已保存，路由不可用";
    /** 已保存，对端在有限轮询内没有给出路由，或挑战已过期。 */
    private static final String STATUS_SAVED_PENDING = "配对已保存，路由登记未完成";
    /** 已保存，登记路由期间被取消或关闭。 */
    private static final String STATUS_SAVED_CANCELLED = "配对已保存，路由登记已取消";
    private static final String STATUS_SAVED_CANCELLING = "配对已保存，正在取消路由登记…";
    /** 写盘成功、正在等交接帧或登记路由。 */
    private static final String STATUS_SAVED_ENROLLING = "配对已保存，正在登记路由…";
    /** 已保存，登记路由期间两分钟期限到点。 */
    private static final String STATUS_SAVED_TIMEOUT = "配对已保存，路由登记已超时";
    private static final String STATUS_SAVED_CLEANUP_FAILED = "配对已保存，路由登记已取消，但本地路由未能清理";
    /** 登记期间本机记录被移除或撤销：配对记录已变化，不保留路由。 */
    private static final String STATUS_RECORD_CHANGED = "配对记录已变化，路由未登记";
    private static final String STATUS_CONFIG_INVALID = "安装包内的信令地址配置无效，无法配对";
    private static final String STATUS_CONFIG_UNREADABLE = "无法读取安装包内的信令地址配置，无法配对";
    private static final String STATUS_REMOVED = "已移除这台电脑";
    private static final String STATUS_REMOVED_ROUTE_LEFT = "已移除这台电脑，本地路由未能清理";
    /** 安装包内信令地址配置的最大字节数；超出即视为损坏。 */
    static final int MAX_ENDPOINT_BYTES = PairedRouteStore.MAX_ENDPOINT_LENGTH;

    /** 状态回调。在后台线程调用；界面负责切回主线程。 */
    public interface Listener {
        void changed(State state);
    }

    /** 一台已配对电脑。id 是对端公钥指纹的小写十六进制，name 是本机给它的备注。 */
    public static final class Peer {
        public final String id;
        public final String name;
        final long pairedAtMs, lastSuccessAtMs;

        Peer(String id, String name) { this(id, name, 0); }
        Peer(String id, String name, long pairedAtMs) { this(id, name, pairedAtMs, 0); }
        Peer(String id, String name, long pairedAtMs, long lastSuccessAtMs) {
            this.id = id;
            this.name = name;
            this.pairedAtMs = pairedAtMs;
            this.lastSuccessAtMs = lastSuccessAtMs;
        }

        public String getId() {
            return id;
        }

        public String getName() {
            return name;
        }

        @Override
        public boolean equals(Object other) {
            if (!(other instanceof Peer)) return false;
            Peer that = (Peer) other;
            return id.equals(that.id) && name.equals(that.name);
        }

        @Override
        public int hashCode() {
            return id.hashCode() * 31 + name.hashCode();
        }

        @Override
        public String toString() {
            // 不输出指纹和备注。
            return "PairingController.Peer";
        }
    }

    /** 不可变状态快照。字符串为空表示「无」。 */
    public static final class State {
        /** 已配对且未撤销的电脑，最近成功的排在前面。 */
        public final List<Peer> peers;
        final List<Peer> revoked;
        /** 正在进行一次配对。 */
        public final boolean busy;
        /** 等待本机确认时显示的六位核对码。 */
        public final String code;
        /** 安全的中文提示。 */
        public final String status;
        final boolean recordsLoaded;

        State(List<Peer> peers, boolean busy, String code, String status) {
            this(peers, busy, code, status, true);
        }
        State(List<Peer> peers, boolean busy, String code, String status, boolean recordsLoaded) {
            this(peers, busy, code, status, recordsLoaded, Collections.emptyList());
        }
        State(List<Peer> peers, boolean busy, String code, String status, boolean recordsLoaded, List<Peer> revoked) {
            this.revoked = Collections.unmodifiableList(revoked);
            this.recordsLoaded = recordsLoaded;
            this.peers = Collections.unmodifiableList(peers);
            this.busy = busy;
            this.code = code;
            this.status = status;
        }

        public List<Peer> getPeers() {
            return peers;
        }

        public boolean isBusy() {
            return busy;
        }

        public String getCode() {
            return code;
        }

        public String getStatus() {
            return status;
        }

        @Override
        public String toString() {
            // 不输出核对码和设备列表。
            return "PairingController.State[peers=" + peers.size() + ", busy=" + busy + "]";
        }
    }

    /**
     * 安装包内的信令地址配置来源：返回配置文件（生产为 assets/SignalEndpoint.txt）的原始字节。
     * 只在用户发起 join 后的后台线程上调用；文件不存在时抛 FileNotFoundException。
     */
    public interface EndpointSource {
        byte[] read() throws IOException;
    }

    // MARK: - 测试注入点（包内可见，正式入口不使用）

    /** 带登记的配对所用的 RouteEnrollment 入口。正式入口只用只接受 HTTPS /v1 的公开构造器。 */
    interface EnrollmentSource {
        RouteEnrollment open(String endpoint, File directory, DeviceKey key, byte[] localPublicKey,
                             TrustedPeers peers, Presence.Clock clock);
    }

    /** 本机身份入口。每次 join 现取，不在构造时接触存储。 */
    interface IdentitySource {
        DeviceKey open() throws DeviceKeyException;
    }

    /** 配对通道入口。每次 join 新建一条通道。 */
    interface ChannelSource {
        PairingTransport open();
    }

    /** 一次性期限。正式实现用后台定时线程，测试用手动触发。 */
    interface Expiry {
        Ticket schedule(long delayMs, Runnable task);

        void close();

        interface Ticket {
            void cancel();
        }
    }

    // MARK: - 字段

    private final File directory;
    private final Listener listener;
    private final IdentitySource identity;
    private final ChannelSource channels;
    private final Expiry expiry;
    private final int port;
    /** 安装包内的配置来源；null 表示未配置（普通配对）。 */
    private final EndpointSource endpoints;
    private final EnrollmentSource enrollments;
    private final Presence.Clock clock;
    private final ExecutorService serial;
    private final Object lock = new Object();

    private volatile boolean closed;
    /** 当前配对；只在 lock 内读写。 */
    private Session active;
    // 以下只在后台单线程上读写。
    private List<Peer> peers = Collections.emptyList();
    private String status = "";

    // MARK: - 初始化

    /** 正式入口（未配置信令地址）：directory 传 getNoBackupFilesDir()。构造不读文件、不建密钥、不起线程。 */
    public PairingController(File directory, Listener listener) {
        this(directory, listener, null);
    }

    /**
     * 正式入口：endpoints 读取安装包内的信令地址配置。配置只在用户发起 join 时于后台线程读取；
     * 构造和 refresh 都不读配置、不建密钥、不联网。
     */
    public PairingController(File directory, Listener listener, EndpointSource endpoints) {
        this(directory, listener, new KeystoreIdentity(), new ChannelSource() {
            @Override
            public PairingTransport open() {
                return new PairingTransport();
            }
        }, new ScheduledExpiry(), PairingTransport.DEFAULT_PORT, endpoints, PRODUCTION_ENROLLMENT,
            Presence.SYSTEM_CLOCK);
    }

    /** 包内入口：注入身份、通道、期限和端口，不带配置（普通配对）。任何一个为 null 都直接拒绝。 */
    PairingController(File directory, Listener listener, IdentitySource identity, ChannelSource channels,
                      Expiry expiry, int port) {
        this(directory, listener, identity, channels, expiry, port, null, null, Presence.SYSTEM_CLOCK);
    }

    /**
     * 包内入口：另注入安装包配置来源、RouteEnrollment 入口和时钟。endpoints 为 null 表示未配置，
     * 此时 enrollments 可以为 null；否则两者都必须给出。
     */
    PairingController(File directory, Listener listener, IdentitySource identity, ChannelSource channels,
                      Expiry expiry, int port, EndpointSource endpoints, EnrollmentSource enrollments,
                      Presence.Clock clock) {
        if (directory == null || listener == null || identity == null || channels == null || expiry == null
            || clock == null || (endpoints != null && enrollments == null)) {
            throw new IllegalArgumentException("pairing controller arguments");
        }
        this.directory = directory;
        this.listener = listener;
        this.identity = identity;
        this.channels = channels;
        this.expiry = expiry;
        this.port = port;
        this.endpoints = endpoints;
        this.enrollments = enrollments;
        this.clock = clock;
        this.serial = Executors.newSingleThreadExecutor(daemon("vc-pairing-state"));
    }

    // MARK: - 公开方法（全部立即返回）

    /** 重新读取已配对电脑。不创建密钥，不影响正在进行的配对。 */
    public void refresh() {
        post(null);
    }

    /**
     * 凭电脑的 VCP2 配对邀请发起一次配对，name 是本机给这台电脑的备注，不能为空。
     * 已有配对进行中时忽略；邀请或备注无效时只更新提示，不建立连接，也不碰身份存储。
     */
    public void join(String invitation, String name) {
        join(invitation, name, null);
    }

    void join(String invitation, String name, Peer repair) {
        if (closed) return;
        String text = invitation == null ? "" : invitation.trim();
        String note = name == null ? "" : name.trim();
        if (text.isEmpty()) {
            post("请粘贴或导入电脑的配对邀请");
            return;
        }
        if (text.startsWith("VC1|")) {
            post("这是临时通话邀请，请在通话页使用");
            return;
        }
        if (!text.startsWith("VCP2|")) {
            post("配对邀请无效");
            return;
        }
        if (!DeviceKeyLabel.isValid(note)) {
            post("请填写有效的电脑备注");
            return;
        }
        final Session session = new Session();
        final String invite = text;
        final String label = note;
        synchronized (lock) {
            if (closed || active != null) return;
            active = session;
        }
        try {
            session.ticket = expiry.schedule(TOTAL_TTL_MS, new Runnable() {
                @Override
                public void run() {
                    expire(session);
                }
            });
        } catch (RuntimeException error) {
            synchronized (lock) {
                if (active == session) active = null;
            }
            post("无法开始配对，请重试");
            return;
        }
        post(STATUS_CONNECTING);
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                runSession(session, invite, label, repair);
            }
        }, "vc-pairing-join");
        worker.setDaemon(true);
        worker.start();
    }

    /**
     * 用户核对六位数字一致后确认。只在等待确认时有效；确认之前不会保存任何东西。
     * 确认之后本轮不再接受取消，结果取决于电脑是否确认。
     */
    public void confirm() {
        if (closed) return;
        Session session;
        synchronized (lock) {
            session = active;
        }
        if (session != null) session.confirm();
    }

    /**
     * 取消本次配对：配对保存之前（等待确认时发出拒绝，其余阶段关闭通道）本轮不保存；
     * 配对已保存之后只放弃路由登记，配对保留。路由登记的结果已定局之后调用已无效果。
     */
    public void cancel() {
        if (closed) return;
        Session session;
        synchronized (lock) {
            session = active;
        }
        if (session != null && !session.stop(STATUS_CANCELLED)) {
            stopEnrollment(session, false, STATUS_SAVED_CANCELLED);
        }
    }

    /**
     * 配对已保存（已过提交点）时取消、关闭或到期：只放弃登记，配对保留，路由不留。
     * 配对通道立即关闭：正在等交接帧的线程马上醒来，本轮不再接收任何帧，也不发任何登记请求。
     * 登记已经定局的轮次不再受影响。
     * 标记与「结果定局」在同一把锁里先到先得：先取消的，迟到的路由不会留下；先定局的，取消无效果。
     */
    private void stopEnrollment(Session session, boolean quiet, String outcome) {
        if (!session.beginStopEnrollment(outcome)) return;
        PairingTransport channel = session.channel;
        if (channel != null) channel.close();
        RouteEnrollment enrollment = session.enrollment;
        if (enrollment != null) enrollment.cancel();
        if (!quiet) post(STATUS_SAVED_CANCELLING);
    }

    /**
     * 忘记一台电脑：删除本机记录，随后不再出现在列表里，并清理它的本地路由；清理失败只报告失败。
     * 不影响正在进行的配对和身份标记。
     */
    public void remove(String id) {
        if (closed) return;
        final String wanted = id == null ? "" : id;
        run(new Runnable() {
            @Override
            public void run() {
                removeNow(wanted);
            }
        });
    }

    /** 关闭：不再接受新任务，不再回调；进行中的配对立即放弃，已保存的配对只放弃路由登记。 */
    @Override
    public void close() {
        Session session;
        synchronized (lock) {
            if (closed) return;
            closed = true;
            session = active;
        }
        if (session != null && !session.stop(null)) stopEnrollment(session, true, STATUS_SAVED_CANCELLED);
        expiry.close();
        serial.shutdownNow();
    }

    // MARK: - 配对线程

    private void runSession(Session session, String invitation, String name, Peer repair) {
        // 配对没有提交时的兜底结局；每一路正常返回都会覆盖它。
        String outcome = STATUS_CANCELLED;
        // 写盘通知里赋值，之后的分支和回调都要读到，用数组传递。
        final TrustedPeers.Peer[] saved = new TrustedPeers.Peer[1];
        final boolean[] committed = {false};
        PairingTransport channel = session.channel = channels.open();
        try {
            // 通道刚建好就已被放弃时不再连接，也不创建身份。
            if (session.abandoned()) {
                outcome = STATUS_CANCELLED;
            } else if (!wellFormed(invitation)) {
                // 输入无效时不碰身份存储。
                outcome = "配对邀请无效";
            } else {
                // 配置先于身份和连接核对：配置损坏时不建立任何连接，也不碰身份存储。
                EndpointConfig config = endpoints == null ? EndpointConfig.absent() : readEndpoint();
                if (config.refusal != null) {
                    outcome = config.refusal;
                } else {
                    DeviceKey key = identity.open();
                    String refusal = prepareIdentity(key);
                    if (refusal != null) {
                        outcome = refusal;
                    } else {
                        try {
                            TrustedPeers peers = new TrustedPeers(directory);
                            DeviceKeyPublic repairing = repair == null ? null : matching(peers, repair, true).publicKey();
                            PairingSession.Confirmation confirmation = new PairingSession.Confirmation() {
                                @Override
                                public String decide(String localCode) throws InterruptedException {
                                    return awaitDecision(session, localCode);
                                }
                            };
                            if (config.endpoint == null) {
                                saved[0] = PairingSession.run(channel, invitation, port, key, peers, name, repairing,
                                    confirmation);
                                committed[0] = session.commit();
                                outcome = STATUS_DONE;
                            } else {
                                final DeviceKeyPublic own = key.load();
                                PairingSession.Handoff paired = PairingSession.runWithEnrollment(channel,
                                    invitation, port, key, peers, name, repairing, confirmation, clock::nowMs,
                                    new PairingSession.Saved() {
                                        @Override
                                        public void saved(TrustedPeers.Peer peer) {
                                            // 写盘成功即提交：此后取消、到期、关闭只停止登记。
                                            saved[0] = peer;
                                            if (!session.commit()) return;
                                            committed[0] = true;
                                            // 两分钟期限只管到提交点，登记有自己的有限等待。
                                            session.disarm();
                                            post(STATUS_SAVED_ENROLLING);
                                        }
                                    });
                                if (committed[0]) {
                                    outcome = enrollRoute(session, key, own, peers, saved[0], paired,
                                        config.endpoint);
                                }
                            }
                        } catch (DeviceKeyException error) {
                            outcome = afterCommit(committed[0], identityError(error));
                        } catch (PairingHandshake.PairingException error) {
                            outcome = afterCommit(committed[0], handshakeError(error));
                        } catch (TrustedPeersException error) {
                            outcome = afterCommit(committed[0], storeError(error));
                        } catch (InterruptedException error) {
                            Thread.currentThread().interrupt();
                            outcome = afterCommit(committed[0], STATUS_CANCELLED);
                        } catch (SocketTimeoutException error) {
                            outcome = afterCommit(committed[0], timeoutError(error));
                        } catch (IOException error) {
                            outcome = afterCommit(committed[0], transportError(error));
                        }
                    }
                }
            }
        } catch (Throwable error) {
            // 任何未预料的失败都只给固定提示，不带异常文本；已保存的记录不说成未保存。
            outcome = afterCommit(committed[0], STATUS_FAILED);
        } finally {
            channel.close();
        }
        String stopped = session.stopped;
        if (saved[0] != null && !committed[0]) {
            // 写盘之后、提交之前就被放弃：撤回本轮写入的那一条记录。
            if (stopped == null) stopped = STATUS_CANCELLED;
            if (!rollback(directory, saved[0])) stopped = "已取消，但本机记录未能删除，请在列表中移除";
        }
        session.finish();
        synchronized (lock) {
            if (active != session) return;
            active = null;
            // 结局在放行新一轮之前入队：旧一轮的提示不会排在新一轮的提示之后。
            post(stopped != null ? stopped : outcome);
        }
    }

    /** 写盘成功之后的任何失败都只影响路由：不能把已保存的配对说成未保存。 */
    private static String afterCommit(boolean committed, String outcome) {
        return committed ? STATUS_SAVED_NO_ROUTE : outcome;
    }

    /**
     * 配对已保存之后登记路由。任何结果都保留配对；只有路由可用才报完成，其余明确区分路由不可用。
     * 取消、关闭或到期先于结果定局时撤回本轮写入的路由；配对记录已不在时同样不保留路由。
     */
    private String enrollRoute(Session session, DeviceKey key, DeviceKeyPublic own, TrustedPeers peers,
                               TrustedPeers.Peer saved, PairingSession.Handoff paired, String endpoint) {
        RouteEnrollment.Result result = null;
        try {
            RouteEnrollment enrollment = enrollments.open(endpoint, directory, key, own.x963(), peers, clock);
            session.enrollment = enrollment;
            if (!session.enrollmentStopped()) result = enrollment.enroll(paired);
        } catch (RuntimeException error) {
            // 登记对象建不起来或结果异常：配对已保存，路由不可用；按结果未知处理。
        }
        boolean pairedNow = stillPaired(key, own, saved);
        boolean stopped = session.settleRoute();
        if (!stopped && pairedNow && result != null) return routeStatus(result.status());
        boolean clean = result == null || !result.routeAvailable()
            || dropRoute(directory, key, own.x963(), saved, endpoint, result.route());
        if (stopped) return clean ? session.routeStop() : STATUS_SAVED_CLEANUP_FAILED;
        if (result == null) return STATUS_SAVED_NO_ROUTE;
        return STATUS_RECORD_CHANGED;
    }

    /** 本轮保存的配对记录是否仍在：指纹、公钥、配对时间都要相同，且未撤销，本机密钥未变。 */
    private boolean stillPaired(DeviceKey key, DeviceKeyPublic own, TrustedPeers.Peer saved) {
        try {
            return Presence.target(key, own.x963(), new TrustedPeers(directory), saved.fingerprintHex(),
                saved.publicKey().x963(), saved.pairedAtMs()) != null;
        } catch (PresenceException | TrustedPeersException | RuntimeException error) {
            return false;
        }
    }

    /**
     * 撤回本轮写入的路由，只动本轮这一代配对的记录：
     * - 对端已不在可信记录里（忘记或撤销）：残留记录不可用，直接清掉；
     * - 对端已按新一代重新配对：不碰；
     * - 仍是同一代：保存的路由与本轮相同（或本轮结果未知）才清掉，别处写入的更新路由不碰。
     * 返回 true 表示本轮路由已不在记录里。包内可见，供测试直接核对。
     */
    static boolean dropRoute(File directory, DeviceKey key, byte[] localPublicKey, TrustedPeers.Peer saved,
                             String endpoint, String route) {
        try {
            TrustedPeers peers = new TrustedPeers(directory);
            PairedRouteStore store = new PairedRouteStore(directory, key, localPublicKey, peers);
            TrustedPeers.Peer current = peers.find(saved.publicKey());
            if (current == null || current.isRevoked()) {
                store.forget(saved.publicKey());
            } else if (current.pairedAtMs() == saved.pairedAtMs()) {
                String stored = store.load(Presence.target(key, localPublicKey, peers, saved.fingerprintHex(),
                    saved.publicKey().x963(), saved.pairedAtMs()), endpoint);
                if (stored == null || route == null || stored.equals(route)) store.forget(saved.publicKey());
            }
            return true;
        } catch (TrustedPeersException | PairedRouteStore.Failure | PresenceException | RuntimeException error) {
            return false;
        }
    }

    private static String routeStatus(RouteEnrollment.Status status) {
        switch (status) {
            case ENROLLED:
                return STATUS_DONE;
            case CANCELLED:
                return STATUS_SAVED_CANCELLED;
            case PENDING:
            case EXPIRED:
                return STATUS_SAVED_PENDING;
            default:
                return STATUS_SAVED_NO_ROUTE;
        }
    }

    /**
     * 撤回一次刚完成的登记：只删除指纹相同、配对时间等于本轮确认时间且未撤销的那一条。
     * 别的记录、别的轮次写入的记录和已撤销的记录都不动。包内可见，供测试直接核对。
     */
    static boolean rollback(File directory, TrustedPeers.Peer saved) {
        try {
            TrustedPeers store = new TrustedPeers(directory);
            for (TrustedPeers.Peer peer : store.list()) {
                if (peer.fingerprintHex().equals(saved.fingerprintHex()) && !peer.isRevoked()
                        && peer.pairedAtMs() == saved.pairedAtMs()) {
                    return store.forget(peer.publicKey());
                }
            }
            return false;
        } catch (TrustedPeersException error) {
            return false;
        }
    }

    /** 在配对线程上等待本机用户确认；返回核对码表示确认，返回 null 表示放弃。 */
    private String awaitDecision(Session session, String code) throws InterruptedException {
        synchronized (session) {
            if (session.decided || session.abandoned) return null;
            session.code = code;
            session.prompting = true;
        }
        post(STATUS_COMPARE);
        try {
            session.latch.await();
        } finally {
            // 对端拒绝或断开时 PairingSession 的监听线程会打断这里，提示随之消失。
            synchronized (session) {
                session.prompting = false;
            }
        }
        String decision;
        synchronized (session) {
            decision = session.abandoned ? null : session.decision;
        }
        if (decision != null) post(STATUS_CONFIRMING);
        return decision;
    }

    private void expire(Session session) {
        if (closed) return;
        if (!session.stop(STATUS_TIMEOUT)) stopEnrollment(session, false, STATUS_SAVED_TIMEOUT);
    }

    /** 一次配对。confirm、cancel、close、期限和提交检查都只通过它改变本轮结局，先到先得。 */
    private static final class Session {
        private final CountDownLatch latch = new CountDownLatch(1);
        volatile PairingTransport channel;
        volatile Expiry.Ticket ticket;
        volatile String stopped;
        /** 本轮的路由登记；已保存之后才建立。 */
        volatile RouteEnrollment enrollment;
        private boolean prompting;
        private boolean decided;
        private boolean abandoned;
        private boolean committed;
        private boolean finished;
        /** 已保存，登记路由被取消或关闭。 */
        private boolean enrollmentStopped;
        /** 路由登记的结果已定局，之后的取消不再生效。 */
        private boolean routeSettled;
        /** 登记被取消、关闭或到期时的结局提示。 */
        private String routeStop = STATUS_SAVED_CANCELLED;
        private String code;
        private String decision;

        /** 用户确认。只有正在等待确认时有效；被放弃或已结束的轮次里迟到的点击无效。 */
        synchronized void confirm() {
            if (!prompting || decided || abandoned || finished) return;
            decided = true;
            decision = code;
            latch.countDown();
        }

        /**
         * 放弃本轮，reason 为 null 表示 close。登记提交之前任何阶段都生效：正在等待确认时只放行，
         * 由配对线程发出拒绝；其余阶段直接关闭通道，唤醒阻塞的收发和监听线程。
         */
        synchronized boolean stop(String reason) {
            if (finished || abandoned || committed) return false;
            abandoned = true;
            stopped = reason;
            if (!prompting && channel != null) channel.close();
            latch.countDown();
            return true;
        }

        synchronized boolean abandoned() {
            return abandoned || finished;
        }

        /** 提交点：登记返回后仍在进行才提交；已被放弃时返回 false，由调用方撤回本轮写入。 */
        synchronized boolean commit() {
            if (abandoned) return false;
            committed = true;
            return true;
        }

        /** 已保存且登记尚未定局时放弃登记；只生效一次。 */
        synchronized boolean beginStopEnrollment(String outcome) {
            if (!committed || abandoned || finished || routeSettled || enrollmentStopped) return false;
            enrollmentStopped = true;
            routeStop = outcome;
            return true;
        }

        synchronized String routeStop() {
            return routeStop;
        }

        synchronized boolean enrollmentStopped() {
            return enrollmentStopped;
        }

        /** 登记结果定局；返回定局时是否已被取消或关闭。 */
        synchronized boolean settleRoute() {
            boolean stopped = enrollmentStopped;
            routeSettled = true;
            return stopped;
        }

        /** 提交之后不再受两分钟期限约束。 */
        synchronized void disarm() {
            Expiry.Ticket pending = ticket;
            if (pending != null) pending.cancel();
        }

        synchronized void finish() {
            finished = true;
            Expiry.Ticket pending = ticket;
            if (pending != null) pending.cancel();
        }

        synchronized String promptCode() {
            return prompting && !decided && code != null ? code : "";
        }
    }

    /**
     * 邀请的语法：VCP2|数字地址|Base64(32 字节)。地址是否可用（正式规则拒绝回环、链路本地、组播）
     * 由 PairingTransport 在连接前判定，这里不重复。
     */
    private static boolean wellFormed(String invitation) {
        try {
            String[] parts = invitation.split("[|]", -1);
            if (parts.length != 3 || !parts[0].equals("VCP2")) return false;
            if (Direct.numericAddress(parts[1]) == null) return false;
            return java.util.Base64.getDecoder().decode(parts[2]).length == 32;
        } catch (IllegalArgumentException error) {
            return false;
        }
    }

    // MARK: - 安装包内的信令地址配置

    /** 配置的三种结果：未配置（普通配对）、有效端点、拒绝（refusal 非空，不连接）。 */
    private static final class EndpointConfig {
        final String endpoint;
        final String refusal;

        private EndpointConfig(String endpoint, String refusal) {
            this.endpoint = endpoint;
            this.refusal = refusal;
        }

        static EndpointConfig absent() {
            return new EndpointConfig(null, null);
        }

        static EndpointConfig of(String endpoint) {
            return new EndpointConfig(endpoint, null);
        }

        static EndpointConfig refused(String refusal) {
            return new EndpointConfig(null, refusal);
        }
    }

    /**
     * 读取并核对安装包内的配置。空文件或文件不存在是未配置；非空时必须是公开的 HTTPS /v1 地址
     * （小写 https://、不含凭据、查询串、片段，长度在界内），按路由记录的同一套规则规范化。
     * 其余一律拒绝：不做任何连接，不猜默认地址，也不从邀请或网络补一个地址。
     */
    private EndpointConfig readEndpoint() {
        byte[] content;
        try {
            content = endpoints.read();
        } catch (java.io.FileNotFoundException absent) {
            return EndpointConfig.absent();
        } catch (IOException | RuntimeException error) {
            return EndpointConfig.refused(STATUS_CONFIG_UNREADABLE);
        }
        if (content == null) return EndpointConfig.refused(STATUS_CONFIG_UNREADABLE);
        if (content.length == 0) return EndpointConfig.absent();
        if (content.length > MAX_ENDPOINT_BYTES) return EndpointConfig.refused(STATUS_CONFIG_INVALID);
        for (byte value : content) {
            if (value < 0x21 || value > 0x7e) return EndpointConfig.refused(STATUS_CONFIG_INVALID);
        }
        String text = new String(content, StandardCharsets.US_ASCII);
        // 打包脚本只写小写的 https://；URL 解析会放过大写协议名，这里按损坏处理。
        if (!text.startsWith("https://")) return EndpointConfig.refused(STATUS_CONFIG_INVALID);
        try {
            return EndpointConfig.of(PairedRouteStore.canonicalEndpoint(text));
        } catch (PairedRouteStore.Failure | RuntimeException error) {
            return EndpointConfig.refused(STATUS_CONFIG_INVALID);
        }
    }

    // MARK: - 身份

    /**
     * join 前准备本机身份。返回 null 表示可以继续，否则是要显示的提示。
     * 已有合法密钥且没有标记时首次登记标记；其余情况按「不换钥、不覆盖」处理。
     */
    private String prepareIdentity(DeviceKey key) {
        synchronized (IDENTITY_LOCK) {
            DeviceKeyPublic own;
            try {
                own = key.load();
            } catch (DeviceKeyException error) {
                if (error.kind() != DeviceKeyError.NOT_FOUND) return "本机身份不可用，无法配对";
                return createFirstIdentity(key);
            }
            String fingerprint = hex(own.fingerprint());
            Marker marker;
            try {
                marker = readMarker();
            } catch (IOException error) {
                return "无法读取本机身份登记，无法配对";
            }
            if (marker.broken) return "本机身份登记已损坏，无法配对";
            if (marker.absent) return writeMarker(fingerprint) ? null : "无法登记本机身份，未配对";
            return marker.fingerprint.equals(fingerprint) ? null : "本机身份与登记不符，无法配对";
        }
    }

    /** 明确缺钥时的唯一创建路径：没有标记、可信记录可读且没有任何记录（含墓碑）。 */
    private String createFirstIdentity(DeviceKey key) {
        Marker marker;
        try {
            marker = readMarker();
        } catch (IOException error) {
            return "无法读取本机身份登记，无法配对";
        }
        if (!marker.absent) return "本机身份缺失，无法配对";
        try {
            if (!new TrustedPeers(directory).list().isEmpty()) return "本机身份缺失，无法配对";
        } catch (TrustedPeersException error) {
            return "配对记录无法读取，无法配对";
        }
        DeviceKeyPublic own;
        try {
            own = key.create();
        } catch (DeviceKeyException error) {
            if (error.kind() != DeviceKeyError.ALREADY_EXISTS) return "无法创建本机身份，未配对";
            try {
                own = key.load();
            } catch (DeviceKeyException reload) {
                return "无法创建本机身份，未配对";
            }
        }
        return writeMarker(hex(own.fingerprint())) ? null : "无法登记本机身份，未配对";
    }

    private static final class Marker {
        final boolean absent;
        final boolean broken;
        final String fingerprint;

        private Marker(boolean absent, boolean broken, String fingerprint) {
            this.absent = absent;
            this.broken = broken;
            this.fingerprint = fingerprint;
        }

        static Marker absent() {
            return new Marker(true, false, null);
        }

        static Marker broken() {
            return new Marker(false, true, null);
        }

        static Marker of(String fingerprint) {
            return new Marker(false, false, fingerprint);
        }
    }

    /** 标记只有三种结果：不存在、合法、损坏。读取异常向上抛，由调用方阻断。 */
    private Marker readMarker() throws IOException {
        Path path = new File(directory, IDENTITY_FILE).toPath();
        byte[] content;
        try {
            if (Files.size(path) != IDENTITY_BYTES) return Marker.broken();
            content = Files.readAllBytes(path);
        } catch (NoSuchFileException absent) {
            return Marker.absent();
        }
        String text = new String(content, StandardCharsets.US_ASCII);
        if (text.length() != IDENTITY_BYTES || !text.startsWith(IDENTITY_MAGIC)
                || text.charAt(IDENTITY_BYTES - 1) != '\n') {
            return Marker.broken();
        }
        String fingerprint = text.substring(IDENTITY_MAGIC.length(), IDENTITY_BYTES - 1);
        for (int index = 0; index < fingerprint.length(); index++) {
            char value = fingerprint.charAt(index);
            boolean hex = (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
            if (!hex) return Marker.broken();
        }
        return Marker.of(fingerprint);
    }

    /** 原子写入标记：先写同目录临时文件并落盘，再改名。已有标记一律不覆盖。 */
    private boolean writeMarker(String fingerprint) {
        Path temp = new File(directory, IDENTITY_TEMP).toPath();
        Path target = new File(directory, IDENTITY_FILE).toPath();
        try {
            Marker current = readMarker();
            if (!current.absent) return !current.broken && current.fingerprint.equals(fingerprint);
            Files.deleteIfExists(temp);
            byte[] content = (IDENTITY_MAGIC + fingerprint + "\n").getBytes(StandardCharsets.US_ASCII);
            Files.createFile(temp,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            FileChannel out = FileChannel.open(temp, StandardOpenOption.WRITE);
            try {
                out.write(ByteBuffer.wrap(content));
                out.force(true);
            } finally {
                out.close();
            }
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temp, target);
            }
            syncDirectory();
            return true;
        } catch (IOException | RuntimeException error) {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException ignored) {
                // 残留临时文件从不被读取。
            }
            return false;
        }
    }

    private void syncDirectory() {
        try {
            FileChannel.open(directory.toPath(), StandardOpenOption.READ).force(true);
        } catch (IOException | RuntimeException ignored) {
            // 目录落盘是尽力而为；内容已经 force 过。
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    // MARK: - 后台单线程：状态、列表、回调

    private void post(final String status) {
        if (closed) return;
        run(new Runnable() {
            @Override
            public void run() {
                publish(status);
            }
        });
    }

    private void run(Runnable task) {
        if (closed) return;
        try {
            serial.execute(task);
        } catch (RejectedExecutionException ignored) {
            // 已关闭。
        }
    }

    private void publish(String next) {
        if (closed) return;
        List<Peer> current = new ArrayList<Peer>();
        List<Peer> revoked = new ArrayList<>();
        String failure = reload(current, revoked);
        Session session;
        synchronized (lock) {
            // 读盘可能跨过 close，shutdownNow 不保证中止文件操作。
            if (closed) return;
            session = active;
        }
        peers = Collections.unmodifiableList(current);
        if (next != null) status = next;
        else if (failure != null) status = failure;
        State snapshot = new State(peers, session != null, session != null ? session.promptCode() : "", status, failure == null, revoked);
        // promptCode 也会等待会话锁。交付前再检查，不持锁调用界面。
        if (closed) return;
        try {
            listener.changed(snapshot);
        } catch (RuntimeException ignored) {
            // 界面回调出错不影响配对状态。
        }
    }

    /** 每次状态变化都重新读盘：列表只反映磁盘上的当前记录，已撤销的不显示。 */
    private String reload(List<Peer> into, List<Peer> revoked) {
        try {
            for (TrustedPeers.Peer peer : new TrustedPeers(directory).list()) {
                (peer.isRevoked() ? revoked : into).add(new Peer(peer.fingerprintHex(), peer.name(),
                    peer.pairedAtMs(), peer.lastSuccessAtMs()));
            }
            into.sort((a, b) -> Long.compare(b.lastSuccessAtMs, a.lastSuccessAtMs));
            return null;
        } catch (TrustedPeersException error) {
            return storeError(error);
        }
    }

    private static TrustedPeers.Peer matching(TrustedPeers store, Peer expected, boolean revoked)
            throws TrustedPeersException {
        for (TrustedPeers.Peer item : store.list()) {
            if (item.fingerprintHex().equals(expected.id) && item.pairedAtMs() == expected.pairedAtMs
                    && item.isRevoked() == revoked) return item;
        }
        throw TrustedPeersException.of(TrustedPeersError.STALE, "pairing changed");
    }

    static final class Availability {
        static final Availability UNKNOWN = new Availability("查询服务不可达", 0);
        static final Availability INVALID = new Availability("配对或登记不可用，请重新配对", 0);
        static final Availability UNAVAILABLE = new Availability("在线状态暂不可用，请稍后刷新", 0);
        static final Availability OFFLINE = new Availability("登记已过期", 0);
        final String label;
        final long lease;
        final long expires;
        private Availability(String label, long expires) { this(label, expires, expires); }
        private Availability(String label, long expires, long lease) {
            this.label = label;
            this.expires = expires;
            this.lease = lease;
        }
        String afterExpiry(long now) { return now >= lease ? OFFLINE.label : UNAVAILABLE.label; }

        static Availability result(RendezvousClient.Kind kind, RendezvousClient.Reason reason, long lease,
                                   long callExpires, long now) {
            if (reason == RendezvousClient.Reason.REJECTED || reason == RendezvousClient.Reason.EXPIRED)
                return UNAVAILABLE;
            if (reason == RendezvousClient.Reason.IDENTITY) return INVALID;
            if (kind == RendezvousClient.Kind.OFFLINE) return OFFLINE;
            if (kind != RendezvousClient.Kind.ONLINE && kind != RendezvousClient.Kind.PENDING_CALL) return UNKNOWN;
            if (lease <= now) return OFFLINE;
            if (lease - now > 90000) return UNKNOWN;
            if (kind == RendezvousClient.Kind.ONLINE) return new Availability("在线（可尝试呼叫）", lease);
            return callExpires <= now ? UNAVAILABLE : new Availability("在线 · 正在协商", Math.min(callExpires, lease), lease);
        }

        static Availability result(RendezvousClient.Kind kind, long expires, long now) {
            return result(kind, RendezvousClient.Reason.NONE, expires, 0, now);
        }
    }

    // Worker only. A list refresh never calls dial, initializes WebRTC or creates an identity.
    Availability lookup(Peer expected) {
        return lookup(expected, (endpoint, route, signer) -> {
            RendezvousClient.Outcome outcome = new RendezvousClient(
                RendezvousClient.endpoint(endpoint, false), route, signer, clock).lookup();
            return Availability.result(outcome.kind(), outcome.reason(), outcome.expiresAt(),
                outcome.call() == null ? 0 : outcome.call().expiresAt(), clock.nowMs());
        });
    }

    interface Lookup {
        Availability query(String endpoint, String route, RendezvousClient.Signer signer);
    }

    Availability lookup(Peer expected, Lookup lookup) {
        if (closed || endpoints == null) return Availability.INVALID;
        try {
            String address = readEndpoint().endpoint;
            if (address == null) return Availability.INVALID;
            DeviceKey key = identity.open();
            DeviceKeyPublic own = key.load();
            String fingerprint = hex(own.fingerprint());
            if (!fingerprint.equals(readMarker().fingerprint)) return Availability.INVALID;
            TrustedPeers store = new TrustedPeers(directory);
            TrustedPeers.Peer record = matching(store, expected, false);
            Presence.Target target = Presence.target(key, own.x963(), store, expected.id,
                record.publicKey().x963(), expected.pairedAtMs);
            PairedRouteStore routes = new PairedRouteStore(directory, key, own.x963(), store);
            String route = routes.load(target, address);
            if (closed || route == null) return Availability.INVALID;
            Availability result = lookup.query(address, route, (op, session, deadline) -> {
                if (closed || op != Presence.Operation.LOOKUP)
                    throw PresenceException.of(PresenceError.FORBIDDEN_OPERATION, "lookup");
                return Presence.sign(key, store, target, op, session, deadline, clock);
            });
            if (closed || !fingerprint.equals(readMarker().fingerprint)
                    || !route.equals(routes.load(target, address))) return Availability.INVALID;
            return result;
        } catch (Exception unavailable) { return Availability.INVALID; }
    }

    void rename(Peer expected, String note) {
        run(() -> {
            try {
                TrustedPeers store = new TrustedPeers(directory);
                store.rename(matching(store, expected, false).publicKey(), note.trim());
                publish("电脑备注已更新");
            } catch (TrustedPeersException error) { publish(storeError(error)); }
        });
    }

    void revokeForRepair(Peer expected) {
        run(() -> {
            try {
                TrustedPeers store = new TrustedPeers(directory);
                DeviceKeyPublic key = matching(store, expected, false).publicKey();
                store.revoke(key, clock.nowMs());
                publish(forgetRoute(key) ? "已撤销旧配对，请导入同一台 Mac 的新邀请" : "已撤销旧配对，但本地路由未能清理");
            } catch (TrustedPeersException error) { publish(storeError(error)); }
        });
    }

    void forgetAll(State expected) {
        run(() -> {
            try {
                TrustedPeers store = new TrustedPeers(directory);
                if (store.list().size() != expected.peers.size() + expected.revoked.size())
                    throw TrustedPeersException.of(TrustedPeersError.STALE, "pairing changed");
                for (Peer peer : expected.peers) matching(store, peer, false);
                for (Peer peer : expected.revoked) matching(store, peer, true);
                store.forgetAll();
                publish(forgetRoute(null) ? "已移除全部电脑" : "已移除全部电脑，本地路由未能清理");
            } catch (TrustedPeersException error) { publish(storeError(error)); }
        });
    }

    void forget(Peer expected) { run(() -> removeNow(expected.id, expected.pairedAtMs)); }
    private void removeNow(String id) { removeNow(id, 0); }
    private void removeNow(String id, long pairedAtMs) {
        if (closed) return;
        String outcome;
        DeviceKeyPublic removed = null;
        try {
            TrustedPeers store = new TrustedPeers(directory);
            TrustedPeers.Peer found = null;
            for (TrustedPeers.Peer peer : store.list()) {
                if (peer.fingerprintHex().equals(id)) {
                    found = peer;
                    break;
                }
            }
            if (found == null || (pairedAtMs != 0 && found.pairedAtMs() != pairedAtMs)) {
                outcome = "未找到这台电脑";
            } else {
                store.forget(found.publicKey());
                removed = found.publicKey();
                outcome = STATUS_REMOVED;
            }
        } catch (TrustedPeersException error) {
            outcome = storeError(error);
        }
        // 信任先移除，路由后清理：清理失败只报告，不恢复信任。
        if (removed != null && !forgetRoute(removed)) outcome = STATUS_REMOVED_ROUTE_LEFT;
        publish(outcome);
    }

    /**
     * 清理一台已移除设备的本地路由。没有路由记录文件时什么都不做，也不碰身份。
     * 失败返回 false：记录读不出、身份读不出或写不进去，调用方不得因此恢复信任。
     */
    private boolean forgetRoute(DeviceKeyPublic peerKey) {
        if (!new File(directory, PairedRouteStore.FILE_NAME).exists()) return true;
        try {
            DeviceKey key = identity.open();
            DeviceKeyPublic own = key.load();
            PairedRouteStore routes = new PairedRouteStore(directory, key, own.x963(), new TrustedPeers(directory));
            if (peerKey == null) routes.forgetAll();
            else routes.forget(peerKey);
            return true;
        } catch (DeviceKeyException | TrustedPeersException | PairedRouteStore.Failure | RuntimeException error) {
            return false;
        }
    }

    // MARK: - 固定提示

    private static String identityError(DeviceKeyException error) {
        return error.kind() == DeviceKeyError.NOT_FOUND ? "本机身份缺失，无法配对" : "本机身份不可用，无法配对";
    }

    private static String handshakeError(PairingHandshake.PairingException error) {
        switch (error.code()) {
            case PAIRING_EXPIRED:
                return STATUS_TIMEOUT;
            case PAIRING_REJECTED:
                return "电脑已取消配对，未保存";
            default:
                return "配对校验失败，未保存";
        }
    }

    private static String storeError(TrustedPeersException error) {
        switch (error.kind()) {
            case ALREADY_PAIRED:
                return "这台电脑已在配对列表中";
            case REVOKED:
                return "这台电脑的配对已被撤销，需要重新配对";
            case CAPACITY:
                return "配对设备已达上限";
            case INVALID_NAME:
                return "请填写有效的电脑备注";
            case INVALID_DIRECTORY:
                return "存储目录不可用";
            case CORRUPT:
            case UNSUPPORTED_VERSION:
                return "配对记录无法读取";
            case STALE:
                return "配对记录已变化，请重试";
            default:
                return "保存失败，请重试";
        }
    }

    private static String timeoutError(SocketTimeoutException error) {
        String stage = error.getMessage();
        if (stage != null && stage.startsWith("pairing transport: connect")) {
            return "无法连接电脑，请确认电脑正在等待配对";
        }
        return "等待电脑响应超时，未保存";
    }

    private static String transportError(IOException error) {
        String stage = error.getMessage();
        if (stage == null) return "连接中断，未保存";
        if (stage.equals("pairing declined")) return STATUS_CANCELLED;
        if (stage.equals("pairing transport: invitation") || stage.equals("pairing transport: port")) {
            return "配对邀请无效";
        }
        if (stage.equals("pairing transport: connect") || stage.equals("pairing transport: handshake")) {
            return "无法连接电脑，请确认电脑正在等待配对";
        }
        return "连接中断，未保存";
    }

    // MARK: - 正式依赖

    /** 真实 Keystore 身份。只在 join 线程上加载，不在构造时接触 Keystore。 */
    private static final class KeystoreIdentity implements IdentitySource {
        @Override
        public DeviceKey open() throws DeviceKeyException {
            return new DeviceKey(IDENTITY_LABEL, new AndroidKeyStoreBackend.Store());
        }
    }

    /** 正式登记入口：传输和路由记录的存储键是同一个 HTTPS /v1 端点，不接受明文。 */
    private static final EnrollmentSource PRODUCTION_ENROLLMENT = new EnrollmentSource() {
        @Override
        public RouteEnrollment open(String endpoint, File directory, DeviceKey key, byte[] localPublicKey,
                                    TrustedPeers peers, Presence.Clock clock) {
            return new RouteEnrollment(endpoint, directory, key, localPublicKey, peers, clock);
        }
    };

    private static final class ScheduledExpiry implements Expiry {
        private final ScheduledExecutorService service =
            Executors.newSingleThreadScheduledExecutor(daemon("vc-pairing-deadline"));

        @Override
        public Ticket schedule(long delayMs, Runnable task) {
            final ScheduledFuture<?> future = service.schedule(task, delayMs, TimeUnit.MILLISECONDS);
            return new Ticket() {
                @Override
                public void cancel() {
                    future.cancel(false);
                }
            };
        }

        @Override
        public void close() {
            service.shutdownNow();
        }
    }

    private static ThreadFactory daemon(final String name) {
        return new ThreadFactory() {
            @Override
            public Thread newThread(Runnable task) {
                Thread thread = new Thread(task, name);
                thread.setDaemon(true);
                return thread;
            }
        };
    }
}
