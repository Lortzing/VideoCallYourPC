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
//   PairingRegistration），普通配对永远不会复活已撤销的记录；显式重配不在本批接口里。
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
// - 状态只含安全的中文提示，不含邀请、核对码、密钥、指纹或异常文本。
// - close 之后不再接受新任务，也不再发出回调；进行中的配对立即放弃。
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

    /** 状态回调。在后台线程调用；界面负责切回主线程。 */
    public interface Listener {
        void changed(State state);
    }

    /** 一台已配对电脑。id 是对端公钥指纹的小写十六进制，name 是本机给它的备注。 */
    public static final class Peer {
        public final String id;
        public final String name;

        Peer(String id, String name) {
            this.id = id;
            this.name = name;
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
        /** 已配对且未撤销的电脑，按指纹升序；已撤销的记录不出现在这里。 */
        public final List<Peer> peers;
        /** 正在进行一次配对。 */
        public final boolean busy;
        /** 等待本机确认时显示的六位核对码。 */
        public final String code;
        /** 安全的中文提示。 */
        public final String status;

        State(List<Peer> peers, boolean busy, String code, String status) {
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

    // MARK: - 测试注入点（包内可见，正式入口不使用）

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
    private final ExecutorService serial;
    private final Object lock = new Object();

    private volatile boolean closed;
    /** 当前配对；只在 lock 内读写。 */
    private Session active;
    // 以下只在后台单线程上读写。
    private List<Peer> peers = Collections.emptyList();
    private String status = "";

    // MARK: - 初始化

    /** 正式入口：directory 传 getNoBackupFilesDir()。构造不读文件、不建密钥、不起线程。 */
    public PairingController(File directory, Listener listener) {
        this(directory, listener, new KeystoreIdentity(), new ChannelSource() {
            @Override
            public PairingTransport open() {
                return new PairingTransport();
            }
        }, new ScheduledExpiry(), PairingTransport.DEFAULT_PORT);
    }

    /** 包内入口：注入身份、通道、期限和端口。任何一个为 null 都直接拒绝。 */
    PairingController(File directory, Listener listener, IdentitySource identity, ChannelSource channels,
                      Expiry expiry, int port) {
        if (directory == null || listener == null || identity == null || channels == null || expiry == null) {
            throw new IllegalArgumentException("pairing controller arguments");
        }
        this.directory = directory;
        this.listener = listener;
        this.identity = identity;
        this.channels = channels;
        this.expiry = expiry;
        this.port = port;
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
                runSession(session, invite, label);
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

    /** 取消本次配对：等待确认时发出拒绝，其余阶段关闭通道；本轮不保存。登记已经完成之后调用已无效果。 */
    public void cancel() {
        if (closed) return;
        Session session;
        synchronized (lock) {
            session = active;
        }
        if (session != null) session.stop(STATUS_CANCELLED);
    }

    /** 忘记一台电脑：删除本机记录，随后不再出现在列表里。不影响正在进行的配对和身份标记。 */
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

    /** 关闭：不再接受新任务，不再回调；进行中的配对立即放弃。 */
    @Override
    public void close() {
        Session session;
        synchronized (lock) {
            if (closed) return;
            closed = true;
            session = active;
        }
        if (session != null) session.stop(null);
        expiry.close();
        serial.shutdownNow();
    }

    // MARK: - 配对线程

    private void runSession(Session session, String invitation, String name) {
        String outcome;
        TrustedPeers.Peer saved = null;
        PairingTransport channel = session.channel = channels.open();
        try {
            // 通道刚建好就已被放弃时不再连接，也不创建身份。
            if (session.abandoned()) {
                outcome = STATUS_CANCELLED;
            } else if (!wellFormed(invitation)) {
                // 输入无效时不碰身份存储。
                outcome = "配对邀请无效";
            } else {
                DeviceKey key = identity.open();
                String refusal = prepareIdentity(key);
                if (refusal != null) {
                    outcome = refusal;
                } else {
                    try {
                        saved = PairingSession.run(channel, invitation, port, key, new TrustedPeers(directory), name,
                            null, new PairingSession.Confirmation() {
                                @Override
                                public String decide(String localCode) throws InterruptedException {
                                    return awaitDecision(session, localCode);
                                }
                            });
                        outcome = STATUS_DONE;
                    } catch (DeviceKeyException error) {
                        outcome = identityError(error);
                    } catch (PairingHandshake.PairingException error) {
                        outcome = handshakeError(error);
                    } catch (TrustedPeersException error) {
                        outcome = storeError(error);
                    } catch (InterruptedException error) {
                        Thread.currentThread().interrupt();
                        outcome = STATUS_CANCELLED;
                    } catch (SocketTimeoutException error) {
                        outcome = timeoutError(error);
                    } catch (IOException error) {
                        outcome = transportError(error);
                    }
                }
            }
        } catch (Throwable error) {
            // 任何未预料的失败都只给固定提示，不带异常文本。
            outcome = "配对失败，未保存";
        } finally {
            channel.close();
        }
        String stopped = session.stopped;
        if (saved != null && !session.commit()) {
            // 登记刚完成就被放弃：撤回本轮写入的那一条记录。
            if (stopped == null) stopped = STATUS_CANCELLED;
            if (!rollback(directory, saved)) stopped = "已取消，但本机记录未能删除，请在列表中移除";
        }
        session.finish();
        synchronized (lock) {
            if (active != session) return;
            active = null;
        }
        post(stopped != null ? stopped : outcome);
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
        session.stop(STATUS_TIMEOUT);
    }

    /** 一次配对。confirm、cancel、close、期限和提交检查都只通过它改变本轮结局，先到先得。 */
    private static final class Session {
        private final CountDownLatch latch = new CountDownLatch(1);
        volatile PairingTransport channel;
        volatile Expiry.Ticket ticket;
        volatile String stopped;
        private boolean prompting;
        private boolean decided;
        private boolean abandoned;
        private boolean committed;
        private boolean finished;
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
        String failure = reload(current);
        Session session;
        synchronized (lock) {
            session = active;
        }
        peers = Collections.unmodifiableList(current);
        if (next != null) status = next;
        else if (failure != null) status = failure;
        State snapshot = new State(peers, session != null, session != null ? session.promptCode() : "", status);
        try {
            listener.changed(snapshot);
        } catch (RuntimeException ignored) {
            // 界面回调出错不影响配对状态。
        }
    }

    /** 每次状态变化都重新读盘：列表只反映磁盘上的当前记录，已撤销的不显示。 */
    private String reload(List<Peer> into) {
        try {
            for (TrustedPeers.Peer peer : new TrustedPeers(directory).list()) {
                if (!peer.isRevoked()) into.add(new Peer(peer.fingerprintHex(), peer.name()));
            }
            return null;
        } catch (TrustedPeersException error) {
            return storeError(error);
        }
    }

    private void removeNow(String id) {
        if (closed) return;
        String outcome;
        try {
            TrustedPeers store = new TrustedPeers(directory);
            TrustedPeers.Peer found = null;
            for (TrustedPeers.Peer peer : store.list()) {
                if (peer.fingerprintHex().equals(id)) {
                    found = peer;
                    break;
                }
            }
            if (found == null) {
                outcome = "未找到这台电脑";
            } else {
                store.forget(found.publicKey());
                outcome = "已移除这台电脑";
            }
        } catch (TrustedPeersException error) {
            outcome = storeError(error);
        }
        publish(outcome);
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
