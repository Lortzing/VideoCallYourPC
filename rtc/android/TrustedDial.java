package com.lortzing.videocall;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Locale;
import java.util.function.BooleanSupplier;
import org.webrtc.PeerConnectionFactory;

// Android 后台拨号业务（N03/N05 手机侧）：用户选定一台已配对电脑后，在后台完成
// 「只加载本机身份 → 按所选 id 重新核对可信记录 → 固定目标 → 拨号 → 接通」，
// 成功才把 ScreenSession 交给界面；取消、失败、忙线、过期、撤销、换钥一律关闭本次拨号，
// 不交给界面，只回调一个固定种类的错误。
//
// 边界：
// - 一个实例一次拨号（Android 每次拨号创建独立 RendezvousDial）。start 立即返回，
//   全部耗时操作在后台线程；Listener 回调也在后台线程，界面负责切回主线程。
// - 身份与 PairingController 用同一个私有目录、同一个标签和同一个「曾用身份」标记，
//   但只加载、从不创建，也不写标记：密钥缺失、不可读、标记缺失、与标记不符、标记损坏或读不出
//   都阻断。标记缺失时不拨号，也绝不补建；交付界面之前再复核一次标记。
// - 可信记录每次都重新打开、按用户所选 id 查找；固定目标后，交付界面之前再核对一次，
//   失败后再核对一次，以便把笼统的传输失败细化为撤销、换钥、忘记或记录不可读。
// - 产品入口只接收非秘密参数：私有目录、安装包内配置的 HTTPS /v1 端点、PeerConnectionFactory 和 STUN 参数。
//   路由标识从不由调用方传入：每次拨号都新建 PairedRouteStore、从同一个私有目录重新读取，按已固定的
//   目标（对端公钥与配对时间）和已配置端点取路由；没有可用路由就拒绝，不回退到任何旧路由。
//   交付界面之前再从同目录读一次，路由必须仍是拨号时的那一条。
// - 显式 route 的构造器是包内可见的兼容测试入口，包外无法调用；它不做路由记录核对。
// - Endpoint、PeerConnectionFactory、STUN 主机和端口都由调用方显式给出，构造时校验；
//   route 只出现在包内的兼容入口。
// - 拨号复用 RendezvousDial，协商时给 ScreenChannel 绑定本轮复核。恢复前重查身份标记、配对代次和路由。
// - 不记录任何内容：toString、错误和回调都不含路由标识、设备指纹、端点、会话、密钥、SDP 或候选。
// - 回调与取消、关闭在同一个提交点串行：每个回调发出之前都在同一把锁里确认没有被取消或关闭，
//   先到者生效。取消或关闭先到，ready 和 failed 都不再发出（cancel、close 本身就是通知）；
//   回调先提交，则照常发出，cancel、close 立即返回，不等它，也不打断后台线程。
//   锁内只改状态，不做 IO、不调用外部代码，所以 UI 线程调用 cancel、close 不会被回调或网络阻塞。
// - 提交之后会话归界面所有，不再被本类关闭；close 之后不再开始任何回调。
// Java 8 语法；除 org.webrtc 的纯 Java 值类型外不依赖 android.*，可用注入替身在普通 JVM 上检查。
public final class TrustedDial implements AutoCloseable {
    /** 与 PairingController 相同的本机身份标签。 */
    static final String IDENTITY_LABEL = "video-call-your-pc.device";
    /** 与 PairingController 相同的「曾用身份」标记文件。 */
    static final String IDENTITY_FILE = "identity-marker.bin";
    private static final String IDENTITY_MAGIC = "vcypc-identity/1\n";
    private static final int IDENTITY_BYTES = IDENTITY_MAGIC.length() + 64 + 1;

    /** 固定错误种类。 */
    public enum Code {
        /** id 不是 64 位小写十六进制。 */
        INVALID_REQUEST,
        /** 本机密钥不存在。不会创建。 */
        IDENTITY_MISSING,
        /** 本机密钥不可读或签名失败。 */
        IDENTITY_UNAVAILABLE,
        /** 本机密钥已不是标记登记的那一把。 */
        IDENTITY_CHANGED,
        /** 身份标记不存在：本机身份尚未登记。不会补建，也不会拨号。 */
        IDENTITY_MARKER_MISSING,
        /** 身份标记损坏或读不出。 */
        IDENTITY_MARKER_INVALID,
        /** 可信记录无法打开或读取。 */
        STORE_UNAVAILABLE,
        /** 可信记录里没有所选的电脑。 */
        UNKNOWN_DEVICE,
        /** 所选电脑的记录已撤销。 */
        REVOKED,
        /** 所选电脑的公钥或配对时间已变（撤销后重配、换钥）。 */
        PEER_CHANGED,
        /** 可信记录在本次拨号期间发生了其他写入（改名、记成功等）。 */
        PAIRING_CHANGED,
        /** 电脑不在线。 */
        OFFLINE,
        /** 电脑正在另一通协商里。 */
        BUSY,
        /** 协商或通话期限已过。 */
        EXPIRED,
        /** 用户取消。 */
        CANCELLED,
        /** 实例已关闭。 */
        CLOSED,
        /** 拨号没有拿到可用结果。 */
        DIAL_FAILED,
        /** 协商失败：offer 校验、回答、路径或通道。 */
        NEGOTIATION_FAILED,
        /** 没有可用于所选电脑和已配置端点的已存路由：缺失、保存时的端点不同，或路由属于更早的配对。 */
        ROUTE_MISSING,
        /** 已存路由在本次拨号期间被替换或清除，交付之前复核时已不是拨号时的那一条。 */
        ROUTE_CHANGED,
        /** 路由记录文件损坏。 */
        ROUTE_STORE_CORRUPT,
        /** 路由记录无法读取、版本不受支持、目录不可用或读取期间被改写。 */
        ROUTE_STORE_UNAVAILABLE
    }

    /** 拨号失败。只含固定种类，文本不含任何输入。 */
    public static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        private final Code code;

        Failure(Code code) {
            super("trusted-dial: " + code.name().toLowerCase(Locale.US));
            this.code = code;
        }

        public Code code() {
            return code;
        }

        @Override
        public String toString() {
            return "TrustedDial.Failure[" + code + "]";
        }
    }

    /** 结果回调，在后台线程上各调用一次。 */
    public interface Listener {
        /** 通话已接通且仍然有效；会话归界面所有，由界面负责关闭。 */
        void ready(ScreenSession session);

        /** 本次拨号已关闭且没有交给界面任何会话。 */
        void failed(Failure failure);
    }

    // MARK: - 注入点（包内可见，正式入口只注入身份来源）

    /** 本机身份入口。只读取，不创建。 */
    interface IdentitySource {
        DeviceKey open() throws DeviceKeyException;
    }

    /** 一次拨号。正式实现是 LiveCall：RendezvousDial 加 ScreenChannel.answer。 */
    interface Call {
        RendezvousClient.Kind dial() throws IOException;

        ScreenSession answer(BooleanSupplier resumeCheck) throws IOException, InterruptedException;

        /** 通话在当前记录下是否仍然有效。 */
        boolean isCurrent();

        /** 本地先使本轮失效，并尽力通知电脑挂断；可与任何网络操作并发。 */
        void cancel();

        /** 关闭：已接通的会话被关闭，未接通的拨号被取消并尽力挂断。 */
        void close();
    }

    interface CallFactory {
        Call create(RendezvousClient.Endpoint endpoint, String route, DeviceKey key, TrustedPeers peers,
                    Presence.Target target, Presence.Clock clock, PeerConnectionFactory factory,
                    String stunHost, int stunPort);
    }

    /** ScreenChannel.answer 的形状；测试用替身替换它，不加载原生代码。 */
    interface Answer {
        ScreenSession answer(RendezvousDial dial, DeviceKey key, PeerConnectionFactory factory,
                             String stunHost, int stunPort, BooleanSupplier resumeCheck) throws IOException, InterruptedException;
    }

    // MARK: - 字段

    private final File directory;
    private final IdentitySource identity;
    private final RendezvousClient.Endpoint endpoint;
    /** 已配置端点的规范文本；只有从已存路由拨号时非空。 */
    private final String endpointText;
    /** 显式注入的路由；产品入口为 null，路由只在拨号线程上读取。 */
    private final String route;
    private final PeerConnectionFactory factory;
    private final String stunHost;
    private final int stunPort;
    private final Presence.Clock clock;
    private final CallFactory calls;
    private final Object lock = new Object();

    private boolean started;
    private boolean cancelled;
    private boolean closed;
    /** 回调已提交，正在或即将发出。 */
    private boolean delivering;
    private Thread worker;
    private Call call;

    // MARK: - 初始化

    /**
     * 产品入口：从已存路由拨号。directory 传 getNoBackupFilesDir()；endpoint 传安装包内配置的
     * HTTPS /v1 地址（与 PairingController 用同一个规范化规则，只接受 HTTPS，不接受明文回环）；
     * factory 和 STUN 参数必须显式给出。调用方不传路由：路由在拨号线程上从同目录的
     * PairedRouteStore 读取。构造不读文件、不接触 Keystore、不起线程。
     */
    public TrustedDial(File directory, String endpoint, PeerConnectionFactory factory, String stunHost,
                       int stunPort) {
        this(directory, requireStoredFactory(endpoint, factory, stunHost, stunPort), endpoint, factory, stunHost,
            stunPort, Presence.SYSTEM_CLOCK, TrustedDial::live);
    }

    /**
     * 包内兼容测试入口：路由由调用方显式给出，不读路由记录；包外不可见，正式界面无法传入路由。
     * 构造不读文件、不接触 Keystore、不起线程。
     */
    TrustedDial(File directory, RendezvousClient.Endpoint endpoint, String route,
                PeerConnectionFactory factory, String stunHost, int stunPort) {
        this(directory, requireFactory(endpoint, route, factory, stunHost, stunPort),
            endpoint, route, factory, stunHost, stunPort, Presence.SYSTEM_CLOCK, TrustedDial::live);
    }

    /** 包内注入入口：显式路由，另注入身份来源、时钟和拨号工厂。 */
    TrustedDial(File directory, IdentitySource identity, RendezvousClient.Endpoint endpoint, String route,
                PeerConnectionFactory factory, String stunHost, int stunPort, Presence.Clock clock,
                CallFactory calls) {
        // 注入的拨号工厂不使用 factory 时可以传 null；正式入口自己要求非空。
        if (directory == null || identity == null || endpoint == null || clock == null
                || calls == null || !RendezvousWire.isId(route)) {
            throw new IllegalArgumentException("trusted-dial: invalid configuration");
        }
        // STUN 参数在这里就按 DirectRTC 的规则校验；不合法直接拒绝，不等到协商阶段。
        DirectRTC.configuration(stunHost, stunPort);
        this.directory = directory;
        this.identity = identity;
        this.endpoint = endpoint;
        this.endpointText = null;
        this.route = route;
        this.factory = factory;
        this.stunHost = stunHost;
        this.stunPort = stunPort;
        this.clock = clock;
        this.calls = calls;
    }

    /** 包内注入入口：已存路由，另注入身份来源、时钟和拨号工厂。端点先规范化；不是 HTTPS /v1 就拒绝。 */
    TrustedDial(File directory, IdentitySource identity, String endpoint, PeerConnectionFactory factory,
                String stunHost, int stunPort, Presence.Clock clock, CallFactory calls) {
        // 注入的拨号工厂不使用 factory 时可以传 null；正式入口自己要求非空。
        if (directory == null || identity == null || clock == null || calls == null) {
            throw new IllegalArgumentException("trusted-dial: invalid configuration");
        }
        DirectRTC.configuration(stunHost, stunPort);
        String canonical;
        try {
            // 只接受 HTTPS /v1：明文回环端点也不接受。异常文本不带出输入。
            canonical = PairedRouteStore.canonicalEndpoint(endpoint);
            this.endpoint = RendezvousClient.endpoint(canonical, false);
        } catch (PairedRouteStore.Failure | RuntimeException error) {
            throw new IllegalArgumentException("trusted-dial: invalid configuration");
        }
        this.directory = directory;
        this.identity = identity;
        this.endpointText = canonical;
        this.route = null;
        this.factory = factory;
        this.stunHost = stunHost;
        this.stunPort = stunPort;
        this.clock = clock;
        this.calls = calls;
    }

    private static IdentitySource requireStoredFactory(String endpoint, PeerConnectionFactory factory,
                                                       String stunHost, int stunPort) {
        if (endpoint == null || factory == null) {
            throw new IllegalArgumentException("trusted-dial: invalid configuration");
        }
        DirectRTC.configuration(stunHost, stunPort);
        return keystoreIdentity();
    }

    private static IdentitySource requireFactory(RendezvousClient.Endpoint endpoint, String route,
                                                 PeerConnectionFactory factory, String stunHost, int stunPort) {
        if (endpoint == null || factory == null || !RendezvousWire.isId(route)) {
            throw new IllegalArgumentException("trusted-dial: invalid configuration");
        }
        DirectRTC.configuration(stunHost, stunPort);
        return keystoreIdentity();
    }

    // MARK: - 公开方法（全部立即返回）

    /**
     * 按所选电脑的 id（对端公钥指纹，64 位小写十六进制）发起一次后台拨号。
     * 同一实例只能发起一次；id 或 listener 为 null 直接拒绝，其余结果都通过 listener 回调。
     */
    public void start(String id, Listener listener) {
        if (id == null || listener == null) throw new IllegalArgumentException("trusted-dial: invalid request");
        Thread thread;
        synchronized (lock) {
            if (started) throw new IllegalStateException("trusted-dial: already started");
            started = true;
            thread = worker = new Thread(new Runnable() {
                @Override
                public void run() {
                    dial(id, listener);
                }
            }, "trusted-dial");
            thread.setDaemon(true);
        }
        thread.start();
    }

    /** 取消：本次拨号作废，进行中的拨号被关闭；之后不再开始任何回调。 */
    public void cancel() {
        Call current;
        Thread thread;
        synchronized (lock) {
            if (cancelled || closed) return;
            cancelled = true;
            current = call;
            // 回调已提交时只作废后续，不再打断正在发出回调的后台线程。
            thread = delivering ? null : worker;
        }
        stop(current, thread);
    }

    /** 关闭：等同取消。已交给界面的会话不受影响。 */
    @Override
    public void close() {
        Call current;
        Thread thread;
        synchronized (lock) {
            if (closed) return;
            closed = true;
            cancelled = true;
            current = call;
            thread = delivering ? null : worker;
        }
        stop(current, thread);
    }

    @Override
    public String toString() {
        // 不输出目录、端点、路由标识或设备指纹。
        return "TrustedDial";
    }

    private void stop(Call current, Thread thread) {
        if (current != null) current.cancel();
        // 唤醒阻塞在轮询或协商等待里的后台线程；网络读写本身只等超时。
        if (thread != null) thread.interrupt();
    }

    // MARK: - 后台拨号

    private void dial(String id, Listener listener) {
        Failure failure;
        Call current = null;
        boolean answering = false;
        DeviceKey key = null;
        DeviceKeyPublic own = null;
        Presence.Target target = null;
        // 本轮实际使用的路由：显式注入的，或拨号时从路由记录读到的。
        String route = this.route;
        try {
            if (!RendezvousWire.isId(id)) throw new Failure(Code.INVALID_REQUEST);
            checkStopped();
            try {
                key = identity.open();
            } catch (DeviceKeyException error) {
                // 身份入口本身不可用（例如 Keystore 打不开）：按身份不可用处理，不创建。
                throw new Failure(error.kind() == DeviceKeyError.NOT_FOUND ? Code.IDENTITY_MISSING
                    : Code.IDENTITY_UNAVAILABLE);
            }
            own = loadIdentity(key);
            verifyMarker(own);
            TrustedPeers peers = openStore();
            target = pin(key, own, peers, id);
            checkStopped();
            if (endpointText != null) {
                // 产品入口：每次都从同目录重新取路由，缺失、端点不符或不再可信都到此为止。
                route = loadRoute(key, own, peers, target);
                checkStopped();
            }
            synchronized (lock) {
                checkStopped();
                current = call = calls.create(endpoint, route, key, peers, target, clock, factory, stunHost, stunPort);
            }
            RendezvousClient.Kind kind = current.dial();
            if (kind != RendezvousClient.Kind.DIALED) {
                throw new Failure(kind == RendezvousClient.Kind.OFFLINE ? Code.OFFLINE
                    : kind == RendezvousClient.Kind.BUSY ? Code.BUSY : Code.DIAL_FAILED);
            }
            checkStopped();
            answering = true;
            ScreenSession session = current.answer(resumeCheck(key, own, id, target, route, peers));
            checkStopped();
            // 交付之前再核对一次：撤销、换钥、忘记、改名或记录不可读都不交给界面。
            recheck(key, own, id, target, route);
            if (!session.isOpen() || !current.isCurrent()) throw new Failure(Code.NEGOTIATION_FAILED);
            // 交付的提交点：取消或关闭先到就不交付，转入失败路径关闭会话。
            if (!commit()) throw new Failure(stoppedCode());
            try {
                listener.ready(session);
            } catch (RuntimeException error) {
                // 界面没有接住会话：不能把它留在后台。
                current.close();
            } finally {
                delivered();
            }
            return;
        } catch (Failure error) {
            failure = error;
        } catch (TrustedPeersException error) {
            failure = new Failure(Code.STORE_UNAVAILABLE);
        } catch (PresenceException error) {
            failure = presence(error);
        } catch (InterruptedException error) {
            failure = new Failure(Code.NEGOTIATION_FAILED);
        } catch (IOException error) {
            failure = transport(error, answering);
        } catch (DirectPeer.Rejected error) {
            failure = new Failure(Code.NEGOTIATION_FAILED);
        } catch (RuntimeException error) {
            failure = new Failure(answering ? Code.NEGOTIATION_FAILED : Code.DIAL_FAILED);
        }
        Code stopped = stoppedCode();
        if (stopped != null) failure = new Failure(stopped);
        else if (target != null) failure = refine(failure, key, own, id, target);
        // 任何失败都先关闭本次拨号，再通知界面。
        if (current != null) current.close();
        Thread.interrupted();
        // 失败回调与 ready 走同一个提交点：取消或关闭先到就不回调。
        if (!commit()) return;
        try {
            listener.failed(failure);
        } catch (RuntimeException ignored) {
            // 界面回调出错不影响已经关闭的拨号。
        } finally {
            delivered();
        }
    }

    // MARK: - 身份与记录

    /** 只加载。缺失与不可读分开报告，从不创建。 */
    private static DeviceKeyPublic loadIdentity(DeviceKey key) throws Failure {
        try {
            return key.load();
        } catch (DeviceKeyException error) {
            throw new Failure(error.kind() == DeviceKeyError.NOT_FOUND ? Code.IDENTITY_MISSING
                : Code.IDENTITY_UNAVAILABLE);
        }
    }

    /**
     * 与 PairingController 相同的标记格式。标记必须存在且指纹与本机密钥一致；缺失、损坏或读不出都阻断。
     * 只读：不创建、不补建、不改写。目录本身不可用时按记录不可用报告。
     */
    private void verifyMarker(DeviceKeyPublic own) throws Failure {
        if (!directory.isDirectory()) throw new Failure(Code.STORE_UNAVAILABLE);
        Path path = new File(directory, IDENTITY_FILE).toPath();
        byte[] content;
        try {
            if (Files.size(path) != IDENTITY_BYTES) throw new Failure(Code.IDENTITY_MARKER_INVALID);
            content = Files.readAllBytes(path);
        } catch (NoSuchFileException absent) {
            throw new Failure(Code.IDENTITY_MARKER_MISSING);
        } catch (IOException unreadable) {
            throw new Failure(Code.IDENTITY_MARKER_INVALID);
        }
        String text = new String(content, StandardCharsets.US_ASCII);
        if (text.length() != IDENTITY_BYTES || !text.startsWith(IDENTITY_MAGIC)
                || text.charAt(IDENTITY_BYTES - 1) != '\n') {
            throw new Failure(Code.IDENTITY_MARKER_INVALID);
        }
        if (!text.substring(IDENTITY_MAGIC.length(), IDENTITY_BYTES - 1).equals(hex(own.fingerprint()))) {
            throw new Failure(Code.IDENTITY_CHANGED);
        }
    }

    private TrustedPeers openStore() throws TrustedPeersException {
        return new TrustedPeers(directory);
    }

    /** 按用户所选 id 重新核对可信记录并固定目标：记录必须存在、未撤销，公钥和配对时间以此为准。 */
    private static Presence.Target pin(DeviceKey key, DeviceKeyPublic own, TrustedPeers peers, String id)
            throws Failure, TrustedPeersException, PresenceException {
        TrustedPeers.Peer record = null;
        for (TrustedPeers.Peer peer : peers.list()) {
            if (peer.fingerprintHex().equals(id)) {
                record = peer;
                break;
            }
        }
        if (record == null) throw new Failure(Code.UNKNOWN_DEVICE);
        if (record.isRevoked()) throw new Failure(Code.REVOKED);
        return Presence.target(key, own.x963(), peers, id, record.publicKey().x963(), record.pairedAtMs());
    }

    // Bind this attempt's original target and route before creating the channel. After handoff
    // the dial facade may be closed by the UI. The channel owns cancellation from that point.
    private BooleanSupplier resumeCheck(DeviceKey key, DeviceKeyPublic own, String id,
                                        Presence.Target target, String route, TrustedPeers original) {
        return () -> {
            try {
                // The original store advances only for this call's first displayed ACK. It
                // rejects any external write as stale, including rename and re-pair.
                synchronized (original) {
                    Presence.Target current = Presence.target(key, own.x963(), original, id,
                        target.publicKey(), target.pairedAtMs());
                    recheck(key, own, id, current, route);
                }
                return true;
            } catch (Failure | TrustedPeersException | PresenceException | RuntimeException rejected) {
                return false;
            }
        };
    }

    /**
     * 交付界面和断线恢复之前的复核：标记再核对一次；重新打开记录，按固定的目标核对一遍，并要求写入代数没有变化；
     * 产品入口再从同目录读一次路由，必须仍是拨号时的那一条。
     */
    private void recheck(DeviceKey key, DeviceKeyPublic own, String id, Presence.Target target, String route)
            throws Failure, TrustedPeersException, PresenceException {
        verifyMarker(own);
        TrustedPeers peers = openStore();
        Presence.Target live = Presence.target(key, own.x963(), peers, id,
            target.publicKey(), target.pairedAtMs());
        if (live.generation() != target.generation()) throw new Failure(Code.PAIRING_CHANGED);
        if (endpointText != null && !route.equals(loadRoute(key, own, peers, target))) {
            throw new Failure(Code.ROUTE_CHANGED);
        }
    }

    /**
     * 产品入口取路由：新建 PairedRouteStore，从同一个私有目录重新读取，按已固定的目标和已配置端点取路由。
     * 记录里没有这条路由、保存时的端点不同、本机身份已变，或对端已撤销、忘记、换钥、重配，都拒绝；
     * 文件损坏或读不出单独报告。不创建、修改或清除任何路由条目（记录层打开时只会删除残留的临时文件）。
     */
    private String loadRoute(DeviceKey key, DeviceKeyPublic own, TrustedPeers peers, Presence.Target target)
            throws Failure {
        String stored;
        try {
            stored = new PairedRouteStore(directory, key, own.x963(), peers).load(target, endpointText);
        } catch (PairedRouteStore.Failure error) {
            throw new Failure(routeStore(error.kind()));
        } catch (RuntimeException error) {
            throw new Failure(Code.ROUTE_STORE_UNAVAILABLE);
        }
        if (stored == null) throw new Failure(Code.ROUTE_MISSING);
        if (!RendezvousWire.isId(stored)) throw new Failure(Code.ROUTE_STORE_CORRUPT);
        return stored;
    }

    /** 路由记录层的错误只映射到固定种类，不带出记录层的阶段或任何输入。 */
    private static Code routeStore(PairedRouteStore.Error kind) {
        switch (kind) {
            case CORRUPT:
                return Code.ROUTE_STORE_CORRUPT;
            case LOCAL_KEY_UNAVAILABLE:
                return Code.IDENTITY_UNAVAILABLE;
            case LOCAL_KEY_CHANGED:
                return Code.IDENTITY_CHANGED;
            default:
                // 目录不可用、读写失败、版本不受支持、本实例落后于磁盘、目标或端点格式不符。
                return Code.ROUTE_STORE_UNAVAILABLE;
        }
    }

    /**
     * 失败后的复核：把笼统的拨号、协商或记录读取失败细化为撤销、换钥、忘记、身份变化或记录不可读。
     * 记录和身份都没有变化时保留原来的错误。
     */
    private Failure refine(Failure failure, DeviceKey key, DeviceKeyPublic own, String id, Presence.Target target) {
        if (failure.code != Code.DIAL_FAILED && failure.code != Code.NEGOTIATION_FAILED
                && failure.code != Code.PAIRING_CHANGED && failure.code != Code.STORE_UNAVAILABLE
                && failure.code != Code.ROUTE_MISSING && failure.code != Code.ROUTE_CHANGED) {
            return failure;
        }
        try {
            Presence.target(key, own.x963(), openStore(), id, target.publicKey(), target.pairedAtMs());
            return failure;
        } catch (PresenceException error) {
            return presence(error);
        } catch (TrustedPeersException error) {
            return new Failure(Code.STORE_UNAVAILABLE);
        } catch (RuntimeException error) {
            return failure;
        }
    }

    private static Failure presence(PresenceException error) {
        switch (error.kind()) {
            case UNKNOWN_PEER:
                return new Failure(Code.UNKNOWN_DEVICE);
            case REVOKED:
                return new Failure(Code.REVOKED);
            case PEER_CHANGED:
                return new Failure(Code.PEER_CHANGED);
            case GENERATION_CHANGED:
                return new Failure(Code.PAIRING_CHANGED);
            case STORE_UNAVAILABLE:
                return new Failure(Code.STORE_UNAVAILABLE);
            case LOCAL_KEY_UNAVAILABLE:
                return new Failure(Code.IDENTITY_MISSING);
            case LOCAL_KEY_CHANGED:
                return new Failure(Code.IDENTITY_CHANGED);
            case EXPIRED:
                return new Failure(Code.EXPIRED);
            case CLOCK:
            case INVALID_REQUEST:
            case FORBIDDEN_OPERATION:
                return new Failure(Code.INVALID_REQUEST);
            default:
                return new Failure(Code.IDENTITY_UNAVAILABLE);
        }
    }

    /** RendezvousDial 的失败是固定文本；这里只按文本分类，不带出原文。 */
    private static Failure transport(IOException error, boolean answering) {
        String stage = error.getMessage();
        if ("expired".equals(stage)) return new Failure(Code.EXPIRED);
        if ("pairing changed".equals(stage)) return new Failure(Code.PAIRING_CHANGED);
        if ("pairing unavailable".equals(stage)) return new Failure(Code.STORE_UNAVAILABLE);
        if ("key unavailable".equals(stage)) return new Failure(Code.IDENTITY_UNAVAILABLE);
        return new Failure(answering ? Code.NEGOTIATION_FAILED : Code.DIAL_FAILED);
    }

    // MARK: - 停止

    /**
     * 回调的提交点：与 cancel、close 在同一把锁里串行，先到者生效。
     * 提交成功之后本类不再关闭拨号，也不再打断后台线程。锁内只改状态。
     */
    private boolean commit() {
        synchronized (lock) {
            // 无论提交与否，本轮到此为止：拨号已经交付或已经关闭，之后的 cancel、close 不再触碰它。
            call = null;
            if (cancelled || closed) return false;
            delivering = true;
            return true;
        }
    }

    private void delivered() {
        synchronized (lock) {
            delivering = false;
        }
    }

    private Code stoppedCode() {
        synchronized (lock) {
            if (closed) return Code.CLOSED;
            return cancelled ? Code.CANCELLED : null;
        }
    }

    private void checkStopped() throws Failure {
        Code stopped = stoppedCode();
        if (stopped != null) throw new Failure(stopped);
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    // MARK: - 正式依赖

    /** 真实 Keystore 身份。只在拨号线程上加载，构造时不接触 Keystore。 */
    private static IdentitySource keystoreIdentity() {
        return new IdentitySource() {
            @Override
            public DeviceKey open() throws DeviceKeyException {
                return new DeviceKey(IDENTITY_LABEL, new AndroidKeyStoreBackend.Store());
            }
        };
    }

    private static Call live(RendezvousClient.Endpoint endpoint, String route, DeviceKey key, TrustedPeers peers,
                             Presence.Target target, Presence.Clock clock, PeerConnectionFactory factory,
                             String stunHost, int stunPort) {
        return live(new RendezvousDial(endpoint, route, key, peers, target, clock), key, factory, stunHost, stunPort,
            ScreenChannel::answer);
    }

    /** 正式拨号：RendezvousDial 负责信令与信任复核，ScreenChannel.answer 负责协商并返回会话。 */
    static Call live(RendezvousDial dial, DeviceKey key, PeerConnectionFactory factory, String stunHost,
                     int stunPort, Answer answer) {
        return new LiveCall(dial, key, factory, stunHost, stunPort, answer);
    }

    private static final class LiveCall implements Call {
        private final RendezvousDial dial;
        private final DeviceKey key;
        private final PeerConnectionFactory factory;
        private final String stunHost;
        private final int stunPort;
        private final Answer answer;
        private final Object lock = new Object();
        private ScreenSession session;

        LiveCall(RendezvousDial dial, DeviceKey key, PeerConnectionFactory factory, String stunHost, int stunPort,
                 Answer answer) {
            this.dial = dial;
            this.key = key;
            this.factory = factory;
            this.stunHost = stunHost;
            this.stunPort = stunPort;
            this.answer = answer;
        }

        @Override
        public RendezvousClient.Kind dial() throws IOException {
            return dial.dial();
        }

        @Override
        public ScreenSession answer(BooleanSupplier resumeCheck) throws IOException, InterruptedException {
            ScreenSession opened = answer.answer(dial, key, factory, stunHost, stunPort, resumeCheck);
            synchronized (lock) {
                session = opened;
            }
            return opened;
        }

        @Override
        public boolean isCurrent() {
            return dial.isCurrent();
        }

        @Override
        public void cancel() {
            dial.cancel();
            hangup();
        }

        @Override
        public void close() {
            ScreenSession open;
            synchronized (lock) {
                open = session;
                session = null;
            }
            if (open != null) {
                // ScreenChannel 自己取消拨号、尽力挂断并释放对端连接。
                open.close();
                return;
            }
            dial.cancel();
            hangup();
        }

        /** 尽力通知电脑挂断；不阻塞调用线程，失败不影响本地已经关闭的事实。 */
        private void hangup() {
            Thread thread = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        dial.hangup();
                    } catch (IOException | RuntimeException ignored) {
                        // 挂断失败不改变本地结果。
                    }
                }
            }, "trusted-dial-hangup");
            thread.setDaemon(true);
            thread.start();
        }
    }
}
