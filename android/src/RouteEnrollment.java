package com.lortzing.videocall;

import java.io.File;
import java.io.IOException;

// 已配对路由登记的业务层（手机侧）：配对通道交接的挑战 → agree → 有限退避 poll → 核对并保存路由。
// 供 PairingController 调用；不写界面，不碰其他源文件。线协议由 RendezvousClient.Enrollment 负责，
// 配对与交接帧由 PairingSession 负责，本类只编排顺序、取消和提交。
//
// 边界：
// - 输入全部显式给出：HTTPS /v1 端点、私有目录、已固定的 DeviceKey 与本机公钥、TrustedPeers、时钟。
//   没有默认端点，没有回退地址。正式构造器只收一个 HTTPS /v1 端点，传输和路由记录的存储键
//   用同一个端点，不存在异源绑定，也不接受明文。
// - 包内测试入口才允许"明文回环传输端点 + 另设的 HTTPS 存储键"：回环地址仍须精确匹配，
//   存储键永远必须是 HTTPS /v1。除此之外存储键必须与传输端点规范化后相同，
//   两个不同的 HTTPS 端点同样拒绝。生产代码只能调用正式构造器。
// - 拿到 ticket 不等于路由可用。只有 poll 返回路由、再次核对身份并写进 PairedRouteStore 之后，
//   结果才是 ENROLLED；其余状态 route() 一律为 null。
// - 每轮 poll 之前都重新核对：身份仍有效（重新加载本机密钥、可信记录仍存在且未撤销、
//   公钥与配对时间未变）、挑战未过期（now < 期限 <= now + 15000）、本轮未被取消或取代。
//   退避次数和间隔固定，不无限等待。
// - 提交（保存路由）与取消、取代、结束标记在同一把锁里先到先得：超时、换钥、撤销、取消之后
//   才到的结果不会写进记录，也不会覆盖更新的路由。配对本身始终保留：本类只读可信记录，
//   不撤销、不忘记、不改任何记录。
// - 结果是固定种类，不抛业务异常；参数错误抛 IllegalArgumentException，消息固定。
// Java 8 语法，不依赖 android.*，可在普通 JVM 上测试。调用会阻塞，不要在主线程上执行。

public final class RouteEnrollment {
    /** 有限退避：第一次立即轮询，之后间隔递增；轮询次数固定。 */
    static final long[] POLL_DELAYS_MS = {0L, 250L, 500L, 1000L, 2000L, 2000L};

    /** 结果种类。 */
    public enum Status {
        /** 路由已收到、核对并保存；只有这一种 route() 非空。 */
        ENROLLED,
        /** 配对已入库，但配对通道没有交接到挑战：路由不可用，保留手动配对。 */
        PAIRED_ONLY,
        /** 已同意，对端在有限轮询内没有给出路由：路由不可用。 */
        PENDING,
        /** 挑战已过期或期限超出范围：路由不可用。 */
        EXPIRED,
        /** 本机密钥或可信记录在登记期间变了（换钥、撤销、忘记、重配）：路由不可用。 */
        IDENTITY_CHANGED,
        /** 本轮被取消或被更新的一轮取代：路由不可用。 */
        CANCELLED,
        /** /v1 明确拒绝（未知挑战、重放、状态不允许）：路由不可用。 */
        REJECTED,
        /** 传输、状态码、格式或时钟问题：路由不可用。 */
        UNAVAILABLE,
        /** 路由记录无法打开或无法写入：路由不可用。 */
        STORE_UNAVAILABLE
    }

    /** 一次登记的结果。 */
    public static final class Result {
        private final Status status;
        private final String route;

        private Result(Status status, String route) {
            this.status = status;
            this.route = route;
        }

        public Status status() {
            return status;
        }

        /** 已保存的路由；仅 ENROLLED 时非空。 */
        public String route() {
            return route;
        }

        public boolean routeAvailable() {
            return status == Status.ENROLLED;
        }

        @Override
        public String toString() {
            // 不输出路由。
            return "RouteEnrollment.Result[" + status + "]";
        }
    }

    private final RendezvousClient.Endpoint endpoint;
    private final String storageEndpoint;
    private final File directory;
    private final DeviceKey key;
    private final byte[] localPublicKey;
    private final TrustedPeers peers;
    private final Presence.Clock clock;
    private final Object lock = new Object();
    /** 每开始、取消或结束一轮就加一；只有等于本轮编号的结果才能提交。 */
    private long generation;

    /**
     * 仅供包内测试：传输走显式允许的明文回环端点时，路由记录可以另用一个 HTTPS /v1 存储键。
     * 传输端点不是"显式允许且验证通过的明文回环"时，存储键必须与它规范化后相同，
     * 否则抛 IllegalArgumentException（invalid endpoint）：包内同样拒绝两个不同的 HTTPS 端点。
     * 生产代码不得使用；正式配置请用只接受单一 HTTPS 端点的公开构造器。
     *
     * @param endpoint          /v1 的完整地址；HTTPS，或 allowLoopbackHttp 为真时精确的 http://127.0.0.1:端口/v1
     * @param allowLoopbackHttp 仅测试：允许明文回环端点
     * @param storageEndpoint   写进路由记录的 HTTPS /v1 端点；规范化后作为存储键
     * @param directory         私有目录，路由记录写在这里
     * @param key               已固定的本机身份；只读取和签名，不创建
     * @param localPublicKey    固定的本机公钥（65 字节 X9.63）
     * @param peers             可信记录
     * @param clock             时钟
     */
    RouteEnrollment(String endpoint, boolean allowLoopbackHttp, String storageEndpoint, File directory,
                    DeviceKey key, byte[] localPublicKey, TrustedPeers peers, Presence.Clock clock) {
        if (endpoint == null || storageEndpoint == null || directory == null || key == null
            || localPublicKey == null || peers == null || clock == null) {
            throw invalid("configuration");
        }
        if (DeviceKeyPublic.parse(localPublicKey) == null) throw invalid("configuration");
        this.endpoint = RendezvousClient.endpoint(endpoint, allowLoopbackHttp);
        try {
            this.storageEndpoint = PairedRouteStore.canonicalEndpoint(storageEndpoint);
        } catch (PairedRouteStore.Failure error) {
            throw invalid("endpoint");
        }
        if (!this.endpoint.isLoopbackHttp()) {
            // 只有明文回环可以配另设的存储键；其余情况两者必须是同一个端点。
            String transport;
            try {
                transport = PairedRouteStore.canonicalEndpoint(endpoint);
            } catch (PairedRouteStore.Failure error) {
                throw invalid("endpoint");
            }
            if (!transport.equals(this.storageEndpoint)) throw invalid("endpoint");
        }
        this.directory = directory;
        this.key = key;
        this.localPublicKey = localPublicKey.clone();
        this.peers = peers;
        this.clock = clock;
    }

    /**
     * 正式配置：传输和路由记录的存储键是同一个 HTTPS /v1 端点，不接受明文，也不存在异源绑定。
     * 端点不是 HTTPS /v1 时抛 IllegalArgumentException，消息固定。
     */
    public RouteEnrollment(String httpsEndpoint, File directory, DeviceKey key, byte[] localPublicKey,
                           TrustedPeers peers, Presence.Clock clock) {
        this(httpsEndpoint, false, httpsEndpoint, directory, key, localPublicKey, peers, clock);
    }

    // MARK: - 登记

    /**
     * 配对并登记：先经配对通道交接挑战（Mac 一侧在 provider 里申请挑战并先 agree），
     * 手机收到 ticket 后 agree，再有限退避 poll，收到路由后核对并保存。
     * 配对失败按 PairingSession 的约定抛错；配对成功后的登记结果见 {@link Result}。
     */
    public Result pairAndEnroll(PairingTransport channel, String invitation, int port, String name,
                                DeviceKeyPublic repairing, PairingSession.Confirmation confirmation)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException, TrustedPeersException,
                   InterruptedException {
        PairingSession.Handoff paired = PairingSession.runWithEnrollment(channel, invitation, port, key, peers,
            name, repairing, confirmation, clock::nowMs);
        return enroll(paired);
    }

    /** 配对已经完成时：按交接结果登记。没有 ticket 时结果是 PAIRED_ONLY。 */
    public Result enroll(PairingSession.Handoff paired) {
        if (paired == null) throw invalid("handoff");
        return enroll(paired.peer(), paired.ticket());
    }

    /**
     * 手机收到 ticket 后 agree，再有限退避 poll，收到路由后核对并保存到路由记录。
     * 开始新的一轮会取代仍在进行的旧一轮；旧一轮之后才到的结果不会提交。
     */
    public Result enroll(TrustedPeers.Peer peer, PairingSession.Ticket ticket) {
        if (peer == null) throw invalid("peer");
        if (ticket == null) return new Result(Status.PAIRED_ONLY, null);
        final long attempt;
        synchronized (lock) {
            attempt = ++generation;
        }
        try {
            return run(attempt, peer, ticket);
        } finally {
            // 本轮结束：之后才到的结果一律作废。
            synchronized (lock) {
                if (generation == attempt) generation++;
                lock.notifyAll();
            }
        }
    }

    /** 取消当前这一轮（没有进行中的轮次时什么也不做）。已配对的记录不受影响。 */
    public void cancel() {
        synchronized (lock) {
            generation++;
            lock.notifyAll();
        }
    }

    // MARK: - 编排

    private Result run(long attempt, TrustedPeers.Peer peer, PairingSession.Ticket ticket) {
        String session = ticket.session();
        long expiresAt = ticket.expiresAtMs();

        RendezvousClient.Enrollment client;
        try {
            client = clientFor(peer);
        } catch (PresenceException error) {
            return result(identityStatus(error.kind()));
        }
        Status stale = expiry(ticket);
        if (stale != null) return result(stale);

        // 手机收到 ticket 后 agree。
        RendezvousClient.Enrollment.Result agreed = client.agree(session, expiresAt);
        if (agreed.state() != RendezvousClient.Enrollment.State.AGREED) return result(statusFor(agreed));

        // 两端都已入库（complete 为假说明对端还没同意）：有限退避 poll。
        for (long delay : POLL_DELAYS_MS) {
            if (!waitDelay(attempt, delay)) return result(Status.CANCELLED);
            stale = expiry(ticket);
            if (stale != null) return result(stale);
            try {
                client = clientFor(peer);
            } catch (PresenceException error) {
                return result(identityStatus(error.kind()));
            }
            RendezvousClient.Enrollment.Result polled = client.poll(session, expiresAt);
            if (polled.state() == RendezvousClient.Enrollment.State.ROUTE) {
                return commit(attempt, peer, polled.route());
            }
            if (polled.state() != RendezvousClient.Enrollment.State.PENDING) return result(statusFor(polled));
        }
        return result(Status.PENDING);
    }

    /** 提交：仍在进行、路由格式正确、身份重新核对通过，才写进路由记录。整个提交在锁内。 */
    private Result commit(long attempt, TrustedPeers.Peer peer, String route) {
        synchronized (lock) {
            if (generation != attempt) return result(Status.CANCELLED);
            if (route == null || !RendezvousWire.isId(route)) return result(Status.UNAVAILABLE);
            Presence.Target target;
            try {
                target = Presence.target(key, localPublicKey, peers, peer.fingerprintHex(),
                    peer.publicKey().x963(), peer.pairedAtMs());
            } catch (PresenceException error) {
                return result(identityStatus(error.kind()));
            }
            try {
                // 每次提交都重新打开记录：看到的是磁盘上最新的一份，也避免旧实例互相覆盖。
                new PairedRouteStore(directory, key, localPublicKey, peers).save(target, storageEndpoint, route);
            } catch (PairedRouteStore.Failure error) {
                return result(storeStatus(error.kind()));
            }
            return new Result(Status.ENROLLED, route);
        }
    }

    /** 每次请求前重新固定目标：重新加载本机密钥并核对可信记录。 */
    private RendezvousClient.Enrollment clientFor(TrustedPeers.Peer peer) throws PresenceException {
        Presence.Target target = Presence.target(key, localPublicKey, peers, peer.fingerprintHex(),
            peer.publicKey().x963(), peer.pairedAtMs());
        return RendezvousClient.enrollment(endpoint,
            RendezvousClient.presenceEnrollmentSigner(key, peers, target, clock), clock);
    }

    /** 挑战仍可用时返回 null；已过期或期限超出范围返回 EXPIRED，时钟抛错返回 UNAVAILABLE。 */
    private Status expiry(PairingSession.Ticket ticket) {
        long now;
        try {
            now = clock.nowMs();
        } catch (RuntimeException error) {
            return Status.UNAVAILABLE;
        }
        return PairingSession.isLive(ticket, now) ? null : Status.EXPIRED;
    }

    /** 退避等待；被取消、取代或宿主打断时返回 false。 */
    private boolean waitDelay(long attempt, long delay) {
        synchronized (lock) {
            if (generation != attempt) return false;
            if (delay <= 0) return true;
            try {
                lock.wait(delay);
            } catch (InterruptedException host) {
                Thread.currentThread().interrupt();
                return false;
            }
            return generation == attempt;
        }
    }

    // MARK: - 结果映射

    private static Status statusFor(RendezvousClient.Enrollment.Result result) {
        switch (result.reason()) {
            case IDENTITY:
                return identityStatus(result.presenceError());
            case EXPIRED:
            case CHALLENGE:
                return Status.EXPIRED;
            case REJECTED:
            case TOO_MANY_CHALLENGES:
                return Status.REJECTED;
            default:
                return Status.UNAVAILABLE;
        }
    }

    private static Status identityStatus(PresenceError kind) {
        if (kind == null) return Status.UNAVAILABLE;
        switch (kind) {
            case UNKNOWN_PEER:
            case REVOKED:
            case PEER_CHANGED:
            case GENERATION_CHANGED:
            case LOCAL_KEY_UNAVAILABLE:
            case LOCAL_KEY_CHANGED:
                return Status.IDENTITY_CHANGED;
            default:
                return Status.UNAVAILABLE;
        }
    }

    private static Status storeStatus(PairedRouteStore.Error kind) {
        switch (kind) {
            case PEER_UNTRUSTED:
            case LOCAL_KEY_UNAVAILABLE:
            case LOCAL_KEY_CHANGED:
                return Status.IDENTITY_CHANGED;
            default:
                return Status.STORE_UNAVAILABLE;
        }
    }

    private static Result result(Status status) {
        return new Result(status, null);
    }

    private static IllegalArgumentException invalid(String what) {
        return new IllegalArgumentException("route-enrollment: invalid " + what);
    }
}
