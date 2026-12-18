package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Run on the caller's worker thread. Never schedule confirmation on that same thread.
 *
 * 等待本机确认期间由一个监听线程继续读通道，直到本机发出 accept：
 * - 对端拒绝或断开：立即结束本轮，并打断 decide() 让宿主取消本地提示；不保存。
 *   对端先接受再断开或拒绝同样算数：手机没有操作就不该继续显示核对码。
 * - 对端先接受：只记进握手状态，本机仍须明确确认；确认后不再重复读 accept。
 * - 本机先确认：继续等对端的 accept、拒绝或断开，结论由监听线程给出。
 * - 本机确认之后，对端保存并关闭连接是正常的；双方都已确认后监听线程不再读取，
 *   之后的断开不会被误判成失败。
 * 监听线程是这一阶段唯一的读者；握手状态机自身串行，监听线程与本线程的每一步都在状态机锁内。
 * 任何返回路径都先关闭通道再回收监听线程；关闭通道会唤醒阻塞中的监听线程。
 * 线协议和调用方签名不变：confirm 之前拒绝或到期仍由 decide() 返回 null 或抛 InterruptedException。
 * 核对码就绪后 decide() 恰好调用一次；对端在此之前已经拒绝或断开时，本线程自己打断这次调用。
 *
 * 登记交接（runWithEnrollment，可选）：普通流程在"双方确认并登记成功"之后、关闭通道之前，
 * 由监听线程再读一帧交接帧 VCER1|<64 位小写 hex 会话>|<无前导零正十进制毫秒期限>。
 * 监听线程始终是唯一读者：确认阶段照常立即响应拒绝和断开；双方确认之后它读到的下一帧
 * 只当交接帧处理并交回本线程，本线程不自己读通道，所以不会预读丢帧。
 * 期限按注入时钟核对：now < 期限 <= now + 15000。
 * 交接失败（对端没发、帧不合法、期限不符、超时、本线程被打断）时配对已经入库：
 * 返回已登记的 peer，ticket 为 null、routeAvailable() 为 false，调用方保留手动配对，
 * 不会把"已入库"报成"未入库"。普通 run 的签名和行为不变，也不读交接帧。
 */
final class PairingSession {
    private static final long WATCH_JOIN_MS = 2000L;
    /** 登记交接帧的前缀。 */
    static final String ENROLL_PREFIX = "VCER1|";
    /** 交接帧里的期限最长为当前时间之后这么多毫秒。 */
    static final long ENROLL_TTL_MS = 15000L;
    /**
     * 登记成功后等交接帧的上限：12000 毫秒。
     * Mac 一侧取挑战的 provider 超时是 10 秒，这里多留 2 秒传输余量，避免手机先于 Mac 放弃。
     */
    static final long HANDOFF_TIMEOUT_MS = 12000L;
    private static final int SESSION_HEX_LENGTH = 64;
    private static final int MAX_DEADLINE_DIGITS = 19;

    private PairingSession() {}

    /** 配对通道上交接的登记挑战。 */
    static final class Ticket {
        private final String session;
        private final long expiresAtMs;

        private Ticket(String session, long expiresAtMs) {
            this.session = session;
            this.expiresAtMs = expiresAtMs;
        }

        /** 64 位小写十六进制会话号。 */
        String session() {
            return session;
        }

        /** 挑战期限，毫秒。 */
        long expiresAtMs() {
            return expiresAtMs;
        }

        @Override
        public String toString() {
            // 不输出会话号。
            return "Ticket[expiresAt=" + expiresAtMs + "]";
        }
    }

    /** runWithEnrollment 的结果：已登记的对端，以及可选的登记挑战。 */
    static final class Handoff {
        private final TrustedPeers.Peer peer;
        private final Ticket ticket;

        private Handoff(TrustedPeers.Peer peer, Ticket ticket) {
            this.peer = peer;
            this.ticket = ticket;
        }

        /** 已登记的对端。登记失败时方法直接抛错，不会返回。 */
        TrustedPeers.Peer peer() {
            return peer;
        }

        /** 登记挑战；null 表示路由不可用：配对已入库，调用方保留手动配对。 */
        Ticket ticket() {
            return ticket;
        }

        boolean routeAvailable() {
            return ticket != null;
        }

        @Override
        public String toString() {
            // 不输出对端、会话号或路由。
            return "Handoff[registered, route=" + (ticket == null ? "unavailable" : "available") + "]";
        }
    }

    interface Confirmation {
        // Return null to decline. The host must release the prompt on cancellation or expiry.
        String decide(String localCode) throws InterruptedException;
    }

    static TrustedPeers.Peer run(PairingTransport channel, String invitation, int port,
                                 DeviceKey key, TrustedPeers peers, String name,
                                 DeviceKeyPublic repairing, Confirmation confirmation)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        return conduct(channel, invitation, port, key, peers, name, repairing, confirmation,
            System::currentTimeMillis, false).peer;
    }

    /**
     * 与 run 同一套握手编排；双方确认并登记成功后、关闭通道之前，经配对通道接收一帧登记挑战。
     * 握手和期限核对都用注入的 clock。确认阶段的拒绝、断开和本机拒绝与 run 相同；
     * 登记之后的交接失败不抛错，而是返回 ticket 为 null 的 Handoff。
     */
    static Handoff runWithEnrollment(PairingTransport channel, String invitation, int port,
                                     DeviceKey key, TrustedPeers peers, String name,
                                     DeviceKeyPublic repairing, Confirmation confirmation,
                                     PairingHandshake.Clock clock)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        if (clock == null) throw new IllegalArgumentException("clock");
        return conduct(channel, invitation, port, key, peers, name, repairing, confirmation, clock, true);
    }

    /** 解析交接帧；不是精确的 VCER1|会话|期限 时返回 null。只认 ASCII，期限是正整数且无前导零。 */
    static Ticket parseTicket(byte[] frame) {
        int prefix = ENROLL_PREFIX.length();
        if (frame == null || frame.length <= prefix + SESSION_HEX_LENGTH + 1
            || frame.length > prefix + SESSION_HEX_LENGTH + 1 + MAX_DEADLINE_DIGITS) {
            return null;
        }
        for (int index = 0; index < prefix; index++) {
            if (frame[index] != (byte) ENROLL_PREFIX.charAt(index)) return null;
        }
        for (int index = 0; index < SESSION_HEX_LENGTH; index++) {
            int value = frame[prefix + index] & 0xff;
            boolean digit = value >= '0' && value <= '9';
            boolean lower = value >= 'a' && value <= 'f';
            if (!digit && !lower) return null;
        }
        if (frame[prefix + SESSION_HEX_LENGTH] != (byte) '|') return null;
        int start = prefix + SESSION_HEX_LENGTH + 1;
        if (frame[start] == (byte) '0') return null;
        long deadline = 0;
        for (int index = start; index < frame.length; index++) {
            int digit = (frame[index] & 0xff) - '0';
            if (digit < 0 || digit > 9) return null;
            try {
                deadline = Math.addExact(Math.multiplyExact(deadline, 10L), digit);
            } catch (ArithmeticException overflow) {
                return null;
            }
        }
        if (deadline <= 0) return null;
        return new Ticket(new String(frame, prefix, SESSION_HEX_LENGTH, StandardCharsets.US_ASCII), deadline);
    }

    /** 期限是否仍可用：now < 期限 <= now + ENROLL_TTL_MS。 */
    static boolean isLive(Ticket ticket, long now) {
        return ticket != null && now >= 0 && ticket.expiresAtMs > now
            && ticket.expiresAtMs - now <= ENROLL_TTL_MS;
    }

    private static Handoff conduct(PairingTransport channel, String invitation, int port,
                                   DeviceKey key, TrustedPeers peers, String name,
                                   DeviceKeyPublic repairing, Confirmation confirmation,
                                   PairingHandshake.Clock clock, boolean enroll)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        Watcher watcher = null;
        try {
            DeviceKeyPublic own = key.load();
            channel.connect(invitation, port);
            PairingHandshake state = PairingHandshake.fromInvite(channel.receive(), own.x963(),
                PairingHandshake.signerFor(key), clock,
                PairingHandshake.DEFAULT_TTL_MS, repairing == null ? null : repairing.x963());
            channel.send(state.offer());
            byte[] reveal = state.receive(channel.receive());
            if (reveal == null) {
                // 对端在 answer 阶段就拒绝：没有要发回的消息，握手已是终态。
                rejected(state);
                throw new IOException("pairing protocol");
            }
            channel.send(reveal);

            watcher = new Watcher(channel, state, Thread.currentThread(), enroll);
            watcher.start();
            synchronized (watcher) {
                watcher.deciding = true;
                if (watcher.abort != Watcher.NONE) {
                    // 对端在提示出现之前已经拒绝或断开：仍然调用一次 decide 让宿主取消提示。
                    watcher.explained = true;
                    Thread.currentThread().interrupt();
                }
            }
            String entered;
            try {
                entered = confirmation.decide(state.checkCode());
            } catch (InterruptedException interrupted) {
                // 监听线程（或本线程自己）为对端的拒绝或断开而打断；否则是宿主取消或到期。
                if (watcher.abort() != Watcher.NONE) fail(watcher);
                throw interrupted;
            } finally {
                synchronized (watcher) {
                    watcher.deciding = false;
                }
            }
            // 迟到的确认：宿主忽略打断、稍后仍给出核对码时，对端已经拒绝或断开，不保存。
            if (watcher.abort() != Watcher.NONE) fail(watcher);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            if (entered == null) {
                channel.send(state.reject());
                throw new IOException("pairing declined");
            }
            // 从这里起对端的断开不再算失败：本机的 accept 即将发出，对端保存后关闭是预期的。
            synchronized (watcher) {
                watcher.committing = true;
            }
            channel.send(state.confirm(entered));
            watcher.await();
            if (watcher.abort() != Watcher.NONE) fail(watcher);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            TrustedPeers.Peer peer = PairingRegistration.register(peers, state, name, repairing == null
                ? PairingRegistration.Mode.NEW_DEVICE : PairingRegistration.Mode.EXPLICIT_REPAIR);
            // 已入库：之后的交接失败只影响路由，不影响配对。
            return new Handoff(peer, enroll ? watcher.awaitTicket(clock) : null);
        } finally {
            if (watcher != null) watcher.release();
            channel.close();
            if (watcher != null) watcher.reap();
        }
    }

    /** 按监听结论抛出对端的拒绝、断开或校验失败；没有结论时不抛。 */
    private static void fail(Watcher watcher) throws PairingHandshake.PairingException, IOException {
        int abort = watcher.abort();
        if (abort == Watcher.REJECTED) rejected(watcher.state);
        if (abort == Watcher.INVALID) throw watcher.failure();
        if (abort == Watcher.DISCONNECTED) throw new IOException("pairing peer disconnected");
    }

    /** 握手已被对端拒绝：取出身份只会得到 PAIRING_REJECTED。 */
    private static void rejected(PairingHandshake state) throws PairingHandshake.PairingException, IOException {
        if (state.status().state() != PairingHandshake.State.REJECTED) throw new IOException("pairing protocol");
        state.take();
    }

    /**
     * 确认阶段的唯一读者。记录两件事：对端的 accept（peerAccepted），以及对端的拒绝、断开或
     * 不合法消息（abort，只写一次）。对端接受不打扰本机提示；其余三种结论在 decide() 期间
     * 立即打断它。本机发出 accept 之后（committing）仍要等对端的 accept，这时断开或拒绝仍是失败；
     * 双方都确认之后不再读取，正常的关闭不算失败。
     * 登记流程（enroll）下，双方确认之后的下一帧只当交接帧：读完后记下结果并通知本线程，
     * 不再交给握手状态机；没有这一帧（对端关闭）同样记为交接结束。
     */
    private static final class Watcher extends Thread {
        static final int NONE = 0;
        static final int REJECTED = 1;
        static final int DISCONNECTED = 2;
        static final int INVALID = 3;

        private final PairingTransport channel;
        private final PairingHandshake state;
        private final Thread decidingThread;
        private final boolean enroll;
        private volatile boolean released;
        private int abort = NONE;
        /** 登记流程：交接帧已读完（无论是否合法）。 */
        private boolean handoffDone;
        private Ticket ticket;
        private PairingHandshake.PairingException failure;
        private boolean peerAccepted;
        /** 本线程即将发出或已经发出 accept。 */
        private boolean committing;
        /** 本线程正停在 decide() 里。 */
        private boolean deciding;
        /** 打断 decide() 的是监听线程或本线程自己，不是宿主。 */
        private boolean explained;

        Watcher(PairingTransport channel, PairingHandshake state, Thread decidingThread, boolean enroll) {
            super("vcypc-pairing-watch");
            setDaemon(true);
            this.channel = channel;
            this.state = state;
            this.decidingThread = decidingThread;
            this.enroll = enroll;
        }

        @Override
        public void run() {
            boolean expectingTicket = false;
            try {
                while (true) {
                    byte[] message = channel.receive();
                    if (released) return;
                    if (enroll && bothConfirmed()) {
                        // 双方都已确认之后才读到的消息只可能是交接帧，不再交给状态机。
                        handOff(message);
                        return;
                    }
                    boolean rejected;
                    try {
                        // 验签、轮次、角色、承诺与前序哈希都在状态机里；accept 与 reject 都不产生回复。
                        state.receive(message);
                        rejected = state.status().state() == PairingHandshake.State.REJECTED;
                    } catch (PairingHandshake.PairingException invalid) {
                        record(INVALID, invalid);
                        return;
                    }
                    synchronized (this) {
                        if (released) return;
                        if (rejected) {
                            abort = REJECTED;
                            notifyAll();
                            if (deciding) {
                                explained = true;
                                decidingThread.interrupt();
                            }
                            return;
                        }
                        if (committing && peerAccepted) {
                            // 双方都已确认：普通流程停止读取；登记流程由本线程接着读交接帧。
                            if (!enroll) return;
                            expectingTicket = true;
                            break;
                        }
                        peerAccepted = true;
                        notifyAll();
                    }
                }
                if (expectingTicket) {
                    byte[] frame = channel.receive();
                    if (released) return;
                    handOff(frame);
                }
            } catch (IOException | RuntimeException closed) {
                if (enroll && (expectingTicket || bothConfirmed())) handOff(null);
                else record(DISCONNECTED, null);
            }
        }

        private synchronized boolean bothConfirmed() {
            return committing && peerAccepted;
        }

        /** 记下交接结果并唤醒本线程；released 之后的结论作废。 */
        private void handOff(byte[] frame) {
            Ticket parsed = frame == null ? null : parseTicket(frame);
            synchronized (this) {
                if (released) return;
                ticket = parsed;
                handoffDone = true;
                notifyAll();
            }
        }

        /**
         * 登记成功后等本线程读到的交接帧，期限按注入时钟核对。
         * 最多等 HANDOFF_TIMEOUT_MS（Mac provider 的 10 秒加 2 秒传输余量）。
         * 超时、被打断、没有交接帧、帧不合法或期限不符都返回 null（路由不可用）。
         */
        Ticket awaitTicket(PairingHandshake.Clock clock) {
            long deadline = System.nanoTime() + HANDOFF_TIMEOUT_MS * 1000000L;
            Ticket parsed;
            synchronized (this) {
                while (!handoffDone) {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) return null;
                    try {
                        wait(remaining / 1000000L, (int) (remaining % 1000000L));
                    } catch (InterruptedException host) {
                        Thread.currentThread().interrupt();
                        return null;
                    }
                }
                parsed = ticket;
            }
            long now;
            try {
                now = clock.now();
            } catch (RuntimeException error) {
                return null;
            }
            return isLive(parsed, now) ? parsed : null;
        }

        private synchronized void record(int outcome, PairingHandshake.PairingException error) {
            // released 之后的结论作废；双方确认后的断开是正常的。
            if (released || (committing && peerAccepted)) return;
            abort = outcome;
            failure = error;
            notifyAll();
            if (deciding) {
                explained = true;
                decidingThread.interrupt();
            }
        }

        /** 对端的拒绝、断开或不合法消息；没有则 NONE。已解释的打断标志在这里清掉，宿主的打断保持原样。 */
        synchronized int abort() {
            if (explained) {
                Thread.interrupted();
                explained = false;
            }
            return abort;
        }

        synchronized PairingHandshake.PairingException failure() {
            return failure;
        }

        /** 等到对端接受，或对端拒绝、断开、消息不合法。宿主打断时抛出。 */
        synchronized void await() throws InterruptedException {
            while (!peerAccepted && abort == NONE) {
                try {
                    wait();
                } catch (InterruptedException host) {
                    if (!peerAccepted && abort == NONE) throw host;
                }
            }
        }

        /** 不再需要监听：之后的结论和打断一律作废。 */
        synchronized void release() {
            released = true;
        }

        /** 通道已由调用方关闭；等监听线程退出，不让宿主线程无限等待。 */
        void reap() {
            try {
                super.join(WATCH_JOIN_MS);
            } catch (InterruptedException host) {
                Thread.currentThread().interrupt();
            }
            if (isAlive()) interrupt();
        }
    }
}
