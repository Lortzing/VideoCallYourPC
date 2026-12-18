package com.lortzing.videocall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Run on the caller's worker thread. Never schedule confirmation on that same thread.
 *
 * 等待本机确认期间由一个监听线程继续读通道，直到本机发出 accept：
 * - 对端拒绝或断开：立即结束本轮，并打断 decide() 让宿主取消本地提示；不保存。
 *   对端先接受再断开或拒绝同样算数：手机没有操作就不该继续显示核对码。
 * - 对端先接受：只记进握手状态，本机仍须明确确认；确认后不再重复读 accept。
 * - 本机先确认：继续等对端的 accept、拒绝或断开，结论由监听线程给出。
 * 监听线程是这一阶段唯一的读者；握手状态机自身串行，监听线程与本线程的每一步都在状态机锁内。
 * 任何返回路径都先关闭通道再回收监听线程；关闭通道会唤醒阻塞中的监听线程。
 * 线协议和调用方签名不变：confirm 之前拒绝或到期仍由 decide() 返回 null 或抛 InterruptedException。
 * 核对码就绪后 decide() 恰好调用一次；对端在此之前已经拒绝或断开时，本线程自己打断这次调用。
 *
 * 最终确认（入库之前，双方 accept 都已验签之后）：
 * - 两条 accept 可以交叉到达，谁先到都不代表对方已经入库。本机在两条 accept 都验签通过后发一帧
 *   VCFC1|<原始 DER 签名>，签名输入是 ASCII "vcypc-final/1|" + 发送者角色（mac 或 phone）+ "|"
 *   + SHA256(Mac accept 完整帧明文) + SHA256(手机 accept 完整帧明文)，两个摘要都是 32 字节原始字节，
 *   不含传输头；用本机密钥签名，用对端 accept 里已验证的公钥验签。
 * - 只有收到并验过对端的确认帧才允许 register/take。在此之前先收到合法 reject 会交给状态机并拒绝，
 *   断开、超时、非法帧或签名不符同样不登记。没有确认帧的旧端不做降级。
 * - 这一阶段仍由监听线程读通道；等待有上限（FINAL_TIMEOUT_MS）。
 *
 * 登记交接（runWithEnrollment，可选）：最终确认并登记成功之后、关闭通道之前，
 * 由监听线程再读一帧交接帧 VCER1|<64 位小写 hex 会话>|<无前导零正十进制毫秒期限>。
 * 本线程按注入时钟核对（now < 期限 <= now + 15000），通过后回一帧确认
 * VCACK1|<交接帧整帧的 SHA-256，32 字节原始字节>；Mac 收到匹配的确认才报 delivered。
 * 监听线程始终是唯一读者，本线程不自己读通道，所以不会预读丢帧。
 * 交接失败（对端没发、帧不合法、期限不符、确认发不出去、超时、本线程被打断）时配对已经入库：
 * 返回已登记的 peer，ticket 为 null、routeAvailable() 为 false，调用方保留手动配对，
 * 不会把"已入库"报成"未入库"。普通 run 的签名不变，不读交接帧也不发交接确认。
 *
 * 写盘通知（Saved，可选）：register 写盘成功之后立即在本线程上回调一次，早于等待交接帧。
 * 宿主据此把提交点定在持久化成功这一刻：此后取消或关闭只需停止登记，不必等本方法返回。
 * 等待交接帧最长 12 秒，宿主不应让已保存的设备在这段时间里被撤回。回调不得抛异常；
 * 回调抛出的异常按本方法失败处理，宿主须自行保证回调只做不抛异常的记账。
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
    /** 最终确认帧：ASCII "VCFC1|" 后接原始 DER 签名。 */
    static final String FINAL_PREFIX = "VCFC1|";
    /** 最终确认的签名输入前缀，后接发送者角色、"|" 和两条 accept 帧的 SHA-256。 */
    static final String FINAL_LABEL = "vcypc-final/1|";
    /** 登记交接的确认帧：ASCII "VCACK1|" 后接交接帧整帧的 SHA-256（32 字节原始字节）。 */
    static final String ACK_PREFIX = "VCACK1|";
    /** 两条 accept 都验签通过后，等对端最终确认的上限。 */
    static final long FINAL_TIMEOUT_MS = 5000L;
    private static final int MIN_SIGNATURE_BYTES = 8;
    private static final int MAX_SIGNATURE_BYTES = 72;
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

    /** 配对记录已写盘的通知：在本线程上、register 成功之后、等待交接帧之前恰好调用一次。 */
    interface Saved {
        void saved(TrustedPeers.Peer peer);
    }

    static TrustedPeers.Peer run(PairingTransport channel, String invitation, int port,
                                 DeviceKey key, TrustedPeers peers, String name,
                                 DeviceKeyPublic repairing, Confirmation confirmation)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        return conduct(channel, invitation, port, key, peers, name, repairing, confirmation,
            System::currentTimeMillis, false, null).peer;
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
        return conduct(channel, invitation, port, key, peers, name, repairing, confirmation, clock, true, null);
    }

    /**
     * 与上一个重载相同，另带写盘通知：register 成功之后立即回调 onSaved.saved(peer)，
     * 不必等交接帧。onSaved 为 null 时不回调。
     */
    static Handoff runWithEnrollment(PairingTransport channel, String invitation, int port,
                                     DeviceKey key, TrustedPeers peers, String name,
                                     DeviceKeyPublic repairing, Confirmation confirmation,
                                     PairingHandshake.Clock clock, Saved onSaved)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        if (clock == null) throw new IllegalArgumentException("clock");
        return conduct(channel, invitation, port, key, peers, name, repairing, confirmation, clock, true, onSaved);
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

    /**
     * 最终确认的签名输入：ASCII "vcypc-final/1|" + 角色 + "|" + SHA256(Mac accept) + SHA256(手机 accept)。
     * 两个摘要的顺序固定，与发送者是谁无关。
     */
    private static byte[] finalInput(String role, byte[] macAccept, byte[] phoneAccept) {
        byte[] label = (FINAL_LABEL + role + "|").getBytes(StandardCharsets.US_ASCII);
        byte[] macDigest = DeviceKeyPublic.sha256(macAccept);
        byte[] phoneDigest = DeviceKeyPublic.sha256(phoneAccept);
        byte[] input = new byte[label.length + macDigest.length + phoneDigest.length];
        System.arraycopy(label, 0, input, 0, label.length);
        System.arraycopy(macDigest, 0, input, label.length, macDigest.length);
        System.arraycopy(phoneDigest, 0, input, label.length + macDigest.length, phoneDigest.length);
        return input;
    }

    /** 最终确认帧：前缀后接原始 DER 签名。 */
    private static byte[] finalFrame(byte[] signature) {
        byte[] frame = new byte[FINAL_PREFIX.length() + signature.length];
        for (int index = 0; index < FINAL_PREFIX.length(); index++) {
            frame[index] = (byte) FINAL_PREFIX.charAt(index);
        }
        System.arraycopy(signature, 0, frame, FINAL_PREFIX.length(), signature.length);
        return frame;
    }

    /**
     * 核对对端的最终确认帧。帧必须恰好是前缀加一段 8–72 字节的 DER 签名，
     * 签名用对端 accept 里已验证的公钥、对端角色对应的签名输入验证。
     */
    private static boolean isFinalFrame(byte[] frame, String role, byte[] peerKey, byte[] macAccept,
                                        byte[] phoneAccept) {
        int prefix = FINAL_PREFIX.length();
        if (frame == null || peerKey == null || macAccept == null || phoneAccept == null
            || frame.length < prefix + MIN_SIGNATURE_BYTES || frame.length > prefix + MAX_SIGNATURE_BYTES) {
            return false;
        }
        for (int index = 0; index < prefix; index++) {
            if (frame[index] != (byte) FINAL_PREFIX.charAt(index)) return false;
        }
        byte[] signature = Arrays.copyOfRange(frame, prefix, frame.length);
        return PairingWire.verify(peerKey, signature, finalInput(role, macAccept, phoneAccept));
    }

    /** 登记交接的确认帧：前缀后接交接帧整帧的 SHA-256。 */
    static byte[] ackFrame(byte[] ticketFrame) {
        byte[] digest = DeviceKeyPublic.sha256(ticketFrame);
        byte[] frame = new byte[ACK_PREFIX.length() + digest.length];
        for (int index = 0; index < ACK_PREFIX.length(); index++) {
            frame[index] = (byte) ACK_PREFIX.charAt(index);
        }
        System.arraycopy(digest, 0, frame, ACK_PREFIX.length(), digest.length);
        return frame;
    }

    private static Handoff conduct(PairingTransport channel, String invitation, int port,
                                   DeviceKey key, TrustedPeers peers, String name,
                                   DeviceKeyPublic repairing, Confirmation confirmation,
                                   PairingHandshake.Clock clock, boolean enroll, Saved onSaved)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        Watcher watcher = null;
        try {
            DeviceKeyPublic own = key.load();
            channel.connect(invitation, port);
            PairingHandshake.Signer signer = PairingHandshake.signerFor(key);
            PairingHandshake state = PairingHandshake.fromInvite(channel.receive(), own.x963(), signer, clock,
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
            byte[] ownAccept = state.confirm(entered);
            synchronized (watcher) {
                watcher.committing = true;
                watcher.ownAccept = ownAccept;
            }
            channel.send(ownAccept);
            watcher.await();
            if (watcher.abort() != Watcher.NONE) fail(watcher);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();

            // 两条 accept 都已验签：发本机的最终确认，收到并验过对端的才允许入库。
            byte[] signature;
            try {
                signature = signer.sign(finalInput("phone", watcher.peerAccept(), ownAccept));
            } catch (PairingHandshake.SigningException failure) {
                throw new IOException("pairing signing failed");
            }
            channel.send(finalFrame(signature));
            watcher.awaitFinal();
            if (watcher.abort() != Watcher.NONE) fail(watcher);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            if (!watcher.finalConfirmed()) throw new IOException("pairing final confirmation timeout");

            TrustedPeers.Peer peer = PairingRegistration.register(peers, state, name, repairing == null
                ? PairingRegistration.Mode.NEW_DEVICE : PairingRegistration.Mode.EXPLICIT_REPAIR);
            // 已入库：先通知宿主（提交点），之后的交接失败只影响路由，不影响配对。
            if (onSaved != null) onSaved.saved(peer);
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
        if (abort == Watcher.FINAL_INVALID) throw new IOException("pairing final confirmation invalid");
        if (abort == Watcher.DISCONNECTED) throw new IOException("pairing peer disconnected");
    }

    /** 握手已被对端拒绝：取出身份只会得到 PAIRING_REJECTED。 */
    private static void rejected(PairingHandshake state) throws PairingHandshake.PairingException, IOException {
        if (state.status().state() != PairingHandshake.State.REJECTED) throw new IOException("pairing protocol");
        state.take();
    }

    /**
     * 唯一的读者。确认阶段记录两件事：对端的 accept（peerAccepted），以及对端的拒绝、断开或
     * 不合法消息（abort，只写一次）。对端接受不打扰本机提示；其余三种结论在 decide() 期间
     * 立即打断它。本机发出 accept 之后（committing）仍要等对端的 accept，这时断开或拒绝仍是失败。
     * 两条 accept 都验签之后进入最终确认：下一帧要么是对端的确认帧（验签通过才记 finalConfirmed），
     * 要么交给状态机（只可能是合法拒绝，其余都算非法），断开和超时同样记为失败。
     * 最终确认之后普通流程停止读取；登记流程（enroll）再读一帧交接帧，原样交回本线程核对。
     */
    private static final class Watcher extends Thread {
        static final int NONE = 0;
        static final int REJECTED = 1;
        static final int DISCONNECTED = 2;
        static final int INVALID = 3;
        /** 最终确认帧不合法或签名不符。 */
        static final int FINAL_INVALID = 4;

        private final PairingTransport channel;
        private final PairingHandshake state;
        private final Thread decidingThread;
        private final boolean enroll;
        private volatile boolean released;
        private int abort = NONE;
        private boolean handoffDone;
        private PairingHandshake.PairingException failure;
        private boolean peerAccepted;
        /** 对端 accept 的完整帧和其中已验证的公钥；本机 accept 的完整帧。 */
        private byte[] peerAccept;
        private byte[] peerKey;
        private byte[] ownAccept;
        /** 对端的最终确认帧已验签通过。 */
        private boolean finalConfirmed;
        /** 登记流程：交接帧已读完（无论是否合法）。 */
        private byte[] ticketFrame;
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
                    int stage;
                    synchronized (this) {
                        stage = finalConfirmed ? 2 : (committing && peerAccepted ? 1 : 0);
                    }
                    if (stage == 2) {
                        // 最终确认之后的下一帧是登记交接帧；不再交给状态机。
                        handOff(message);
                        return;
                    }
                    if (stage == 1) {
                        byte[] peerKey;
                        byte[] peerAccept;
                        byte[] ownAccept;
                        synchronized (this) {
                            peerKey = this.peerKey;
                            peerAccept = this.peerAccept;
                            ownAccept = this.ownAccept;
                        }
                        if (startsWith(message, FINAL_PREFIX)) {
                            if (isFinalFrame(message, "mac", peerKey, peerAccept, ownAccept)) {
                                synchronized (this) {
                                    finalConfirmed = true;
                                    notifyAll();
                                }
                                if (!enroll) return;
                                expectingTicket = true;
                                break;
                            }
                            record(FINAL_INVALID, null);
                            return;
                        }
                        // 不是确认帧：交给状态机。两条 accept 都已验签之后，它只还听一条拒绝。
                        try {
                            state.receive(message);
                        } catch (PairingHandshake.PairingException invalid) {
                            record(INVALID, invalid);
                            return;
                        }
                        record(state.status().state() == PairingHandshake.State.REJECTED ? REJECTED : FINAL_INVALID,
                            null);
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
                        try {
                            peerKey = PairingWire.decode(message).key();
                        } catch (PairingWire.PairingWireException impossible) {
                            // 状态机刚刚解码并验签过同一条消息。
                            record(FINAL_INVALID, null);
                            return;
                        }
                        peerAccept = message.clone();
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
                if (expectingTicket) handOff(null);
                else record(DISCONNECTED, null);
            }
        }

        private static boolean startsWith(byte[] message, String prefix) {
            if (message == null || message.length < prefix.length()) return false;
            for (int index = 0; index < prefix.length(); index++) {
                if (message[index] != (byte) prefix.charAt(index)) return false;
            }
            return true;
        }

        /** 记下读到的交接帧并唤醒本线程；released 之后的结论作废。 */
        private void handOff(byte[] frame) {
            synchronized (this) {
                if (released) return;
                ticketFrame = frame == null ? null : frame.clone();
                handoffDone = true;
                notifyAll();
            }
        }

        synchronized byte[] peerAccept() {
            return peerAccept;
        }

        synchronized boolean finalConfirmed() {
            return finalConfirmed;
        }

        /**
         * 等对端的最终确认帧，或对端的拒绝、断开、非法帧；最多等 FINAL_TIMEOUT_MS。
         * 宿主打断时抛出。结果由 {@link #finalConfirmed()} 和 {@link #abort()} 给出。
         */
        synchronized void awaitFinal() throws InterruptedException {
            long deadline = System.nanoTime() + FINAL_TIMEOUT_MS * 1000000L;
            while (!finalConfirmed && abort == NONE) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) return;
                try {
                    wait(remaining / 1000000L, (int) (remaining % 1000000L));
                } catch (InterruptedException host) {
                    if (!finalConfirmed && abort == NONE) throw host;
                }
            }
        }

        /**
         * 登记成功后等本线程读到的交接帧：先按注入时钟核对期限，通过后回一帧确认。
         * 最多等 HANDOFF_TIMEOUT_MS（Mac provider 的 10 秒加 2 秒传输余量）。
         * 超时、被打断、没有交接帧、帧不合法、期限不符或确认发不出去都返回 null（路由不可用）。
         */
        Ticket awaitTicket(PairingHandshake.Clock clock) {
            long deadline = System.nanoTime() + HANDOFF_TIMEOUT_MS * 1000000L;
            byte[] frame;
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
                frame = ticketFrame;
            }
            Ticket parsed = frame == null ? null : parseTicket(frame);
            long now;
            try {
                now = clock.now();
            } catch (RuntimeException error) {
                return null;
            }
            if (!isLive(parsed, now)) return null;
            try {
                channel.send(ackFrame(frame));
            } catch (IOException | RuntimeException error) {
                return null;
            }
            return parsed;
        }

        private synchronized void record(int outcome, PairingHandshake.PairingException error) {
            // released 之后的结论作废；最终确认之后的断开是正常的。
            if (released || finalConfirmed) return;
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
