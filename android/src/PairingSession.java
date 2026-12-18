package com.lortzing.videocall;

import java.io.IOException;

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
 */
final class PairingSession {
    private static final long WATCH_JOIN_MS = 2000L;

    private PairingSession() {}

    interface Confirmation {
        // Return null to decline. The host must release the prompt on cancellation or expiry.
        String decide(String localCode) throws InterruptedException;
    }

    static TrustedPeers.Peer run(PairingTransport channel, String invitation, int port,
                                 DeviceKey key, TrustedPeers peers, String name,
                                 DeviceKeyPublic repairing, Confirmation confirmation)
            throws DeviceKeyException, IOException, PairingHandshake.PairingException,
                   TrustedPeersException, InterruptedException {
        Watcher watcher = null;
        try {
            DeviceKeyPublic own = key.load();
            channel.connect(invitation, port);
            PairingHandshake state = PairingHandshake.fromInvite(channel.receive(), own.x963(),
                PairingHandshake.signerFor(key), System::currentTimeMillis,
                PairingHandshake.DEFAULT_TTL_MS, repairing == null ? null : repairing.x963());
            channel.send(state.offer());
            byte[] reveal = state.receive(channel.receive());
            if (reveal == null) {
                // 对端在 answer 阶段就拒绝：没有要发回的消息，握手已是终态。
                rejected(state);
                throw new IOException("pairing protocol");
            }
            channel.send(reveal);

            watcher = new Watcher(channel, state, Thread.currentThread());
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
            return PairingRegistration.register(peers, state, name, repairing == null
                ? PairingRegistration.Mode.NEW_DEVICE : PairingRegistration.Mode.EXPLICIT_REPAIR);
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
     */
    private static final class Watcher extends Thread {
        static final int NONE = 0;
        static final int REJECTED = 1;
        static final int DISCONNECTED = 2;
        static final int INVALID = 3;

        private final PairingTransport channel;
        private final PairingHandshake state;
        private final Thread decidingThread;
        private volatile boolean released;
        private int abort = NONE;
        private PairingHandshake.PairingException failure;
        private boolean peerAccepted;
        /** 本线程即将发出或已经发出 accept。 */
        private boolean committing;
        /** 本线程正停在 decide() 里。 */
        private boolean deciding;
        /** 打断 decide() 的是监听线程或本线程自己，不是宿主。 */
        private boolean explained;

        Watcher(PairingTransport channel, PairingHandshake state, Thread decidingThread) {
            super("vcypc-pairing-watch");
            setDaemon(true);
            this.channel = channel;
            this.state = state;
            this.decidingThread = decidingThread;
        }

        @Override
        public void run() {
            try {
                while (true) {
                    byte[] message = channel.receive();
                    if (released) return;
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
                        if (committing && peerAccepted) return;
                        peerAccepted = true;
                        notifyAll();
                        // 双方都已确认：停止读取，对端保存后的正常关闭不再被当成失败。
                        if (committing) return;
                    }
                }
            } catch (IOException | RuntimeException closed) {
                record(DISCONNECTED, null);
            }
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
