package com.lortzing.videocall;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

// 手机「我的电脑」记录层（P05/P06）：以确认过的对端 P256 公钥指纹为唯一索引，按 PROJECT_PLAN 的字段保存
// 已确认的 65 字节 X9.63 公钥、显示名称、配对毫秒时间、最近成功毫秒时间和撤销时间。文件只写入注入的私有目录。
//
// 边界：
// - 落盘的只有对端公钥、它的指纹、名称和时间戳。不写私钥、任何地址或授权凭证。
//   加载时公钥必须解析成合法的 P256 点，且摘要必须等于索引指纹，否则整份文件视为损坏。
// - 设备身份只看指纹，不看名称：同名是两条独立记录，按名称查询只会得到列表。
// - 没有任何"查不到就创建"的路径。只有显式 pair 才写入信任；查、改、记成功、撤销、忘记对未知指纹一律失败。
// - 已撤销记录冻结：不能改名、不能记成功，普通 pair 不能让它复活。
//   只有显式 repair（确认时间严格晚于撤销时间）或 forget 能改变它。
// - 解析是严格的：任何偏差都抛错且不产生实例，不会"尽量读出几条"。版本不符单独报 UNSUPPORTED_VERSION。
// - 每次写入先写同目录临时文件、落盘，再原子改名替换；残留临时文件从不读取。
// - 读取和写入都先在进程共享锁下核对磁盘上的持久快照是否仍是本实例读到或写过的那一份。
//   不一致就抛 STALE 并永久停用该实例，调用方必须重新打开。旧实例即使自己一次都没写过，
//   也读不到别的实例后来写入的状态；已忘记或已撤销的记录不会从旧内存状态复活。
//   （把旧文件副本直接拷回磁盘后再"重新打开"的回滚无法在本层识别，那要靠平台备份策略和握手时的私钥证明。）
// - 格式版本 2。版本 1 是未发布的实验格式，带版本 1 的文件一律 UNSUPPORTED_VERSION：
//   调用方要在用户确认后删除旧文件、重新打开并重新配对。文件名故意不变，
//   这样旧实验文件会被读到并明确拒绝，而不是被悄悄当成空记录。
// - 同一进程内串行；不保证跨进程互斥（Android 侧按单进程使用）。
// Java 8 语法，兼容 Android API 26；不依赖 android.*，可在普通 JVM 上测试。

/** 记录层错误种类。 */
enum TrustedPeersError {
    INVALID_DIRECTORY,
    INVALID_KEY,
    INVALID_NAME,
    INVALID_TIME,
    NOT_FOUND,
    REVOKED,
    ALREADY_PAIRED,
    CAPACITY,
    STALE,
    CORRUPT,
    UNSUPPORTED_VERSION,
    IO
}

/** 记录层错误。只含固定种类、数字码和固定阶段说明，不含文件内容、名称或原始异常文本。 */
final class TrustedPeersException extends Exception {
    private static final long serialVersionUID = 1L;

    private final TrustedPeersError kind;
    private final int code;

    public TrustedPeersException(TrustedPeersError kind, int code, String stage) {
        super(kind + (code == 0 ? "" : " (" + code + ")") + " at " + stage);
        this.kind = kind;
        this.code = code;
    }

    public static TrustedPeersException of(TrustedPeersError kind, String stage) {
        return new TrustedPeersException(kind, 0, stage);
    }

    public TrustedPeersError kind() {
        return kind;
    }

    public int code() {
        return code;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof TrustedPeersException)) return false;
        TrustedPeersException that = (TrustedPeersException) other;
        return kind == that.kind && code == that.code;
    }

    @Override
    public int hashCode() {
        return kind.hashCode() * 31 + code;
    }
}

public final class TrustedPeers {
    /**
     * 记录文件名。格式版本在文件头里；名字沿用旧实验文件的名字，
     * 这样升级后旧实验文件会被读到并明确拒绝，而不是被悄悄当成空记录。
     */
    public static final String FILE_NAME = "trusted-peers.v1";
    static final String TEMP_NAME = FILE_NAME + ".tmp";
    public static final int FORMAT_VERSION = 2;
    /** 记录条数上限（含已撤销）。撤销不腾出名额，只有忘记才腾出。 */
    public static final int MAX_PEERS = 64;
    static final int MAX_FILE_BYTES = 64 * 1024;

    private static final String MAGIC = "videocall-trusted-peers";
    private static final String GENERATION = "generation";
    private static final String PEERS = "peers";
    private static final String PEER = "peer";
    private static final String END = "end";
    private static final ReentrantLock STORE_LOCK = new ReentrantLock();

    /** 一条不可变记录。相等只看指纹。 */
    public static final class Peer {
        private final String id;
        private final DeviceKeyPublic publicKey;
        private final String name;
        private final long pairedAtMs;
        private final long lastSuccessAtMs;
        private final long revokedAtMs;

        private Peer(String id, DeviceKeyPublic publicKey, String name, long pairedAtMs, long lastSuccessAtMs,
                     long revokedAtMs) {
            if (publicKey == null || !id.equals(hex(publicKey.fingerprint()))) {
                throw new IllegalArgumentException("peer key does not match its fingerprint");
            }
            this.id = id;
            this.publicKey = publicKey;
            this.name = name;
            this.pairedAtMs = pairedAtMs;
            this.lastSuccessAtMs = lastSuccessAtMs;
            this.revokedAtMs = revokedAtMs;
        }

        /** 指纹的 64 位小写十六进制。 */
        public String fingerprintHex() {
            return id;
        }

        /** 指纹字节（SHA256，公钥 X9.63 的摘要）。每次返回副本。 */
        public byte[] fingerprint() {
            return unhex(id);
        }

        /**
         * 配对时确认过的对端公钥（未压缩 P256 X9.63）。重启后据此离线查看和验签，不依赖对端再次提供。
         * 对象不可变；字节和指纹读取都返回副本。
         */
        public DeviceKeyPublic publicKey() {
            return publicKey;
        }

        public String name() {
            return name;
        }

        public long pairedAtMs() {
            return pairedAtMs;
        }

        /** 最近一次成功连接的毫秒时间；0 表示配对后还没有成功过。 */
        public long lastSuccessAtMs() {
            return lastSuccessAtMs;
        }

        public boolean isRevoked() {
            return revokedAtMs != 0;
        }

        /** 撤销的毫秒时间；0 表示未撤销。 */
        public long revokedAtMs() {
            return revokedAtMs;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) return true;
            if (!(other instanceof Peer)) return false;
            return id.equals(((Peer) other).id);
        }

        @Override
        public int hashCode() {
            return id.hashCode();
        }

        @Override
        public String toString() {
            // 不输出指纹和公钥。
            return "Peer[" + name + ", paired=" + pairedAtMs + ", lastSuccess=" + lastSuccessAtMs
                + ", revoked=" + revokedAtMs + "]";
        }
    }

    private static final class Snapshot {
        final long generation;
        final List<Peer> peers;

        Snapshot(long generation, List<Peer> peers) {
            this.generation = generation;
            this.peers = peers;
        }
    }

    private final File directory;
    private List<Peer> peers;
    private long generation;
    /** 本实例读到或写出的记录文件字节；null 表示文件不存在。 */
    private byte[] known;
    private boolean stale;

    /**
     * 打开注入的私有目录并读取现有记录。目录必须已存在且是目录。
     * 文件不存在视为空记录（generation 0）；文件存在但有任何偏差都抛错，不产生实例，也不改写文件。
     * 残留的临时文件会被删除，从不读取。
     */
    public TrustedPeers(File directory) throws TrustedPeersException {
        if (directory == null || !directory.isDirectory()) {
            throw TrustedPeersException.of(TrustedPeersError.INVALID_DIRECTORY, "open");
        }
        this.directory = directory;
        STORE_LOCK.lock();
        try {
            removeTemp();
            File target = new File(directory, FILE_NAME);
            byte[] content = target.exists() ? readBounded(target) : null;
            if (content == null) {
                this.peers = Collections.<Peer>emptyList();
                this.generation = 0;
            } else {
                Snapshot snapshot = parse(content);
                this.peers = Collections.unmodifiableList(snapshot.peers);
                this.generation = snapshot.generation;
            }
            this.known = content;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 读取

    /** 全部记录，按指纹十六进制升序。 */
    public synchronized List<Peer> list() throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            return peers;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 按确认过的公钥查记录；未知指纹返回 null，不创建。 */
    public synchronized Peer find(DeviceKeyPublic key) throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            return key == null ? null : lookup(key);
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /**
     * 是否存在该指纹的未撤销记录。未知和已撤销都是 false。
     * 本实例落后于磁盘时抛 STALE，调用方必须按"不可信"处理并重新打开。
     */
    public synchronized boolean isTrusted(DeviceKeyPublic key) throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            if (key == null) return false;
            Peer peer = lookup(key);
            return peer != null && !peer.isRevoked();
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 按显示名称查记录。名称不是身份：重名时返回多条，按指纹升序。 */
    public synchronized List<Peer> findByName(String name) throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            List<Peer> matches = new ArrayList<>();
            if (name != null) {
                for (Peer peer : peers) {
                    if (peer.name.equals(name)) matches.add(peer);
                }
            }
            return Collections.unmodifiableList(matches);
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 当前写入代数：磁盘上文件的 generation；从未写入过为 0。 */
    public synchronized long generation() throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            return generation;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 写入

    /**
     * 显式配对。指纹未知时新建；指纹已存在且未撤销时抛 ALREADY_PAIRED，原记录不变；
     * 指纹已存在且已撤销时抛 REVOKED：普通配对不能复活已撤销的记录，要用 repair。
     * 配对不记录"成功连接"，lastSuccessAtMs 从 0 起。
     */
    public synchronized Peer pair(DeviceKeyPublic key, String name, long nowMs) throws TrustedPeersException {
        requireKey(key);
        requireName(name);
        requireTime(nowMs);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            String id = idOf(key);
            int index = indexOf(peers, id);
            if (index >= 0) {
                if (peers.get(index).isRevoked()) {
                    throw TrustedPeersException.of(TrustedPeersError.REVOKED, "pair");
                }
                throw TrustedPeersException.of(TrustedPeersError.ALREADY_PAIRED, "pair");
            }
            if (peers.size() >= MAX_PEERS) {
                throw TrustedPeersException.of(TrustedPeersError.CAPACITY, "pair");
            }
            Peer record = new Peer(id, key, name, nowMs, 0, 0);
            List<Peer> next = new ArrayList<>(peers);
            next.add(record);
            sort(next);
            persistLocked(next);
            return record;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /**
     * 显式重配已撤销的记录：新的确认时间必须严格晚于撤销时间，否则抛 INVALID_TIME，原记录不变。
     * 成功后清除撤销和旧的成功时间，按新确认时间重新计配对时间，可同时改名。
     * 指纹未知抛 NOT_FOUND；记录未撤销抛 ALREADY_PAIRED。
     */
    public synchronized Peer repair(DeviceKeyPublic key, String name, long nowMs) throws TrustedPeersException {
        return repair(key, name, nowMs, nowMs);
    }

    synchronized Peer repair(DeviceKeyPublic key, String name, long nowMs, long startedAtMs) throws TrustedPeersException {
        requireKey(key);
        requireName(name);
        requireTime(nowMs);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            int index = indexOf(peers, idOf(key));
            if (index < 0) throw TrustedPeersException.of(TrustedPeersError.NOT_FOUND, "repair");
            Peer existing = peers.get(index);
            if (!existing.isRevoked()) {
                throw TrustedPeersException.of(TrustedPeersError.ALREADY_PAIRED, "repair");
            }
            if (startedAtMs <= existing.revokedAtMs || startedAtMs > nowMs) {
                throw TrustedPeersException.of(TrustedPeersError.INVALID_TIME, "repair");
            }
            Peer record = new Peer(existing.id, existing.publicKey, name, nowMs, 0, 0);
            List<Peer> next = new ArrayList<>(peers);
            next.set(index, record);
            persistLocked(next);
            return record;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 改名。只允许未撤销的已知记录；允许与别的记录重名。名称不变时不写盘。 */
    public synchronized Peer rename(DeviceKeyPublic key, String newName) throws TrustedPeersException {
        requireKey(key);
        requireName(newName);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            Peer existing = requireActive(key);
            if (existing.name.equals(newName)) return existing;
            Peer record = new Peer(existing.id, existing.publicKey, newName, existing.pairedAtMs,
                existing.lastSuccessAtMs, existing.revokedAtMs);
            List<Peer> next = new ArrayList<>(peers);
            next.set(indexOf(peers, existing.id), record);
            persistLocked(next);
            return record;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /**
     * 记录一次成功连接。只允许未撤销的已知记录。
     * 时间早于配对时间抛 INVALID_TIME；不早于已有成功时间时不写盘（成功时间只前进，不倒退）。
     */
    public synchronized Peer recordSuccess(DeviceKeyPublic key, long nowMs) throws TrustedPeersException {
        requireKey(key);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            Peer existing = requireActive(key);
            if (nowMs < 0 || nowMs < existing.pairedAtMs) {
                throw TrustedPeersException.of(TrustedPeersError.INVALID_TIME, "success");
            }
            if (nowMs <= existing.lastSuccessAtMs) return existing;
            Peer record = new Peer(existing.id, existing.publicKey, existing.name, existing.pairedAtMs, nowMs,
                existing.revokedAtMs);
            List<Peer> next = new ArrayList<>(peers);
            next.set(indexOf(peers, existing.id), record);
            persistLocked(next);
            return record;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 撤销一台。已撤销时原样返回，不写盘。撤销不删除记录。 */
    public synchronized Peer revoke(DeviceKeyPublic key, long nowMs) throws TrustedPeersException {
        requireKey(key);
        requireRevocationTime(nowMs);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            Peer existing = require(key);
            if (existing.isRevoked()) return existing;
            Peer record = new Peer(existing.id, existing.publicKey, existing.name, existing.pairedAtMs,
                existing.lastSuccessAtMs, nowMs);
            List<Peer> next = new ArrayList<>(peers);
            next.set(indexOf(peers, existing.id), record);
            persistLocked(next);
            return record;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 撤销全部未撤销的记录，返回本次撤销的台数；没有可撤销的不写盘。 */
    public synchronized int revokeAll(long nowMs) throws TrustedPeersException {
        requireRevocationTime(nowMs);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            List<Peer> next = new ArrayList<>(peers);
            int count = 0;
            for (int index = 0; index < next.size(); index++) {
                Peer existing = next.get(index);
                if (existing.isRevoked()) continue;
                next.set(index, new Peer(existing.id, existing.publicKey, existing.name, existing.pairedAtMs,
                    existing.lastSuccessAtMs, nowMs));
                count++;
            }
            if (count > 0) persistLocked(next);
            return count;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 忘记一台（删除记录，未撤销和已撤销都可以）。未知指纹返回 false，不写盘。 */
    public synchronized boolean forget(DeviceKeyPublic key) throws TrustedPeersException {
        requireKey(key);
        STORE_LOCK.lock();
        try {
            verifyLocked();
            int index = indexOf(peers, idOf(key));
            if (index < 0) return false;
            List<Peer> next = new ArrayList<>(peers);
            next.remove(index);
            persistLocked(next);
            return true;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 忘记全部，返回删除的台数。没有记录时不写盘。 */
    public synchronized int forgetAll() throws TrustedPeersException {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            int count = peers.size();
            if (count > 0) persistLocked(new ArrayList<Peer>());
            return count;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 校验

    private static void requireKey(DeviceKeyPublic key) throws TrustedPeersException {
        if (key == null) throw TrustedPeersException.of(TrustedPeersError.INVALID_KEY, "key");
    }

    private static void requireName(String name) throws TrustedPeersException {
        if (!DeviceKeyLabel.isValid(name)) {
            throw TrustedPeersException.of(TrustedPeersError.INVALID_NAME, "name");
        }
    }

    // Zero encodes an active peer in the persisted format.
    private static void requireRevocationTime(long nowMs) throws TrustedPeersException {
        if (nowMs <= 0) throw TrustedPeersException.of(TrustedPeersError.INVALID_TIME, "time");
    }

    private static void requireTime(long nowMs) throws TrustedPeersException {
        if (nowMs < 0) throw TrustedPeersException.of(TrustedPeersError.INVALID_TIME, "time");
    }

    private Peer lookup(DeviceKeyPublic key) {
        int index = indexOf(peers, idOf(key));
        return index < 0 ? null : peers.get(index);
    }

    private Peer require(DeviceKeyPublic key) throws TrustedPeersException {
        Peer existing = lookup(key);
        if (existing == null) throw TrustedPeersException.of(TrustedPeersError.NOT_FOUND, "lookup");
        return existing;
    }

    private Peer requireActive(DeviceKeyPublic key) throws TrustedPeersException {
        Peer existing = require(key);
        if (existing.isRevoked()) throw TrustedPeersException.of(TrustedPeersError.REVOKED, "lookup");
        return existing;
    }

    private static int indexOf(List<Peer> list, String id) {
        for (int index = 0; index < list.size(); index++) {
            if (list.get(index).id.equals(id)) return index;
        }
        return -1;
    }

    private static void sort(List<Peer> list) {
        Collections.sort(list, new Comparator<Peer>() {
            @Override
            public int compare(Peer left, Peer right) {
                return left.id.compareTo(right.id);
            }
        });
    }

    private static String idOf(DeviceKeyPublic key) {
        return hex(key.fingerprint());
    }

    // MARK: - 核对持久快照与写入

    /**
     * 必须在持有 STORE_LOCK 时调用。磁盘上的记录文件必须仍是本实例读到或写过的那一份字节；
     * 否则本实例落后于持久状态，永久停用并抛错：内容读不出或读不懂时抛 IO / CORRUPT / UNSUPPORTED_VERSION，
     * 其余情况（别的实例写过、文件被删除或被替换）抛 STALE。
     */
    private void verifyLocked() throws TrustedPeersException {
        if (stale) throw TrustedPeersException.of(TrustedPeersError.STALE, "state");
        File target = new File(directory, FILE_NAME);
        byte[] onDisk;
        if (target.exists()) {
            try {
                onDisk = readBounded(target);
            } catch (TrustedPeersException error) {
                stale = true;
                throw error;
            }
        } else {
            onDisk = null;
        }
        if (Arrays.equals(onDisk, known)) return;
        if (onDisk != null) {
            try {
                parse(onDisk);
            } catch (TrustedPeersException error) {
                stale = true;
                throw error;
            }
        }
        stale = true;
        throw TrustedPeersException.of(TrustedPeersError.STALE, "verify");
    }

    /** 必须在持有 STORE_LOCK 且刚核对过磁盘时调用。原子替换成功后更新内存状态和已知字节。 */
    private void persistLocked(List<Peer> next) throws TrustedPeersException {
        long nextGeneration = generation + 1;
        if (nextGeneration <= 0) {
            stale = true;
            throw TrustedPeersException.of(TrustedPeersError.STALE, "generation");
        }
        byte[] content = encode(next, nextGeneration);
        writeAtomically(content);
        peers = Collections.unmodifiableList(next);
        generation = nextGeneration;
        known = content;
    }

    private void writeAtomically(byte[] content) throws TrustedPeersException {
        File target = new File(directory, FILE_NAME);
        File temp = new File(directory, TEMP_NAME);
        try {
            createPrivate(temp);
            try (FileOutputStream output = new FileOutputStream(temp)) {
                output.write(content);
                output.flush();
                output.getFD().sync();
            }
            move(temp, target);
        } catch (IOException | RuntimeException error) {
            removeQuietly(temp);
            throw TrustedPeersException.of(TrustedPeersError.IO, "write");
        }
        syncDirectory(directory);
    }

    private static void createPrivate(File temp) throws IOException {
        Path path = temp.toPath();
        Files.deleteIfExists(path);
        try {
            Files.createFile(path,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException error) {
            Files.createFile(path);
        }
    }

    private static void move(File temp, File target) throws IOException {
        try {
            Files.move(temp.toPath(), target.toPath(),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException error) {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** 目录项落盘尽力而为：部分平台不支持对目录 force，失败不影响已完成的原子替换。 */
    private static void syncDirectory(File directory) {
        try (FileChannel channel = FileChannel.open(directory.toPath(), StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException | RuntimeException ignored) {
            // 目录同步不可用时忽略。
        }
    }

    private void removeTemp() throws TrustedPeersException {
        try {
            Files.deleteIfExists(new File(directory, TEMP_NAME).toPath());
        } catch (IOException | RuntimeException error) {
            throw TrustedPeersException.of(TrustedPeersError.IO, "open");
        }
    }

    private static void removeQuietly(File file) {
        try {
            Files.deleteIfExists(file.toPath());
        } catch (IOException | RuntimeException ignored) {
            // 清理失败时残留的临时文件从不被读取，下次打开或写入会再删。
        }
    }

    // MARK: - 编码与解析

    /**
     * 文本格式（UTF-8，LF 结尾，字段以 TAB 分隔）：
     * <pre>
     * videocall-trusted-peers	2
     * generation	&lt;n&gt;
     * peers	&lt;count&gt;
     * peer	&lt;指纹hex&gt;	&lt;公钥X9.63 hex&gt;	&lt;pairedAtMs&gt;	&lt;lastSuccessAtMs&gt;	&lt;revokedAtMs&gt;	&lt;名称&gt;
     * ...
     * end
     * </pre>
     * 记录按指纹升序；十六进制一律小写；数字是不带符号和前导零的十进制；revokedAtMs 为 0 表示未撤销。
     */
    private static byte[] encode(List<Peer> list, long generation) {
        StringBuilder text = new StringBuilder();
        text.append(MAGIC).append('\t').append(FORMAT_VERSION).append('\n');
        text.append(GENERATION).append('\t').append(generation).append('\n');
        text.append(PEERS).append('\t').append(list.size()).append('\n');
        for (Peer peer : list) {
            text.append(PEER).append('\t').append(peer.id).append('\t').append(hex(peer.publicKey.x963()))
                .append('\t').append(peer.pairedAtMs).append('\t').append(peer.lastSuccessAtMs).append('\t')
                .append(peer.revokedAtMs).append('\t').append(peer.name).append('\n');
        }
        text.append(END).append('\n');
        return text.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static Snapshot parse(byte[] content) throws TrustedPeersException {
        String text = decode(content);
        if (text.isEmpty() || text.charAt(text.length() - 1) != '\n' || text.indexOf('\r') >= 0) {
            throw corrupt();
        }
        String[] lines = splitLines(text);
        if (lines.length < 4) throw corrupt();

        String[] header = fields(lines[0], 2);
        if (!MAGIC.equals(header[0])) throw corrupt();
        if (number(header[1]) != FORMAT_VERSION) {
            throw TrustedPeersException.of(TrustedPeersError.UNSUPPORTED_VERSION, "parse");
        }

        String[] generationLine = fields(lines[1], 2);
        if (!GENERATION.equals(generationLine[0])) throw corrupt();
        long generation = number(generationLine[1]);
        if (generation < 1) throw corrupt();

        String[] countLine = fields(lines[2], 2);
        if (!PEERS.equals(countLine[0])) throw corrupt();
        long count = number(countLine[1]);
        if (count > MAX_PEERS || lines.length != count + 4) throw corrupt();
        if (!END.equals(lines[lines.length - 1])) throw corrupt();

        List<Peer> parsed = new ArrayList<>();
        String previous = null;
        for (int index = 0; index < count; index++) {
            String[] parts = fields(lines[3 + index], 7);
            if (!PEER.equals(parts[0]) || !isLowerHex(parts[1], DeviceKeyPublic.FINGERPRINT_LENGTH)
                    || !isLowerHex(parts[2], DeviceKeyPublic.X963_LENGTH)) {
                throw corrupt();
            }
            if (previous != null && previous.compareTo(parts[1]) >= 0) throw corrupt();
            previous = parts[1];
            // 公钥必须是合法的未压缩 P256 点，且摘要必须等于索引指纹。
            DeviceKeyPublic key = DeviceKeyPublic.parse(unhex(parts[2]));
            if (key == null || !parts[1].equals(hex(key.fingerprint()))) throw corrupt();
            long paired = number(parts[3]);
            long last = number(parts[4]);
            long revoked = number(parts[5]);
            if (last != 0 && last < paired) throw corrupt();
            if (!DeviceKeyLabel.isValid(parts[6])) throw corrupt();
            parsed.add(new Peer(parts[1], key, parts[6], paired, last, revoked));
        }
        return new Snapshot(generation, parsed);
    }

    private static TrustedPeersException corrupt() {
        return TrustedPeersException.of(TrustedPeersError.CORRUPT, "parse");
    }

    private static String decode(byte[] content) throws TrustedPeersException {
        try {
            CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
            return decoder.decode(ByteBuffer.wrap(content)).toString();
        } catch (CharacterCodingException error) {
            throw corrupt();
        }
    }

    private static String[] splitLines(String text) {
        List<String> lines = new ArrayList<>();
        int start = 0;
        for (int end = text.indexOf('\n'); end >= 0; end = text.indexOf('\n', start)) {
            lines.add(text.substring(start, end));
            start = end + 1;
        }
        return lines.toArray(new String[0]);
    }

    private static String[] fields(String line, int expected) throws TrustedPeersException {
        String[] parts = line.split("\t", -1);
        if (parts.length != expected) throw corrupt();
        return parts;
    }

    /** 规范十进制：非空、只含数字、最多 19 位、没有前导零（单独的 "0" 除外）。 */
    private static long number(String text) throws TrustedPeersException {
        if (text.isEmpty() || text.length() > 19) throw corrupt();
        for (int index = 0; index < text.length(); index++) {
            char value = text.charAt(index);
            if (value < '0' || value > '9') throw corrupt();
        }
        if (text.length() > 1 && text.charAt(0) == '0') throw corrupt();
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException error) {
            throw corrupt();
        }
    }

    /** 定长小写十六进制：长度正好是 byteCount 的两倍，只含 0-9 和 a-f。 */
    private static boolean isLowerHex(String text, int byteCount) {
        if (text.length() != byteCount * 2) return false;
        for (int index = 0; index < text.length(); index++) {
            char value = text.charAt(index);
            boolean digit = value >= '0' && value <= '9';
            boolean lower = value >= 'a' && value <= 'f';
            if (!digit && !lower) return false;
        }
        return true;
    }

    /** 有上限的读取：超过 MAX_FILE_BYTES 即视为损坏，不把大文件读进内存。 */
    private static byte[] readBounded(File file) throws TrustedPeersException {
        try (InputStream input = Files.newInputStream(file.toPath())) {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int total = 0;
            for (int read = input.read(chunk); read >= 0; read = input.read(chunk)) {
                total += read;
                if (total > MAX_FILE_BYTES) throw corrupt();
                buffer.write(chunk, 0, read);
            }
            return buffer.toByteArray();
        } catch (IOException | RuntimeException error) {
            throw TrustedPeersException.of(TrustedPeersError.IO, "read");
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

    private static byte[] unhex(String text) {
        byte[] bytes = new byte[text.length() / 2];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) ((Character.digit(text.charAt(index * 2), 16) << 4)
                | Character.digit(text.charAt(index * 2 + 1), 16));
        }
        return bytes;
    }
}
