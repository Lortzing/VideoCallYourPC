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
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

// 已登记路由的私有本地记录：把 /v1 分配给本机的路由标识，绑定到本机公钥指纹、对端指纹、
// 精确配对时间、配置的 HTTPS /v1 端点和路由本身。与 TrustedPeers 分文件：记录文件是
// paired-routes.v1，只写入注入的私有目录。
//
// 边界：
// - 落盘的只有路由索引：对端指纹、本机指纹、配对毫秒时间、规范化后的 HTTPS /v1 端点和
//   64 位小写十六进制路由。不写公钥、私钥、挑战、会话、签名或任何候选地址。
// - 端点先规范化再保存和比较：HTTPS、主机小写、默认端口 443 省略、其余端口保留、IPv6 字面量
//   恰好一对方括号、末尾点保留、路径固定 /v1；含百分号的主机一律拒绝。写法不同但规范化后
//   相同的端点视为同一个端点。
// - 保存和读取都重新加载本机身份并核对构造时固定的本机公钥；再从可信记录重新核对对端：
//   记录必须存在、未撤销、公钥与配对时间与目标逐项相同。读取时任何一项不符都返回 null，
//   绝不返回旧路由：换钥、重配、撤销、忘记、端点改变、记录里绑定的本机指纹不同。
//   保存时对端不可信直接失败，不写盘。
// - 文件有任何偏差都抛错且不产生实例，不会"尽量读出几条"；版本不符单独报 UNSUPPORTED_VERSION。
// - 文件末尾带整体 SHA-256：任何一个字节被改动（即使改完仍是合法字段）都会被判为损坏。
//   校验和只用来发现意外损坏，不是防恶意修改：能写文件的人同样能重算校验和。
// - 每次写入先写同目录临时文件、落盘，再原子改名替换；残留临时文件从不读取。记录文件权限为 0600，
//   注入的目录不能对其他用户可写（平台不提供 POSIX 权限时由调用方的沙盒保证）。
// - 读取和写入都先在进程共享锁下核对磁盘上的文件是否仍是本实例读到或写过的那一份字节。
//   不一致就抛 STALE 并永久停用该实例，调用方必须重新打开；旧实例覆盖不了新记录。
// - 清除不要求本机密钥或可信记录：按对端清除和全部清除用于撤销、忘记和丢钥后的清理。
// - 重新配对后如果对端公钥、配对时间和端点都与旧记录完全相同，旧路由会再次可用；
//   要让它彻底消失，调用方在撤销或忘记时显式清除。
// - 同一进程内串行；不保证跨进程互斥（Android 侧按单进程使用）。
// Java 8 语法，兼容 Android API 26；不依赖 android.*，可在普通 JVM 上测试。

public final class PairedRouteStore {
    /** 记录文件名。格式版本在文件头里。 */
    public static final String FILE_NAME = "paired-routes.v1";
    static final String TEMP_NAME = FILE_NAME + ".tmp";
    public static final int FORMAT_VERSION = 1;
    /** 记录条数上限：一个对端一条。 */
    public static final int MAX_ROUTES = 64;
    /** 端点文本的最大长度。 */
    public static final int MAX_ENDPOINT_LENGTH = 2048;
    static final int MAX_FILE_BYTES = 256 * 1024;

    private static final String MAGIC = "videocall-paired-routes";
    private static final String GENERATION = "generation";
    private static final String ROUTES = "routes";
    private static final String ROUTE = "route";
    private static final String END = "end";
    /** 校验和行：sha256、TAB、64 位小写十六进制、LF。 */
    private static final String DIGEST = "sha256";
    private static final int DIGEST_LINE_BYTES = DIGEST.length() + 1 + 64 + 1;
    private static final int ID_LENGTH = 64;
    private static final ReentrantLock STORE_LOCK = new ReentrantLock();

    /** 记录层错误种类。 */
    public enum Error {
        /** 目录不存在、不是目录，或对其他用户可写。 */
        INVALID_DIRECTORY,
        /** 传入的本机或对端公钥格式不符，或缺少本机身份、可信记录。 */
        INVALID_KEY,
        /** 端点不是可接受的 HTTPS /v1 地址。 */
        INVALID_ENDPOINT,
        /** 路由标识不是 64 位小写十六进制。 */
        INVALID_ROUTE,
        /** 保存时可信记录与目标不符：不存在、已撤销、换钥或重配。 */
        PEER_UNTRUSTED,
        /** 记录条数已到上限。 */
        CAPACITY,
        /** 本机密钥不存在或无法读取；从不创建。 */
        LOCAL_KEY_UNAVAILABLE,
        /** 本机密钥已不是固定的那一把，或目标是用另一把本机公钥固定的。 */
        LOCAL_KEY_CHANGED,
        /** 可信记录读取失败，包括实例落后于磁盘；调用方必须按"不可信"处理并重新打开。 */
        STORE_UNAVAILABLE,
        /** 本实例落后于磁盘：别的实例写过、文件被删除或被替换。 */
        STALE,
        /** 记录文件损坏。 */
        CORRUPT,
        /** 记录文件版本不受支持。 */
        UNSUPPORTED_VERSION,
        /** 读写失败。 */
        IO
    }

    /** 记录层错误。只含固定种类和固定阶段，不含路由、端点、指纹或原始异常文本。 */
    public static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        private final Error kind;

        private Failure(Error kind, String stage) {
            super(kind + " at " + stage);
            this.kind = kind;
        }

        static Failure of(Error kind, String stage) {
            return new Failure(kind, stage);
        }

        public Error kind() {
            return kind;
        }
    }

    /** 一条不可变记录。 */
    private static final class Entry {
        final String localId;
        final String peerId;
        final long pairedAtMs;
        final String endpoint;
        final String route;

        Entry(String localId, String peerId, long pairedAtMs, String endpoint, String route) {
            this.localId = localId;
            this.peerId = peerId;
            this.pairedAtMs = pairedAtMs;
            this.endpoint = endpoint;
            this.route = route;
        }

        boolean sameAs(Entry other) {
            return localId.equals(other.localId) && peerId.equals(other.peerId)
                && pairedAtMs == other.pairedAtMs && endpoint.equals(other.endpoint)
                && route.equals(other.route);
        }
    }

    private final File directory;
    private final DeviceKey localKey;
    private final DeviceKeyPublic pinnedLocal;
    private final String localId;
    private final TrustedPeers peers;
    private final int maxRoutes;
    private List<Entry> entries;
    private long generation;
    /** 本实例读到或写出的记录文件字节；null 表示文件不存在。 */
    private byte[] known;
    private boolean disabled;

    /**
     * 打开注入的私有目录并读取现有记录。目录必须已存在、是目录且不对其他用户可写。
     * 文件不存在视为空记录；文件存在但有任何偏差都抛错，不产生实例，也不改写文件。
     * 残留的临时文件会被删除，从不读取。
     *
     * @param localKey       本机身份；只 load，不创建
     * @param localPublicKey 固定的本机公钥（65 字节 X9.63），保存和读取时都要与重新加载的身份一致
     * @param peers          可信记录；保存和读取时重新核对
     */
    public PairedRouteStore(File directory, DeviceKey localKey, byte[] localPublicKey, TrustedPeers peers)
            throws Failure {
        this(directory, localKey, localPublicKey, peers, MAX_ROUTES);
    }

    /** 仅供测试收紧条数上限，以便核对 CAPACITY；解析时仍只接受 MAX_ROUTES 条以内的文件。 */
    PairedRouteStore(File directory, DeviceKey localKey, byte[] localPublicKey, TrustedPeers peers,
                     int maxRoutes) throws Failure {
        if (directory == null || !directory.isDirectory() || !isPrivate(directory)) {
            throw Failure.of(Error.INVALID_DIRECTORY, "open");
        }
        if (localKey == null || localPublicKey == null) throw Failure.of(Error.INVALID_KEY, "open");
        if (peers == null) throw Failure.of(Error.STORE_UNAVAILABLE, "open");
        if (maxRoutes < 1 || maxRoutes > MAX_ROUTES) throw Failure.of(Error.INVALID_KEY, "open");
        DeviceKeyPublic pinned = DeviceKeyPublic.parse(localPublicKey);
        if (pinned == null) throw Failure.of(Error.INVALID_KEY, "local-key");
        this.directory = directory;
        this.localKey = localKey;
        this.pinnedLocal = pinned;
        this.localId = hex(pinned.fingerprint());
        this.peers = peers;
        this.maxRoutes = maxRoutes;
        STORE_LOCK.lock();
        try {
            removeTemp();
            File target = new File(directory, FILE_NAME);
            byte[] content = target.exists() ? readBounded(target) : null;
            if (content == null) {
                this.entries = Collections.emptyList();
                this.generation = 0;
            } else {
                Snapshot snapshot = parse(content);
                this.entries = Collections.unmodifiableList(snapshot.entries);
                this.generation = snapshot.generation;
            }
            this.known = content;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 保存与读取

    /**
     * 保存一条路由索引。重新加载本机身份并核对固定公钥，重新核对可信记录；对端不可信、
     * 端点或路由格式不符时失败且不写盘。端点按规范化形式保存。同一对端只保留一条：
     * 新的登记覆盖旧的。
     * 内容与现有记录完全相同时不写盘。
     */
    public void save(Presence.Target target, String endpoint, String route) throws Failure {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            DeviceKeyPublic peerKey = requireTarget(target);
            requireLocal(target);
            if (!isTrusted(peerKey, target.pairedAtMs())) throw Failure.of(Error.PEER_UNTRUSTED, "peer");
            String canonical = canonicalEndpoint(endpoint);
            if (!isRoute(route)) throw Failure.of(Error.INVALID_ROUTE, "route");

            String peerId = hex(peerKey.fingerprint());
            Entry entry = new Entry(localId, peerId, target.pairedAtMs(), canonical, route);
            int index = indexOf(entries, peerId);
            if (index >= 0 && entries.get(index).sameAs(entry)) return;
            List<Entry> next = new ArrayList<>(entries);
            if (index >= 0) {
                next.set(index, entry);
            } else {
                if (next.size() >= maxRoutes) throw Failure.of(Error.CAPACITY, "save");
                next.add(entry);
                sort(next);
            }
            persistLocked(next);
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /**
     * 读取对端当前可用的路由；没有可用路由时返回 null。
     * 重新加载本机身份并核对固定公钥，再重新核对可信记录；记录不存在、绑定的本机指纹、
     * 配对时间或端点（规范化后）与目标不同、对端已撤销、忘记、换钥或重配，都返回 null。
     * 身份、记录层或文件本身有问题时抛错。
     */
    public String load(Presence.Target target, String endpoint) throws Failure {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            DeviceKeyPublic peerKey = requireTarget(target);
            requireLocal(target);
            String canonical = canonicalEndpoint(endpoint);
            int index = indexOf(entries, hex(peerKey.fingerprint()));
            if (index < 0) return null;
            Entry entry = entries.get(index);
            if (!entry.localId.equals(localId) || entry.pairedAtMs != target.pairedAtMs()
                || !entry.endpoint.equals(canonical)) {
                return null;
            }
            if (!isTrusted(peerKey, target.pairedAtMs())) return null;
            return entry.route;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 清除

    /** 按对端清除一条记录；没有这条记录时返回 false，不写盘。不要求本机密钥或可信记录。 */
    public boolean forget(DeviceKeyPublic peerKey) throws Failure {
        if (peerKey == null) throw Failure.of(Error.INVALID_KEY, "key");
        STORE_LOCK.lock();
        try {
            verifyLocked();
            int index = indexOf(entries, hex(peerKey.fingerprint()));
            if (index < 0) return false;
            List<Entry> next = new ArrayList<>(entries);
            next.remove(index);
            persistLocked(next);
            return true;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    /** 清除全部记录，返回清除的条数；没有记录时不写盘。不要求本机密钥或可信记录。 */
    public int forgetAll() throws Failure {
        STORE_LOCK.lock();
        try {
            verifyLocked();
            int count = entries.size();
            if (count > 0) persistLocked(new ArrayList<Entry>());
            return count;
        } finally {
            STORE_LOCK.unlock();
        }
    }

    // MARK: - 核对

    private static DeviceKeyPublic requireTarget(Presence.Target target) throws Failure {
        if (target == null) throw Failure.of(Error.INVALID_KEY, "target");
        DeviceKeyPublic peerKey = DeviceKeyPublic.parse(target.publicKey());
        if (peerKey == null || !hex(peerKey.fingerprint()).equals(target.fingerprintHex())) {
            throw Failure.of(Error.INVALID_KEY, "target");
        }
        return peerKey;
    }

    /** 目标必须是用固定的本机公钥固定的；重新加载的本机身份必须仍是那一把。只读取，不创建。 */
    private void requireLocal(Presence.Target target) throws Failure {
        if (!Arrays.equals(target.localPublicKey(), pinnedLocal.x963())) {
            throw Failure.of(Error.LOCAL_KEY_CHANGED, "target");
        }
        DeviceKeyPublic current;
        try {
            current = localKey.load();
        } catch (DeviceKeyException error) {
            throw Failure.of(Error.LOCAL_KEY_UNAVAILABLE, "load");
        }
        if (current == null) throw Failure.of(Error.LOCAL_KEY_UNAVAILABLE, "load");
        if (!current.equals(pinnedLocal)) throw Failure.of(Error.LOCAL_KEY_CHANGED, "load");
    }

    /** 可信记录里必须有这条对端：存在、未撤销、公钥相同、配对时间与目标相同。 */
    private boolean isTrusted(DeviceKeyPublic peerKey, long pairedAtMs) throws Failure {
        TrustedPeers.Peer record;
        try {
            record = peers.find(peerKey);
        } catch (TrustedPeersException error) {
            // 含 STALE：实例落后于磁盘时一律按不可信处理。
            throw Failure.of(Error.STORE_UNAVAILABLE, "find");
        }
        return record != null && !record.isRevoked() && record.publicKey().equals(peerKey)
            && record.pairedAtMs() == pairedAtMs;
    }

    /**
     * 规范化端点；不是可接受的 HTTPS /v1 地址时抛 INVALID_ENDPOINT。
     * 规则与 native/PairedRouteStore.swift 的 canonicalEndpoint 一致：主机小写、默认端口 443 省略、
     * 其余端口保留、IPv6 字面量恰好一对方括号、末尾点保留、路径固定 /v1；含百分号的主机拒绝。
     */
    static String canonicalEndpoint(String endpoint) throws Failure {
        if (endpoint == null || endpoint.isEmpty() || endpoint.length() > MAX_ENDPOINT_LENGTH) {
            throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
        }
        for (int index = 0; index < endpoint.length(); index++) {
            char value = endpoint.charAt(index);
            if (value < 0x21 || value > 0x7e) throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
        }
        URL url;
        try {
            // 与信令客户端同一套限制：HTTPS、路径 /v1、没有用户信息、查询串和片段、端口在界内。
            RendezvousClient.endpoint(endpoint, false);
            url = new URL(endpoint);
        } catch (MalformedURLException | RuntimeException error) {
            throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
        }
        String host = url.getHost();
        if (host == null || host.isEmpty() || host.indexOf('%') >= 0) {
            throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
        }
        String lower = host.toLowerCase(Locale.US);
        String name;
        if (lower.indexOf(':') >= 0) {
            if (lower.charAt(0) == '[') {
                // java.net.URL 的 IPv6 主机已带一对方括号；多一层或少一层都拒绝。
                if (lower.charAt(lower.length() - 1) != ']' || lower.indexOf('[', 1) >= 0
                    || lower.indexOf(']') != lower.length() - 1) {
                    throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
                }
                name = lower;
            } else {
                name = "[" + lower + "]";
            }
        } else {
            if (lower.indexOf('[') >= 0 || lower.indexOf(']') >= 0) {
                throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
            }
            name = lower;
        }
        int port = url.getPort();
        if (port != -1 && (port < 1 || port > 65535)) throw Failure.of(Error.INVALID_ENDPOINT, "endpoint");
        return "https://" + name + (port == -1 || port == 443 ? "" : ":" + port) + RendezvousClient.PATH;
    }

    private static boolean isRoute(String route) {
        return isLowerHex(route, ID_LENGTH / 2);
    }

    private static int indexOf(List<Entry> list, String peerId) {
        for (int index = 0; index < list.size(); index++) {
            if (list.get(index).peerId.equals(peerId)) return index;
        }
        return -1;
    }

    private static void sort(List<Entry> list) {
        Collections.sort(list, new Comparator<Entry>() {
            @Override
            public int compare(Entry left, Entry right) {
                return left.peerId.compareTo(right.peerId);
            }
        });
    }

    // MARK: - 核对持久快照与写入

    /**
     * 必须在持有 STORE_LOCK 时调用。磁盘上的记录文件必须仍是本实例读到或写过的那一份字节；
     * 否则本实例落后于持久状态，永久停用并抛错：内容读不出或读不懂时抛 IO / CORRUPT /
     * UNSUPPORTED_VERSION，其余情况（别的实例写过、文件被删除或被替换）抛 STALE。
     */
    private void verifyLocked() throws Failure {
        if (disabled) throw Failure.of(Error.STALE, "state");
        File target = new File(directory, FILE_NAME);
        byte[] onDisk;
        if (target.exists()) {
            try {
                onDisk = readBounded(target);
            } catch (Failure error) {
                disabled = true;
                throw error;
            }
        } else {
            onDisk = null;
        }
        if (Arrays.equals(onDisk, known)) return;
        if (onDisk != null) {
            try {
                parse(onDisk);
            } catch (Failure error) {
                disabled = true;
                throw error;
            }
        }
        disabled = true;
        throw Failure.of(Error.STALE, "verify");
    }

    /** 必须在持有 STORE_LOCK 且刚核对过磁盘时调用。原子替换成功后更新内存状态和已知字节。 */
    private void persistLocked(List<Entry> next) throws Failure {
        long nextGeneration = generation + 1;
        if (nextGeneration <= 0) {
            disabled = true;
            throw Failure.of(Error.STALE, "generation");
        }
        byte[] content = encode(next, nextGeneration);
        writeAtomically(content);
        entries = Collections.unmodifiableList(next);
        generation = nextGeneration;
        known = content;
    }

    private void writeAtomically(byte[] content) throws Failure {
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
            throw Failure.of(Error.IO, "write");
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

    private void removeTemp() throws Failure {
        try {
            Files.deleteIfExists(new File(directory, TEMP_NAME).toPath());
        } catch (IOException | RuntimeException error) {
            throw Failure.of(Error.IO, "open");
        }
    }

    private static void removeQuietly(File file) {
        try {
            Files.deleteIfExists(file.toPath());
        } catch (IOException | RuntimeException ignored) {
            // 清理失败时残留的临时文件从不被读取，下次打开或写入会再删。
        }
    }

    /** 目录不能对其他用户可写，否则别人可以替换记录文件。 */
    private static boolean isPrivate(File directory) throws Failure {
        try {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(directory.toPath());
            return !permissions.contains(PosixFilePermission.OTHERS_WRITE);
        } catch (UnsupportedOperationException error) {
            return true;
        } catch (IOException | SecurityException error) {
            throw Failure.of(Error.IO, "directory");
        }
    }

    // MARK: - 编码与解析

    private static final class Snapshot {
        final long generation;
        final List<Entry> entries;

        Snapshot(long generation, List<Entry> entries) {
            this.generation = generation;
            this.entries = entries;
        }
    }

    /**
     * 文本格式（UTF-8，LF 结尾，字段以 TAB 分隔）：
     * <pre>
     * videocall-paired-routes	1
     * generation	&lt;n&gt;
     * routes	&lt;count&gt;
     * route	&lt;本机指纹hex&gt;	&lt;对端指纹hex&gt;	&lt;pairedAtMs&gt;	&lt;端点&gt;	&lt;路由hex&gt;
     * ...
     * end
     * sha256	&lt;以上全部字节的 SHA-256，小写十六进制&gt;
     * </pre>
     * 记录按对端指纹升序，一个对端一条；十六进制一律小写；数字是不带符号和前导零的十进制。
     */
    private static byte[] encode(List<Entry> list, long generation) {
        StringBuilder text = new StringBuilder();
        text.append(MAGIC).append('\t').append(FORMAT_VERSION).append('\n');
        text.append(GENERATION).append('\t').append(generation).append('\n');
        text.append(ROUTES).append('\t').append(list.size()).append('\n');
        for (Entry entry : list) {
            text.append(ROUTE).append('\t').append(entry.localId).append('\t').append(entry.peerId).append('\t')
                .append(entry.pairedAtMs).append('\t').append(entry.endpoint).append('\t').append(entry.route)
                .append('\n');
        }
        text.append(END).append('\n');
        byte[] body = text.toString().getBytes(StandardCharsets.UTF_8);
        byte[] digest = (DIGEST + "\t" + hex(sha256(body)) + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] content = Arrays.copyOf(body, body.length + digest.length);
        System.arraycopy(digest, 0, content, body.length, digest.length);
        return content;
    }

    private static Snapshot parse(byte[] content) throws Failure {
        // 先核对整体校验和：任何字节改动都到这里为止，不再看字段。
        if (content.length <= DIGEST_LINE_BYTES) throw corrupt();
        int bodyLength = content.length - DIGEST_LINE_BYTES;
        int hexStart = bodyLength + DIGEST.length() + 1;
        if (content[bodyLength + DIGEST.length()] != '\t' || content[content.length - 1] != '\n'
            || !DIGEST.equals(new String(content, bodyLength, DIGEST.length(), StandardCharsets.US_ASCII))
            || !isLowerHex(new String(content, hexStart, 64, StandardCharsets.US_ASCII), 32)) {
            throw corrupt();
        }
        byte[] body = Arrays.copyOf(content, bodyLength);
        if (!hex(sha256(body)).equals(new String(content, hexStart, 64, StandardCharsets.US_ASCII))) {
            throw corrupt();
        }
        String text = decode(body);
        if (text.isEmpty() || text.charAt(text.length() - 1) != '\n' || text.indexOf('\r') >= 0) {
            throw corrupt();
        }
        String[] lines = splitLines(text);
        if (lines.length < 4) throw corrupt();

        String[] header = fields(lines[0], 2);
        if (!MAGIC.equals(header[0])) throw corrupt();
        if (number(header[1]) != FORMAT_VERSION) {
            throw Failure.of(Error.UNSUPPORTED_VERSION, "parse");
        }

        String[] generationLine = fields(lines[1], 2);
        if (!GENERATION.equals(generationLine[0])) throw corrupt();
        long generation = number(generationLine[1]);
        if (generation < 1) throw corrupt();

        String[] countLine = fields(lines[2], 2);
        if (!ROUTES.equals(countLine[0])) throw corrupt();
        long count = number(countLine[1]);
        if (count > MAX_ROUTES || lines.length != count + 4) throw corrupt();
        if (!END.equals(lines[lines.length - 1])) throw corrupt();

        List<Entry> parsed = new ArrayList<>();
        String previous = null;
        for (int index = 0; index < count; index++) {
            String[] parts = fields(lines[3 + index], 6);
            if (!ROUTE.equals(parts[0]) || !isLowerHex(parts[1], ID_LENGTH / 2)
                || !isLowerHex(parts[2], ID_LENGTH / 2) || !isLowerHex(parts[5], ID_LENGTH / 2)) {
                throw corrupt();
            }
            // 端点必须是它的规范化形式。
            try {
                if (!canonicalEndpoint(parts[4]).equals(parts[4])) throw corrupt();
            } catch (Failure error) {
                throw corrupt();
            }
            if (previous != null && previous.compareTo(parts[2]) >= 0) throw corrupt();
            previous = parts[2];
            parsed.add(new Entry(parts[1], parts[2], number(parts[3]), parts[4], parts[5]));
        }
        return new Snapshot(generation, parsed);
    }

    private static Failure corrupt() {
        return Failure.of(Error.CORRUPT, "parse");
    }

    private static String decode(byte[] content) throws Failure {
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

    private static String[] fields(String line, int expected) throws Failure {
        String[] parts = line.split("\t", -1);
        if (parts.length != expected) throw corrupt();
        return parts;
    }

    /** 规范十进制：非空、只含数字、最多 19 位、没有前导零（单独的 "0" 除外）。 */
    private static long number(String text) throws Failure {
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
        if (text == null || text.length() != byteCount * 2) return false;
        for (int index = 0; index < text.length(); index++) {
            char value = text.charAt(index);
            boolean digit = value >= '0' && value <= '9';
            boolean lower = value >= 'a' && value <= 'f';
            if (!digit && !lower) return false;
        }
        return true;
    }

    /** 有上限的读取：超过 MAX_FILE_BYTES 即视为损坏，不把大文件读进内存。 */
    private static byte[] readBounded(File file) throws Failure {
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
            throw Failure.of(Error.IO, "read");
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException error) {
            // 任何合规平台都提供 SHA-256；缺少时不能退化为不校验。
            throw new IllegalStateException("SHA-256 is unavailable");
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

    @Override
    public String toString() {
        // 不输出路由、端点和指纹。
        return "PairedRouteStore[" + entries.size() + " routes]";
    }
}
