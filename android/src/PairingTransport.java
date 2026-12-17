package com.lortzing.videocall;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

// VCP2 首次配对通道（手机端）。契约见 PAIRING.md「直连传输试验」：
//   邀请文本  VCP2|数字地址|Base64(32 字节一次性传输密钥)，默认端口 TCP 18945。
//   分帧      沿用 VC1 的 AES-256-GCM 分帧（Direct.Framing）：四字节大端密文长度头、12 字节随机 nonce、
//             方向位与连续序号进 AAD。连接建立后每帧明文恰为一条完整 PairingWire 消息，1–1024 字节，
//             传输层不解析内容，也不叠加明文长度头。
//   密钥      从第一帧起就用派生密钥：bootstrap = HKDF-SHA256(传输密钥, salt=32 个零,
//             info="VideoCallYourPC/pair/2/bootstrap")，挑战成功后 session = HKDF-SHA256(bootstrap,
//             salt=挑战拼接, info="VideoCallYourPC/pair/2/session")。序号跨两次换密钥连续，不重置。
//   挑战      与 VC1 相同的随机挑战：Mac 先发 32 字节挑战，手机回挑战||本端 nonce(64 字节)，
//             Mac 回显 nonce(32 字节)，手机用定长比较核对。
// 边界：
// - 只接受字面量数字地址（IPv4 四段十进制、IPv6 十六进制分组），地址由本类自己解析成字节，
//   不做任何名字解析；不使用代理。
// - 不是 VC1：VC1 邀请一律拒绝，配对通道没有任何媒体接口。
// - 任何失败（参数、超时、格式、对端关闭、认证失败）都立即关闭并释放连接，之后本实例不可再用，
//   重拨要新建实例。错误是固定文本，不含邀请、地址、密钥或对端数据。
// - connect 之后只提供 send / receive / close；握手状态机由上层负责。
// Java 8 语法，不依赖 android.*，可在普通 JVM 上测试。
final class PairingTransport implements Closeable {
    static final int DEFAULT_PORT = 18945;
    static final int MAX_MESSAGE_BYTES = 1024;
    static final int CONNECT_TIMEOUT_MS = 12000;
    static final int HANDSHAKE_TIMEOUT_MS = 10000;
    static final int READ_TIMEOUT_MS = 120000;

    private static final String BOOTSTRAP_INFO = "VideoCallYourPC/pair/2/bootstrap";
    private static final String SESSION_INFO = "VideoCallYourPC/pair/2/session";
    private static final int KEY_BYTES = 32;
    private static final int CHALLENGE_BYTES = 32;

    private final boolean loopbackOnly;
    private final int connectTimeoutMs;
    private final int handshakeTimeoutMs;
    private final int readTimeoutMs;
    private final Socket socket = new Socket(Proxy.NO_PROXY);
    private final SecureRandom rng = new SecureRandom();
    private final Object sendLock = new Object();
    private final Object receiveLock = new Object();
    private volatile boolean closed;
    private volatile boolean connected;
    private volatile Direct.Framing framing;

    PairingTransport() {
        this(CONNECT_TIMEOUT_MS, HANDSHAKE_TIMEOUT_MS, READ_TIMEOUT_MS, false);
    }

    static PairingTransport loopbackForTest(int connect, int handshake, int read) {
        return new PairingTransport(connect, handshake, read, true);
    }

    private PairingTransport(int connectTimeoutMs, int handshakeTimeoutMs, int readTimeoutMs, boolean loopbackOnly) {
        this.loopbackOnly = loopbackOnly;
        if (connectTimeoutMs <= 0 || handshakeTimeoutMs <= 0 || readTimeoutMs <= 0) {
            throw new IllegalArgumentException("timeout");
        }
        this.connectTimeoutMs = connectTimeoutMs;
        this.handshakeTimeoutMs = handshakeTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    /**
     * 连接并完成挑战。成功之后可以 send / receive；失败抛 IOException 并关闭本实例。
     * 只能调用一次：已连接或已关闭时调用都会抛错并保持关闭。
     */
    void connect(String invitation, int port) throws IOException {
        if (closed) throw failure("closed");
        if (connected) {
            close();
            throw failure("connected");
        }
        byte[] literal;
        byte[] transportKey;
        try {
            String[] parts = invitation == null ? new String[0] : invitation.trim().split("[|]", -1);
            if (parts.length != 3 || !parts[0].equals("VCP2")) throw new IllegalArgumentException();
            literal = Direct.numericAddress(parts[1]);
            if (literal == null || !(loopbackOnly ? loopback(literal) : usable(literal))) throw new IllegalArgumentException();
            transportKey = Base64.getDecoder().decode(parts[2]);
            if (transportKey.length != KEY_BYTES) throw new IllegalArgumentException();
        } catch (IllegalArgumentException error) {
            close();
            throw failure("invitation");
        }
        if (port < 1 || port > 65535) {
            close();
            throw failure("port");
        }

        InetAddress address;
        try {
            // 字面量字节直接构造，不经过任何解析器。
            address = InetAddress.getByAddress(literal);
            socket.connect(new InetSocketAddress(address, port), connectTimeoutMs);
            socket.setTcpNoDelay(true);
        } catch (SocketTimeoutException error) {
            close();
            throw timeout("connect");
        } catch (IOException | RuntimeException error) {
            close();
            throw failure("connect");
        }

        byte[] bootstrap = null;
        byte[] transcript = null;
        try {
            socket.setSoTimeout(handshakeTimeoutMs);
            Direct.Framing channel = new Direct.Framing(socket, rng);
            // 先挂上再挑战：任何失败路径上的 close() 都会清掉通道里的密钥。
            framing = channel;
            bootstrap = Direct.Framing.hkdf(transportKey, new byte[KEY_BYTES], BOOTSTRAP_INFO);
            channel.useKey(bootstrap);
            byte[] challenge = channel.read(CHALLENGE_BYTES, CHALLENGE_BYTES);
            byte[] nonce = new byte[CHALLENGE_BYTES];
            rng.nextBytes(nonce);
            transcript = new byte[2 * CHALLENGE_BYTES];
            System.arraycopy(challenge, 0, transcript, 0, CHALLENGE_BYTES);
            System.arraycopy(nonce, 0, transcript, CHALLENGE_BYTES, CHALLENGE_BYTES);
            channel.send(transcript);
            if (!MessageDigest.isEqual(nonce, channel.read(CHALLENGE_BYTES, CHALLENGE_BYTES))) {
                throw new IOException();
            }
            channel.useKey(Direct.Framing.hkdf(bootstrap, transcript, SESSION_INFO));
            socket.setSoTimeout(readTimeoutMs);
            connected = true;
        } catch (SocketTimeoutException error) {
            close();
            throw timeout("handshake");
        } catch (IOException | RuntimeException error) {
            close();
            throw failure("handshake");
        } finally {
            Arrays.fill(transportKey, (byte) 0);
            if (bootstrap != null) Arrays.fill(bootstrap, (byte) 0);
            if (transcript != null) Arrays.fill(transcript, (byte) 0);
        }
    }

    /** 发送一条完整消息，1–1024 字节。失败抛 IOException 并关闭本实例。 */
    void send(byte[] message) throws IOException {
        requireReady();
        if (message == null || message.length < 1 || message.length > MAX_MESSAGE_BYTES) {
            close();
            throw failure("message size");
        }
        synchronized (sendLock) {
            try {
                framing.send(message);
            } catch (SocketTimeoutException error) {
                close();
                throw timeout("send");
            } catch (IOException | RuntimeException error) {
                close();
                throw failure("send");
            }
        }
    }

    /** 接收一条完整消息，1–1024 字节。失败抛 IOException 并关闭本实例。 */
    byte[] receive() throws IOException {
        requireReady();
        synchronized (receiveLock) {
            try {
                return framing.read(1, MAX_MESSAGE_BYTES);
            } catch (SocketTimeoutException error) {
                close();
                throw timeout("receive");
            } catch (IOException | RuntimeException error) {
                close();
                throw failure("receive");
            }
        }
    }

    /** 关闭并释放连接。可重复调用；会唤醒阻塞中的 receive。 */
    @Override
    public void close() {
        closed = true;
        connected = false;
        Direct.Framing channel = framing;
        framing = null;
        if (channel != null) channel.clear();
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    /** 未连接或已关闭时先释放再报错；错误文本在关闭之前取定。 */
    private void requireReady() throws IOException {
        if (!closed && connected) return;
        String stage = closed ? "closed" : "not connected";
        close();
        throw failure(stage);
    }

    private static IOException failure(String stage) {
        return new IOException("pairing transport: " + stage);
    }

    private static IOException timeout(String stage) {
        return new SocketTimeoutException("pairing transport: " + stage + " timeout");
    }

    // Match Apple's LinkAddress.isEligible for production VCP2 invitations.
    private static boolean usable(byte[] literal) {
        int first = literal[0] & 0xff;
        if (literal.length == 4) {
            return first != 0 && first != 127 && first < 224
                && !(first == 169 && (literal[1] & 0xff) == 254);
        }
        return literal.length == 16 && ((first & 0xe0) == 0x20 || (first & 0xfe) == 0xfc);
    }

    private static boolean loopback(byte[] literal) {
        if (literal.length == 4) return Arrays.equals(literal, new byte[] {127, 0, 0, 1});
        if (literal.length != 16 || literal[15] != 1) return false;
        for (int i = 0; i < 15; i++) if (literal[i] != 0) return false;
        return true;
    }
}
