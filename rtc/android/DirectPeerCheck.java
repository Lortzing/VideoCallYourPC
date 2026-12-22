package com.lortzing.videocall;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.webrtc.CandidatePairChangeEvent;
import org.webrtc.DataChannel;
import org.webrtc.IceCandidate;
import org.webrtc.MediaConstraints;
import org.webrtc.PeerConnection;
import org.webrtc.RTCStats;
import org.webrtc.RTCStatsCollectorCallback;
import org.webrtc.RTCStatsReport;
import org.webrtc.SdpObserver;
import org.webrtc.SessionDescription;

// N05 手机端 SDK 协商器的合成单元测试。
//
// 只用 JVM 内存密钥、文档地址的合成 SDP、假连接和假数据通道：不创建真实 PeerConnection，
// 不加载原生代码，不访问真实 Keystore、设备、网络、存储或 UI。
// 输出只有通过与失败计数和固定的检查名，不打印 SDP、候选、会话、签名或密钥。

public final class DirectPeerCheck {
    private static final String MAC_LABEL = "video-call-your-pc.device.synthetic.mac";
    private static final String PHONE_LABEL = "video-call-your-pc.device.synthetic.phone";
    private static final String SESSION = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final long NOW = 1_700_000_000_000L;
    private static final long EXPIRES = NOW + SignedDescription.MAX_TTL_MS;

    private static final String LOCAL_HOST = "candidate:1 1 udp 2130706431 192.0.2.1 51000 typ host";
    private static final String REMOTE_HOST = "candidate:1 1 udp 2130706431 192.0.2.2 52000 typ host";
    private static final String RELAY = "candidate:1 1 udp 2130706431 192.0.2.3 53000 typ relay";
    private static final String CIPHER = "TLS_AES_128_GCM_SHA256";
    private static final String OFFER_SDP = sdp("actpass", REMOTE_HOST);
    private static final String DRAFT_SDP = sdp("active");
    private static final String ANSWER_SDP = sdp("active", LOCAL_HOST);

    private static int passed;
    private static int failed;
    private static long now;

    private static DeviceKey macKey;
    private static DeviceKey phoneKey;
    private static DeviceKeyPublic mac;
    private static DeviceKeyPublic phone;

    private static final SignedDescription.Clock CLOCK = new SignedDescription.Clock() {
        @Override
        public long nowMs() {
            return now;
        }
    };

    private DirectPeerCheck() {
    }

    public static void main(String[] args) throws Exception {
        DeviceKeyService store = new DeviceKeyService(new MemoryBackend());
        macKey = new DeviceKey(MAC_LABEL, store);
        phoneKey = new DeviceKey(PHONE_LABEL, store);
        mac = macKey.create();
        phone = phoneKey.create();
        happyPath();
        screen();
        verifiesFirst();
        media();
        nonTrickle();
        path();
        recovery();
        channels();
        receive();
        deferredCleanup();
        failuresAndTimeouts();
        prohibitedEvents();
        serial();
        System.out.println("DirectPeer checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - 断言与工具

    private interface Body {
        void run() throws Exception;
    }

    private static void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    private static void expect(String code, String label, Body body) {
        try {
            body.run();
            check(false, label + ": expected " + code + ", nothing thrown");
        } catch (DirectPeer.Rejected error) {
            check(code.equals(error.code()), label + ": expected " + code + ", got " + error.code());
        } catch (Exception other) {
            check(false, label + ": unexpected " + other.getClass().getSimpleName());
        }
    }

    private static void test(String label, Body body) {
        now = NOW;
        try {
            body.run();
        } catch (Throwable error) {
            failed++;
            System.out.println("FAIL: " + label + " (" + error.getClass().getSimpleName() + ")");
            if (System.getenv("VC_TEST_TRACE") != null) error.printStackTrace();
        }
    }

    private static DirectPeer.Options fast() {
        return new DirectPeer.Options().negotiateTimeout(3000).statsTimeout(2000);
    }

    private static String sdp(String setup, String... candidates) {
        StringBuilder text = new StringBuilder();
        text.append("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n");
        text.append("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n");
        text.append("a=ice-ufrag:synthetic\r\na=ice-pwd:syntheticpassword\r\n");
        text.append("a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f\r\n");
        text.append("a=setup:").append(setup).append("\r\na=mid:0\r\na=sctp-port:5000\r\n");
        for (String candidate : candidates) text.append("a=").append(candidate).append("\r\n");
        return text.toString();
    }

    /** Mac 角色的签名描述。role 用来确认手机自己签出的字节不是 offer。 */
    private static byte[][] signed(String role, DeviceKey key, String sdp) throws Exception {
        byte[] message = SignedDescription.message(sdp, SignedDescription.SEQUENCE, SESSION);
        byte[] input = SignalInput.encode(mac, phone, role, SESSION, EXPIRES, message);
        return new byte[][] {message, key.sign(input)};
    }

    private static byte[][] offer(String sdp) throws Exception {
        return signed(SignalInput.ROLE_MAC, macKey, sdp);
    }

    /** 独立于被测代码的核对：answer 是最终本地 SDP 的规范编码，且由手机角色签名。 */
    private static void verifyAnswer(SignedDescription.Envelope envelope, String expectedSdp) throws Exception {
        byte[] message = envelope.message();
        String escaped = expectedSdp.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\r", "\\r").replace("\n", "\\n");
        byte[] expected = ("{\"sdp\":\"" + escaped + "\",\"seq\":1,\"session\":\"" + SESSION
            + "\",\"type\":\"description\"}").getBytes(StandardCharsets.US_ASCII);
        check(Arrays.equals(message, expected), "answer message is the canonical encoding of the final local SDP");
        byte[] input = SignalInput.encode(mac, phone, SignalInput.ROLE_PHONE, SESSION, EXPIRES, message);
        check(phone.verify(envelope.signature(), input), "answer signature verifies as the phone role");
        check(envelope.seq() == 1 && envelope.candidates() == 1, "answer reports sequence 1 and one candidate");
    }

    private static void row(Map<String, RTCStats> rows, String id, String type, Object... fields) {
        Map<String, Object> members = new HashMap<String, Object>();
        for (int i = 0; i < fields.length; i += 2) members.put((String) fields[i], fields[i + 1]);
        rows.put(id, new RTCStats(1, type, id, members));
    }

    /** 一条传输、它的选中对和两侧候选行。 */
    private static RTCStatsReport report(String localType, String remoteType, Object dtlsState, Object cipher,
                                          String remoteAddress) {
        Map<String, RTCStats> rows = new HashMap<String, RTCStats>();
        row(rows, "t", "transport", "selectedCandidatePairId", "p", "dtlsState", dtlsState, "dtlsCipher", cipher);
        row(rows, "p", "candidate-pair", "state", "succeeded", "localCandidateId", "a", "remoteCandidateId", "b");
        row(rows, "a", "local-candidate", "protocol", "udp", "address", "192.0.2.1", "port", 51000,
            "candidateType", localType);
        row(rows, "b", "remote-candidate", "protocol", "udp", "address", remoteAddress, "port", 52000,
            "candidateType", remoteType);
        return new RTCStatsReport(1, rows);
    }

    private static RTCStatsReport good() {
        return report("host", "host", "connected", CIPHER, "192.0.2.2");
    }

    private static CandidatePairChangeEvent event(String local, String remote) {
        try {
            java.lang.reflect.Constructor<CandidatePairChangeEvent> constructor =
                CandidatePairChangeEvent.class.getDeclaredConstructor(IceCandidate.class, IceCandidate.class,
                    int.class, String.class, int.class);
            constructor.setAccessible(true);
            return constructor.newInstance(new IceCandidate("0", 0, local), new IceCandidate("0", 0, remote),
                0, "synthetic", 0);
        } catch (ReflectiveOperationException error) {
            throw new AssertionError(error);
        }
    }

    private static void awaitCall(FakeConnection connection, String call) throws InterruptedException {
        for (int attempt = 0; attempt < 600 && !connection.calls.contains(call); attempt++) Thread.sleep(5);
    }

    private static DataChannel.Buffer message(int size) {
        byte[] data = new byte[size];
        for (int index = 0; index < size; index++) data[index] = (byte) index;
        return new DataChannel.Buffer(ByteBuffer.wrap(data), true);
    }

    // MARK: - 替身

    /** JVM 临时软件密钥，只存在于本测试进程内。 */
    private static final class MemoryBackend implements DeviceKeyBackend {
        private final Map<String, KeyPair> keys = new HashMap<String, KeyPair>();
        private final Map<String, DeviceKeyPublic> publics = new HashMap<String, DeviceKeyPublic>();

        private static String name(byte[] tag) {
            return new String(tag, StandardCharsets.UTF_8);
        }

        private static byte[] x963(ECPublicKey key) {
            byte[] out = new byte[65];
            out[0] = 4;
            fixed(out, 1, key.getW().getAffineX());
            fixed(out, 33, key.getW().getAffineY());
            return out;
        }

        private static void fixed(byte[] out, int offset, BigInteger value) {
            byte[] raw = value.toByteArray();
            int length = Math.min(raw.length, 32);
            System.arraycopy(raw, raw.length - length, out, offset + 32 - length, length);
        }

        @Override
        public DeviceKeyMatch lookup(byte[] tag) {
            return DeviceKeyMatch.of(keys.containsKey(name(tag)) ? 1 : 0);
        }

        @Override
        public DeviceKeyPublic publicKey(byte[] tag) throws DeviceKeyException {
            DeviceKeyPublic value = publics.get(name(tag));
            if (value == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "load");
            return value;
        }

        @Override
        public DeviceKeyPublic generate(byte[] tag) throws DeviceKeyException {
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
                generator.initialize(new ECGenParameterSpec("secp256r1"));
                KeyPair pair = generator.generateKeyPair();
                DeviceKeyPublic value = DeviceKeyPublic.parse(x963((ECPublicKey) pair.getPublic()));
                if (value == null) throw new GeneralSecurityException("not on curve");
                keys.put(name(tag), pair);
                publics.put(name(tag), value);
                return value;
            } catch (GeneralSecurityException error) {
                throw DeviceKeyException.of(DeviceKeyError.KEYSTORE_FAILURE, 1, "create");
            }
        }

        @Override
        public byte[] sign(byte[] tag, byte[] data) throws DeviceKeyException {
            KeyPair pair = keys.get(name(tag));
            if (pair == null) throw DeviceKeyException.of(DeviceKeyError.NOT_FOUND, "sign");
            try {
                Signature signer = Signature.getInstance("SHA256withECDSA");
                signer.initSign(pair.getPrivate());
                signer.update(data);
                return signer.sign();
            } catch (GeneralSecurityException error) {
                throw DeviceKeyException.of(DeviceKeyError.SIGNING_FAILED, 1, "sign");
            }
        }
    }

    /** 只覆盖被测路径的方法，不调用任何原生方法。 */
    private static final class FakeChannel extends DataChannel {
        private final String label;
        final List<byte[]> sent = Collections.synchronizedList(new ArrayList<byte[]>());
        final List<Boolean> binary = Collections.synchronizedList(new ArrayList<Boolean>());
        final Set<Thread> threads = Collections.newSetFromMap(new ConcurrentHashMap<Thread, Boolean>());
        volatile DataChannel.State state = DataChannel.State.CONNECTING;
        volatile DataChannel.Observer observer;
        volatile boolean sendResult = true;
        int closed;
        int disposed;
        int unregistered;

        FakeChannel(String label) {
            super(0L);
            this.label = label;
        }

        @Override
        public void registerObserver(DataChannel.Observer observer) {
            this.observer = observer;
        }

        @Override
        public void unregisterObserver() {
            unregistered++;
            observer = null;
        }

        @Override
        public String label() {
            return label;
        }

        @Override
        public int id() {
            return 0;
        }

        @Override
        public DataChannel.State state() {
            return state;
        }

        @Override
        public long bufferedAmount() {
            return 0;
        }

        @Override
        public void close() {
            closed++;
        }

        @Override
        public boolean send(DataChannel.Buffer buffer) {
            threads.add(Thread.currentThread());
            ByteBuffer copy = buffer.data.duplicate();
            byte[] data = new byte[copy.remaining()];
            copy.get(data);
            sent.add(data);
            binary.add(buffer.binary);
            return sendResult;
        }

        @Override
        public void dispose() {
            disposed++;
        }

        void open() {
            state = DataChannel.State.OPEN;
            if (observer != null) observer.onStateChange();
        }

        void shutdown() {
            state = DataChannel.State.CLOSED;
            if (observer != null) observer.onStateChange();
        }
    }

    /** 记录调用顺序和线程；回调统一在一条独立的信令线程上投递。 */
    private static final class FakeConnection implements DirectPeer.Connection {
        final List<String> calls = Collections.synchronizedList(new ArrayList<String>());
        final List<String> order = Collections.synchronizedList(new ArrayList<String>());
        final Set<Thread> threads = Collections.newSetFromMap(new ConcurrentHashMap<Thread, Boolean>());
        private final ExecutorService signaling = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "synthetic-signaling");
            thread.setDaemon(true);
            return thread;
        });
        volatile PeerConnection.Observer observer;
        volatile PeerConnection.RTCConfiguration configuration;
        volatile SessionDescription remote;
        volatile String answerSdp = ANSWER_SDP;
        volatile boolean autoGather = true;
        volatile boolean gathered;
        volatile boolean deliverStats = true;
        /** 非 null 时 getStats 停在这里，模拟一次尚未返回的原生调用。 */
        volatile CountDownLatch statsGate;
        volatile String failSetRemote;
        volatile String failCreateAnswer;
        volatile String failSetLocal;
        volatile RTCStatsReport report = good();
        volatile int stats;
        volatile int closed;
        volatile int disposed;
        volatile Thread disposeThread;
        volatile boolean interrupted;

        private void record(String call) {
            calls.add(call);
            threads.add(Thread.currentThread());
            if (Thread.currentThread().isInterrupted()) interrupted = true;
        }

        private void post(Runnable action) {
            try {
                signaling.execute(action);
            } catch (RejectedExecutionException ignored) {
                // 已释放的连接不再投递回调。
            }
        }

        /** 在信令线程上执行一次 SDK 回调，返回后记一笔。 */
        void deliver(Runnable action) {
            post(() -> {
                action.run();
                order.add("callback-returned");
            });
        }

        @Override
        public void setRemoteDescription(SessionDescription description, SdpObserver observer) {
            record("setRemoteDescription");
            remote = description;
            post(() -> {
                if (failSetRemote != null) observer.onSetFailure("synthetic");
                else observer.onSetSuccess();
            });
        }

        @Override
        public void createAnswer(SdpObserver observer, MediaConstraints constraints) {
            record("createAnswer");
            post(() -> {
                if (failCreateAnswer != null) observer.onCreateFailure("synthetic");
                else observer.onCreateSuccess(new SessionDescription(SessionDescription.Type.ANSWER, DRAFT_SDP));
            });
        }

        @Override
        public void setLocalDescription(SessionDescription description, SdpObserver observer) {
            record("setLocalDescription");
            post(() -> {
                if (failSetLocal != null) {
                    observer.onSetFailure("synthetic");
                    return;
                }
                observer.onSetSuccess();
                if (autoGather) completeGathering();
            });
        }

        @Override
        public SessionDescription getLocalDescription() {
            record("getLocalDescription");
            return new SessionDescription(SessionDescription.Type.ANSWER, gathered ? answerSdp : DRAFT_SDP);
        }

        @Override
        public void getStats(RTCStatsCollectorCallback callback) {
            record("getStats");
            stats++;
            CountDownLatch gate = statsGate;
            if (gate != null) {
                try {
                    gate.await();
                } catch (InterruptedException error) {
                    interrupted = true;
                }
            }
            if (deliverStats) post(() -> callback.onStatsDelivered(report));
        }

        @Override
        public void close() {
            order.add("close");
            closed++;
        }

        @Override
        public void dispose() {
            order.add("dispose");
            disposed++;
            disposeThread = Thread.currentThread();
            signaling.shutdownNow();
        }

        void completeGathering() {
            post(() -> {
                gathered = true;
                observer.onIceGatheringChange(PeerConnection.IceGatheringState.COMPLETE);
            });
        }
    }

    /** 假连接在工厂里预先存在，便于在 offer 到达前布置失败；created 只统计真正的创建。 */
    private static final class FakeFactory implements DirectPeer.ConnectionFactory {
        final FakeConnection connection = new FakeConnection();
        volatile boolean unavailable;
        int created;

        @Override
        public DirectPeer.Connection create(PeerConnection.RTCConfiguration configuration,
                                            PeerConnection.Observer observer) {
            created++;
            if (unavailable) return null;
            connection.configuration = configuration;
            connection.observer = observer;
            return connection;
        }
    }

    private static final class Rig implements AutoCloseable {
        final FakeFactory factory = new FakeFactory();
        final DirectPeer peer;
        final List<String> closed = Collections.synchronizedList(new ArrayList<String>());
        final List<byte[]> received = Collections.synchronizedList(new ArrayList<byte[]>());
        final Set<Thread> deliveryThreads = Collections.newSetFromMap(new ConcurrentHashMap<Thread, Boolean>());
        volatile boolean listenerFails;
        volatile boolean trusted = true;
        volatile int resumeChecks;
        volatile String rejected;
        volatile SignedDescription.Envelope envelope;

        Rig(DirectPeer.Options options) {
            peer = new DirectPeer(factory, phoneKey, new SignedDescription(mac, phone, SESSION, EXPIRES, CLOCK),
                null, 0, options);
            peer.setListener(new DirectPeer.Listener() {
                @Override public boolean permitResume() {
                    resumeChecks++;
                    return trusted;
                }
                @Override
                public void onMessage(byte[] data, boolean binary) {
                    deliveryThreads.add(Thread.currentThread());
                    received.add(data);
                    if (listenerFails) throw new IllegalStateException("synthetic");
                }

                @Override
                public void onClosed(String code) {
                    closed.add(code);
                }
            });
        }

        FakeConnection connection() {
            return factory.connection;
        }

        SignedDescription.Envelope answer() throws Exception {
            byte[][] packet = offer(OFFER_SDP);
            return peer.receiveOffer(packet[0], packet[1]);
        }

        /** 在另一条线程上发起协商，让串行线程停在等待收集完成的阶段。 */
        Thread negotiating() throws Exception {
            connection().autoGather = false;
            byte[][] packet = offer(OFFER_SDP);
            Thread worker = new Thread(() -> {
                try {
                    envelope = peer.receiveOffer(packet[0], packet[1]);
                } catch (DirectPeer.Rejected error) {
                    rejected = error.code();
                }
            });
            worker.start();
            awaitCall(connection(), "setLocalDescription");
            return worker;
        }

        /** 连接成功并收到 Mac 声明的唯一数据通道。 */
        FakeChannel connect() {
            connection().observer.onIceConnectionChange(PeerConnection.IceConnectionState.CONNECTED);
            FakeChannel channel = new FakeChannel("synthetic");
            connection().observer.onDataChannel(channel);
            channel.open();
            return channel;
        }

        void select() {
            connection().observer.onSelectedCandidatePairChanged(event(LOCAL_HOST, REMOTE_HOST));
        }

        void ice(PeerConnection.IceConnectionState state) {
            connection().observer.onIceConnectionChange(state);
        }

        void awaitReceived(int count) throws InterruptedException {
            for (int attempt = 0; attempt < 600 && received.size() < count; attempt++) Thread.sleep(5);
        }

        @Override
        public void close() {
            peer.close();
            peer.awaitClosed(5000);
        }
    }

    // MARK: - 检查

    private static void happyPath() {
        test("happy path", () -> {
            Rig rig = new Rig(fast());
            FakeChannel channel;
            try {
                check(rig.peer.state() == DirectPeer.State.NEW && rig.factory.created == 0,
                    "no connection before an offer arrives");
                SignedDescription.Envelope envelope = rig.answer();
                check(rig.peer.state() == DirectPeer.State.ANSWERED, "answer signed");
                verifyAnswer(envelope, ANSWER_SDP);
                FakeConnection connection = rig.connection();
                check(connection.calls.equals(Arrays.asList("setRemoteDescription", "createAnswer",
                    "setLocalDescription", "getLocalDescription")), "one description exchange in order");
                check(connection.threads.size() == 1 && !connection.threads.contains(Thread.currentThread()),
                    "every SDK call runs on one serial thread");
                check(connection.remote.type == SessionDescription.Type.OFFER
                    && OFFER_SDP.equals(connection.remote.description), "verified offer reaches the SDK unchanged");
                check(connection.configuration.iceServers.isEmpty()
                    && connection.configuration.sdpSemantics == PeerConnection.SdpSemantics.UNIFIED_PLAN
                    && connection.configuration.continualGatheringPolicy
                        == PeerConnection.ContinualGatheringPolicy.GATHER_ONCE
                    && connection.configuration.iceTransportsType == PeerConnection.IceTransportsType.ALL,
                    "configuration keeps the STUN-only policy and data channel transport options");

                check(rig.peer.channelLabel() == null, "no channel before the Mac announces one");
                channel = rig.connect();
                rig.select();
                check("synthetic".equals(rig.peer.channelLabel()), "the announced channel is adopted");
                rig.peer.verifyDirect();
                rig.peer.send("hello".getBytes(StandardCharsets.UTF_8), false);
                check(connection.stats == 2 && channel.sent.size() == 1
                    && Arrays.equals(channel.sent.get(0), "hello".getBytes(StandardCharsets.UTF_8))
                    && !channel.binary.get(0), "text is delivered after a fresh statistics check");
                rig.peer.send(new byte[] {1, 2, 3}, true);
                check(connection.stats == 3 && channel.sent.size() == 2 && channel.binary.get(1),
                    "every send checks the path again");
                channel.observer.onMessage(message(4));
                rig.awaitReceived(1);
                check(connection.stats == 4 && rig.received.size() == 1
                    && Arrays.equals(rig.received.get(0), new byte[] {0, 1, 2, 3}),
                    "received data is delivered after its own fresh check");
                check(rig.deliveryThreads.equals(connection.threads), "delivery runs on the serial thread");

                expect("unexpected-step", "second offer", () -> {
                    byte[][] packet = offer(OFFER_SDP);
                    rig.peer.receiveOffer(packet[0], packet[1]);
                });
                check(rig.peer.state() == DirectPeer.State.ANSWERED, "a repeated offer does not end the session");
                expect("invalid-data", "oversize data", () -> rig.peer.send(new byte[262145], true));
                expect("invalid-data", "empty data", () -> rig.peer.send(new byte[0], true));
                expect("invalid-data", "null data", () -> rig.peer.send(null, true));
            } finally {
                rig.close();
            }
            check(rig.connection().closed == 1 && rig.connection().disposed == 1 && channel.disposed == 1
                && channel.unregistered == 1, "channel and connection released once");
        });
    }

    private static void verifiesFirst() {
        test("verification precedes the SDK", () -> {
            Rig rig = new Rig(fast());
            try {
                byte[][] valid = offer(OFFER_SDP);
                byte[] tampered = valid[0].clone();
                tampered[20] ^= 1;
                expect("bad-signature", "tampered message", () -> rig.peer.receiveOffer(tampered, valid[1]));
                byte[] broken = valid[1].clone();
                broken[broken.length - 1] ^= 1;
                expect("bad-signature", "tampered signature", () -> rig.peer.receiveOffer(valid[0], broken));
                byte[][] asPhone = signed(SignalInput.ROLE_PHONE, phoneKey, OFFER_SDP);
                expect("wrong-role", "phone role", () -> rig.peer.receiveOffer(asPhone[0], asPhone[1]));
                expect("bad-signature", "null signature", () -> rig.peer.receiveOffer(valid[0], null));
                check(rig.factory.created == 0 && rig.peer.state() == DirectPeer.State.NEW,
                    "unverified offers never reach the SDK and leave the state unchanged");

                byte[][] other = offer(sdp("actpass", "candidate:1 1 udp 2130706431 198.51.100.7 9 typ host"));
                rig.peer.receiveOffer(other[0], other[1]);
                check(rig.peer.state() == DirectPeer.State.ANSWERED, "a valid offer still succeeds afterwards");
            } finally {
                rig.close();
            }
        });
    }

    private static void screen() {
        test("background and resume use numbered non-display receipts", () -> {
            try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> true)) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                for (int i = 1; i <= 5; i++) {
                    ByteBuffer frame = ByteBuffer.allocate(14);
                    frame.put((byte)0x11).putInt(i).putInt(1).putInt(0).put((byte)4).flip();
                    channel.observer.onMessage(new DataChannel.Buffer(frame, true));
                    check(screen.frame().length == 1, "packet");
                    boolean display = i == 1 || i == 5;
                    if (display) screen.ack(); else screen.backgroundReceipt(i == 4);
                    byte type = (byte)(display ? 0x12 : i == 4 ? 0x14 : 0x13);
                    check(Arrays.equals(channel.sent.get(i-1), new byte[]{type,0,0,0,(byte)i}), "receipt");
                }
            }
        });
        test("interleaved tool packets and screen fragments", () -> {
            try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> true)) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                ToolWire wire = new ToolWire(true);
                List<ToolWire.Event> tools = Collections.synchronizedList(new ArrayList<>());
                screen.onTool(data -> tools.add(wire.receive(data, false)));
                ByteBuffer initial = ByteBuffer.allocate(14);
                initial.put((byte)0x11).putInt(1).putInt(1).putInt(0).put((byte)0).flip();
                channel.observer.onMessage(new DataChannel.Buffer(initial, true));
                check(screen.frame().length == 1, "initial screen before configuration");
                screen.ack();
                byte[] frame = new byte[16385];
                frame[16384] = 42;
                ByteBuffer first = ByteBuffer.allocate(13 + 16384);
                first.put((byte)0x11).putInt(2).putInt(frame.length).putInt(0).put(frame, 0, 16384).flip();
                channel.observer.onMessage(new DataChannel.Buffer(first, true));
                ByteBuffer config = ByteBuffer.allocate(19);
                config.put((byte)0x31).put((byte)'C').putLong(0).putLong(1).put((byte)1).flip();
                channel.observer.onMessage(new DataChannel.Buffer(config, true));
                ByteBuffer last = ByteBuffer.allocate(14);
                last.put((byte)0x11).putInt(2).putInt(frame.length).putInt(16384).put((byte)42).flip();
                channel.observer.onMessage(new DataChannel.Buffer(last, true));
                check(Arrays.equals(frame, screen.frame()) && tools.size() == 1
                    && tools.get(0).flags == 1, "tool does not alter frame sequence or payload");
                byte[] press = ToolWire.press(tools.get(0).id, true);
                screen.sendTool(press, () -> true);
                screen.ack();
                check(channel.sent.size() == 3 && Arrays.equals(channel.sent.get(1), press)
                    && Arrays.equals(channel.sent.get(2), new byte[]{0x12,0,0,0,2})
                    && rig.connection().stats == 7, "tool and ACK each pass fresh path checks");
                java.util.concurrent.atomic.AtomicInteger checks = new java.util.concurrent.atomic.AtomicInteger();
                screen.sendTool(ToolWire.pcm(tools.get(0).id, new byte[2], 2), () -> checks.incrementAndGet() < 2);
                check(channel.sent.size() == 3 && checks.get() == 2, "release during path verification drops PCM");
                rig.ice(PeerConnection.IceConnectionState.DISCONNECTED);
                screen.sendTool(press, () -> true);
                check(channel.sent.size() == 3, "press events never wait for reconnect");
            }
        });
        test("maximum frame while statistics are delayed", () -> {
            try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> true)) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                byte[] frame = new byte[ScreenReceiver.MAX_FRAME_BYTES];
                for (int i = 0; i < frame.length; i++) frame[i] = (byte)(i / ScreenReceiver.CHUNK_BYTES);
                CountDownLatch gate = new CountDownLatch(1);
                rig.connection().statsGate = gate;
                java.util.concurrent.FutureTask<Void> held =
                    new java.util.concurrent.FutureTask<>(rig.peer::verifyDirect, null);
                new Thread(held).start();
                try {
                    awaitCall(rig.connection(), "getStats");
                    for (int offset = 0; offset < frame.length; offset += ScreenReceiver.CHUNK_BYTES) {
                        int size = Math.min(ScreenReceiver.CHUNK_BYTES, frame.length - offset);
                        ByteBuffer packet = ByteBuffer.allocate(ScreenReceiver.HEADER_BYTES + size);
                        packet.put((byte)0x11).putInt(1).putInt(frame.length).putInt(offset);
                        packet.put(frame, offset, size).flip();
                        channel.observer.onMessage(new DataChannel.Buffer(packet, true));
                    }
                    check(screen.isOpen() && channel.sent.isEmpty(), "whole frame fits while receiver is blocked");
                } finally {
                    gate.countDown();
                }
                held.get(3, java.util.concurrent.TimeUnit.SECONDS);
                check(Arrays.equals(frame, screen.frame()), "maximum frame survives burst");
                check(channel.sent.isEmpty(), "no early acknowledgement during burst");
                screen.ack();
                check(channel.sent.size() == 1 && rig.connection().stats == 130,
                    "128 verified chunks plus initial check and verified acknowledgement");
            }
        });
        test("screen assembly and acknowledgement", () -> {
            try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> true)) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                byte[] frame = new byte[16385];
                Arrays.fill(frame, (byte) 42);
                for (int offset : new int[] {0, 16384}) {
                    int size = Math.min(16384, frame.length - offset);
                    ByteBuffer packet = ByteBuffer.allocate(13 + size);
                    packet.put((byte)0x11).putInt(1).putInt(frame.length).putInt(offset);
                    packet.put(frame, offset, size).flip();
                    channel.observer.onMessage(new DataChannel.Buffer(packet, true));
                }
                check(Arrays.equals(frame, screen.frame()), "full frame delivered");
                check(channel.sent.isEmpty() && rig.connection().stats == 2, "no ack before display");
                screen.ack();
                check(Arrays.equals(channel.sent.get(0), new byte[]{0x12,0,0,0,1})
                    && rig.connection().stats == 3, "verified binary acknowledgement");
                channel.observer.onMessage(new DataChannel.Buffer(ByteBuffer.wrap(frame), false));
                check(rig.peer.awaitClosed(3000) && !screen.isOpen(), "text frame closes the screen");
            }
        });
    }

    private static void media() {
        test("media is refused", () -> {
            String audio = OFFER_SDP.replace("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n");
            for (String[] shape : new String[][] {
                {"wrong setup", OFFER_SDP.replace("actpass", "active"), "invalid-sdp"},
                {"weak fingerprint", OFFER_SDP.replace("sha-256", "sha-1"), "invalid-sdp"},
                {"missing SCTP port", OFFER_SDP.replace("a=sctp-port:5000\r\n", ""), "invalid-sdp"},
                {"missing candidates", sdp("actpass"), "invalid-sdp"},
                {"wrong data protocol", OFFER_SDP.replace("UDP/DTLS", "XUDP/DTLS"), "media-not-allowed"},
                {"audio section", audio, "media-not-allowed"},
                {"video only", OFFER_SDP.replace("m=application", "m=video"), "media-not-allowed"},
                {"two data sections", OFFER_SDP + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                    "media-not-allowed"},
                {"no section", OFFER_SDP.replace("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n", ""),
                    "no-data-channel"}}) {
                Rig rig = new Rig(fast());
                try {
                    byte[][] packet = offer(shape[1]);
                    expect(shape[2], shape[0], () -> rig.peer.receiveOffer(packet[0], packet[1]));
                    check(rig.factory.created == 0 && rig.peer.state() == DirectPeer.State.CLOSED
                        && shape[2].equals(rig.peer.closeCode()) && rig.connection().disposed == 0,
                        shape[0] + " ends the session without a connection");
                } finally {
                    rig.close();
                }
            }
            Rig rig = new Rig(fast());
            try {
                rig.connection().answerSdp = ANSWER_SDP.replace("m=application", "m=video");
                expect("media-not-allowed", "media in the local answer", rig::answer);
                check(rig.peer.awaitClosed(3000) && rig.peer.state() == DirectPeer.State.CLOSED
                    && rig.connection().disposed == 1, "an unacceptable local answer is never signed");
            } finally {
                rig.close();
            }
        });
    }

    private static void nonTrickle() {
        test("non-trickle answer", () -> {
            Rig rig = new Rig(fast());
            try {
                Thread worker = rig.negotiating();
                check(rig.peer.state() == DirectPeer.State.OFFER_VERIFIED && rig.envelope == null,
                    "no answer before gathering completes");
                // 早到的选中对事件：两份描述尚未登记，不评估也不排队。
                rig.select();
                check(rig.peer.state() == DirectPeer.State.OFFER_VERIFIED,
                    "an early pair event does not end the session");
                rig.connection().completeGathering();
                worker.join(5000);
                check(!worker.isAlive() && rig.rejected == null && rig.envelope != null,
                    "answer arrives after gathering");
                if (rig.envelope != null) verifyAnswer(rig.envelope, ANSWER_SDP);

                // 连接后没有新的选中对事件：只从新的统计里恢复已宣布的端点。
                FakeChannel channel = rig.connect();
                rig.peer.send(new byte[] {7}, true);
                check(channel.sent.size() == 1, "path recovers from fresh statistics alone");
            } finally {
                rig.close();
            }
        });
    }

    private static void path() {
        test("path check before data", () -> {
            Rig rig = new Rig(fast());
            try {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                rig.connection().report = report("relay", "host", "connected", CIPHER, "192.0.2.2");
                expect("path-not-direct", "relay in statistics", () -> rig.peer.send(new byte[] {1}, true));
                check(rig.peer.awaitClosed(3000) && channel.sent.isEmpty()
                    && rig.peer.state() == DirectPeer.State.CLOSED
                    && channel.disposed == 1 && rig.connection().disposed == 1
                    && "path-not-direct".equals(rig.peer.closeCode()), "a failed check sends nothing and closes");
                expect("path-not-direct", "send after failure", () -> rig.peer.send(new byte[] {1}, true));
                expect("path-not-direct", "verify after failure", rig.peer::verifyDirect);
            } finally {
                rig.close();
            }
            for (Object[] bad : new Object[][] {
                {"DTLS not connected", report("host", "host", "connecting", CIPHER, "192.0.2.2")},
                {"no cipher", report("host", "host", "connected", "", "192.0.2.2")},
                {"unannounced remote", report("host", "host", "connected", CIPHER, "192.0.2.9")},
                {"remote relay", report("host", "relay", "connected", CIPHER, "192.0.2.2")}}) {
                Rig refused = new Rig(fast());
                try {
                    refused.answer();
                    FakeChannel channel = refused.connect();
                    refused.select();
                    refused.connection().report = (RTCStatsReport) bad[1];
                    expect("path-not-direct", (String) bad[0], () -> refused.peer.send(new byte[] {1}, true));
                    check(channel.sent.isEmpty() && refused.peer.state() == DirectPeer.State.CLOSED,
                        bad[0] + " sends nothing and closes");
                } finally {
                    refused.close();
                }
            }
            Rig rejected = new Rig(fast());
            try {
                rejected.answer();
                FakeChannel channel = rejected.connect();
                rejected.connection().observer.onSelectedCandidatePairChanged(event(RELAY, REMOTE_HOST));
                check(channel.sent.isEmpty() && "relay-not-allowed".equals(rejected.peer.closeCode())
                    && rejected.closed.equals(Collections.singletonList("relay-not-allowed")),
                    "a rejected pair event terminates the generation");
            } finally {
                rejected.close();
            }
            Rig received = new Rig(fast());
            try {
                received.answer();
                FakeChannel channel = received.connect();
                received.select();
                received.connection().report = report("relay", "host", "connected", CIPHER, "192.0.2.2");
                channel.observer.onMessage(message(2));
                check(received.peer.awaitClosed(3000) && received.received.isEmpty()
                    && "path-not-direct".equals(received.peer.closeCode()),
                    "a received message is dropped when the path check fails");
            } finally {
                received.close();
            }
            // 时钟在请求统计和收到报告之间前进三秒。
            final long[] clock = {10_000_000_000L, 0};
            Rig stale = new Rig(new DirectPeer.Options().negotiateTimeout(3000).statsTimeout(2000)
                .statsClock(() -> clock[0] + 3_000_000_000L * clock[1]++));
            try {
                stale.answer();
                FakeChannel channel = stale.connect();
                stale.select();
                clock[0] += 3_000_000_000L;
                expect("path-not-direct", "stale statistics", () -> stale.peer.send(new byte[] {1}, true));
                check(channel.sent.isEmpty() && stale.peer.state() == DirectPeer.State.CLOSED,
                    "statistics older than the window close the session");
            } finally {
                stale.close();
            }
            Rig silent = new Rig(new DirectPeer.Options().negotiateTimeout(3000).statsTimeout(150));
            try {
                silent.answer();
                FakeChannel channel = silent.connect();
                silent.connection().deliverStats = false;
                expect("timeout", "statistics never delivered", () -> silent.peer.send(new byte[] {1}, true));
                check(silent.peer.awaitClosed(3000) && channel.sent.isEmpty()
                    && silent.peer.state() == DirectPeer.State.CLOSED && silent.connection().disposed == 1,
                    "an unanswered statistics request closes the session");
            } finally {
                silent.close();
            }
        });
    }

    private static void recovery() {
        final PeerConnection.IceConnectionState down = PeerConnection.IceConnectionState.DISCONNECTED;
        final PeerConnection.IceConnectionState up = PeerConnection.IceConnectionState.CONNECTED;
        test("one reconnect deadline, stale callback and fresh statistics", () -> {
            AtomicLong clock = new AtomicLong();
            try (Rig rig = new Rig(fast().statsClock(clock::get))) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                CountDownLatch held = new CountDownLatch(1);
                try {
                    rig.connection().statsGate = held;
                    channel.observer.onMessage(message(1));
                    awaitCall(rig.connection(), "getStats");
                    rig.ice(down);
                    check(rig.peer.reconnectMillis() == 8000, "pause starts at eight seconds");
                    clock.set(TimeUnit.SECONDS.toNanos(7));
                    rig.ice(down);
                    check(rig.peer.reconnectMillis() == 1000, "repeated disconnect cannot reset the deadline");
                    expect("reconnecting", "no sends during pause", () -> rig.peer.send(new byte[]{1}, true));
                    channel.observer.onMessage(message(2));
                    rig.ice(up);
                    check(rig.received.isEmpty() && rig.resumeChecks == 0 && channel.sent.isEmpty(),
                        "connected callback cannot bypass checks");
                } finally {
                    held.countDown();
                }
                rig.awaitReceived(2);
                check(rig.peer.reconnectMillis() == 0 && rig.resumeChecks == 1 && rig.connection().stats == 4,
                    "pre-loss report discarded, path and each packet revalidated");
                check(rig.received.size() == 2 && rig.received.get(0).length == 1 && rig.received.get(1).length == 2,
                    "ordered fragments retained across a brief loss");
                rig.peer.send(new byte[] {1}, true);
                check(channel.sent.size() == 1 && rig.connection().stats == 5, "fresh check on first send after resume");
            }
        });
        test("expiry closes even with no data traffic", () -> {
            AtomicLong clock = new AtomicLong();
            try (Rig rig = new Rig(fast().statsClock(clock::get))) {
                rig.answer();
                FakeChannel channel = rig.connect();
                DataChannel.Observer delayed = channel.observer;
                rig.ice(down);
                clock.set(TimeUnit.MILLISECONDS.toNanos(7999));
                rig.ice(down);
                check(rig.peer.reconnectMillis() == 1, "one millisecond left");
                clock.set(TimeUnit.SECONDS.toNanos(8));
                rig.peer.reconnectMillis();
                rig.ice(up);
                delayed.onMessage(message(1));
                check(rig.peer.awaitClosed(3000) && "reconnect-timeout".equals(rig.peer.closeCode())
                    && rig.received.isEmpty() && rig.resumeChecks == 0, "timeout forbids late ICE and packet callbacks");
            }
        });
        test("loss during resume and late statistics cannot extend the window", () -> {
            AtomicLong clock = new AtomicLong();
            try (Rig rig = new Rig(fast().statsClock(clock::get))) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.ice(down);
                CountDownLatch held = new CountDownLatch(1);
                try {
                    rig.connection().statsGate = held;
                    clock.set(TimeUnit.MILLISECONDS.toNanos(7900));
                    rig.ice(up);
                    awaitCall(rig.connection(), "getStats");
                    rig.ice(down);
                    check(rig.peer.reconnectMillis() == 100, "second loss keeps original deadline");
                    channel.observer.onMessage(message(1));
                    rig.ice(up);
                    clock.set(TimeUnit.SECONDS.toNanos(8));
                } finally {
                    held.countDown();
                }
                check(rig.peer.awaitClosed(3000) && "reconnect-timeout".equals(rig.peer.closeCode())
                    && rig.received.isEmpty() && rig.resumeChecks == 0, "expired verification cannot resume");
            }
        });
        test("stats requested before deadline and returned too late", () -> {
            AtomicLong clock = new AtomicLong();
            try (Rig rig = new Rig(fast().statsClock(clock::get))) {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.ice(down);
                CountDownLatch held = new CountDownLatch(1);
                try {
                    rig.connection().statsGate = held;
                    clock.set(TimeUnit.MILLISECONDS.toNanos(7999));
                    channel.observer.onMessage(message(1));
                    rig.ice(up);
                    awaitCall(rig.connection(), "getStats");
                    clock.set(TimeUnit.SECONDS.toNanos(8));
                } finally {
                    held.countDown();
                }
                check(rig.peer.awaitClosed(3000) && "reconnect-timeout".equals(rig.peer.closeCode())
                    && rig.received.isEmpty(), "late valid report cannot reopen the path");
            }
        });
        test("resume requires trust and direct transport", () -> {
            for (String reason : new String[]{"closed", "ice-failed", "revoked", "path-not-direct"}) {
                try (Rig rig = new Rig(fast())) {
                    rig.answer();
                    FakeChannel channel = rig.connect();
                    rig.ice(down);
                    channel.observer.onMessage(message(1));
                    switch (reason) {
                        case "closed": rig.peer.close(); break;
                        case "ice-failed": rig.ice(PeerConnection.IceConnectionState.FAILED); break;
                        case "revoked": rig.trusted = false; break;
                        default: rig.connection().report = report("relay", "host", "connected", CIPHER, "192.0.2.2");
                    }
                    rig.ice(up);
                    check(rig.peer.awaitClosed(3000) && reason.equals(rig.peer.closeCode())
                        && rig.received.isEmpty() && channel.sent.isEmpty(), "no resume after " + reason);
                }
            }
        });
        test("screen rechecks registration off the callback thread and honors concurrent stop", () -> {
            for (boolean stop : new boolean[]{false, true}) {
                CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
                Thread caller = Thread.currentThread();
                try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> {
                    if (caller == Thread.currentThread()) throw new AssertionError("blocking SDK callback");
                    entered.countDown();
                    try {
                        return release.await(3, TimeUnit.SECONDS) && stop;
                    } catch (InterruptedException cancelled) {
                        return false;
                    }
                })) {
                    rig.answer();
                    FakeChannel channel = rig.connect();
                    rig.ice(down);
                    channel.observer.onMessage(message(1));
                    rig.ice(up);
                    try {
                        check(entered.await(3, TimeUnit.SECONDS) && screen.reconnectMillis() > 0,
                            "storage check holds the session paused");
                        if (stop) screen.close();
                    } finally {
                        release.countDown();
                    }
                    check(rig.peer.awaitClosed(3000) && !screen.isOpen() && channel.sent.isEmpty()
                        && (stop ? "closed" : "revoked").equals(rig.peer.closeCode()),
                        "registration refusal or concurrent close cannot restore delivery");
                }
            }
        });
        test("ACK waits through a paused path", () -> {
            try (Rig rig = new Rig(fast()); ScreenChannel screen = new ScreenChannel(rig.peer, () -> true)) {
                rig.answer();
                FakeChannel channel = rig.connect();
                ByteBuffer packet = ByteBuffer.allocate(17);
                packet.put((byte)0x11).putInt(1).putInt(4).putInt(0).putInt(42).flip();
                channel.observer.onMessage(new DataChannel.Buffer(packet, true));
                check(screen.frame().length == 4, "frame ready for display before loss");
                rig.ice(down);
                java.util.concurrent.FutureTask<Void> ack = new java.util.concurrent.FutureTask<>(() -> {
                    screen.ack();
                    return null;
                });
                Thread reader = new Thread(ack);
                reader.start();
                for (int i = 0; i < 300 && reader.getState() != Thread.State.WAITING && !ack.isDone(); i++)
                    Thread.sleep(5);
                check(reader.getState() == Thread.State.WAITING && channel.sent.isEmpty(), "ack blocked during loss");
                rig.ice(up);
                ack.get(3, TimeUnit.SECONDS);
                check(channel.sent.size() == 1 && rig.connection().stats == 3,
                    "one ACK after separate resume and send checks");
            }
        });
    }

    private static void channels() {
        test("single data channel", () -> {
            Rig rig = new Rig(fast());
            try {
                rig.answer();
                expect("no-channel", "send before the channel", () -> rig.peer.send(new byte[] {1}, true));
                check(rig.peer.state() == DirectPeer.State.ANSWERED, "a missing channel does not end the session");
                FakeChannel channel = new FakeChannel("synthetic");
                rig.connection().observer.onIceConnectionChange(PeerConnection.IceConnectionState.CONNECTED);
                rig.connection().observer.onDataChannel(channel);
                expect("channel-not-open", "send while connecting", () -> rig.peer.send(new byte[] {1}, true));
                channel.open();
                rig.select();
                channel.sendResult = false;
                expect("send-failed", "SDK refuses the data", () -> rig.peer.send(new byte[] {1}, true));
                check(rig.peer.state() == DirectPeer.State.ANSWERED, "a refused send does not end the session");
                channel.sendResult = true;

                rig.connection().observer.onDataChannel(new FakeChannel("second"));
                check(rig.peer.awaitClosed(3000) && channel.disposed == 1
                    && "unexpected-data-channel".equals(rig.peer.closeCode()), "a second channel ends the session");
            } finally {
                rig.close();
            }
            Rig closed = new Rig(fast());
            try {
                closed.answer();
                FakeChannel channel = closed.connect();
                channel.shutdown();
                check(closed.peer.awaitClosed(3000) && "channel-closed".equals(closed.peer.closeCode())
                    && channel.disposed == 1, "a closed channel ends the session");
            } finally {
                closed.close();
            }
        });
    }

    private static void receive() {
        test("bounded receive queue", () -> {
            Rig large = new Rig(fast());
            try {
                large.answer();
                FakeChannel channel = large.connect();
                large.select();
                channel.observer.onMessage(message(DirectPeer.MAX_RECEIVE_BYTES + 1));
                check(large.peer.awaitClosed(3000) && "receive-too-large".equals(large.peer.closeCode())
                    && large.received.isEmpty(), "an oversized message ends the session undelivered");
            } finally {
                large.close();
            }
            Rig flood = new Rig(fast());
            CountDownLatch gate = new CountDownLatch(1);
            try {
                flood.answer();
                FakeChannel channel = flood.connect();
                flood.select();
                // 串行线程停在一次尚未返回的统计调用里，队列不会被取走。
                flood.connection().statsGate = gate;
                Thread sender = new Thread(() -> {
                    try {
                        flood.peer.send(new byte[] {1}, true);
                    } catch (DirectPeer.Rejected ignored) {
                        // 队列溢出后以关闭原因结束。
                    }
                });
                sender.start();
                awaitCall(flood.connection(), "getStats");
                for (int index = 0; index < DirectPeer.MAX_RECEIVE_QUEUE; index++) {
                    channel.observer.onMessage(message(2));
                }
                check(flood.peer.state() == DirectPeer.State.ANSWERED, "the queue accepts its capacity");
                channel.observer.onMessage(message(2));
                check("receive-overflow".equals(flood.peer.closeCode())
                    && flood.peer.state() == DirectPeer.State.CLOSED, "one message beyond the queue ends the session");
                gate.countDown();
                sender.join(3000);
                check(flood.peer.awaitClosed(3000) && flood.received.isEmpty()
                    && flood.connection().disposed == 1, "overflow delivers nothing and releases");
            } finally {
                gate.countDown();
                flood.close();
            }
            Rig closed = new Rig(fast());
            try {
                closed.answer();
                FakeChannel channel = closed.connect();
                closed.select();
                closed.connection().deliverStats = false;
                // 模拟 SDK 已经取得回调的在途消息。异步清理会清空通道上的 observer。
                DataChannel.Observer inFlight = channel.observer;
                for (int index = 0; index < 3; index++) inFlight.onMessage(message(2));
                closed.peer.close();
                inFlight.onMessage(message(2));
                closed.connection().deliverStats = true;
                check(closed.peer.awaitClosed(3000) && closed.received.isEmpty(),
                    "queued and later messages are rejected after close");
                check(channel.unregistered == 1 && channel.observer == null,
                    "cleanup unregisters the observer exactly once");
                inFlight.onMessage(message(2));
                check(closed.received.isEmpty(), "a callback retained past unregistration cannot deliver");
            } finally {
                closed.close();
            }
            Rig broken = new Rig(fast());
            try {
                broken.answer();
                FakeChannel channel = broken.connect();
                broken.select();
                broken.listenerFails = true;
                channel.observer.onMessage(message(2));
                check(broken.peer.awaitClosed(3000) && "listener-failed".equals(broken.peer.closeCode()),
                    "a listener failure ends the session");
            } finally {
                broken.close();
            }
        });
    }

    private static void deferredCleanup() {
        test("cleanup is deferred to the serial thread", () -> {
            for (boolean overflow : new boolean[] {false, true}) {
                Rig rig = new Rig(fast());
                CountDownLatch gate = new CountDownLatch(1);
                try {
                    rig.answer();
                    FakeChannel channel = rig.connect();
                    rig.select();
                    // 串行线程停在一次尚未返回的统计调用里。
                    rig.connection().statsGate = gate;
                    final String[] sendResult = new String[1];
                    Thread sender = new Thread(() -> {
                        try {
                            rig.peer.send(new byte[] {1}, true);
                        } catch (DirectPeer.Rejected error) {
                            sendResult[0] = error.code();
                        }
                    });
                    sender.start();
                    awaitCall(rig.connection(), "getStats");
                    if (overflow) {
                        for (int index = 0; index < DirectPeer.MAX_RECEIVE_QUEUE; index++) {
                            channel.observer.onMessage(message(2));
                        }
                    }
                    final String code = overflow ? "receive-overflow" : "media-not-allowed";
                    rig.connection().deliver(overflow
                        ? () -> channel.observer.onMessage(message(2))
                        : () -> rig.connection().observer.onTrack(null));
                    for (int attempt = 0; attempt < 600 && !rig.connection().order.contains("callback-returned");
                        attempt++) {
                        Thread.sleep(5);
                    }
                    check(rig.connection().order.contains("callback-returned")
                        && rig.connection().closed == 0 && rig.connection().disposed == 0
                        && rig.peer.state() == DirectPeer.State.CLOSED && code.equals(rig.peer.closeCode()),
                        "the callback only sets the closed flag: nothing is released on the callback thread");
                    check(!rig.connection().interrupted, "close does not interrupt the serial thread");
                    gate.countDown();
                    sender.join(3000);
                    check(!sender.isAlive() && code.equals(sendResult[0]),
                        "the blocked send ends with the close reason");
                    check(rig.peer.awaitClosed(3000) && rig.connection().closed == 1
                        && rig.connection().disposed == 1 && !rig.connection().interrupted
                        && rig.connection().disposeThread == rig.connection().threads.iterator().next(),
                        "the queued cleanup runs uninterrupted on the serial thread");
                } finally {
                    gate.countDown();
                    rig.close();
                }
            }
        });
    }

    private static void failuresAndTimeouts() {
        test("failures and timeouts", () -> {
            for (String[] step : new String[][] {
                {"setRemoteDescription", "set-remote-failed"},
                {"createAnswer", "create-answer-failed"},
                {"setLocalDescription", "set-local-failed"}}) {
                Rig rig = new Rig(fast());
                try {
                    if (step[0].equals("setRemoteDescription")) rig.connection().failSetRemote = "synthetic";
                    else if (step[0].equals("createAnswer")) rig.connection().failCreateAnswer = "synthetic";
                    else rig.connection().failSetLocal = "synthetic";
                    expect(step[1], step[0] + " fails", rig::answer);
                    check(rig.peer.awaitClosed(3000) && rig.peer.state() == DirectPeer.State.CLOSED
                        && rig.connection().closed == 1 && rig.connection().disposed == 1,
                        step[0] + " failure releases the connection");
                } finally {
                    rig.close();
                }
            }
            Rig unavailable = new Rig(fast());
            try {
                unavailable.factory.unavailable = true;
                expect("connection-unavailable", "factory refuses", unavailable::answer);
                check(unavailable.peer.state() == DirectPeer.State.CLOSED, "no connection ends the session");
            } finally {
                unavailable.close();
            }
            Rig slow = new Rig(new DirectPeer.Options().negotiateTimeout(150).statsTimeout(150));
            try {
                slow.connection().autoGather = false;
                expect("timeout", "gathering never completes", slow::answer);
                check(slow.peer.awaitClosed(3000) && slow.peer.state() == DirectPeer.State.CLOSED
                    && slow.connection().closed == 1 && slow.connection().disposed == 1,
                    "a negotiation timeout releases the connection");
            } finally {
                slow.close();
            }
            Rig relay = new Rig(fast());
            try {
                relay.connection().answerSdp = sdp("active", LOCAL_HOST, RELAY);
                expect("relay-not-allowed", "relay in the local answer", relay::answer);
                check(relay.peer.state() == DirectPeer.State.CLOSED, "a relay candidate is never signed");
            } finally {
                relay.close();
            }
            Rig expired = new Rig(fast());
            try {
                now = EXPIRES;
                expect("expired", "expired session", expired::answer);
                check(expired.factory.created == 0 && expired.peer.state() == DirectPeer.State.NEW,
                    "an expired session never reaches the SDK");
            } finally {
                expired.close();
            }
        });
    }

    private static void prohibitedEvents() {
        test("prohibited SDK events", () -> {
            String[][] events = {
                {"added stream", "media-not-allowed"},
                {"added track", "media-not-allowed"},
                {"track", "media-not-allowed"},
                {"renegotiation", "renegotiation-not-allowed"},
                {"ICE failed", "ice-failed"},
                {"connection closed", "closed"},
            };
            for (String[] event : events) {
                Rig rig = new Rig(fast());
                try {
                    rig.answer();
                    rig.connect();
                    PeerConnection.Observer observer = rig.connection().observer;
                    switch (event[0]) {
                        case "added stream": observer.onAddStream(null); break;
                        case "added track": observer.onAddTrack(null, null); break;
                        case "track": observer.onTrack(null); break;
                        case "renegotiation": observer.onRenegotiationNeeded(); break;
                        case "ICE failed":
                            observer.onIceConnectionChange(PeerConnection.IceConnectionState.FAILED);
                            break;
                        default: observer.onSignalingChange(PeerConnection.SignalingState.CLOSED);
                    }
                    check(rig.peer.awaitClosed(3000) && rig.peer.state() == DirectPeer.State.CLOSED
                        && event[1].equals(rig.peer.closeCode()) && rig.connection().disposed == 1,
                        event[0] + " ends the session with " + event[1]);
                } finally {
                    rig.close();
                }
            }
        });
    }

    private static void serial() {
        test("serial execution", () -> {
            Rig rig = new Rig(fast());
            try {
                rig.answer();
                FakeChannel channel = rig.connect();
                rig.select();
                final int writers = 4;
                final int each = 15;
                List<Thread> threads = new ArrayList<Thread>();
                for (int writer = 0; writer < writers; writer++) {
                    final int id = writer;
                    Thread thread = new Thread(() -> {
                        for (int index = 0; index < each; index++) {
                            rig.peer.send(new byte[] {(byte) id, (byte) index}, true);
                        }
                    });
                    threads.add(thread);
                    thread.start();
                }
                for (Thread thread : threads) thread.join(5000);
                check(channel.sent.size() == writers * each && rig.connection().stats == writers * each,
                    "every send is delivered after its own check");
                int[] last = new int[writers];
                Arrays.fill(last, -1);
                boolean ordered = true;
                for (byte[] data : channel.sent) {
                    ordered &= data[1] > last[data[0]];
                    last[data[0]] = data[1];
                }
                check(ordered, "sends from one writer keep their order");
                Set<Thread> callers = Collections.newSetFromMap(new ConcurrentHashMap<Thread, Boolean>());
                callers.addAll(rig.connection().threads);
                callers.addAll(channel.threads);
                check(callers.size() == 1 && !callers.contains(Thread.currentThread()),
                    "concurrent callers still run on one serial thread");
            } finally {
                rig.close();
            }
        });
    }
}
