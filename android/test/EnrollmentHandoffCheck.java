package com.lortzing.videocall;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// 合成回环测试：JVM 内存密钥替身、临时目录、127.0.0.1 随机端口上的测试内 mac 一侧。
// 不访问真实 Keystore、真实设备、外网或 UI。输出只有通过与失败计数和固定的检查名，
// 不打印邀请、核对码、会话号、指纹、公钥、帧内容或路由。

public final class EnrollmentHandoffCheck {
    private static final String PROTOCOL = PairingWire.PROTOCOL;
    private static final PairingWire.Role MAC = PairingWire.Role.MAC;
    private static final PairingWire.Role PHONE = PairingWire.Role.PHONE;
    private static final PairingWire.Step INVITE = PairingWire.Step.INVITE;
    private static final PairingWire.Step OFFER = PairingWire.Step.OFFER;
    private static final PairingWire.Step ANSWER = PairingWire.Step.ANSWER;
    private static final PairingWire.Step REVEAL = PairingWire.Step.REVEAL;
    private static final PairingWire.Step ACCEPT = PairingWire.Step.ACCEPT;
    private static final PairingWire.Step REJECT = PairingWire.Step.REJECT;
    private static final String BOOTSTRAP_INFO = "VideoCallYourPC/pair/2/bootstrap";
    private static final String SESSION_INFO = "VideoCallYourPC/pair/2/session";
    private static final String SESSION = repeat("a", 64);
    private static final String OTHER_SESSION = repeat("b", 64);
    private static final long NOW = 1_700_000_000_000L;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static int passed;
    private static int failed;

    private EnrollmentHandoffCheck() {
    }

    public static void main(String[] args) throws Exception {
        run("parseTicket", EnrollmentHandoffCheck::parseTicket);
        run("bothOrders", EnrollmentHandoffCheck::bothOrders);
        run("noFrame", EnrollmentHandoffCheck::noFrame);
        run("invalidFrames", EnrollmentHandoffCheck::invalidFrames);
        run("deadlines", EnrollmentHandoffCheck::deadlines);
        run("timeout", EnrollmentHandoffCheck::timeout);
        run("confirmationPhase", EnrollmentHandoffCheck::confirmationPhase);
        run("finalConfirmation", EnrollmentHandoffCheck::finalConfirmation);
        run("repair", EnrollmentHandoffCheck::repair);
        run("oldRunUnchanged", EnrollmentHandoffCheck::oldRunUnchanged);
        run("registrationFailure", EnrollmentHandoffCheck::registrationFailure);
        run("secrecy", EnrollmentHandoffCheck::secrecy);
        System.out.println("Enrollment handoff checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    /**
     * 跑一组用例。配对通道在回环上 connect 偶发超时（机器繁忙时，与被测逻辑无关）时整组重来，
     * 最多两次；其他失败原样抛出。计数只累加，不因重来而清零。
     */
    private static void run(String name, Body body) throws Exception {
        for (int attempt = 0; ; attempt++) {
            try {
                body.run();
                return;
            } catch (java.net.SocketTimeoutException timeout) {
                if (attempt >= 2 || !String.valueOf(timeout.getMessage()).endsWith("connect timeout")) {
                    throw timeout;
                }
            }
        }
    }

    // MARK: - 断言与工具

    private static void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    private interface Body {
        void run() throws Exception;
    }

    /** 期望抛出指定种类的异常；kind 是异常类名的固定文本。 */
    private static void expectThrown(String kind, String label, Body body) {
        try {
            body.run();
            check(false, label + ": expected " + kind + ", nothing thrown");
        } catch (Exception error) {
            check(error.getClass().getSimpleName().equals(kind), label + ": expected " + kind + ", got "
                + error.getClass().getSimpleName());
        }
    }

    private static String repeat(String text, int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) builder.append(text);
        return builder.toString();
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >> 4) & 0x0f, 16));
            text.append(Character.forDigit(value & 0x0f, 16));
        }
        return text.toString();
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] frame(String session, String deadline) {
        return utf8("VCER1|" + session + "|" + deadline);
    }

    private static KeyPair softwareKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static byte[] x963(ECPublicKey key) {
        byte[] out = new byte[DeviceKeyPublic.X963_LENGTH];
        out[0] = 0x04;
        System.arraycopy(fixed32(key.getW().getAffineX()), 0, out, 1, 32);
        System.arraycopy(fixed32(key.getW().getAffineY()), 0, out, 33, 32);
        return out;
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, out.length);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    /** 按字段造一条已签名的完整消息。 */
    private static byte[] message(KeyPair signer, String pairing, PairingWire.Role role, PairingWire.Step step,
                                  byte[] key, byte[] commitment, byte[] nonce, byte[] previous) throws Exception {
        PairingWire.Message unsigned = new PairingWire.Message(PROTOCOL, pairing, role, step, key, commitment,
            nonce, previous, null);
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(signer.getPrivate());
        signature.update(PairingWire.signingInput(unsigned));
        return PairingWire.encode(unsigned.withSignature(signature.sign()));
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (!file.delete()) file.deleteOnExit();
    }

    /** 注入时钟。 */
    private static final class TestClock implements PairingHandshake.Clock {
        volatile long value = NOW;

        @Override
        public long now() {
            return value;
        }
    }

    // MARK: - 测试内的 mac

    /**
     * mac 一侧的加密分帧：四字节大端密文长度头、12 字节随机 nonce、AES-256-GCM，
     * 方向位与连续序号进 AAD。方向位按手机视角：1 表示 mac 发出，0 表示手机发出；
     * 序号跨换密钥连续。密钥派生用 Direct.Framing.hkdf，与手机侧同一份实现。
     */
    private static final class MacFraming {
        private static final int OVERHEAD = 28;
        private final SecureRandom rng = new SecureRandom();
        private final DataInputStream input;
        private final DataOutputStream output;
        private byte[] key;
        private long sent;
        private long received;

        MacFraming(Socket socket) throws IOException {
            input = new DataInputStream(socket.getInputStream());
            output = new DataOutputStream(socket.getOutputStream());
        }

        void useKey(byte[] key) {
            this.key = key.clone();
        }

        private byte[] seal(int mode, byte[] nonce, byte[] data) throws Exception {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            boolean incoming = mode == Cipher.DECRYPT_MODE;
            ByteBuffer aad = ByteBuffer.allocate(10);
            aad.put((byte) 1).put((byte) (incoming ? 0 : 1));
            aad.putLong(incoming ? received++ : sent++);
            cipher.updateAAD(aad.array());
            return cipher.doFinal(data);
        }

        void send(byte[] plain) throws Exception {
            byte[] nonce = new byte[12];
            rng.nextBytes(nonce);
            byte[] sealed = seal(Cipher.ENCRYPT_MODE, nonce, plain);
            output.writeInt(12 + sealed.length);
            output.write(nonce);
            output.write(sealed);
            output.flush();
        }

        byte[] read(int min, int max) throws Exception {
            int size = input.readInt();
            if (size < min + OVERHEAD || size > max + OVERHEAD) throw new IOException("mac: frame size");
            byte[] body = new byte[size];
            input.readFully(body);
            return seal(Cipher.DECRYPT_MODE, Arrays.copyOf(body, 12), Arrays.copyOfRange(body, 12, size));
        }
    }

    private enum Confirm {
        /** 对端先接受，再等本机确认。 */
        ACCEPT_FIRST,
        /** 等本机确认后才接受。 */
        ACCEPT_AFTER,
        /** 确认阶段对端拒绝。 */
        REJECT,
        /** 确认阶段对端断开。 */
        CLOSE,
        /** 对端先接受，随后立刻断开。 */
        ACCEPT_THEN_CLOSE
    }

    /** 两条 accept 都验签之后，mac 一侧怎么做。 */
    private enum FinalScript {
        /** 发合法的最终确认帧，并核对手机发来的确认帧。 */
        FINAL,
        /** 先发一条合法拒绝，不发确认帧。 */
        REJECT,
        /** 确认帧用另一把钥匙签名。 */
        OTHER_KEY,
        /** 确认帧签在错误的输入上：两个摘要的顺序颠倒。 */
        WRONG_INPUT,
        /** 确认帧的前缀不对。 */
        WRONG_PREFIX,
        /** 确认帧里不是签名。 */
        GARBAGE,
        /** 不发确认，直接关闭：没有确认帧的旧端。 */
        CLOSE,
        /** 不发确认，也不关闭。 */
        HOLD,
        /** 发合法确认，随后再发一条合法拒绝。 */
        FINAL_THEN_REJECT
    }

    private enum Frame {
        /** 双方确认后发一帧合法交接帧。 */
        VALID,
        /** 发指定的字节。 */
        CUSTOM,
        /** 不发，直接关闭。 */
        NONE,
        /** 不发也不关闭：保持到手机等待上限之后。 */
        HOLD,
        /** 先发一条迟到的拒绝，再发合法帧。 */
        REJECT_THEN_VALID,
        /** 连发两帧。 */
        TWICE
    }

    /**
     * mac 一侧：真实的 VCP2 加密分帧和 PairingWire 消息，按脚本决定何时接受、拒绝、断开，
     * 两条 accept 之后怎么发最终确认，以及发什么交接帧、是否等手机的交接确认。
     * 交接帧的期限按共享的注入时钟计算：clock + offset；jump 非零时先把时钟拨到期限之后。
     * 最终确认帧和交接确认帧在这里按规格独立构造，不调用被测代码。
     */
    private static final class MacPeer implements Closeable {
        final ServerSocket server;
        final KeyPair pair;
        final KeyPair otherPair = softwareKey();
        final byte[] key;
        final String pairing = "enrollment-handoff";
        final byte[] nonce = random(32);
        final byte[] commitment;
        final byte[] transportKey = random(32);
        final String invitation = "VCP2|127.0.0.1|" + Base64.getEncoder().encodeToString(transportKey);
        final TestClock clock;
        final Confirm confirm;
        final FinalScript finalScript;
        final Frame frame;
        final byte[] customFrame;
        final long offsetMs;
        final long jumpMs;
        final long delayMs;
        final Thread thread;
        volatile String code;
        volatile String failure;
        volatile boolean macAccepted;
        volatile boolean phoneAccepted;
        volatile boolean phoneRejected;
        volatile boolean macFinalSent;
        volatile boolean phoneFinalSeen;
        volatile boolean frameSent;
        volatile boolean ackReceived;
        volatile boolean ackMatches;
        volatile long deadline;

        MacPeer(TestClock clock, Confirm confirm, FinalScript finalScript, Frame frame, byte[] customFrame,
                long offsetMs, long jumpMs, long delayMs) throws Exception {
            this.clock = clock;
            this.confirm = confirm;
            this.finalScript = finalScript;
            this.frame = frame;
            this.customFrame = customFrame;
            this.offsetMs = offsetMs;
            this.jumpMs = jumpMs;
            this.delayMs = delayMs;
            pair = softwareKey();
            key = x963((ECPublicKey) pair.getPublic());
            commitment = PairingWire.commitment(PairingWire.PROTOCOL, pairing, MAC, key, nonce);
            // 回环监听队列留足：机器繁忙时，过小的队列会让手机的 connect 偶发超时。
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::run, "vcypc-handoff-mac");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        /** 等 mac 一侧收尾（它可能还没处理完本机刚发出的拒绝或关闭）。 */
        void settle() {
            try {
                thread.join(5000);
            } catch (InterruptedException host) {
                Thread.currentThread().interrupt();
            }
        }

        byte[] validFrame() {
            deadline = clock.value + offsetMs;
            if (jumpMs != 0) clock.value = deadline + jumpMs;
            return frame(SESSION, Long.toString(deadline));
        }

        @Override
        public void close() {
            try {
                server.close();
            } catch (IOException ignored) {
                // 关闭失败不影响结果。
            }
        }

        private byte[] message(PairingWire.Step step, byte[] nonce, byte[] previous) throws Exception {
            PairingWire.Message unsigned = new PairingWire.Message(PairingWire.PROTOCOL, pairing, MAC, step, key,
                commitment, nonce, previous, null);
            return PairingWire.encode(unsigned.withSignature(sign(pair, PairingWire.signingInput(unsigned))));
        }

        /** 最终确认的签名输入：ASCII "vcypc-final/1|" + 角色 + "|" + SHA256(mac accept) + SHA256(phone accept)。 */
        private static byte[] finalInput(String role, byte[] macAccept, byte[] phoneAccept) {
            byte[] label = utf8("vcypc-final/1|" + role + "|");
            byte[] out = new byte[label.length + 64];
            System.arraycopy(label, 0, out, 0, label.length);
            System.arraycopy(DeviceKeyPublic.sha256(macAccept), 0, out, label.length, 32);
            System.arraycopy(DeviceKeyPublic.sha256(phoneAccept), 0, out, label.length + 32, 32);
            return out;
        }

        private static byte[] sign(KeyPair signer, byte[] data) throws Exception {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(signer.getPrivate());
            signature.update(data);
            return signature.sign();
        }

        private static byte[] withPrefix(String prefix, byte[] tail) {
            byte[] out = new byte[prefix.length() + tail.length];
            System.arraycopy(utf8(prefix), 0, out, 0, prefix.length());
            System.arraycopy(tail, 0, out, prefix.length(), tail.length);
            return out;
        }

        private static boolean isFinal(byte[] frame, String role, byte[] key, byte[] macAccept,
                                       byte[] phoneAccept) {
            byte[] prefix = utf8("VCFC1|");
            if (frame == null || frame.length <= prefix.length + 8 || frame.length > prefix.length + 72) {
                return false;
            }
            for (int index = 0; index < prefix.length; index++) {
                if (frame[index] != prefix[index]) return false;
            }
            return PairingWire.verify(key, Arrays.copyOfRange(frame, prefix.length, frame.length),
                finalInput(role, macAccept, phoneAccept));
        }

        /** 期望的交接确认：ASCII "VCACK1|" + 交接帧整帧的 SHA-256。 */
        private static byte[] expectedAck(byte[] ticketFrame) {
            return withPrefix("VCACK1|", DeviceKeyPublic.sha256(ticketFrame));
        }

        /** 收下手机已经发出的最终确认帧再关闭：不让关闭把对端还没读的数据重置掉。 */
        private static void drainOne(MacFraming channel) {
            // 阶段名只用于上面的失败归类。
            try {
                channel.read(1, 1024);
            } catch (Exception closed) {
                // 手机已关闭通道。
            }
        }

        private PairingWire.Message expect(byte[] raw, PairingWire.Step step, byte[] head) throws Exception {
            PairingWire.Message parts = PairingWire.decode(raw);
            if (!PairingWire.verify(parts) || parts.role() != PHONE || parts.step() != step
                || !PairingWire.sameBytes(parts.previous(), head)) {
                throw new IOException("mac message");
            }
            return parts;
        }

        private void run() {
            String stage = "connect";
            try (Socket socket = server.accept()) {
                socket.setTcpNoDelay(true);
                socket.setSoTimeout(15000);
                MacFraming channel = new MacFraming(socket);
                byte[] bootstrap = Direct.Framing.hkdf(transportKey, new byte[32], BOOTSTRAP_INFO);
                channel.useKey(bootstrap);
                byte[] challenge = random(32);
                channel.send(challenge);
                byte[] transcript = channel.read(64, 64);
                if (!Arrays.equals(Arrays.copyOf(transcript, 32), challenge)) throw new IOException("mac challenge");
                channel.send(Arrays.copyOfRange(transcript, 32, 64));
                channel.useKey(Direct.Framing.hkdf(bootstrap, transcript, SESSION_INFO));
                Arrays.fill(bootstrap, (byte) 0);

                stage = "handshake";
                List<byte[]> held = new ArrayList<>();
                byte[] head = new byte[32];
                byte[] invite = message(PairingWire.Step.INVITE, null, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(invite)));
                held.add(head);
                channel.send(invite);
                PairingWire.Message offer = expect(channel.read(1, 1024), PairingWire.Step.OFFER, head);
                byte[] phoneKey = offer.key();
                byte[] phoneCommitment = offer.commitment();
                head = PairingWire.transcript(head, PairingWire.signingInput(offer));
                held.add(head);
                byte[] answer = message(PairingWire.Step.ANSWER, nonce, head);
                head = PairingWire.transcript(head, PairingWire.signingInput(PairingWire.decode(answer)));
                held.add(head);
                channel.send(answer);
                PairingWire.Message reveal = expect(channel.read(1, 1024), PairingWire.Step.REVEAL, head);
                byte[] phoneNonce = reveal.nonce();
                if (!PairingWire.sameBytes(
                    PairingWire.commitment(PairingWire.PROTOCOL, pairing, PHONE, phoneKey, phoneNonce),
                    phoneCommitment)) {
                    throw new IOException("mac commitment");
                }
                head = PairingWire.transcript(head, PairingWire.signingInput(reveal));
                held.add(head);
                code = PairingWire.checkCode(PairingWire.PROTOCOL, pairing, key, phoneKey, commitment,
                    phoneCommitment, nonce, phoneNonce, head);

                stage = "confirm";
                if (confirm == Confirm.REJECT) {
                    channel.send(message(PairingWire.Step.REJECT, null, head));
                    return;
                }
                if (confirm == Confirm.CLOSE) return;
                byte[] macAccept = message(PairingWire.Step.ACCEPT, null, head);
                channel.send(macAccept);
                macAccepted = true;
                if (confirm == Confirm.ACCEPT_THEN_CLOSE) return;

                stage = "decision";
                byte[] phoneAccept = channel.read(1, 1024);
                PairingWire.Message decision = PairingWire.decode(phoneAccept);
                if (!PairingWire.verify(decision) || decision.role() != PHONE) throw new IOException("mac decision");
                if (decision.step() == PairingWire.Step.REJECT) {
                    boolean known = false;
                    for (byte[] value : held) known |= PairingWire.sameBytes(value, decision.previous());
                    if (!known) throw new IOException("mac decision");
                    phoneRejected = true;
                    return;
                }
                if (decision.step() != PairingWire.Step.ACCEPT
                    || !PairingWire.sameBytes(decision.previous(), head)) {
                    throw new IOException("mac decision");
                }
                phoneAccepted = true;

                stage = "final";
                byte[] input = finalInput("mac", macAccept, phoneAccept);
                switch (finalScript) {
                    case REJECT:
                        channel.send(message(PairingWire.Step.REJECT, null, head));
                        drainOne(channel);
                        return;
                    case OTHER_KEY:
                        channel.send(withPrefix("VCFC1|", sign(otherPair, input)));
                        drainOne(channel);
                        return;
                    case WRONG_INPUT:
                        channel.send(withPrefix("VCFC1|", sign(pair, finalInput("mac", phoneAccept, macAccept))));
                        drainOne(channel);
                        return;
                    case WRONG_PREFIX:
                        channel.send(withPrefix("VCFC2|", sign(pair, input)));
                        drainOne(channel);
                        return;
                    case GARBAGE:
                        channel.send(utf8("VCFC1|not-a-signature"));
                        drainOne(channel);
                        return;
                    case CLOSE:
                        return;
                    case HOLD:
                        Thread.sleep(PairingSession.FINAL_TIMEOUT_MS + 30000);
                        return;
                    case FINAL_THEN_REJECT:
                        channel.send(withPrefix("VCFC1|", sign(pair, input)));
                        macFinalSent = true;
                        channel.send(message(PairingWire.Step.REJECT, null, head));
                        stage = "phone-final";
                        phoneFinalSeen = isFinal(channel.read(1, 1024), "phone", phoneKey, macAccept, phoneAccept);
                        return;
                    case FINAL:
                        break;
                    default:
                        throw new IOException("mac script");
                }
                channel.send(withPrefix("VCFC1|", sign(pair, input)));
                macFinalSent = true;

                stage = "phone-final";
                byte[] phoneFinal = channel.read(1, 1024);
                if (!isFinal(phoneFinal, "phone", phoneKey, macAccept, phoneAccept)) {
                    throw new IOException("mac: phone final");
                }
                phoneFinalSeen = true;

                stage = "frame";
                if (delayMs > 0) Thread.sleep(delayMs);
                byte[] sent = null;
                switch (frame) {
                    case NONE:
                        return;
                    case HOLD:
                        Thread.sleep(PairingSession.HANDOFF_TIMEOUT_MS + 30000);
                        return;
                    case VALID:
                        sent = validFrame();
                        channel.send(sent);
                        break;
                    case CUSTOM:
                        sent = customFrame;
                        channel.send(sent);
                        break;
                    case REJECT_THEN_VALID:
                        channel.send(message(PairingWire.Step.REJECT, null, head));
                        try {
                            channel.send(validFrame());
                        } catch (IOException closed) {
                            // 手机已关闭通道。
                        }
                        return;
                    case TWICE:
                        sent = validFrame();
                        channel.send(sent);
                        try {
                            channel.send(frame(OTHER_SESSION, Long.toString(deadline)));
                        } catch (Exception closed) {
                            // 手机只读一帧后关闭，第二帧发不出去是预期的。
                        }
                        break;
                    default:
                        throw new IOException("mac script");
                }
                frameSent = true;
                stage = "ack";
                try {
                    byte[] ack = channel.read(1, 1024);
                    ackReceived = true;
                    ackMatches = Arrays.equals(ack, expectedAck(sent));
                } catch (IOException closed) {
                    // 手机没有确认就关闭了。
                }
            } catch (Exception error) {
                // 手机先结束（拒绝、断开、超时）后，mac 在等决定、发确认或发帧时的读写失败是预期的。
                boolean expected = stage.equals("decision") || stage.equals("final") || stage.equals("frame")
                    || stage.equals("ack") || stage.equals("drain") || (stage.equals("confirm")
                    && error instanceof IOException && !macAccepted);
                if (!expected) failure = stage + ": " + error.getClass().getSimpleName();
            }
        }
    }

    // MARK: - 手机一侧

    private static final class Phone implements Closeable {
        final File directory = Files.createTempDirectory("enrollment-handoff").toFile();
        final DeviceKey key;
        final TrustedPeers peers;
        final TestClock clock = new TestClock();
        final MacPeer mac;

        Phone(Confirm confirm, Frame frame) throws Exception {
            this(confirm, FinalScript.FINAL, frame, null, 15000L, 0L, 0L);
        }

        Phone(Confirm confirm, FinalScript finalScript, Frame frame) throws Exception {
            this(confirm, finalScript, frame, null, 15000L, 0L, 0L);
        }

        Phone(Confirm confirm, FinalScript finalScript, Frame frame, byte[] customFrame, long offsetMs,
              long jumpMs, long delayMs) throws Exception {
            key = new DeviceKey("synthetic", new DeviceKeyService(new DeviceKeyCheck.InMemoryBackend()));
            key.create();
            peers = new TrustedPeers(directory);
            mac = new MacPeer(clock, confirm, finalScript, frame, customFrame, offsetMs, jumpMs, delayMs);
        }

        PairingSession.Handoff enroll(PairingSession.Confirmation confirmation) throws Exception {
            return enroll(confirmation, 5000, null);
        }

        PairingSession.Handoff enroll(PairingSession.Confirmation confirmation, int readTimeoutMs,
                                      DeviceKeyPublic repairing) throws Exception {
            return PairingSession.runWithEnrollment(PairingTransport.loopbackForTest(3000, 5000, readTimeoutMs),
                mac.invitation, mac.port(), key, peers, "Computer", repairing, confirmation, clock);
        }

        /** 重新打开记录文件，数一数已登记的对端。 */
        int registered() throws Exception {
            return new TrustedPeers(directory).list().size();
        }

        @Override
        public void close() {
            mac.close();
            deleteTree(directory);
        }
    }

    /** 核对成功路径的结果：已入库、路由可用、帧与 mac 发的一致。 */
    private static void expectDelivered(Phone phone, PairingSession.Handoff handoff, String label)
            throws Exception {
        // 手机回完确认就返回；等 mac 一侧把确认读到手再核对。
        if (phone.mac.frame != Frame.HOLD) phone.mac.settle();
        check(handoff.routeAvailable() && handoff.ticket() != null, label + ": route available");
        check(handoff.ticket() != null && SESSION.equals(handoff.ticket().session())
            && handoff.ticket().expiresAtMs() == phone.mac.deadline, label + ": ticket is the one handed over");
        check(handoff.peer() != null && phone.registered() == 1, label + ": peer registered");
        check(phone.mac.phoneAccepted && phone.mac.macFinalSent && phone.mac.phoneFinalSeen
            && phone.mac.frameSent && phone.mac.ackReceived && phone.mac.ackMatches && phone.mac.failure == null,
            label + ": both final confirmations and the ack" + (phone.mac.failure == null ? ""
            : " (" + phone.mac.failure + ")"));
    }

    /** 核对交接失败的结果：已入库、路由不可用、没有异常。 */
    private static void expectUnavailable(Phone phone, PairingSession.Handoff handoff, String label)
            throws Exception {
        if (phone.mac.frame != Frame.HOLD) phone.mac.settle();
        check(!handoff.routeAvailable() && handoff.ticket() == null, label + ": route unavailable");
        check(handoff.peer() != null && phone.registered() == 1, label + ": pairing stays registered");
        check(phone.mac.macFinalSent && phone.mac.phoneFinalSeen && !phone.mac.ackReceived
            && phone.mac.failure == null, label + ": final confirmations exchanged, no ack" + (phone.mac.failure == null
            ? "" : " (" + phone.mac.failure + ")"));
    }

    // MARK: - 帧格式

    private static void parseTicket() {
        PairingSession.Ticket ticket = PairingSession.parseTicket(frame(SESSION, "1700000015000"));
        check(ticket != null && SESSION.equals(ticket.session()) && ticket.expiresAtMs() == 1700000015000L,
            "frame: valid ticket");
        check(PairingSession.parseTicket(frame(SESSION, "1")) != null, "frame: shortest deadline");
        PairingSession.Ticket largest = PairingSession.parseTicket(frame(SESSION, "9223372036854775807"));
        check(largest != null && largest.expiresAtMs() == Long.MAX_VALUE, "frame: largest deadline");

        byte[][] invalid = {
            null, new byte[0], utf8("x"), utf8("VCER1|"), utf8("VCER1|" + SESSION), utf8("VCER1|" + SESSION + "|"),
            utf8("VCER2|" + SESSION + "|1"), utf8("vcer1|" + SESSION + "|1"), utf8("VCER1" + SESSION + "|1"),
            utf8(" VCER1|" + SESSION + "|1"), frame(SESSION.toUpperCase(), "1"),
            frame(SESSION.substring(1), "1"), frame(SESSION + "0", "1"), frame(repeat("g", 64), "1"),
            frame(SESSION.substring(0, 63) + "A", "1"), frame(SESSION.substring(0, 32) + "|" + SESSION.substring(33), "1"),
            utf8("VCER1|" + SESSION.substring(0, 63) + "é|1"), frame(SESSION, ""), frame(SESSION, "0"),
            frame(SESSION, "0123"), frame(SESSION, "-5"), frame(SESSION, "+5"), frame(SESSION, "1.5"),
            frame(SESSION, "1e3"), frame(SESSION, " 5"), frame(SESSION, "5 "), frame(SESSION, "1700000015000 "),
            frame(SESSION, "12345678901234567890"), frame(SESSION, "9999999999999999999"),
            frame(SESSION, "1|2"), frame(SESSION, "1\n"), utf8("VCER1|" + SESSION + "|1x"),
            utf8("VCER1|" + SESSION + "|1" + SESSION), utf8("VCER1|" + SESSION + "|１"),
        };
        for (int index = 0; index < invalid.length; index++) {
            check(PairingSession.parseTicket(invalid[index]) == null, "frame: invalid " + index);
        }

        PairingSession.Ticket live = PairingSession.parseTicket(frame(SESSION, "1700000015000"));
        check(PairingSession.isLive(live, 1700000014999L), "frame: one millisecond left");
        check(!PairingSession.isLive(live, 1700000015000L), "frame: deadline is exclusive");
        check(PairingSession.isLive(live, 1700000000000L), "frame: full 15000 ms window");
        check(!PairingSession.isLive(live, 1699999999999L), "frame: beyond 15000 ms");
        check(!PairingSession.isLive(null, 1700000000000L) && !PairingSession.isLive(live, -1L)
            && !PairingSession.isLive(live, Long.MIN_VALUE), "frame: no ticket or invalid clock");
    }

    // MARK: - 双方确认后交接

    private static void bothOrders() throws Exception {
        // 对端先接受：监听线程读完 accept 后继续等，本机确认后对端的最终确认到达。
        Phone first = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            String[] seen = new String[1];
            PairingSession.Handoff handoff = first.enroll(code -> {
                seen[0] = code;
                Thread.sleep(150);
                return code;
            });
            expectDelivered(first, handoff, "handoff: peer accepts first");
            check(first.mac.code != null && first.mac.code.equals(seen[0]), "handoff: both sides show the same code");
            check(first.mac.macAccepted, "handoff: mac accepted before the phone confirmed");
        } finally {
            first.close();
        }

        // 本机先确认：监听线程先读 accept，再读紧随其后的最终确认。
        Phone after = new Phone(Confirm.ACCEPT_AFTER, FinalScript.FINAL, Frame.VALID, null, 15000L, 0L, 50);
        try {
            expectDelivered(after, after.enroll(code -> code), "handoff: phone confirms first");
        } finally {
            after.close();
        }

        // 最终确认之后、登记完成后帧才到：等待发生在入库之后。
        Phone delayed = new Phone(Confirm.ACCEPT_FIRST, FinalScript.FINAL, Frame.VALID, null, 15000L, 0L, 300);
        try {
            expectDelivered(delayed, delayed.enroll(code -> code), "handoff: frame arrives after registration");
        } finally {
            delayed.close();
        }

        // 连发两帧：只取第一帧，只确认第一帧。
        Phone twice = new Phone(Confirm.ACCEPT_FIRST, Frame.TWICE);
        try {
            expectDelivered(twice, twice.enroll(code -> code), "handoff: only the first frame is taken");
        } finally {
            twice.close();
        }

        // 重开记录文件后仍是同一条配对；路由来自帧，不是来自记录。
        Phone reopened = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            PairingSession.Handoff handoff = reopened.enroll(code -> code);
            List<TrustedPeers.Peer> list = new TrustedPeers(reopened.directory).list();
            check(list.size() == 1
                && list.get(0).fingerprintHex().equals(hex(DeviceKeyPublic.sha256(reopened.mac.key)))
                && list.get(0).name().equals("Computer") && !list.get(0).isRevoked(),
                "handoff: the reopened record holds the mac key");
            check(handoff.ticket() != null && handoff.ticket().session().equals(SESSION),
                "handoff: the ticket is the frame's session");
        } finally {
            reopened.close();
        }
    }

    private static void noFrame() throws Exception {
        // 最终确认之后对端直接关闭（没有登记服务）：配对已入库，路由不可用，不抛错，不回确认。
        Phone none = new Phone(Confirm.ACCEPT_FIRST, Frame.NONE);
        try {
            long start = System.nanoTime();
            PairingSession.Handoff handoff = none.enroll(code -> code);
            expectUnavailable(none, handoff, "no frame: peer closes after both confirmed");
            check((System.nanoTime() - start) / 1000000L < 2000, "no frame: returns promptly");
        } finally {
            none.close();
        }

        Phone dropped = new Phone(Confirm.ACCEPT_AFTER, Frame.NONE);
        try {
            expectUnavailable(dropped, dropped.enroll(code -> code), "no frame: phone confirmed first");
        } finally {
            dropped.close();
        }
    }

    private static void invalidFrames() throws Exception {
        byte[][] frames = {
            frame(SESSION.toUpperCase(), "1700000015000"), frame(SESSION.substring(1), "1700000015000"),
            frame(SESSION + "0", "1700000015000"), frame(repeat("g", 64), "1700000015000"),
            frame(SESSION, "0"), frame(SESSION, "01700000015000"), frame(SESSION, "-1"),
            frame(SESSION, "12345678901234567890"), utf8("VCER2|" + SESSION + "|1700000015000"),
            utf8("VCER1|" + SESSION + "|1700000015000x"), utf8("VCER1|" + SESSION + "1700000015000"),
            utf8("x"), utf8("VCER1|" + SESSION + "|1700000015000\n"),
        };
        for (int index = 0; index < frames.length; index++) {
            Phone phone = new Phone(Confirm.ACCEPT_FIRST, FinalScript.FINAL, Frame.CUSTOM, frames[index], 0L, 0L,
                0L);
            try {
                expectUnavailable(phone, phone.enroll(code -> code), "invalid frame " + index);
                check(phone.mac.frameSent, "invalid frame " + index + ": the frame reached the channel");
            } finally {
                phone.close();
            }
        }

        // 迟到的拒绝不是交接帧：按不合法帧处理，配对已入库、路由不可用、不回确认。
        Phone late = new Phone(Confirm.ACCEPT_FIRST, Frame.REJECT_THEN_VALID);
        try {
            expectUnavailable(late, late.enroll(code -> code), "invalid frame: a late reject is not a ticket");
        } finally {
            late.close();
        }
    }

    private static void deadlines() throws Exception {
        Object[][] cases = {
            {15000L, 0L, true, "full window"},
            {1L, 0L, true, "one millisecond"},
            {15001L, 0L, false, "beyond 15000 ms"},
            {0L, 0L, false, "deadline is now"},
            {-5L, 0L, false, "deadline already passed"},
            {15000L, 1L, false, "clock passed the deadline before the frame"},
        };
        for (Object[] item : cases) {
            Phone phone = new Phone(Confirm.ACCEPT_FIRST, FinalScript.FINAL, Frame.VALID, null, (Long) item[0],
                (Long) item[1], 0L);
            try {
                PairingSession.Handoff handoff = phone.enroll(code -> code);
                phone.mac.settle();
                boolean expected = (Boolean) item[2];
                check(handoff.routeAvailable() == expected, "deadline: " + item[3]);
                check(phone.registered() == 1, "deadline: " + item[3] + " stays registered");
                if (expected) {
                    check(handoff.ticket() != null && handoff.ticket().expiresAtMs() == phone.mac.deadline
                        && phone.mac.ackReceived && phone.mac.ackMatches,
                        "deadline: " + item[3] + " keeps the deadline and acknowledges");
                } else {
                    check(!phone.mac.ackReceived, "deadline: " + item[3] + " is not acknowledged");
                }
            } finally {
                phone.close();
            }
        }
    }

    private static void timeout() throws Exception {
        // 最终确认之后对端既不发帧也不关闭：登记成功后最多等一个上限（12 秒）就返回，路由不可用。
        // 传输层的读超时设得比它长，确保先到的是手机的等待上限。
        Phone phone = new Phone(Confirm.ACCEPT_FIRST, Frame.HOLD);
        try {
            long start = System.nanoTime();
            PairingSession.Handoff handoff = phone.enroll(code -> code,
                (int) PairingSession.HANDOFF_TIMEOUT_MS + 18000, null);
            long elapsed = (System.nanoTime() - start) / 1000000L;
            expectUnavailable(phone, handoff, "timeout: no frame and no close");
            check(elapsed >= PairingSession.HANDOFF_TIMEOUT_MS - 500
                && elapsed < PairingSession.HANDOFF_TIMEOUT_MS + 4000, "timeout: the wait is bounded");
            check(!phone.mac.frameSent, "timeout: no frame was sent");
        } finally {
            phone.close();
        }
    }

    // MARK: - 确认阶段保持不变

    private static void confirmationPhase() throws Exception {
        // 对端在提示期间拒绝、断开，或先接受再断开：立即结束、取消提示、不登记、不读帧。
        for (Confirm confirm : new Confirm[] {Confirm.REJECT, Confirm.CLOSE, Confirm.ACCEPT_THEN_CLOSE}) {
            Phone phone = new Phone(confirm, Frame.VALID);
            try {
                boolean[] cancelled = {false};
                long start = System.nanoTime();
                expectThrown(confirm == Confirm.REJECT ? "PairingException" : "IOException",
                    "confirm phase: " + confirm, () -> phone.enroll(code -> {
                        try {
                            Thread.sleep(30000);
                        } catch (InterruptedException interrupted) {
                            cancelled[0] = true;
                            throw interrupted;
                        }
                        throw new AssertionError("prompt was not cancelled");
                    }));
                long elapsed = (System.nanoTime() - start) / 1000000L;
                check(cancelled[0], "confirm phase: " + confirm + " cancels the prompt");
                check(elapsed < 2000, "confirm phase: " + confirm + " exits within two seconds");
                check(phone.registered() == 0 && !phone.mac.frameSent && !phone.mac.phoneAccepted,
                    "confirm phase: " + confirm + " registers nothing");
            } finally {
                phone.close();
            }
        }

        // 对端在提示出现之前已经拒绝：仍然调用一次 decide，随后立即结束。
        Phone early = new Phone(Confirm.REJECT, Frame.VALID);
        try {
            boolean[] prompted = {false};
            long start = System.nanoTime();
            expectThrown("PairingException", "confirm phase: rejected before the prompt", () -> early.enroll(code -> {
                prompted[0] = true;
                Thread.sleep(30000);
                return code;
            }));
            check(prompted[0] && (System.nanoTime() - start) / 1000000L < 2000 && early.registered() == 0,
                "confirm phase: early reject still cancels within two seconds");
        } finally {
            early.close();
        }

        // 本机拒绝：对端收到拒绝，不登记，不交接。
        Phone declined = new Phone(Confirm.ACCEPT_AFTER, Frame.VALID);
        try {
            expectThrown("IOException", "confirm phase: phone declines", () -> declined.enroll(code -> null));
            declined.mac.settle();
            check(declined.mac.phoneRejected && declined.registered() == 0 && !declined.mac.frameSent
                && declined.mac.failure == null, "confirm phase: decline reaches the peer and registers nothing");
        } finally {
            declined.close();
        }

        // 核对码输错：本次握手结束，不登记。
        Phone wrong = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            expectThrown("PairingException", "confirm phase: wrong code",
                () -> wrong.enroll(code -> code.equals("000000") ? "000001" : "000000"));
            wrong.mac.settle();
            check(!wrong.mac.phoneAccepted && wrong.registered() == 0 && wrong.mac.failure == null,
                "confirm phase: wrong code registers nothing");
        } finally {
            wrong.close();
        }

        // 配对通道本身失败（端口无人监听）：不登记。
        Phone refused = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            int port = refused.mac.port();
            refused.mac.close();
            expectThrown("IOException", "confirm phase: connection refused", () -> PairingSession.runWithEnrollment(
                PairingTransport.loopbackForTest(1000, 1000, 1000), refused.mac.invitation, port, refused.key,
                refused.peers, "Computer", null, code -> code, refused.clock));
            check(refused.registered() == 0, "confirm phase: refused connection registers nothing");
        } finally {
            refused.close();
        }
    }

    // MARK: - 最终确认

    private static void finalConfirmation() throws Exception {
        // 两条 accept 之后对端先发合法拒绝：交给状态机并拒绝，不入库，两秒内结束。
        Phone refused = new Phone(Confirm.ACCEPT_FIRST, FinalScript.REJECT, Frame.VALID);
        try {
            long start = System.nanoTime();
            expectThrown("PairingException", "final: reject after accept", () -> refused.enroll(code -> code));
            refused.mac.settle();
            check((System.nanoTime() - start) / 1000000L < 2000 && refused.registered() == 0
                && !refused.mac.frameSent && refused.mac.failure == null,
                "final: reject after accept registers nothing within two seconds");
        } finally {
            refused.close();
        }

        // 确认帧用别的钥匙签、签在错误输入上、前缀不对、根本不是签名：不入库，不读交接帧。
        Object[][] invalid = {
            {FinalScript.OTHER_KEY, "IOException"},
            {FinalScript.WRONG_INPUT, "IOException"},
            {FinalScript.WRONG_PREFIX, "PairingException"},
            {FinalScript.GARBAGE, "IOException"},
        };
        for (Object[] item : invalid) {
            FinalScript script = (FinalScript) item[0];
            Phone phone = new Phone(Confirm.ACCEPT_FIRST, script, Frame.VALID);
            try {
                expectThrown((String) item[1], "final: " + script, () -> phone.enroll(code -> code));
                phone.mac.settle();
                check(phone.registered() == 0 && !phone.mac.frameSent && phone.mac.failure == null,
                    "final: " + script + " registers nothing");
            } finally {
                phone.close();
            }
        }

        // 旧端：两条 accept 之后直接关闭，没有确认帧。不入库，不做缺确认降级。
        Phone legacy = new Phone(Confirm.ACCEPT_FIRST, FinalScript.CLOSE, Frame.VALID);
        try {
            long start = System.nanoTime();
            expectThrown("IOException", "final: old peer closes", () -> legacy.enroll(code -> code));
            check((System.nanoTime() - start) / 1000000L < 2000 && legacy.registered() == 0,
                "final: a peer without confirmation registers nothing");
        } finally {
            legacy.close();
        }

        // 对端不发确认也不关闭：等待有上限，超时后不入库。
        Phone silent = new Phone(Confirm.ACCEPT_FIRST, FinalScript.HOLD, Frame.VALID);
        try {
            long start = System.nanoTime();
            expectThrown("IOException", "final: no confirmation", () -> silent.enroll(code -> code));
            long elapsed = (System.nanoTime() - start) / 1000000L;
            check(elapsed >= PairingSession.FINAL_TIMEOUT_MS - 500 && elapsed < PairingSession.FINAL_TIMEOUT_MS + 4000,
                "final: the wait for confirmation is bounded");
            check(silent.registered() == 0 && !silent.mac.frameSent, "final: timeout registers nothing");
        } finally {
            silent.close();
        }

        // 合法确认之后对端再发拒绝：配对已入库；登记流程里它不是交接帧，路由不可用、不回确认。
        Phone late = new Phone(Confirm.ACCEPT_FIRST, FinalScript.FINAL_THEN_REJECT, Frame.VALID);
        try {
            expectUnavailable(late, late.enroll(code -> code), "final: reject after the final confirmation");
        } finally {
            late.close();
        }

        // 宿主在等最终确认时打断：不入库。
        Phone interrupted = new Phone(Confirm.ACCEPT_FIRST, FinalScript.HOLD, Frame.VALID);
        try {
            String[] kind = {null};
            Thread thread = new Thread(() -> {
                try {
                    interrupted.enroll(code -> code);
                } catch (Exception error) {
                    kind[0] = error.getClass().getSimpleName();
                }
            }, "final-interrupted");
            thread.setDaemon(true);
            thread.start();
            long deadline = System.nanoTime() + 10000000000L;
            while (!interrupted.mac.phoneAccepted && System.nanoTime() < deadline) Thread.sleep(10);
            Thread.sleep(200);
            thread.interrupt();
            thread.join(10000);
            check("InterruptedException".equals(kind[0]) && interrupted.registered() == 0,
                "final: host interrupt during the wait registers nothing");
        } finally {
            interrupted.close();
        }
    }

    // MARK: - 显式重配

    private static void repair() throws Exception {
        Phone phone = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            DeviceKeyPublic macKey = DeviceKeyPublic.parse(phone.mac.key);
            phone.peers.pair(macKey, "Old", NOW - 10000);
            phone.peers.revoke(macKey, NOW - 5000);
            PairingSession.Handoff handoff = phone.enroll(code -> code, 5000, macKey);
            expectDelivered(phone, handoff, "repair: explicit repair with a ticket");
            TrustedPeers.Peer record = new TrustedPeers(phone.directory).find(macKey);
            check(record != null && !record.isRevoked() && record.pairedAtMs() >= NOW - 5000,
                "repair: the record is active again");
        } finally {
            phone.close();
        }

        // 固定的对端公钥与 invite 里的不一致：握手不成立，不登记。
        Phone mismatched = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            DeviceKeyPublic other = DeviceKeyPublic.parse(x963((ECPublicKey) softwareKey().getPublic()));
            expectThrown("PairingException", "repair: pinned key mismatch",
                () -> mismatched.enroll(code -> code, 5000, other));
            check(mismatched.registered() == 0 && !mismatched.mac.frameSent, "repair: mismatch registers nothing");
        } finally {
            mismatched.close();
        }
    }

    // MARK: - 旧接口不变

    private static void oldRunUnchanged() throws Exception {
        // 普通 run：两条 accept 之后还要双方最终确认才登记；不读交接帧、不发交接确认。
        Phone phone = new Phone(Confirm.ACCEPT_FIRST, Frame.NONE);
        try {
            TrustedPeers.Peer peer = PairingSession.run(PairingTransport.loopbackForTest(3000, 5000, 5000),
                phone.mac.invitation, phone.mac.port(), phone.key, phone.peers, "Computer", null, code -> code);
            phone.mac.settle();
            check(peer != null && phone.registered() == 1 && phone.mac.phoneAccepted && phone.mac.macFinalSent
                && phone.mac.phoneFinalSeen && !phone.mac.ackReceived && phone.mac.failure == null,
                "old run: registers after both final confirmations");
        } finally {
            phone.close();
        }

        // 普通 run：accept 之后对端先发合法拒绝，不入库。
        Phone refused = new Phone(Confirm.ACCEPT_FIRST, FinalScript.REJECT, Frame.NONE);
        try {
            expectThrown("PairingException", "old run: reject after accept", () -> PairingSession.run(
                PairingTransport.loopbackForTest(3000, 5000, 5000), refused.mac.invitation, refused.mac.port(),
                refused.key, refused.peers, "Computer", null, code -> code));
            check(refused.registered() == 0, "old run: reject after accept registers nothing");
        } finally {
            refused.close();
        }

        // 普通 run：旧端没有确认帧就关闭，不入库。
        Phone legacy = new Phone(Confirm.ACCEPT_FIRST, FinalScript.CLOSE, Frame.NONE);
        try {
            expectThrown("IOException", "old run: old peer closes", () -> PairingSession.run(
                PairingTransport.loopbackForTest(3000, 5000, 5000), legacy.mac.invitation, legacy.mac.port(),
                legacy.key, legacy.peers, "Computer", null, code -> code));
            check(legacy.registered() == 0, "old run: a peer without confirmation registers nothing");
        } finally {
            legacy.close();
        }

        Phone rejected = new Phone(Confirm.REJECT, Frame.VALID);
        try {
            long start = System.nanoTime();
            expectThrown("PairingException", "old run: peer rejects", () -> PairingSession.run(
                PairingTransport.loopbackForTest(3000, 5000, 5000), rejected.mac.invitation, rejected.mac.port(),
                rejected.key, rejected.peers, "Computer", null, code -> {
                    try {
                        Thread.sleep(30000);
                    } catch (InterruptedException interrupted) {
                        throw interrupted;
                    }
                    return code;
                }));
            check((System.nanoTime() - start) / 1000000L < 2000 && rejected.registered() == 0,
                "old run: still exits within two seconds");
        } finally {
            rejected.close();
        }

        Phone declined = new Phone(Confirm.ACCEPT_AFTER, Frame.VALID);
        try {
            expectThrown("IOException", "old run: phone declines", () -> PairingSession.run(
                PairingTransport.loopbackForTest(3000, 5000, 5000), declined.mac.invitation, declined.mac.port(),
                declined.key, declined.peers, "Computer", null, code -> null));
            declined.mac.settle();
            check(declined.mac.phoneRejected && declined.registered() == 0 && declined.mac.failure == null,
                "old run: decline registers nothing");
        } finally {
            declined.close();
        }
    }

    // MARK: - 登记失败

    private static void registrationFailure() throws Exception {
        // 对端已在记录里且未撤销：最终确认之后登记失败并抛错，不等待交接帧，记录不变。
        Phone phone = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            phone.peers.pair(DeviceKeyPublic.parse(phone.mac.key), "Existing", NOW - 10000);
            long start = System.nanoTime();
            expectThrown("TrustedPeersException", "registration: already paired", () -> phone.enroll(code -> code));
            check((System.nanoTime() - start) / 1000000L < 2000, "registration: fails without waiting for a frame");
            TrustedPeers.Peer record = new TrustedPeers(phone.directory).list().get(0);
            check(phone.registered() == 1 && record.name().equals("Existing") && record.pairedAtMs() == NOW - 10000,
                "registration: the existing record is untouched");
        } finally {
            phone.close();
        }
    }

    // MARK: - 不泄露

    private static void secrecy() throws Exception {
        Phone delivered = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            PairingSession.Handoff handoff = delivered.enroll(code -> code);
            String[] texts = {handoff.toString(), handoff.ticket().toString(), handoff.peer().toString()};
            for (String text : texts) {
                check(!text.contains(SESSION) && !text.contains(hex(delivered.mac.key))
                    && !text.contains(hex(DeviceKeyPublic.sha256(delivered.mac.key)))
                    && !text.contains(delivered.mac.invitation), "secrecy: text omits session, key and invitation");
            }
            check("Handoff[registered, route=available]".equals(handoff.toString()), "secrecy: handoff text");
            check(("Ticket[expiresAt=" + delivered.mac.deadline + "]").equals(handoff.ticket().toString()),
                "secrecy: ticket text");
        } finally {
            delivered.close();
        }

        Phone unavailable = new Phone(Confirm.ACCEPT_FIRST, Frame.NONE);
        try {
            check("Handoff[registered, route=unavailable]".equals(unavailable.enroll(code -> code).toString()),
                "secrecy: unavailable handoff text");
        } finally {
            unavailable.close();
        }

        Phone declined = new Phone(Confirm.ACCEPT_FIRST, Frame.VALID);
        try {
            boolean[] clean = {true};
            try {
                declined.enroll(code -> null);
            } catch (Exception error) {
                declined.mac.settle();
                String message = String.valueOf(error.getMessage());
                String macCode = declined.mac.code;
                clean[0] = !message.contains(SESSION) && (macCode == null || !message.contains(macCode))
                    && !message.contains(declined.mac.invitation) && !message.contains("VCP2");
            }
            check(clean[0], "secrecy: failure text carries no session, code or invitation");
        } finally {
            declined.close();
        }
    }
}
