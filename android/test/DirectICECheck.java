package com.lortzing.videocall;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

// N04 直连 ICE 策略的合成单元测试：只用文档地址和示例域名，不触网、不做地址解析、不读任何文件。
//
// 默认模式运行全部自检，输出通过与失败计数，有失败时退出码为 1。
// --pipe 模式从 stdin 逐行读取 "kind 空格 base64(UTF8) [空格 base64(UTF8)]"，
// kind 为 candidate、sdp 或 pair（pair 为本端和远端两条候选全文），
// 每个输入行向 stdout 输出一行 ok 或 reject。格式错误或无法解码的行也输出 reject，保持逐行对应。
// 任何情况下都不输出输入内容。

public final class DirectICECheck {
    private static final String HOST = "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host";
    private static final String SRFLX = "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 54321";
    private static final String PRFLX = "candidate:3 1 udp 1845501695 203.0.113.8 40001 typ prflx raddr 192.0.2.10 rport 54321";

    private static int passed;
    private static int failed;

    private DirectICECheck() {
    }

    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            if (arg.equals("--pipe")) {
                pipe();
                return;
            }
        }
        candidates();
        structure();
        addresses();
        sizes();
        fixedErrors();
        sdpChecks();
        remoteCandidates();
        sdpLimits();
        selectedPair();
        selectedPairTexts();
        System.out.println("DirectICE checks: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // MARK: - --pipe

    private static void pipe() throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8));
        String line;
        while ((line = reader.readLine()) != null) {
            writer.write(judge(line) ? "ok" : "reject");
            writer.newLine();
        }
        writer.flush();
    }

    /** 一行输入的判定。内部错误也只记为 reject，错误信息不输出。 */
    private static boolean judge(String line) {
        try {
            String[] parts = line.split(" ", -1);
            String kind = parts[0];
            if (parts.length == 2 && kind.equals("candidate")) {
                return DirectICE.assertDirectCandidate(decode(parts[1]));
            }
            if (parts.length == 2 && kind.equals("sdp")) {
                return DirectICE.assertDirectSDP(decode(parts[1]));
            }
            if (parts.length == 3 && kind.equals("pair")) {
                return DirectICE.assertDirectPairCandidates(decode(parts[1]), decode(parts[2]));
            }
            return false;
        } catch (DirectICE.Rejected rejected) {
            return false;
        } catch (RuntimeException error) {
            System.err.println("DirectICECheck: malformed line or internal failure");
            return false;
        }
    }

    private static String decode(String base64) {
        return new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8);
    }

    // MARK: - 断言与工具

    private interface Call {
        void run();
    }

    private static void check(boolean condition, String label) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label);
        }
    }

    private static void accepts(String text, String type, String label) {
        try {
            String actual = DirectICE.checkCandidate(text);
            check(actual.equals(type), label + ": expected type " + type + ", got " + actual);
        } catch (DirectICE.Rejected error) {
            check(false, label + ": expected " + type + ", got " + error.code());
        }
    }

    private static void acceptsSDP(String sdp, String label) {
        try {
            check(DirectICE.assertDirectSDP(sdp), label + ": expected true");
        } catch (DirectICE.Rejected error) {
            check(false, label + ": expected accept, got " + error.code());
        }
    }

    private static void rejects(String code, String input, Call body, String label) {
        try {
            body.run();
            check(false, label + ": expected " + code + ", nothing thrown");
        } catch (DirectICE.Rejected error) {
            check(error.code().equals(code), label + ": expected " + code + ", got " + error.code());
            check(error.getMessage().equals("ice-policy: " + code), label + ": fixed message");
            check(error.getCause() == null, label + ": no cause");
            String fixed = "ice-policy: " + code;
            // "relay" 这类短词本身是固定代码的一部分。
            if (input != null && input.length() > 0 && !fixed.contains(input)) {
                check(!error.getMessage().contains(input), label + ": message carries input");
                check(!error.code().contains(input), label + ": code carries input");
                check(!stack(error).contains(input), label + ": stack carries input");
            }
        }
    }

    private static void rejectsCandidate(String code, String input, String label) {
        rejects(code, input, new Call() {
            @Override
            public void run() {
                DirectICE.assertDirectCandidate(input);
            }
        }, label);
    }

    private static void rejectsSDP(String code, String input, String label) {
        rejects(code, input, new Call() {
            @Override
            public void run() {
                DirectICE.assertDirectSDP(input);
            }
        }, label);
    }

    private static String stack(Throwable error) {
        StringWriter writer = new StringWriter();
        error.printStackTrace(new PrintWriter(writer));
        return writer.toString();
    }

    private static String repeat(char value, int count) {
        StringBuilder builder = new StringBuilder(count);
        for (int i = 0; i < count; i++) builder.append(value);
        return builder.toString();
    }

    private static String repeat(String value, int count) {
        StringBuilder builder = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) builder.append(value);
        return builder.toString();
    }

    private static String relay() {
        return relay("relay");
    }

    private static String relay(String type) {
        return "candidate:4 1 udp 41886207 203.0.113.9 3478 typ " + type + " raddr 192.0.2.10 rport 54321";
    }

    private static String host(String port) {
        return "candidate:1 1 udp 2122260223 192.0.2.10 " + port + " typ host";
    }

    private static String withField(int index, String value) {
        String[] tokens = HOST.substring(10).split(" ", -1);
        tokens[index] = value;
        StringBuilder builder = new StringBuilder("candidate:");
        for (int i = 0; i < tokens.length; i++) {
            if (i > 0) builder.append(' ');
            builder.append(tokens[i]);
        }
        return builder.toString();
    }

    private static String sdp(String... lines) {
        StringBuilder builder = new StringBuilder("v=0\r\no=- 1 2 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n"
            + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n"
            + "a=ice-ufrag:AbC1\r\na=ice-pwd:0123456789abcdef0123456789abcdef\r\n");
        for (String line : lines) builder.append(line).append("\r\n");
        return builder.toString();
    }

    private static String join(String separator, String[] values) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < values.length; i++) {
            if (i > 0) builder.append(separator);
            builder.append(values[i]);
        }
        return builder.toString();
    }

    // MARK: - 候选

    private static void candidates() {
        String[][] valid = {
            {HOST, "host"},
            {"1 1 udp 2122260223 192.0.2.10 54321 typ host", "host"},
            {"candidate:abc+/9 2 udp 1686052607 2001:db8::1 9 typ srflx raddr 2001:db8::2 rport 9", "srflx"},
            {"candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype passive", "host"},
            {"candidate:3 1 udp 1845501695 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0 generation 0 ufrag AbC1 network-id 1 network-cost 10", "srflx"},
            {"candidate:3 1 tcp 1845501695 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 0 tcptype so", "srflx"},
            {PRFLX, "prflx"},
            {"candidate:5 1 udp 2122260223 9f3a1c2e-1111-2222-3333-444455556666.local 54321 typ host", "host"},
            {"candidate:5 1 udp 2122260223 host.example.test 54321 typ host", "host"},
            {"candidate:6 256 udp 2147483647 192.0.2.10 65535 typ host ufrag 1234", "host"},
            {"candidate:6 1 udp 1 ::1 1 typ host", "host"},
            {"candidate:6 1 udp 1 ::ffff:192.0.2.10 1 typ host", "host"},
            {"candidate:" + repeat('a', 32) + " 1 udp 1 192.0.2.10 1 typ host generation 4294967295 ufrag " + repeat('b', 256), "host"},
            {"candidate:6 1 udp 1 192.0.2.10 1 typ host ufrag abcd network-id 9999999999999999 network-cost 0", "host"},
        };
        for (int i = 0; i < valid.length; i++) {
            accepts(valid[i][0], valid[i][1], "accepts candidate #" + i);
            accepts(valid[i][0], valid[i][1], "assertDirectCandidate #" + i);
        }
        for (String type : new String[] {"relay", "RELAY", "Relay", "rElAy"}) {
            rejectsCandidate("relay-not-allowed", relay(type), "relay case");
        }
        for (String type : new String[] {"foo", "HOST", "Host", "srflx2", "relayx", "host."}) {
            rejectsCandidate("type-not-allowed", "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ " + type, "other type");
        }
        rejectsCandidate("duplicate-attribute", HOST + " typ relay", "repeated typ relay");
        rejectsCandidate("duplicate-attribute", HOST + " typ host", "repeated typ host");
        rejectsCandidate("duplicate-attribute", HOST + " typ srflx", "repeated typ srflx");
        rejectsCandidate("unknown-attribute", HOST + " relay 1", "relay attribute");
        rejectsCandidate("invalid-field", HOST + " raddr relay.example.test rport 1 tcptype relay", "relay tcptype");
    }

    private static void structure() {
        String[] breaks = {"\n", "\r\n", "\r", "\u000b", "\f", "\u0085", " ", " "};
        for (String brk : breaks) {
            rejectsCandidate("line-break", HOST + brk + "a=" + relay(), "break then relay");
            rejectsCandidate("line-break", HOST + brk, "trailing break");
            rejectsCandidate("line-break", brk + HOST, "leading break");
        }
        for (String bad : new String[] {"\0", "\t", "\u007f", "é"}) {
            rejectsCandidate("invalid-character", HOST + bad, "trailing bad character");
            rejectsCandidate("invalid-character", "candidate:1 1" + bad + "udp 2122260223 192.0.2.10 54321 typ host", "inner bad character");
        }
        for (String port : new String[] {"1", "65535"}) accepts(host(port), "host", "port " + port);
        for (String port : new String[] {"0", "65536", "99999", "123456", "-1", "+1", "12a", "01", "1.5", "0x10"}) {
            rejectsCandidate("invalid-field", host(port), "bad port");
        }
        rejectsCandidate("invalid-character", host("５４３２１"), "fullwidth port");
        rejectsCandidate("invalid-structure", host(""), "empty port");
        for (String port : new String[] {"65536", "123456", "-1", "x"}) {
            rejectsCandidate("invalid-field", "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport " + port, "bad rport");
        }
        accepts("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0", "srflx", "zero rport");
        for (String value : new String[] {"0", "257", "1000", "01", "a", "-1", "+1", "1.0"}) {
            rejectsCandidate("invalid-field", withField(1, value), "bad component");
        }
        for (String value : new String[] {"0", "2147483648", "12345678901", "-1", "x", "1e3"}) {
            rejectsCandidate("invalid-field", withField(3, value), "bad priority");
        }
        for (String value : new String[] {repeat('a', 33), "a-b", "a:b", "a.b"}) {
            rejectsCandidate("invalid-field", withField(0, value), "bad foundation");
        }
        for (String value : new String[] {"UDP", "Udp", "sctp", "SCTP", "udp,"}) {
            rejectsCandidate("invalid-field", withField(2, value), "bad transport");
        }
        for (int index = 0; index < 4; index++) {
            rejectsCandidate("invalid-structure", withField(index, ""), "empty fixed field");
        }
        rejectsCandidate("invalid-field", HOST + " generation 4294967296", "generation overflow");
        rejectsCandidate("invalid-field", HOST + " generation x", "generation text");
        rejectsCandidate("invalid-field", HOST + " network-id " + repeat('9', 17), "network-id length");
        rejectsCandidate("invalid-field", HOST + " network-cost -1", "network-cost sign");
        for (String value : new String[] {"abc", repeat('a', 257), "ab-cd"}) {
            rejectsCandidate("invalid-field", HOST + " ufrag " + value, "bad ufrag");
        }
        String[] bad = {
            "candidate:",
            " " + HOST,
            HOST + " ",
            HOST + "  generation 0",
            "candidate:1  1 udp 2122260223 192.0.2.10 54321 typ host",
            "candidate:1 1 udp 2122260223 host .test 54321 typ host",
            HOST + " generation",
            HOST + " generation 0 ufrag",
            "candidate:1 1 udp 2122260223 192.0.2.10 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 TYP host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 generation 0 typ host",
            HOST + " generation 0 ufrag abcd extra",
        };
        for (String text : bad) rejectsCandidate("invalid-structure", text, "malformed structure");
        for (String text : new String[] {
            "candidate:candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host",
            "a=" + HOST,
            "a=candidate:" + HOST,
        }) {
            rejectsCandidate("invalid-field", text, "prefixed candidate");
        }
        for (String extra : new String[] {
            "foo bar", "__proto__ x", "constructor x", "toString x",
            "rAddr 192.0.2.1 rport 1", "raddr 192.0.2.1 rport 1 relay 1",
        }) {
            rejectsCandidate("unknown-attribute", HOST + " " + extra, "unknown attribute");
        }
        for (String extra : new String[] {
            "generation 0 generation 1", "ufrag abcd ufrag efgh", "raddr 192.0.2.1 rport 1 raddr 192.0.2.2 rport 2",
        }) {
            rejectsCandidate("duplicate-attribute", HOST + " " + extra, "repeated attribute");
        }
        rejectsCandidate("invalid-field", HOST + " raddr 192.0.2.11 rport 1", "host with base");
        rejectsCandidate("invalid-field", HOST + " raddr 192.0.2.11", "host with raddr");
        rejectsCandidate("invalid-field", HOST + " rport 1", "host with rport");
        rejectsCandidate("invalid-field", "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx", "srflx without base");
        rejectsCandidate("invalid-field", "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10", "srflx without rport");
        rejectsCandidate("invalid-field", "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx rport 1", "prflx without raddr");
        rejectsCandidate("invalid-field", "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx", "prflx without base");
        rejectsCandidate("invalid-field", HOST + " tcptype active", "udp with tcptype");
        rejectsCandidate("invalid-structure", "candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype ", "empty tcptype");
        for (String value : new String[] {"act", "ACTIVE", "relay"}) {
            rejectsCandidate("invalid-field", "candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype " + value, "bad tcptype");
        }
    }

    private static void addresses() {
        String[] bad = {
            "192.0.2.999", "192.0.2", "1.2.3.4.5", "192.0.2.01", "0x7f.1", "2001:db8:::1", "fe80::1%en0", "::1%lo0",
            "host..test", "-bad.test", "bad-.test", "localhost", "host.example.test.", "a_b.test", "host.1",
            repeat('x', 64) + ".test", "host.example.test:54321", "[2001:db8::1]",
        };
        for (String address : bad) {
            rejectsCandidate("invalid-field", "candidate:1 1 udp 2122260223 " + address + " 54321 typ host", "bad address");
            rejectsCandidate("invalid-field", "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ srflx raddr " + address + " rport 1", "bad raddr");
        }
        String[] good = {
            "0.0.0.0", "255.255.255.255", "192.0.2.10", "::", "::1", "2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001",
            "::ffff:192.0.2.10", "::192.0.2.10", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "fe80::1",
            "a.b", "a-b.c-d.test", "9f3a1c2e-1111-2222-3333-444455556666.local", repeat('x', 63) + ".test",
        };
        for (String address : good) {
            accepts("candidate:1 1 udp 2122260223 " + address + " 54321 typ host", "host", "good address");
        }
    }

    private static void sizes() {
        rejectsCandidate("invalid-input", null, "null candidate");
        rejectsCandidate("invalid-input", "", "empty candidate");
        rejectsCandidate("too-large", repeat('a', 1025), "oversized candidate");
        rejectsCandidate("invalid-structure", repeat('a', 1024), "largest candidate");
        rejectsCandidate("invalid-character", HOST + " " + repeat('é', 480), "large non-ascii candidate");
        rejectsCandidate("too-large", HOST + " " + repeat('é', 485), "oversized non-ascii candidate");
        rejectsCandidate("too-large", HOST + repeat('é', 486), "oversized mixed candidate");
    }

    private static void fixedErrors() {
        String marker = "MARKER-7f3a9c";
        String[] samples = {
            "candidate:" + marker + " 1 udp 2122260223 192.0.2.10 54321 typ relay raddr 192.0.2.10 rport 1",
            "candidate:1 1 udp 2122260223 " + marker + "..test 54321 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 " + marker + " typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host " + marker + " x",
        };
        List<String> messages = new ArrayList<String>();
        for (String input : samples) {
            collect(messages, input, new Call() {
                @Override
                public void run() {
                    DirectICE.assertDirectCandidate(input);
                }
            });
            collect(messages, "v=0\r\na=" + input + "\r\n", new Call() {
                @Override
                public void run() {
                    DirectICE.assertDirectSDP("v=0\r\na=" + input + "\r\n");
                }
            });
        }
        final String oversized = repeat(marker, 300);
        collect(messages, oversized, new Call() {
            @Override
            public void run() {
                DirectICE.assertDirectCandidate(oversized);
            }
        });
        final String huge = "a=" + repeat(marker, 65537);
        collect(messages, huge, new Call() {
            @Override
            public void run() {
                DirectICE.assertDirectSDP(huge);
            }
        });
        String[][] pairs = {{marker, "host"}, {"host", marker}, {"host", "relay"}};
        for (final String[] pair : pairs) {
            collect(messages, marker, new Call() {
                @Override
                public void run() {
                    DirectICE.assertDirectPair(pair[0], pair[1]);
                }
            });
        }
        String[] expected = {
            "ice-policy: invalid-field", "ice-policy: relay-not-allowed", "ice-policy: sdp-too-large",
            "ice-policy: too-large", "ice-policy: type-not-allowed", "ice-policy: unknown-attribute",
        };
        for (String message : expected) {
            check(messages.contains(message), "fixed error " + message);
        }
        check(messages.size() == expected.length, "fixed error set: " + messages.size());
    }

    private static void collect(List<String> messages, final String input, Call body) {
        try {
            body.run();
            check(false, "fixed error: nothing thrown");
        } catch (DirectICE.Rejected error) {
            boolean ok = error.getMessage().matches("^ice-policy: [a-z-]+$") && error.code().matches("^[a-z-]+$")
                && !error.getMessage().contains(input) && !error.code().contains(input) && !stack(error).contains(input);
            check(ok, "fixed error: message or stack carries input");
            if (!messages.contains(error.getMessage())) messages.add(error.getMessage());
        }
    }

    // MARK: - SDP

    private static void sdpChecks() {
        acceptsSDP(sdp(), "empty sdp");
        acceptsSDP(sdp("a=end-of-candidates"), "end-of-candidates");
        acceptsSDP(sdp("a=remote-candidates:1 192.0.2.10 54321 2 2001:db8::1 54322"), "remote-candidates");
        acceptsSDP(sdp("a=" + HOST, "a=" + SRFLX, "a=" + PRFLX), "three direct candidates");
        acceptsSDP(sdp("m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=" + HOST, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=" + SRFLX), "two media sections");
        acceptsSDP(join("\n", new String[] {"v=0", "a=" + HOST, "a=" + SRFLX, ""}), "lf line endings");
        acceptsSDP(join("\r", new String[] {"v=0", "a=" + HOST, "a=" + SRFLX, ""}), "cr line endings");
        for (String type : new String[] {"relay", "RELAY", "Relay"}) {
            String line = "a=" + relay(type);
            rejectsSDP("relay-not-allowed", sdp(line), "relay sdp");
            rejectsSDP("relay-not-allowed", sdp("a=" + HOST, line), "relay after host");
            rejectsSDP("relay-not-allowed", sdp("a=" + HOST, "m=video 9 UDP/TLS/RTP/SAVPF 96", line), "relay in second section");
            rejectsSDP("relay-not-allowed", "v=0\r\na=" + HOST + "\r\n" + line, "relay crlf");
            rejectsSDP("relay-not-allowed", "v=0\r\na=" + HOST + "\n" + line, "relay lf");
            rejectsSDP("relay-not-allowed", "v=0\r\na=" + HOST + "\r" + line, "relay cr");
            rejectsSDP("relay-not-allowed", "v=0\r\na=" + HOST + "\r\na=" + SRFLX + "\r\n" + line, "relay after srflx");
        }
        rejectsSDP("invalid-structure", sdp(HOST), "bare candidate line");
        rejectsSDP("invalid-structure", sdp(" a=" + HOST), "leading space");
        rejectsSDP("invalid-structure", sdp("a= " + HOST), "space after equals");
        rejectsSDP("invalid-structure", sdp("a = " + HOST), "spaces around equals");
        rejectsSDP("invalid-structure", sdp("A=" + HOST), "uppercase A");
        rejectsSDP("invalid-structure", sdp("a=CANDIDATE:1 1 udp 2122260223 192.0.2.10 54321 typ host"), "uppercase name");
        rejectsSDP("invalid-structure", sdp("a=candidate :1 1 udp 2122260223 192.0.2.10 54321 typ host"), "space before colon");
        rejectsSDP("invalid-structure", sdp("a=candidate:"), "empty candidate line");
        rejectsSDP("invalid-structure", sdp("a=" + HOST + " "), "trailing space");
        rejectsSDP("duplicate-attribute", sdp("a=" + HOST + " typ relay"), "repeated typ");
        rejectsSDP("invalid-structure", sdp("a=candidate:" + repeat('x', 1014)), "largest candidate line");
        rejectsSDP("too-large", sdp("a=candidate:" + repeat('x', 1015)), "oversized candidate line");
        rejectsSDP("invalid-character", sdp("a=" + HOST + "\0"), "nul in sdp");
        rejectsSDP("invalid-character", sdp("a=" + HOST + " " + "a=" + relay()), "line separator in sdp");
        rejectsSDP("invalid-character", sdp("s=café"), "non-ascii in sdp");
        rejectsSDP("invalid-character", sdp("a=ice-ufrag:Ab\tC1"), "tab in sdp");
        rejectsSDP("sdp-too-large", "a=" + repeat('x', 65537), "oversized sdp");
        acceptsSDP("a=" + repeat('x', 65534), "largest sdp");
        rejectsSDP("invalid-input", null, "null sdp");
        rejectsSDP("invalid-input", "", "empty sdp");
    }

    private static void remoteCandidates() {
        for (String line : new String[] {
            "a=remote-candidates:",
            "a=remote-candidates:1 192.0.2.10",
            "a=remote-candidates:1 192.0.2.10 0",
            "a=remote-candidates:1 192.0.2.10 65536",
            "a=remote-candidates:1 192.0.2.999 1",
            "a=remote-candidates:0 192.0.2.10 1",
            "a=remote-candidates:1 192.0.2.10 1 2",
        }) {
            rejectsSDP("invalid-remote-candidates", sdp(line), "bad remote-candidates");
        }
        rejectsSDP("invalid-structure", sdp("remote-candidates:1 192.0.2.10 1"), "bare remote-candidates");
        rejectsSDP("invalid-structure", sdp(" a=remote-candidates:1 192.0.2.10 1"), "indented remote-candidates");
        rejectsSDP("invalid-structure", sdp("a=REMOTE-CANDIDATES :1 192.0.2.10 1"), "uppercase remote-candidates");
        rejectsSDP("invalid-structure", sdp("a=remote-candidates :1 192.0.2.10 1"), "remote-candidates space before colon");
        check(DirectICE.countDirectSDP(sdp("a=" + HOST, "a=remote-candidates:1 192.0.2.10 1 2 2001:db8::1 2")) == 3, "countDirectSDP groups");
    }

    private static void sdpLimits() {
        acceptsSDP(sdp(many(64, 1)), "64 candidates");
        rejectsSDP("too-many-candidates", sdp(many(65, 1)), "65 candidates");
        rejectsSDP("too-many-candidates", sdp(concat(many(40, 1), new String[] {"m=video 9 UDP/TLS/RTP/SAVPF 96"}, many(25, 41))), "65 across sections");
        acceptsSDP(sdp(concat(many(2, 1), new String[] {"a=" + SRFLX}, many(61, 3))), "64 mixed");
        rejectsSDP("relay-not-allowed", sdp(concat(many(2, 1), new String[] {"a=" + relay()}, many(62, 3))), "relay among 64");
        rejectsSDP("too-many-candidates", sdp(concat(many(64, 1), new String[] {"a=" + relay()})), "relay as 65th");
        rejectsSDP("too-many-candidates", sdp(concat(many(64, 1), new String[] {"a=" + HOST})), "host as 65th");
        acceptsSDP(sdp(concat(many(63, 1), new String[] {remote(1)})), "63 plus one group");
        rejectsSDP("too-many-candidates", sdp(concat(many(63, 1), new String[] {remote(2)})), "63 plus two groups");
        rejectsSDP("too-many-candidates", sdp(concat(many(64, 1), new String[] {remote(1)})), "64 plus one group");
        acceptsSDP(sdp(remote(64)), "64 groups");
        rejectsSDP("too-many-candidates", sdp(remote(65)), "65 groups");
        acceptsSDP(sdp(remote(32), remote(32)), "32 plus 32 groups");
        rejectsSDP("too-many-candidates", sdp(remote(33), remote(32)), "33 plus 32 groups");
        acceptsSDP(sdp(), "no candidates");
    }

    private static String[] many(int count, int first) {
        String[] lines = new String[count];
        for (int i = 0; i < count; i++) {
            lines[i] = "a=candidate:" + (first + i) + " 1 udp 2122260223 192.0.2.10 " + (10000 + first + i) + " typ host";
        }
        return lines;
    }

    private static String remote(int count) {
        StringBuilder builder = new StringBuilder("a=remote-candidates:");
        for (int i = 0; i < count; i++) {
            if (i > 0) builder.append(' ');
            builder.append(i % 2 + 1).append(" 192.0.2.").append(i % 250 + 1).append(' ').append(10000 + i);
        }
        return builder.toString();
    }

    private static String[] concat(String[]... parts) {
        int length = 0;
        for (String[] part : parts) length += part.length;
        String[] result = new String[length];
        int offset = 0;
        for (String[] part : parts) {
            System.arraycopy(part, 0, result, offset, part.length);
            offset += part.length;
        }
        return result;
    }

    // MARK: - 选中对

    private static void selectedPair() {
        String[] types = {"host", "srflx", "prflx"};
        for (String local : types) {
            for (String remote : types) {
                check(DirectICE.assertDirectPair(local, remote), "direct pair");
            }
        }
        for (int flip = 0; flip < 2; flip++) {
            for (String type : new String[] {"relay", "RELAY", "Relay", "rElAy"}) {
                rejectsPair("relay-not-allowed", flip == 0 ? type : "host", flip == 0 ? "host" : type, "relay pair");
            }
            for (String type : new String[] {"foo", "HOST", "Host", "srflx2", "relayx", "host ", " host", "unknown", "host\n"}) {
                rejectsPair("type-not-allowed", flip == 0 ? type : "prflx", flip == 0 ? "prflx" : type, "unknown pair type");
            }
            rejectsPair("missing-pair-type", flip == 0 ? "" : "srflx", flip == 0 ? "srflx" : "", "empty pair type");
            rejectsPair("missing-pair-type", flip == 0 ? null : "srflx", flip == 0 ? "srflx" : null, "null pair type");
        }
        rejectsPair("relay-not-allowed", "relay", "relay", "both relay");
        rejectsPair("relay-not-allowed", "relay", null, "relay then missing");
        rejectsPair("missing-pair-type", null, "relay", "missing then relay");
        rejectsPair("relay-not-allowed", "host", "RELAY", "uppercase relay");
    }

    private static void rejectsPair(String code, final String local, final String remote, String label) {
        String input = local != null && local.length() > 0 ? local : remote;
        rejects(code, input, new Call() {
            @Override
            public void run() {
                DirectICE.assertDirectPair(local, remote);
            }
        }, label);
    }

    private static void selectedPairTexts() {
        String[][] valid = {
            {HOST, SRFLX}, {SRFLX, PRFLX}, {PRFLX, HOST}, {HOST, HOST},
            {"1 1 udp 2122260223 192.0.2.10 54321 typ host", PRFLX},
        };
        for (String[] pair : valid) {
            String[] types = DirectICE.selectedPairTypes(pair[0], pair[1]);
            check(types.length == 2 && !types[0].equals("relay") && !types[1].equals("relay"), "pair texts accepted");
            check(DirectICE.assertDirectPairCandidates(pair[0], pair[1]), "assertDirectPairCandidates");
        }
        String[] types = DirectICE.selectedPairTypes(HOST, SRFLX);
        check(types[0].equals("host") && types[1].equals("srflx"), "pair text types");
        String[][] bad = {
            {"relay-not-allowed", relay(), HOST},
            {"relay-not-allowed", HOST, relay("RELAY")},
            {"relay-not-allowed", relay(), relay()},
            {"type-not-allowed", "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ foo", HOST},
            {"type-not-allowed", HOST, "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ HOST"},
            {"invalid-structure", "candidate:1 1 udp 2122260223 192.0.2.10 54321 host", HOST},
            {"invalid-structure", HOST, "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ"},
            {"invalid-structure", "candidate:1 1 udp 2122260223 192.0.2.10 54321 generation 0 typ host", HOST},
            {"invalid-input", null, HOST},
            {"invalid-input", HOST, ""},
            {"too-large", HOST, repeat('a', 1025)},
            {"line-break", HOST, HOST + "\n"},
            {"invalid-character", HOST, HOST + "é"},
            {"invalid-field", "candidate:1 1 udp 2122260223 192.0.2.999 54321 typ host", HOST},
            {"unknown-attribute", HOST, HOST + " foo bar"},
        };
        for (int i = 0; i < bad.length; i++) {
            final String local = bad[i][1];
            final String remote = bad[i][2];
            String input = local != null && local.length() > 0 ? local : remote;
            rejects(bad[i][0], input, new Call() {
                @Override
                public void run() {
                    DirectICE.selectedPairTypes(local, remote);
                }
            }, "pair texts #" + i);
        }
    }
}
