package com.lortzing.videocall;

import java.util.HashSet;
import java.util.Set;

// N04 直连 ICE 策略的纯逻辑端口，与 direct/ice-policy.js 逐条等价。
//
// 只接受 host、srflx、prflx 候选，任何 TURN relay 一律拒绝。
// 地址只做字面量判断：数字地址复用 Direct.numericAddress，域名只做标签语法检查，
// 不调用任何地址解析器、网络或 DNS。
// 失败一律抛出只含固定代码的 Rejected，错误里不包含输入。
// Java 8 语法，兼容 Android；不依赖 android.*，可在普通 JVM 上测试。

public final class DirectICE {
    public static final int MAX_CANDIDATE_BYTES = 1024;
    public static final int MAX_SDP_BYTES = 65536;
    /** 与 public/connection.js 的 candidateLimit 相同。 */
    public static final int MAX_SDP_CANDIDATES = 64;

    private static final String[] TYPES = {"host", "srflx", "prflx"};

    private DirectICE() {
    }

    /** 策略拒绝。消息固定为 "ice-policy: " 加代码，不含任何输入。 */
    public static final class Rejected extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String code;

        Rejected(String code) {
            super("ice-policy: " + code);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    private static Rejected fail(String code) {
        return new Rejected(code);
    }

    // MARK: - 对外接口

    /**
     * 检查一条候选文本，通过时返回它的类型（host、srflx 或 prflx）。
     * 失败抛出 Rejected，错误不含输入。
     */
    public static String checkCandidate(String text) {
        return checkCandidate(text,false);
    }

    // Only local SDK callbacks can omit both base fields on prflx.
    static String sdkCandidate(String text) {
        return checkCandidate(text,true);
    }

    private static String checkCandidate(String text, boolean fromSDK) {
        if (text == null || text.length() == 0) throw fail("invalid-input");
        if (utf8Length(text) > MAX_CANDIDATE_BYTES) throw fail("too-large");
        if (hasLineBreak(text)) throw fail("line-break");
        if (hasNonPrintableAscii(text)) throw fail("invalid-character");
        String body = text.startsWith("candidate:") ? text.substring(10) : text;
        String[] tokens = body.split(" ", -1);
        if (tokens.length < 8 || (tokens.length - 6) % 2 != 0) throw fail("invalid-structure");
        for (String token : tokens) {
            if (token.length() == 0) throw fail("invalid-structure");
        }
        if (!tokens[6].equals("typ")) throw fail("invalid-structure");
        String type = tokens[7];
        if (equalsIgnoreCaseAscii(type, "relay")) throw fail("relay-not-allowed");
        if (!isDirectType(type)) throw fail("type-not-allowed");
        if (!isIceChar(tokens[0]) || tokens[0].length() > 32 || !positive(tokens[1], 256)
            || !(tokens[2].equals("udp") || tokens[2].equals("tcp")) || !positive(tokens[3], 2147483647L)
            || !isAddress(tokens[4]) || !positive(tokens[5], 65535)) throw fail("invalid-field");
        Set<String> seen = new HashSet<String>();
        seen.add("typ");
        for (int i = 8; i < tokens.length; i += 2) {
            String key = tokens[i];
            String value = tokens[i + 1];
            if (!seen.add(key)) throw fail("duplicate-attribute");
            if (!isKnownAttribute(key)) throw fail("unknown-attribute");
            if (!validAttribute(key, value)) throw fail("invalid-field");
        }
        // 映射候选必须有基址，host 候选不得带基址。
        boolean base = seen.contains("raddr");
        boolean basePort = seen.contains("rport");
        boolean learned = fromSDK && type.equals("prflx") && !base && !basePort;
        if (type.equals("host") ? (base || basePort) : !learned && !(base && basePort)) throw fail("invalid-field");
        if (seen.contains("tcptype") && !tokens[2].equals("tcp")) throw fail("invalid-field");
        return type;
    }

    /** 与 assertDirectCandidate 相同，成功返回 true。 */
    public static boolean assertDirectCandidate(String text) {
        checkCandidate(text);
        return true;
    }

    /**
     * 检查整份 SDP，返回其中的候选组数（候选行数加 remote-candidates 组数）。
     * 失败抛出 Rejected，错误不含输入。
     */
    public static int countDirectSDP(String sdp) {
        if (sdp == null || sdp.length() == 0) throw fail("invalid-input");
        if (utf8Length(sdp) > MAX_SDP_BYTES) throw fail("sdp-too-large");
        for (int i = 0; i < sdp.length(); i++) {
            char value = sdp.charAt(i);
            if (!((value >= 0x20 && value <= 0x7e) || value == '\r' || value == '\n')) {
                throw fail("invalid-character");
            }
        }
        int total = 0;
        for (String line : sdp.split("\r\n|\n|\r", -1)) {
            if (looksLikeAttribute(line, "candidate")) {
                if (!line.startsWith("a=candidate:")) throw fail("invalid-structure");
                if (++total > MAX_SDP_CANDIDATES) throw fail("too-many-candidates");
                checkCandidate(line.substring(2));
            } else if (looksLikeAttribute(line, "remote-candidates")) {
                if (!line.startsWith("a=remote-candidates:")) throw fail("invalid-structure");
                total += checkRemoteCandidates(line.substring(20));
                if (total > MAX_SDP_CANDIDATES) throw fail("too-many-candidates");
            }
        }
        return total;
    }

    /** 与 assertDirectSDP 相同，成功返回 true。 */
    public static boolean assertDirectSDP(String sdp) {
        countDirectSDP(sdp);
        return true;
    }

    /**
     * 检查连接最终选中的一对候选的两个类型，本端先查。
     * 类型缺失、relay 或未知一律拒绝。
     */
    public static boolean assertDirectPair(String localType, String remoteType) {
        checkSelectedType(localType);
        checkSelectedType(remoteType);
        return true;
    }

    /**
     * 按本端和远端两条完整候选文本核验选中对，本端先查。
     * 每条候选必须先通过完整检查，再取出类型核验；类型缺失或未知一律拒绝。
     * 成功返回 {本端类型, 远端类型}。
     */
    public static String[] selectedPairTypes(String localCandidate, String remoteCandidate) {
        String localType = checkCandidate(localCandidate);
        String remoteType = checkCandidate(remoteCandidate);
        checkSelectedType(localType);
        checkSelectedType(remoteType);
        return new String[] {localType, remoteType};
    }

    /** 与 selectedPairTypes 相同，成功返回 true。 */
    public static boolean assertDirectPairCandidates(String localCandidate, String remoteCandidate) {
        selectedPairTypes(localCandidate, remoteCandidate);
        return true;
    }

    // MARK: - 选中对

    private static void checkSelectedType(String type) {
        if (type == null || type.length() == 0) throw fail("missing-pair-type");
        if (equalsIgnoreCaseAscii(type, "relay")) throw fail("relay-not-allowed");
        if (!isDirectType(type)) throw fail("type-not-allowed");
    }

    // MARK: - remote-candidates

    /** 返回这一行里的候选组数。 */
    private static int checkRemoteCandidates(String body) {
        String[] tokens = body.split(" ", -1);
        if (tokens.length % 3 != 0) throw fail("invalid-remote-candidates");
        for (String token : tokens) {
            if (token.length() == 0) throw fail("invalid-remote-candidates");
        }
        for (int i = 0; i < tokens.length; i += 3) {
            if (!positive(tokens[i], 256) || !isAddress(tokens[i + 1]) || !positive(tokens[i + 2], 65535)) {
                throw fail("invalid-remote-candidates");
            }
        }
        return tokens.length / 3;
    }

    // MARK: - 字段

    private static boolean isDirectType(String type) {
        for (String allowed : TYPES) {
            if (allowed.equals(type)) return true;
        }
        return false;
    }

    private static boolean isKnownAttribute(String key) {
        return key.equals("raddr") || key.equals("rport") || key.equals("tcptype")
            || key.equals("generation") || key.equals("ufrag")
            || key.equals("network-id") || key.equals("network-cost");
    }

    private static boolean validAttribute(String key, String value) {
        if (key.equals("raddr")) return isAddress(value);
        if (key.equals("rport")) return uint(value, 65535);
        if (key.equals("tcptype")) {
            return value.equals("active") || value.equals("passive") || value.equals("so");
        }
        if (key.equals("generation")) return uint(value, 4294967295L);
        if (key.equals("ufrag")) return isIceChar(value) && value.length() >= 4 && value.length() <= 256;
        // network-id 与 network-cost 只限制写法，不比较数值。
        return isUInt(value) && value.length() <= 16;
    }

    private static boolean uint(String value, long max) {
        return isUInt(value) && value.length() <= Long.toString(max).length() && Long.parseLong(value) <= max;
    }

    private static boolean positive(String value, long max) {
        return !value.equals("0") && uint(value, max);
    }

    /** "0" 或无前导零的十进制整数。 */
    private static boolean isUInt(String value) {
        if (value.length() == 0) return false;
        if (value.charAt(0) == '0') return value.length() == 1;
        for (int i = 0; i < value.length(); i++) {
            if (!isDigit(value.charAt(i))) return false;
        }
        return true;
    }

    private static boolean isIceChar(String value) {
        if (value.length() == 0) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = isDigit(c) || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '+' || c == '/';
            if (!ok) return false;
        }
        return true;
    }

    private static boolean isDigit(char value) {
        return value >= '0' && value <= '9';
    }

    private static boolean isAllDigits(String value) {
        if (value.length() == 0) return false;
        for (int i = 0; i < value.length(); i++) {
            if (!isDigit(value.charAt(i))) return false;
        }
        return true;
    }

    // MARK: - 地址

    /**
     * IPv4、IPv6（无区域标识）或全限定域名。只看起来像 IP 的写法一律拒绝，不会落到域名判断。
     */
    private static boolean isAddress(String value) {
        if (value.length() > 253) return false;
        if (value.indexOf(':') >= 0) return value.indexOf('%') < 0 && isNumericIPv6(value);
        String[] labels = value.split("\\.", -1);
        boolean allDigits = true;
        for (String label : labels) {
            if (!isAllDigits(label)) {
                allDigits = false;
                break;
            }
        }
        if (allDigits) return Direct.numericAddress(value) != null;
        if (labels.length <= 1) return false;
        if (isAllDigits(labels[labels.length - 1])) return false;
        for (String label : labels) {
            if (!isLabel(label)) return false;
        }
        return true;
    }

    /**
     * IPv6 字面量。末尾带点分四段的写法（如 ::ffff:192.0.2.10）先由 Direct.numericAddress
     * 取出四段，再折成两个十六进制分组交给同一个 numericAddress 判断，不另找解析器。
     */
    private static boolean isNumericIPv6(String value) {
        return numericIPv6(value) != null;
    }

    static byte[] numericIPv6(String value) {
        if (value.indexOf('.') >= 0) {
            int colon = value.lastIndexOf(':');
            if (colon < 0 || colon > value.indexOf('.')) return null;
            byte[] quad = Direct.numericAddress(value.substring(colon + 1));
            if (quad == null || quad.length != 4) return null;
            StringBuilder folded = new StringBuilder(value.length() + 5);
            folded.append(value, 0, colon + 1);
            appendGroup(folded, quad[0], quad[1]);
            folded.append(':');
            appendGroup(folded, quad[2], quad[3]);
            value = folded.toString();
        }
        return Direct.numericAddress(value);
    }

    /** 把两个字节折成一个四位十六进制分组。 */
    private static void appendGroup(StringBuilder builder, byte high, byte low) {
        builder.append(hexDigit((high >>> 4) & 15)).append(hexDigit(high & 15))
            .append(hexDigit((low >>> 4) & 15)).append(hexDigit(low & 15));
    }

    private static char hexDigit(int value) {
        return (char) (value < 10 ? '0' + value : 'a' + value - 10);
    }

    /** 1 到 63 个字符，首尾为字母或数字，中间可含连字符。 */
    private static boolean isLabel(String value) {
        int length = value.length();
        if (length == 0 || length > 63) return false;
        if (!isAlphanumeric(value.charAt(0)) || !isAlphanumeric(value.charAt(length - 1))) return false;
        for (int i = 1; i < length - 1; i++) {
            char c = value.charAt(i);
            if (!isAlphanumeric(c) && c != '-') return false;
        }
        return true;
    }

    private static boolean isAlphanumeric(char value) {
        return isDigit(value) || (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z');
    }

    // MARK: - 文本

    /** 与 Buffer.byteLength(text, 'utf8') 相同：孤立代理项按三个字节计。 */
    private static long utf8Length(String text) {
        long bytes = 0;
        for (int i = 0; i < text.length(); i++) {
            char value = text.charAt(i);
            if (value < 0x80) {
                bytes += 1;
            } else if (value < 0x800) {
                bytes += 2;
            } else if (Character.isHighSurrogate(value) && i + 1 < text.length()
                && Character.isLowSurrogate(text.charAt(i + 1))) {
                bytes += 4;
                i++;
            } else {
                bytes += 3;
            }
        }
        return bytes;
    }

    private static boolean hasLineBreak(String text) {
        for (int i = 0; i < text.length(); i++) {
            char value = text.charAt(i);
            if (value == '\r' || value == '\n' || value == 0x0b || value == 0x0c
                || value == 0x85 || value == 0x2028 || value == 0x2029) return true;
        }
        return false;
    }

    private static boolean hasNonPrintableAscii(String text) {
        for (int i = 0; i < text.length(); i++) {
            char value = text.charAt(i);
            if (value < 0x20 || value > 0x7e) return true;
        }
        return false;
    }

    /**
     * 宽松解析器可能当成属性行读的任何写法：前导空格，可选的 a=，属性名后可有空格再跟冒号。
     * 只比较 ASCII 大小写。输入在此之前已限定为可打印 ASCII，空白只可能是空格。
     */
    private static boolean looksLikeAttribute(String line, String name) {
        int index = 0;
        int length = line.length();
        while (index < length && line.charAt(index) == ' ') index++;
        if (index < length && (line.charAt(index) == 'a' || line.charAt(index) == 'A')) {
            int after = index + 1;
            while (after < length && line.charAt(after) == ' ') after++;
            if (after < length && line.charAt(after) == '=') {
                after++;
                while (after < length && line.charAt(after) == ' ') after++;
                index = after;
            }
        }
        if (!regionMatchesIgnoreCaseAscii(line, index, name)) return false;
        index += name.length();
        while (index < length && line.charAt(index) == ' ') index++;
        return index < length && line.charAt(index) == ':';
    }

    private static boolean regionMatchesIgnoreCaseAscii(String text, int offset, String lower) {
        if (offset < 0 || offset + lower.length() > text.length()) return false;
        for (int i = 0; i < lower.length(); i++) {
            char value = text.charAt(offset + i);
            if (value >= 'A' && value <= 'Z') value = (char) (value + 32);
            if (value != lower.charAt(i)) return false;
        }
        return true;
    }

    private static boolean equalsIgnoreCaseAscii(String value, String lower) {
        return value.length() == lower.length() && regionMatchesIgnoreCaseAscii(value, 0, lower);
    }
}
