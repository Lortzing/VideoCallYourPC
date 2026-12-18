package com.lortzing.videocall;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

// /v1 信令的线上编码适配层：请求拼装、严格 JSON 读取、规范 Base64。
//
// 读取只接受本协议真正会出现的 JSON：对象、字符串、非负整数、true、false、null。
// 数组、小数、指数、负数一律拒绝，键不得重复，嵌套不超过三层，结尾不得有多余字节。
// 这样同一个响应体不可能被别的解析器读出另一层意思。字符串按 JSON 规则解转义，
// 比较的始终是解码后的值；字节先按严格 UTF-8 解码。
//
// 写入只拼十六进制、Base64、整数和固定 ASCII 字面量，不需要也不做转义。
// 错误只有固定代码，不含任何输入。
// Java 8 语法，兼容 Android API 26；不依赖 android.*、JSON 库或网络，可在普通 JVM 上测试。

final class RendezvousWire {
    /** JSON 整数的上限：2^53 - 1，与 direct/signed-session.js 的安全整数一致。 */
    static final long MAX_SAFE_INTEGER = 9007199254740991L;
    /** 最大嵌套层数：根对象、call、packet 各占一层。 */
    static final int MAX_DEPTH = 3;
    /** 会话、路由标识的固定长度：32 字节的小写十六进制。 */
    static final int ID_LENGTH = 64;

    /** JSON null 的占位，用来区分"键不存在"和"键的值为 null"。 */
    static final Object NULL = new Object();

    /** 线上格式错误。消息只有固定代码，不含输入。 */
    static final class WireException extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;

        WireException(String code) {
            super("rendezvous-wire: " + code);
            this.code = code;
        }

        String code() {
            return code;
        }
    }

    private final String text;
    private int index;

    private RendezvousWire(String text) {
        this.text = text;
    }

    // MARK: - 写入

    /** 申请挑战：{"id","action":"challenge","operation"}。 */
    static String challengeRequest(String id, String operation) {
        return "{\"id\":\"" + id + "\",\"action\":\"challenge\",\"operation\":\"" + operation + "\"}";
    }

    /**
     * 投递一个已签名的信封：{"id","action","packet"}。
     * 字段顺序与 direct/rendezvous.js 解包时一致；协议、角色、操作由调用方给出固定字面量。
     */
    static String packetRequest(String id, String action, String protocol, String role, String session,
                                long expiresAt, byte[] signature, byte[] message) {
        return "{\"id\":\"" + id + "\",\"action\":\"" + action + "\",\"packet\":"
            + packet(protocol, role, session, expiresAt, signature, message) + "}";
    }

    /**
     * 路由登记：{"op","packet"}，没有路由标识。op 只能是 enroll-agree 或 enroll-poll，
     * 与 direct/rendezvous.js 的 enrollOnly 分支一致。
     */
    static String enrollRequest(String op, String protocol, String role, String session, long expiresAt,
                                byte[] signature, byte[] message) {
        return "{\"op\":\"" + op + "\",\"packet\":"
            + packet(protocol, role, session, expiresAt, signature, message) + "}";
    }

    /** 现有六字段签名信封。 */
    private static String packet(String protocol, String role, String session, long expiresAt,
                                 byte[] signature, byte[] message) {
        return "{\"protocol\":\"" + protocol + "\",\"session\":\"" + session + "\",\"role\":\"" + role
            + "\",\"expiresAt\":" + expiresAt + ",\"signature\":\"" + base64(signature)
            + "\",\"message\":\"" + base64(message) + "\"}";
    }

    // MARK: - 读取

    /** 解析一个完整的响应体，根必须是对象。 */
    static Map<String, Object> parseObject(byte[] body) throws WireException {
        Object root = parseAny(body);
        if (!(root instanceof Map)) throw fail("shape");
        @SuppressWarnings("unchecked")
        Map<String, Object> object = (Map<String, Object>) root;
        return object;
    }

    /** 解析一个完整的 JSON 值，用于测试里读取请求体。 */
    static Object parseAny(byte[] body) throws WireException {
        String text = decodeUtf8(body);
        RendezvousWire reader = new RendezvousWire(text);
        reader.skipSpace();
        Object value = reader.readValue(1);
        reader.skipSpace();
        if (reader.index != text.length()) throw fail("trailing");
        return value;
    }

    /** 核对一个值是对象，且恰好只有这些键。 */
    static Map<String, Object> fields(Object value, String... names) throws WireException {
        if (!(value instanceof Map)) throw fail("shape");
        Map<?, ?> map = (Map<?, ?>) value;
        if (map.size() != names.length) throw fail("shape");
        for (String name : names) {
            if (!map.containsKey(name)) throw fail("shape");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> object = (Map<String, Object>) map;
        return object;
    }

    static String string(Map<String, Object> object, String name) throws WireException {
        Object value = object.get(name);
        if (!(value instanceof String)) throw fail("type");
        return (String) value;
    }

    /** 非负整数，范围 [0, MAX_SAFE_INTEGER]。 */
    static long integer(Map<String, Object> object, String name) throws WireException {
        Object value = object.get(name);
        if (!(value instanceof Long)) throw fail("type");
        return (Long) value;
    }

    static boolean bool(Map<String, Object> object, String name) throws WireException {
        Object value = object.get(name);
        if (!(value instanceof Boolean)) throw fail("type");
        return (Boolean) value;
    }

    /** 键的原始值：不存在为 null，JSON null 为 {@link #NULL}。 */
    static Object value(Map<String, Object> object, String name) {
        return object.get(name);
    }

    // MARK: - 编码

    static String base64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    /**
     * 规范 Base64：只接受标准字母表、长度是 4 的倍数、带填充，解码后重新编码必须与原文逐字符相同。
     * 与 direct/rendezvous.js 的往返核对等价。
     */
    static byte[] unbase64(String text) throws WireException {
        if (text == null || text.isEmpty() || text.length() % 4 != 0) throw fail("base64");
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(text);
        } catch (IllegalArgumentException error) {
            throw fail("base64");
        }
        if (!Base64.getEncoder().encodeToString(bytes).equals(text)) throw fail("base64");
        return bytes;
    }

    /** 32 字节的小写十六进制：挑战、会话和路由标识的固定格式。 */
    static boolean isId(String value) {
        if (value == null || value.length() != ID_LENGTH) return false;
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            boolean digit = ch >= '0' && ch <= '9';
            boolean lower = ch >= 'a' && ch <= 'f';
            if (!digit && !lower) return false;
        }
        return true;
    }

    // MARK: - JSON 读取器

    private Object readValue(int depth) throws WireException {
        char ch = peek();
        switch (ch) {
            case '"':
                return readString();
            case '{':
                // 值为第 depth 层；第 MAX_DEPTH 层可以是对象（packet），再深就不是本协议的结构。
                if (depth > MAX_DEPTH) throw fail("depth");
                return readObject(depth + 1);
            case 't':
                readLiteral("true");
                return Boolean.TRUE;
            case 'f':
                readLiteral("false");
                return Boolean.FALSE;
            case 'n':
                readLiteral("null");
                return NULL;
            default:
                if (isDigit(ch)) return readInteger();
                throw fail("value");
        }
    }

    private Map<String, Object> readObject(int depth) throws WireException {
        expect('{');
        Map<String, Object> object = new LinkedHashMap<String, Object>();
        skipSpace();
        if (peek() == '}') {
            index++;
            return object;
        }
        while (true) {
            skipSpace();
            String key = readString();
            skipSpace();
            expect(':');
            skipSpace();
            Object value = readValue(depth);
            if (object.containsKey(key)) throw fail("duplicate-key");
            object.put(key, value);
            skipSpace();
            char ch = peek();
            if (ch == ',') {
                index++;
            } else if (ch == '}') {
                index++;
                return object;
            } else {
                throw fail("structure");
            }
        }
    }

    private String readString() throws WireException {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            if (index >= text.length()) throw fail("string");
            char ch = text.charAt(index++);
            if (ch == '"') return out.toString();
            if (ch == '\\') {
                if (index >= text.length()) throw fail("string");
                char escape = text.charAt(index++);
                switch (escape) {
                    case '"':
                    case '\\':
                    case '/':
                        out.append(escape);
                        break;
                    case 'b':
                        out.append('\b');
                        break;
                    case 'f':
                        out.append('\f');
                        break;
                    case 'n':
                        out.append('\n');
                        break;
                    case 'r':
                        out.append('\r');
                        break;
                    case 't':
                        out.append('\t');
                        break;
                    case 'u':
                        out.append(readUnicodeEscape());
                        break;
                    default:
                        throw fail("string");
                }
            } else if (ch < 0x20) {
                throw fail("string");
            } else {
                out.append(ch);
            }
        }
    }

    private char readUnicodeEscape() throws WireException {
        if (index + 4 > text.length()) throw fail("string");
        int value = 0;
        for (int i = 0; i < 4; i++) {
            char ch = text.charAt(index + i);
            boolean digit = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if (!digit) throw fail("string");
            value = (value << 4) | (Character.digit(ch, 16) & 0x0f);
        }
        index += 4;
        return (char) value;
    }

    private Long readInteger() throws WireException {
        int start = index;
        while (index < text.length() && isDigit(text.charAt(index))) index++;
        int length = index - start;
        if (length == 0 || length > 16 || (length > 1 && text.charAt(start) == '0')) throw fail("number");
        long value = 0;
        for (int i = start; i < index; i++) {
            value = value * 10 + (text.charAt(i) - '0');
        }
        if (value > MAX_SAFE_INTEGER) throw fail("number");
        // 小数、指数和负号不是本协议的数字：下一个字符必须不是这些。
        if (index < text.length()) {
            char next = text.charAt(index);
            if (next == '.' || next == 'e' || next == 'E') throw fail("number");
        }
        return Long.valueOf(value);
    }

    private void readLiteral(String literal) throws WireException {
        if (!text.startsWith(literal, index)) throw fail("value");
        index += literal.length();
    }

    private void skipSpace() {
        while (index < text.length()) {
            char ch = text.charAt(index);
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') index++;
            else break;
        }
    }

    private char peek() throws WireException {
        if (index >= text.length()) throw fail("truncated");
        return text.charAt(index);
    }

    private void expect(char expected) throws WireException {
        if (peek() != expected) throw fail("structure");
        index++;
    }

    private static boolean isDigit(char ch) {
        return ch >= '0' && ch <= '9';
    }

    private static String decodeUtf8(byte[] body) throws WireException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(body)).toString();
        } catch (CharacterCodingException error) {
            throw fail("utf8");
        }
    }

    private static WireException fail(String code) {
        return new WireException(code);
    }
}
