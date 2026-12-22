package com.lortzing.videocall;

import java.util.Locale;

public final class OfflineSpeechCheck {
    private static boolean unexpected() { throw new AssertionError(); }
    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }

    public static void main(String[] args) {
        OfflineSpeech voices = new OfflineSpeech(Locale.ENGLISH);
        voices.add("cloud", Locale.CHINA, true, false, OfflineSpeechCheck::unexpected);
        voices.add("missing", Locale.CHINA, false, true, OfflineSpeechCheck::unexpected);
        voices.add("other", Locale.GERMANY, false, false, OfflineSpeechCheck::unexpected);
        voices.add("bad", null, false, false, OfflineSpeechCheck::unexpected);
        check(voices.prepare(() -> true) == OfflineSpeech.Result.MISSING);
        voices.add("default", Locale.US, false, false, OfflineSpeechCheck::unexpected);
        StringBuilder order = new StringBuilder();
        voices.add("fallback", Locale.CHINESE, false, false, () -> {order.append('c'); return true;});
        voices.add("one", Locale.CHINA, false, false, () -> {order.append('a'); return false;});
        voices.add("one", Locale.CHINA, false, false, OfflineSpeechCheck::unexpected);
        voices.add("two", Locale.CHINA, false, false, () -> {order.append('b'); throw new IllegalArgumentException();});
        check(voices.prepare(() -> false) == OfflineSpeech.Result.CANCELLED);
        check(voices.prepare(() -> true) == OfflineSpeech.Result.READY && "abc".contentEquals(order));
        OfflineSpeech fallback = new OfflineSpeech(Locale.ENGLISH);
        fallback.add("first", Locale.CHINA, false, false, () -> false);
        check(fallback.prepare(() -> true) == OfflineSpeech.Result.REJECTED);
        fallback.add("current", Locale.US, false, false, () -> true);
        check(fallback.prepare(() -> true) == OfflineSpeech.Result.READY);
        OfflineSpeech ranked = new OfflineSpeech(Locale.ENGLISH);
        ranked.add("system", Locale.CHINA, false, false, 200, OfflineSpeechCheck::unexpected);
        ranked.add("network", Locale.CHINA, true, false, 500, OfflineSpeechCheck::unexpected);
        ranked.add("hd", Locale.CHINA, false, false, 400, () -> true);
        check(ranked.prepare(() -> true) == OfflineSpeech.Result.READY);
        System.out.println("Offline voice filtering, ordering, failure fallback and cancellation passed");
    }
}
