package com.lortzing.videocall;

import java.util.ArrayDeque;
import java.util.function.LongSupplier;

/** In-memory only, no identifiers, endpoint strings, absolute times or free-form messages. */
final class CallDiagnostics {
    enum Stage { DIAL, AUTHENTICATED, RECEIVE, DECODE, DRAW, ACK }
    enum Speech {
        ENGINE("手机语音引擎初始化失败，请检查离线朗读服务"),
        MISSING("未找到可用的中文或系统语言离线声音"),
        LOAD("手机语音引擎无法载入离线声音"),
        PLAYBACK("手机朗读未完成，可重播"),
        STOPPED("播放已停止，可重播"),
        BACKUP_FAILED("Mac 离线朗读不可用或传输超时"),
        BACKUP_DONE("Mac 离线合成，手机已完成播放"),
        ONLINE_DONE("微软语音 · 手机已完成播放"),
        DONE("手机已完成朗读");
        boolean beforeSpeech() { return this == ENGINE || this == MISSING || this == LOAD; }
        final String message;
        Speech(String message) { this.message = message; }
    }
    enum End { HANGUP, BACKGROUND, PAIRING_CHANGED, DIAL_FAILED, CLOSED, TIMEOUT, DECODE_FAILED, DRAW_TIMEOUT, ACK_FAILED }
    private final LongSupplier ticks;
    private final ArrayDeque<String> recent = new ArrayDeque<>();
    private long calls, authenticated, displayed, confirmed, restored, closed;

    CallDiagnostics() { this(System::nanoTime); }
    CallDiagnostics(LongSupplier ticks) { this.ticks = ticks; }
    Attempt start(boolean rtc) { calls++; return new Attempt(rtc); }

    final class Attempt {
        private final boolean rtc;
        private final long start = ticks.getAsLong();
        private Stage stage = Stage.DIAL;
        private boolean signed, paused, finished;
        private String path;
        private Speech speech;
        private long holds, samples;
        synchronized void speech(Speech result) { if (!finished) speech = result; }
        synchronized void micStarted() { if (!finished) holds++; }
        synchronized void micChunk() { if (!finished) samples++; }
        private long received, decoded, drawn, ack, h264, first, resumes;
        Attempt(boolean rtc) { this.rtc = rtc; path = rtc ? "未确认" : "VC1"; }
        synchronized void connected() {
            if (finished) return;
            signed = true;
            stage = Stage.AUTHENTICATED;
        }
        synchronized void path(boolean down) {
            if (finished) return;
            if (!down && paused) resumes++;
            paused = down;
        }
        synchronized void received(String candidates, boolean compressed) {
            if (finished) return;
            if (rtc && candidates != null && candidates.matches("(host|srflx|prflx)/(host|srflx|prflx)"))
                path = candidates;
            if (compressed) h264++;
            received++;
            stage = Stage.DECODE;
        }
        synchronized void decoded() { if (!finished) { decoded++; stage = Stage.DRAW; } }
        synchronized void drawn() {
            if (finished) return;
            if (drawn++ == 0) first = Math.max(0, (ticks.getAsLong() - start) / 1000000L);
            stage = Stage.ACK;
        }
        private int heartbeats;
        synchronized void heartbeat() { if (!finished) { heartbeats++; stage = Stage.RECEIVE; } }
        synchronized void acknowledged() { if (!finished) { ack++; stage = Stage.RECEIVE; } }
        synchronized End failure() {
            switch (stage) {
                case DIAL: return End.DIAL_FAILED;
                case DECODE: return End.DECODE_FAILED;
                case DRAW: return End.DRAW_TIMEOUT;
                case ACK: return End.ACK_FAILED;
                default: return End.CLOSED;
            }
        }
        // Called only on the UI thread after the application released its references.
        synchronized void finish(End end, boolean locallyClosed) {
            if (finished) return;
            finished = true;
            if (signed) authenticated++;
            if (drawn > 0) displayed++;
            if (ack > 0) confirmed++;
            restored += resumes;
            if (locallyClosed) closed++;
            if (recent.size() >= 10) recent.removeLast();
            recent.addFirst(path + " · " + stage + " / " + end
                + "\n收帧 " + received + "（H.264 " + h264 + "） · 解码 " + decoded + " · 绘制 " + drawn
                + " · ACK " + ack + " · 恢复 " + resumes
                + (heartbeats == 0 ? "" : " · 后台回执 " + heartbeats)
                + (speech == null ? "" : "\n最近朗读 · " + speech.message)
                + (holds == 0 ? "" : "\n录音启动 " + holds + " · 采集音频块 " + samples)
                + (drawn > 0 ? "\n拨号至首次绘制 " + first + " ms" : ""));
        }
    }

    String summary() {
        StringBuilder text = new StringBuilder("本次打开期间 · 拨号 ").append(calls).append(" · 认证 ").append(authenticated)
            .append("\n首次绘制 ").append(displayed).append(" · 首帧 ACK ").append(confirmed)
            .append("\n恢复次数 ").append(restored).append(" · 本机关闭 ").append(closed)
            .append("\n接听以 Mac 为准。绘制不代表已目视确认。");
        for (String row : recent) text.append("\n\n").append(row);
        return text.toString();
    }
}
