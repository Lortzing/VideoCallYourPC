package com.lortzing.videocall;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Handler;
import android.os.Looper;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

/** State belongs to one call. Android output and UI operations stay on the main thread. */
final class CallTools {
    interface Delivery { void save(ToolWire.Event item, java.util.function.Consumer<Boolean> saved); }
    private final Activity activity;
    private final PairingViews views;
    private final ScreenSession link;
    private final Delivery delivery;
    private final ToolWire wire;
    private final CallAudio audio;
    private final CallDiagnostics.Attempt stats;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicInteger pending = new AtomicInteger();
    private final ArrayDeque<ToolWire.Event> prompts = new ArrayDeque<>();
    private final java.util.Set<UUID> deferred = new java.util.HashSet<>();
    private final ThreadPoolExecutor writer = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(32), job -> new Thread(job, "phone-tool-output"));
    private volatile boolean closed, talking, firstDrawn;
    private volatile String decoder;
    private volatile UUID config;
    private UUID appliedConfig, pressedConfig;
    private volatile int epoch, hold;
    private final ToolPresentation presentation;
    private boolean playing;
    private volatile ToolWire.Event waitingSpeech;
    private Runnable speechTimeout;
    private int flags;
    private ToolWire.Event last;
    private List<BoardMark> marks;
    private AlertDialog board;

    CallTools(Activity activity, PairingViews views, ScreenSession link, Delivery delivery, boolean resumed,
              CallDiagnostics.Attempt stats) {
        this.stats = stats;
        this.activity = activity;
        this.views = views;
        this.link = link;
        this.delivery = delivery;
        presentation = new ToolPresentation(resumed);
        this.audio = new CallAudio(activity);
        wire = new ToolWire(delivery != null);
        link.onTool(this::receive);
        render();
    }

    private String videoStatus = "首帧后应用";
    String videoStatus() { return videoStatus; }
    void sendVideo(int fields) {
        final UUID id = appliedConfig;
        if (id == null || !id.equals(config)) return;
        if (id.version() != 8) { videoStatus = "请更新 Mac 端以调整画面"; return; }
        android.content.SharedPreferences prefs = activity.getSharedPreferences("video", Activity.MODE_PRIVATE);
        int side = prefs.getInt("level", 0), fps = prefs.getInt("fps", 0);
        if (!ToolWire.validVideo(side, fps)) { side = 0; fps = 0; }
        videoStatus = "等待 Mac 确认";
        send(ToolWire.video(id, side, fps, fields), () -> id.equals(config));
    }

    private volatile boolean backgroundCapable;
    boolean supportsBackground() { return backgroundCapable; }
    void displayed() { firstDrawn = true; }
    String decoder() { return decoder; }

    private synchronized void receive(byte[] packet) throws IOException {
        if (closed || !firstDrawn) throw new IOException();
        int token = epoch;
        int recordedHold = hold;
        Object visible = presentation.token();
        ToolWire.Event event = wire.receive(packet, talking, visible);
        if (event == null) return;
        if (event.type == 'C') {
            config = event.id; // invalidate queued PCM before the UI gets scheduled
            backgroundCapable = ToolWire.backgroundSupported(config);
        }
        List<BoardMark> drawing = event.type == 'B' ? PhoneBoard.parse(event.text) : null;
        if (pending.incrementAndGet() > 48) throw new IOException("too many tools");
        ui.post(() -> {
            pending.decrementAndGet();
            if (valid(token) && (event.type != 'D' || recordedHold == hold))
                apply(event, drawing, token, presentation.current(visible));
        });
    }

    private boolean valid(int token) {
        return token == epoch && !closed && link.isOpen() && link.reconnectMillis() == 0;
    }

    private void apply(ToolWire.Event event, List<BoardMark> drawing, int token, boolean audible) {
        switch (event.type) {
            case 'C':
                if (appliedConfig != null) stopPrompts();
                last = null;
                stopMic();
                audio.muteSource();
                appliedConfig = event.id;
                flags = event.flags;
                if (ToolWire.offersMP3(event.id)) ack(event, ToolWire.RECEIVED);
                sendVideo(0);
                // The writer thread probes Android's decoder list off the UI and SDK threads.
                // C is deduplicated by ToolWire. Older configurations cannot publish a late H.
                send(ToolWire.avc(event.id), () -> {
                    if (!event.id.equals(config)) return false;
                    if (decoder == null) decoder = ScreenVideo.decoder();
                    return decoder != null && event.id.equals(config);
                });
                playNext();
                break;
            case 'Y':
                if (event.id.equals(config)) {
                    int side = ToolWire.SIDES[event.data[0]], fps = event.data[1];
                    videoStatus = "Mac 已设为 " + (side == 0 ? "自动清晰度" : side + " px")
                        + " · " + (fps == 0 ? "自动帧率" : fps + " 帧/秒");
                }
                return;
            case 'D':
                if (audible && !talking && !playing && event.id.equals(config)) audio.shared(event.data);
                break;
            case 'T':
                ToolWire.Event original = waitingSpeech;
                if (original == null || !original.id.equals(event.id)) break;
                clearWaiting();
                if (!audible || !enabled() || talking || event.data == null) {
                    finishPrompt(original, false, CallDiagnostics.Speech.BACKUP_FAILED);
                } else {
                    audio.playRendered(event.data, ok -> finishPrompt(original, ok,
                        ok ? CallDiagnostics.Speech.BACKUP_DONE : audio.playbackFailure()));
                }
                break;
            case 'X': stopPrompts(); break;
            case 'R': case 'S': case 'M':
                if (event.type == 'M' && (event.data == null || !audible || prompts.size() >= 4)) {
                    ack(event, ToolWire.FAILED);
                    break;
                }
                last = event;
                if (prompts.size() >= 16 || !audible) { ack(event, ToolWire.FAILED); break; }
                prompts.addLast(event);
                if (talking) deferred.add(event.id);
                ack(event, talking ? ToolWire.DEFERRED : ToolWire.RECEIVED);
                playNext();
                break;
            case 'B':
                marks = drawing;
                presentation.board(event.id, token);
                if (presentation.active()) showBoard();
                break;
            case 'I':
                if (delivery != null) delivery.save(event, saved -> {
                    if (valid(token)) ack(event, saved ? ToolWire.RECEIVED : ToolWire.FAILED);
                });
                break;
            default: return;
        }
        if (event.type != 'D') render();
    }

    private void send(byte[] packet, BooleanSupplier permitted) {
        int token = epoch;
        if (!valid(token) || (config == null && packet[1] != 'Q')) return;
        if (packet[1] == 'U' && writer.getQueue().size() >= 3) return;
        try {
            writer.execute(() -> {
                BooleanSupplier active = () -> valid(token) && permitted.getAsBoolean();
                if (!active.getAsBoolean()) return;
                try { link.sendTool(packet, active); }
                catch (Exception failure) { if (valid(token)) link.close(); }
            });
        } catch (RejectedExecutionException overflow) {
            if (!closed) link.close();
        }
    }

    private void ack(ToolWire.Event event, int status) {
        if (status == ToolWire.PLAYED || status == ToolWire.FAILED) wire.ended(event.id);
        send(ToolWire.ack(event.id, status), () -> true);
    }

    private boolean enabled() {
        return presentation.active() && !closed && firstDrawn && appliedConfig != null && appliedConfig.equals(config)
            && link.isOpen() && link.reconnectMillis() == 0;
    }

    boolean canTalk() { return enabled() && (flags & ToolWire.MIC) != 0; }

    void talk() {
        if (!canTalk() || talking || !activity.hasWindowFocus()) return;
        final UUID permission = appliedConfig;
        final int attempt = ++hold;
        talking = true;
        cancelWaiting();
        audio.stopPrompt();
        boolean started = audio.startMic(() -> {
            stats.micStarted();
            pressedConfig = permission;
            send(ToolWire.press(permission, true), () -> permission.equals(config) && hold == attempt && talking);
        }, (pcm, size) -> {
            if (talking && attempt == hold && permission.equals(config)) {
                stats.micChunk();
                send(ToolWire.pcm(permission, pcm, size), () -> talking && attempt == hold && permission.equals(config));
            }
        }, () -> {
            if (attempt != hold) return;
            stopMic();
            if (enabled()) views.updateCallStatus("录音已中断，请重新按住说话");
        });
        if (!started) {
            stopMic();
            views.updateCallStatus("麦克风不可用，仍可看画面");
        } else if (enabled()) {
            views.updateCallStatus(PairingViews.SHARING);
        }
        render();
    }

    void stopMic() {
        if (!talking) return;
        talking = false;
        hold++;
        UUID permission = pressedConfig;
        pressedConfig = null;
        audio.stopMic();
        if (permission != null) send(ToolWire.press(permission, false), () -> permission.equals(config));
        playNext();
        render();
    }

    private void playNext() {
        if (!enabled() || playing || talking || prompts.isEmpty()) return;
        ToolWire.Event next = prompts.removeFirst();
        audio.muteSource();
        if (deferred.remove(next.id)) ack(next, ToolWire.RECEIVED);
        playing = true;
        final UUID generation = appliedConfig;
        if (next.type == 'M') {
            audio.playMP3(next.data, ok -> finishPrompt(next, ok,
                ok ? CallDiagnostics.Speech.ONLINE_DONE : audio.playbackFailure()));
            return;
        }
        audio.play(next.text, ok -> {
            if (closed) return;
            CallDiagnostics.Speech failure = audio.playbackFailure();
            if (!ok && next.text != null && failure.beforeSpeech() && enabled() && !talking &&
                generation.equals(config)) {
                byte[] request = wire.requestSpeech(next.id, generation);
                if (request != null) {
                    waitingSpeech = next;
                    stats.speech(failure);
                    views.updateCallStatus("正在请求 Mac 离线朗读");
                    speechTimeout = () -> {
                        if (waitingSpeech != next) return;
                        clearWaiting();
                        finishPrompt(next, false, CallDiagnostics.Speech.BACKUP_FAILED);
                    };
                    ui.postDelayed(speechTimeout, 50000);
                    send(request, () -> waitingSpeech == next && !talking && generation.equals(config));
                    return;
                }
            }
            finishPrompt(next, ok, ok ? CallDiagnostics.Speech.DONE : failure);
        });
    }

    private void finishPrompt(ToolWire.Event item, boolean ok, CallDiagnostics.Speech status) {
        playing = false;
        if (closed) return;
        ack(item, ok ? ToolWire.PLAYED : ToolWire.FAILED);
        if (item.type != 'R') stats.speech(status);
        if (enabled() && (!ok || status == CallDiagnostics.Speech.BACKUP_DONE || item.type == 'M'))
            views.updateCallStatus(item.type == 'R' ? "提示音播放未完成，可重播" : status.message);
        playNext();
        render();
    }

    private void clearWaiting() {
        if (speechTimeout != null) ui.removeCallbacks(speechTimeout);
        speechTimeout = null;
        waitingSpeech = null;
        wire.cancelSpeech();
    }

    private void cancelWaiting() {
        if (waitingSpeech == null) return;
        ToolWire.Event stopped = waitingSpeech;
        clearWaiting();
        finishPrompt(stopped, false, CallDiagnostics.Speech.STOPPED);
    }

    void replay() {
        if (last == null || !enabled()) return;
        stopPrompts();
        prompts.addLast(last);
        playNext();
        render();
    }

    void stopPrompts() {
        presentation.stopAudio();
        deferred.clear();
        while (!prompts.isEmpty()) ack(prompts.removeFirst(), ToolWire.FAILED);
        cancelWaiting();
        audio.stopPrompt();
        render();
    }

    void showBoard() {
        int token = epoch;
        if (marks == null || !presentation.active() || !valid(token)) return;
        stopMic();
        dismissBoard();
        int ticket = presentation.open();
        Runnable displayed = () -> {
            if (!valid(token)) return;
            UUID id = presentation.drawn(token, ticket);
            if (id != null) send(ToolWire.ack(id, ToolWire.RECEIVED), () -> token == epoch);
        };
        board = new AlertDialog.Builder(activity).setTitle("查看画板")
            .setView(new PhoneBoard(activity, marks, displayed)).setPositiveButton("关闭", null).create();
        board.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        board.show();
    }

    private void dismissBoard() {
        if (board != null) board.dismiss();
        board = null;
    }

    void foreground(boolean active) {
        presentation.foreground(active);
        if (!active) {
            dismissBoard();
            stopMic();
            audio.muteSource();
            stopPrompts();
        } else if (presentation.waiting(epoch)) {
            showBoard();
        }
        render();
    }

    // May arrive on the SDK thread. Invalidate in-flight sends immediately.
    synchronized void interruptPath() {
        epoch++;
        config = null;
        wire.interrupt();
        writer.getQueue().clear();
        ui.post(() -> {
            if (closed) return;
            flags = 0;
            appliedConfig = null;
            last = null;
            videoStatus = "等待恢复连接";
            presentation.clear();
            marks = null;
            dismissBoard();
            audio.muteSource();
            stopPrompts();
            stopMic();
            render();
        });
    }

    synchronized void restoredPath() {
        byte[] request = wire.resumeRequest();
        if (request != null) send(request, () -> config == null);
    }

    private void render() {
        if (!closed) views.tools(canTalk(), talking, marks != null, enabled() && last != null,
            playing || !prompts.isEmpty(), delivery != null);
    }

    void close() {
        closed = true;
        talking = false;
        hold++;
        config = null;
        link.onTool(null);
        writer.getQueue().clear();
        writer.shutdown();
        clearWaiting();
        audio.close();
        prompts.clear();
        deferred.clear();
        marks = null;
        last = null;
        presentation.clear();
        dismissBoard();
        ui.removeCallbacksAndMessages(null);
        wire.interrupt();
        views.tools(false, false, false, false, false, false);
    }
}
