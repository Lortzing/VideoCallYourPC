package com.lortzing.videocall;

import android.content.Context;
import com.lortzing.videocall.CallDiagnostics.Speech;
import android.media.AudioAttributes;
import android.media.AudioFocusRequest;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;
import android.os.Handler;
import android.os.Looper;
import android.speech.tts.TextToSpeech;
import android.speech.tts.UtteranceProgressListener;
import android.speech.tts.Voice;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

/** Phone-local output. One prompt at a time. Never change system volume, routing or mute. */
final class CallAudio {
    private static final int RATE = 16000;
    private static final int PCM = AudioFormat.ENCODING_PCM_16BIT;
    private final Context app;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AudioManager manager;
    private AudioFocusRequest focus;
    private volatile AudioRecord recorder;
    private AudioTrack source, tone;
    private TextToSpeech speech;
    private android.media.MediaPlayer onlinePlayer;
    private Consumer<Boolean> completion;
    private Runnable playbackTimeout;
    private volatile long generation;
    private Speech playbackFailure;
    Speech playbackFailure() { return playbackFailure; }
    private boolean closed;

    CallAudio(Context context) {
        app = context.getApplicationContext();
        manager = (AudioManager)app.getSystemService(Context.AUDIO_SERVICE);
    }

    private static AudioTrack output(int bytes, int mode) {
        AudioTrack value = new AudioTrack.Builder()
            .setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build())
            .setAudioFormat(new AudioFormat.Builder().setSampleRate(RATE).setEncoding(PCM)
                .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
            .setTransferMode(mode).setBufferSizeInBytes(bytes).build();
        if (value.getState() == AudioTrack.STATE_UNINITIALIZED) {
            value.release();
            throw new IllegalStateException();
        }
        return value;
    }

    void shared(byte[] data) {
        if (closed || recorder != null) return;
        try {
            if (source == null) {
                int min = AudioTrack.getMinBufferSize(RATE, AudioFormat.CHANNEL_OUT_MONO, PCM);
                if (min <= 0) return;
                source = output(Math.max(min, 3840), AudioTrack.MODE_STREAM);
                source.play();
            }
            // Drop late samples instead of buffering across interruptions.
            if (source.write(data, 0, data.length, AudioTrack.WRITE_NON_BLOCKING) < 0) muteSource();
        } catch (RuntimeException unavailable) { muteSource(); }
    }

    private static void release(AudioTrack track) {
        if (track == null) return;
        try { track.pause(); track.flush(); } catch (RuntimeException ignored) {}
        try { track.release(); } catch (RuntimeException ignored) {}
    }

    void muteSource() {
        release(source);
        source = null;
    }

    interface Samples { void chunk(byte[] data, int length); }

    boolean startMic(Runnable started, Samples samples, Runnable interrupted) {
        if (closed || recorder != null) return false;
        muteSource();
        try {
            focus = new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                .setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build())
                .setOnAudioFocusChangeListener(change -> {
                    if (change < 0) interrupted.run();
                }, ui).build();
            if (manager == null || manager.requestAudioFocus(focus) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED)
                throw new IllegalStateException();
            int min = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, PCM);
            if (min <= 0) throw new IllegalStateException();
            final AudioRecord mic = new AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                RATE, AudioFormat.CHANNEL_IN_MONO, PCM, Math.max(2560, min));
            recorder = mic;
            mic.startRecording();
            if (mic.getRecordingState() != AudioRecord.RECORDSTATE_RECORDING) throw new IllegalStateException();
            started.run();
            new Thread(() -> {
                byte[] bytes = new byte[640];
                try {
                    while (mic == recorder) {
                        int count = mic.read(bytes, 0, bytes.length);
                        if (count <= 0 || (count & 1) != 0) break;
                        if (mic == recorder) samples.chunk(bytes, count);
                    }
                } catch (RuntimeException ignored) {
                } finally {
                    java.util.Arrays.fill(bytes, (byte)0);
                    ui.post(() -> { if (mic == recorder) interrupted.run(); });
                }
            }, "phone-push-to-talk").start();
            return true;
        } catch (RuntimeException unavailable) {
            stopMic();
            return false;
        }
    }

    void stopMic() {
        AudioRecord mic = recorder;
        recorder = null;
        if (mic != null) {
            try { mic.stop(); } catch (RuntimeException ignored) {}
            try { mic.release(); } catch (RuntimeException ignored) {}
        }
        if (manager != null && focus != null) {
            try { manager.abandonAudioFocusRequest(focus); } catch (RuntimeException ignored) {}
        }
        focus = null;
    }

    static final String SAMPLE = "你好，我是你的通话助手。数字测试，一二三。";
    private String sampleInfo = "";
    String sampleInfo() { return sampleInfo; }

    // The system default can have unknown network behavior. No text argument by design.
    void previewDefault(Consumer<Boolean> done) {
        begin(SAMPLE, true, done);
    }

    // Null means a pair of local tones. A receipt follows a playback marker or TTS onDone.
    void play(String text, Consumer<Boolean> done) {
        begin(text, false, done);
    }

    private void begin(String text, boolean sampleOnly, Consumer<Boolean> done) {
        stopPrompt();
        sampleInfo = "";
        playbackFailure = Speech.PLAYBACK;
        if (closed) { done.accept(false); return; }
        long token = ++generation;
        completion = done;
        try {
            if (text == null) {
                short[] two = new short[7200];
                for (int start : new int[]{0, 4800}) {
                    for (int i = 0; i < 2400; i++) {
                        double edge = Math.min(1.0, Math.min(i, 2399-i) / 100.0);
                        two[start+i] = (short)(9000 * edge * Math.sin(2 * Math.PI * 880 * i / RATE));
                    }
                }
                tone = output(two.length * 2, AudioTrack.MODE_STATIC);
                if (tone.write(two, 0, two.length) != two.length) throw new IllegalStateException();
                tone.setPlaybackPositionUpdateListener(new AudioTrack.OnPlaybackPositionUpdateListener() {
                    public void onMarkerReached(AudioTrack track) { finish(token, true); }
                    public void onPeriodicNotification(AudioTrack track) {}
                }, ui);
                if (tone.setNotificationMarkerPosition(two.length) != AudioTrack.SUCCESS)
                    throw new IllegalStateException();
                tone.play();
            } else {
                playbackFailure = Speech.ENGINE;
                speech = new TextToSpeech(app, status -> ui.post(() -> prepareSpeech(token, status, text, sampleOnly)));
            }
            playbackTimeout = () -> finish(token, false);
            ui.postDelayed(playbackTimeout, text == null ? 3000 : 10000);
        } catch (RuntimeException failure) { finish(token, false); }
    }

    private static void candidate(OfflineSpeech options, TextToSpeech engine, Voice voice) {
        if (voice == null) return;
        try {
            Set<String> features = voice.getFeatures();
            options.add(voice.getName(), voice.getLocale(), voice.isNetworkConnectionRequired(),
                features != null && features.contains(TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED),
                voice.getQuality(), () -> engine.setVoice(voice) == TextToSpeech.SUCCESS);
        } catch (RuntimeException invalid) { /* skip incomplete engine metadata */ }
    }

    private static String describeVoice(TextToSpeech engine) {
        try {
            Voice current = engine.getVoice();
            if (current != null) {
                Set<String> features = current.getFeatures();
                if (features != null && features.contains(TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED))
                    return null;
                String name = current.getName();
                String locale = current.getLocale() == null ? "" : current.getLocale().toLanguageTag();
                return (name == null || name.trim().isEmpty() ? "未提供名称" : name)
                    + " · " + locale + (current.isNetworkConnectionRequired() ? " · 需联网" : " · 标为本地");
            }
        } catch (RuntimeException ignored) {}
        return "系统未提供声音名称，无法确认是否离线";
    }

    private void prepareSpeech(long token, int status, String text, boolean sampleOnly) {
        if (generation != token || speech == null) return;
        if (status != TextToSpeech.SUCCESS) { finish(token, false); return; }
        playbackFailure = Speech.LOAD;
        final TextToSpeech engine = speech;
        // Engine discovery and voice loading can block. Keep the UI free for frame ACKs.
        new Thread(() -> {
            if (sampleOnly) {
                // Keep the initialized system default even if the engine enumerates no voices.
                // Do not call setLanguage or setVoice here: these can initiate a data download.
                String info = describeVoice(engine);
                ui.post(() -> {
                    if (generation != token || engine != speech) return;
                    if (info == null) {
                        playbackFailure = Speech.MISSING;
                        finish(token, false);
                        return;
                    }
                    sampleInfo = info;
                    speak(token, SAMPLE, true);
                });
                return;
            }
            OfflineSpeech options = new OfflineSpeech(Locale.getDefault());
            try { candidate(options, engine, engine.getVoice()); } catch (RuntimeException ignored) {}
            try { candidate(options, engine, engine.getDefaultVoice()); } catch (RuntimeException ignored) {}
            try {
                Set<Voice> voices = engine.getVoices();
                if (voices != null) for (Voice voice : voices) candidate(options, engine, voice);
            } catch (RuntimeException ignored) {}
            OfflineSpeech.Result result = options.prepare(() -> token == generation);
            ui.post(() -> {
                if (generation != token || engine != speech) return;
                if (result != OfflineSpeech.Result.READY) {
                    playbackFailure = result == OfflineSpeech.Result.MISSING
                        ? Speech.MISSING : Speech.LOAD;
                    finish(token, false);
                    return;
                }
                speak(token, text, false);
            });
        }, "phone-offline-voice").start();
    }

    // A bounded in-memory source. Never give a peer control of a file path or URL.
    void playMP3(byte[] bytes, Consumer<Boolean> done) {
        stopPrompt();
        playbackFailure = Speech.PLAYBACK;
        if (closed || bytes == null || bytes.length < 2 || bytes.length > ToolWire.MP3_LIMIT
                || (bytes[0] & 255) != 255 || (bytes[1] & 0xe0) != 0xe0) {
            done.accept(false);
            return;
        }
        long token = ++generation;
        completion = done;
        try {
            android.media.MediaPlayer player = new android.media.MediaPlayer();
            onlinePlayer = player;
            player.setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build());
            player.setDataSource(new android.media.MediaDataSource() {
                @Override public long getSize() { return bytes.length; }
                @Override public int readAt(long position, byte[] buffer, int offset, int length) {
                    if (position < 0 || position >= bytes.length) return -1;
                    int count = Math.min(length, bytes.length - (int)position);
                    System.arraycopy(bytes, (int)position, buffer, offset, count);
                    return count;
                }
                @Override public void close() {}
            });
            player.setOnPreparedListener(value -> {
                if (generation != token || onlinePlayer != value) return;
                try {
                    if (value.getDuration() > 120000) { finish(token, false); return; }
                    value.start();
                } catch (RuntimeException unavailable) { finish(token, false); }
            });
            player.setOnErrorListener((value, what, extra) -> { finish(token, false); return true; });
            player.setOnCompletionListener(value -> finish(token, true));
            playbackTimeout = () -> finish(token, false);
            ui.postDelayed(playbackTimeout, 125000);
            player.prepareAsync();
        } catch (RuntimeException unavailable) { finish(token, false); }
    }

    void playRendered(byte[] pcm, Consumer<Boolean> done) {
        stopPrompt();
        playbackFailure = Speech.PLAYBACK;
        if (closed || pcm.length < 2 || pcm.length > ToolWire.SPEECH_LIMIT || pcm.length % 2 != 0) {
            done.accept(false);
            return;
        }
        long token = ++generation;
        completion = done;
        try {
            tone = output(pcm.length, AudioTrack.MODE_STATIC);
            if (tone.write(pcm, 0, pcm.length) != pcm.length) throw new IllegalStateException();
            tone.setPlaybackPositionUpdateListener(new AudioTrack.OnPlaybackPositionUpdateListener() {
                public void onMarkerReached(AudioTrack track) { finish(token, true); }
                public void onPeriodicNotification(AudioTrack track) {}
            }, ui);
            if (tone.setNotificationMarkerPosition(pcm.length / 2) != AudioTrack.SUCCESS)
                throw new IllegalStateException();
            playbackTimeout = () -> finish(token, false);
            ui.postDelayed(playbackTimeout, 5000L + pcm.length * 500L / RATE);
            tone.play();
        } catch (RuntimeException failure) { finish(token, false); }
    }

    private void speak(long token, String text, boolean sampleOnly) {
        playbackFailure = Speech.PLAYBACK;
        ui.removeCallbacks(playbackTimeout);
        ui.postDelayed(playbackTimeout, sampleOnly ? 20000 : 600000);
        try {
            if (speech.setOnUtteranceProgressListener(new UtteranceProgressListener() {
                public void onStart(String id) {}
                public void onDone(String id) { ui.post(() -> finish(token, true)); }
                public void onError(String id) { ui.post(() -> finish(token, false)); }
                @Override public void onStop(String id, boolean interrupted) { onError(id); }
            }) != TextToSpeech.SUCCESS) throw new IllegalStateException();
            // Once accepted, never replay or try a different voice on a late callback.
            if (speech.speak(sampleOnly ? SAMPLE : text, TextToSpeech.QUEUE_FLUSH, null, sampleOnly ? "sample" : "local-reply") != TextToSpeech.SUCCESS)
                throw new IllegalStateException();
        } catch (RuntimeException unavailable) { finish(token, false); }
    }

    private void finish(long token, boolean ok) {
        if (generation != token || completion == null) return;
        Consumer<Boolean> done = completion;
        completion = null;
        if (playbackTimeout != null) ui.removeCallbacks(playbackTimeout);
        playbackTimeout = null;
        generation++;
        if (onlinePlayer != null) {
            onlinePlayer.release();
            onlinePlayer = null;
        }
        release(tone);
        tone = null;
        if (speech != null) {
            TextToSpeech old = speech;
            speech = null;
            // A blocked vendor binder must not freeze the view that acknowledges frames.
            new Thread(() -> {
                try { old.stop(); } catch (RuntimeException ignored) {}
                try { old.shutdown(); } catch (RuntimeException ignored) {}
            }, "phone-tts-close").start();
        }
        done.accept(ok);
    }

    void stopPrompt() {
        playbackFailure = Speech.STOPPED;
        finish(generation, false);
    }

    void close() {
        closed = true;
        stopMic();
        muteSource();
        stopPrompt();
        ui.removeCallbacksAndMessages(null);
    }
}
