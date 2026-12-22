package com.lortzing.videocall;

import android.content.Context;
import java.io.IOException;

/** One attempt per selection. Only a committed ready callback owns the session. */
final class PairedCalls implements AutoCloseable {
    interface Listener {
        void ready(ScreenSession session);
        void failed(String message);
    }

    interface Dial {
        void start(String peerId, Listener listener);
        void cancel();
    }

    interface Opener {
        Dial open() throws IOException;
    }

    private boolean started;
    private boolean finished;
    private Dial pending;

    // Build capability only. Never read assets or initialize the SDK on the UI thread.
    static boolean available(Context context) { return PairedDialer.ENABLED; }

    void start(Context context, String peerId, Listener listener) {
        Context app = context.getApplicationContext();
        start(peerId, listener, () -> {
            if (!PairedDialer.ENABLED) return null;
            String endpoint = SignalConfig.endpoint(SignalConfig.read(app));
            return endpoint == null ? null : PairedDialer.open(app, endpoint);
        });
    }

    void start(String peerId, Listener listener, Opener opener) {
        synchronized (this) {
            if (started || finished) throw new IllegalStateException("paired call already used");
            started = true;
        }
        new Thread(() -> prepare(peerId, listener, opener), "paired-call").start();
    }

    private void prepare(String peerId, Listener listener, Opener opener) {
        Listener delivery = new Listener() {
            public void ready(ScreenSession session) {
                if (!finish()) {
                    session.close();
                    return;
                }
                try {
                    listener.ready(session);
                } catch (RuntimeException ignored) {
                    session.close();
                }
            }

            public void failed(String message) {
                if (finish()) listener.failed(message);
            }
        };
        Dial dial = null;
        try {
            synchronized (this) { if (finished) return; }
            dial = opener.open();
            if (dial == null) {
                delivery.failed("当前安装包未配置已配对呼叫");
                return;
            }
            boolean cancelled;
            synchronized (this) {
                cancelled = finished;
                if (!cancelled) pending = dial;
            }
            if (cancelled) {
                dial.cancel();
                return;
            }
            // TrustedDial also honors cancellation before its worker starts.
            dial.start(peerId, delivery);
        } catch (IOException | RuntimeException | LinkageError error) {
            if (dial != null) dial.cancel();
            delivery.failed("无法启动已配对呼叫，请检查安装包配置");
        }
    }

    private synchronized boolean finish() {
        if (finished) return false;
        finished = true;
        pending = null;
        return true;
    }

    void cancel() {
        Dial dial;
        synchronized (this) {
            dial = pending;
            finish();
        }
        if (dial != null) dial.cancel();
    }

    @Override public void close() { cancel(); }
}
