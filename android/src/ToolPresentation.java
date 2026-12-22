package com.lortzing.videocall;

import java.util.UUID;

/** Per-call visibility, plus a receipt for the latest board until its first visible draw. */
final class ToolPresentation {
    // A token captured on receipt prevents queued sound from surviving a pause/resume cycle.
    private volatile Object visible;
    private UUID pending;
    private int epoch;
    private int presentation;

    ToolPresentation(boolean resumed) { foreground(resumed); }

    void foreground(boolean active) {
        if (active == active()) return;
        visible = active ? new Object() : null;
        presentation++;
    }

    void stopAudio() { if (active()) visible = new Object(); }
    boolean active() { return visible != null; }
    Object token() { return visible; }
    boolean current(Object token) { return token != null && token == visible; }

    void board(UUID id, int epoch) {
        this.epoch = epoch;
        pending = id;
        presentation++;
    }

    boolean waiting(int epoch) { return pending != null && this.epoch == epoch; }
    int open() { return ++presentation; }
    UUID drawn(int epoch, int ticket) {
        if (!active() || !waiting(epoch) || ticket != presentation) return null;
        UUID id = pending;
        pending = null;
        return id;
    }

    void clear() {
        pending = null;
        presentation++;
    }
}
