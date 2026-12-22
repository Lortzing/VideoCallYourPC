package com.lortzing.videocall;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.view.WindowManager;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Read-only local results. Nothing here can originate a remote task or select a remote inbox. */
final class InboxViews {
    private final Activity activity;
    private final PairingViews views;
    private final CallAudio narrator;
    private final ThreadPoolExecutor storage = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(128), job -> new Thread(job, "inbox-storage"));
    private List<PairingController.Peer> peers = Collections.emptyList();
    private List<PairingController.Peer> lastLoaded = Collections.emptyList();
    private AlertDialog dialog;
    private int generation;
    private String activePeer;

    InboxViews(Activity activity, PairingViews views) {
        this.activity = activity;
        this.views = views;
        narrator = new CallAudio(activity);
    }

    private void enqueue(Runnable job) {
        try { storage.execute(job); }
        catch (RejectedExecutionException full) { problem(); }
    }

    private void problem() {
        activity.runOnUiThread(() -> {
            if (!activity.isDestroyed() && !activity.isFinishing())
                views.setStatus("收件箱暂不可用，请稍后重试", PairingViews.TONE_WARN);
        });
    }

    private PhoneInbox box(PairingController.Peer peer) {
        return new PhoneInbox(activity.getNoBackupFilesDir(), peer.id, peer.pairedAtMs);
    }

    private PairingController.Peer peer(String id) {
        for (PairingController.Peer peer : peers) if (peer.id.equals(id)) return peer;
        return null;
    }

    void sync(List<PairingController.Peer> next, boolean recordsLoaded) {
        List<PairingController.Peer> prior = lastLoaded;
        peers = next;
        if (recordsLoaded) lastLoaded = next;
        for (PairingController.Peer old : prior) {
            PairingController.Peer current = peer(old.id);
            if (current == null || current.pairedAtMs != old.pairedAtMs) {
                dismiss();
                if (!recordsLoaded) continue;
                enqueue(() -> {
                    try { box(old).erase(); } catch (IOException | RuntimeException e) { problem(); }
                });
            }
        }
        refresh(activePeer);
    }

    void refresh(String selected) {
        activePeer = selected;
        List<PairingController.Peer> snapshot = peers;
        int token = generation;
        enqueue(() -> {
            int count = 0;
            try {
                for (PairingController.Peer peer : snapshot) {
                    if (selected != null && !selected.equals(peer.id)) continue;
                    for (PhoneInbox.Item item : box(peer).list()) if (!item.read) count++;
                }
                int unread = count;
                activity.runOnUiThread(() -> {
                    if (generation == token && peers == snapshot) views.unread(unread);
                });
            } catch (IOException | RuntimeException error) { problem(); }
        });
    }

    CallTools.Delivery bind(String selected, long pairedAt) {
        PairingController.Peer bound = peer(selected);
        if (bound == null || bound.pairedAtMs != pairedAt) return null;
        refresh(selected);
        return (event, saved) -> {
            PairingController.Peer current = peer(selected);
            if (current == null || current.pairedAtMs != bound.pairedAtMs) return;
            enqueue(() -> {
                try {
                    box(bound).store(event.id, event.text);
                    activity.runOnUiThread(() -> {
                        PairingController.Peer live = peer(selected);
                        if (live == null || live.pairedAtMs != bound.pairedAtMs) return;
                        saved.accept(true);
                        refresh(activePeer);
                    });
                } catch (IOException | RuntimeException unavailable) {
                    activity.runOnUiThread(() -> saved.accept(false));
                    problem();
                }
            });
        };
    }

    private void present(AlertDialog value) {
        if (dialog != null) dialog.dismiss();
        dialog = value;
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(d -> {
            if (dialog == value) { dialog = null; narrator.stopPrompt(); }
        });
        dialog.show();
    }

    void open(String selected) {
        dismiss();
        if (peers.isEmpty()) {
            present(new AlertDialog.Builder(activity).setTitle("收件箱").setMessage("尚无已配对的电脑")
                .setPositiveButton("关闭", null).create());
            return;
        }
        if (selected == null && peers.size() > 1) {
            List<PairingController.Peer> snapshot = peers;
            String[] names = new String[snapshot.size()];
            for (int i = 0; i < names.length; i++) names[i] = PairingViews.peerLabel(snapshot.get(i));
            present(new AlertDialog.Builder(activity).setTitle("收件箱").setItems(names,
                (dialog, index) -> { if (snapshot == peers) open(snapshot.get(index).id); }).create());
            return;
        }
        PairingController.Peer bound = selected == null ? peers.get(0) : peer(selected);
        if (bound == null) return;
        int token = generation;
        enqueue(() -> {
            try {
                List<PhoneInbox.Item> items = box(bound).list();
                activity.runOnUiThread(() -> {
                    if (generation != token || bound != peer(bound.id)) return;
                    AlertDialog.Builder builder = new AlertDialog.Builder(activity).setTitle(PairingViews.peerLabel(bound) + " · 收件箱")
                        .setNegativeButton("关闭", null);
                    if (items.isEmpty()) builder.setMessage("暂无结果");
                    else {
                        String[] titles = new String[items.size()];
                        for (int i = 0; i < items.size(); i++) {
                            PhoneInbox.Item item = items.get(i);
                            String intro = item.text.replace('\n', ' ');
                            if (intro.codePointCount(0, intro.length()) > 40)
                                intro = intro.substring(0, intro.offsetByCodePoints(0, 40)) + "…";
                            titles[i] = (item.read ? "" : "未读 · ") + intro;
                        }
                        builder.setItems(titles, (d, index) -> detail(bound, items.get(index)));
                    }
                    present(builder.create());
                });
            } catch (IOException | RuntimeException error) { problem(); }
        });
    }

    private void detail(PairingController.Peer bound, PhoneInbox.Item item) {
        if (bound != peer(bound.id)) return;
        AlertDialog.Builder builder = new AlertDialog.Builder(activity).setTitle(PairingViews.peerLabel(bound))
            .setMessage(item.text).setNegativeButton("关闭", null).setNeutralButton("本地朗读", null);
        if (!item.read) builder.setPositiveButton("标为已读", (d, which) -> enqueue(() -> {
            try {
                box(bound).markRead(item.id);
                activity.runOnUiThread(() -> { if (bound == peer(bound.id)) refresh(activePeer); });
            } catch (IOException | RuntimeException error) { problem(); }
        }));
        AlertDialog detail = builder.create();
        present(detail);
        android.widget.Button play = detail.getButton(DialogInterface.BUTTON_NEUTRAL);
        play.setOnClickListener(v -> {
            if (play.isSelected()) { narrator.stopPrompt(); return; }
            if (bound != peer(bound.id)) return;
            play.setSelected(true);
            play.setText("停止播放");
            narrator.play(item.text, done -> {
                play.setSelected(false);
                play.setText(done ? "重播" : "重新播放");
            });
        });
    }

    void dismiss() {
        generation++;
        if (dialog != null) dialog.dismiss();
        dialog = null;
        narrator.stopPrompt();
    }

    void close() {
        dismiss();
        peers = Collections.emptyList();
        lastLoaded = Collections.emptyList();
        narrator.close();
        storage.shutdown();
    }
}
