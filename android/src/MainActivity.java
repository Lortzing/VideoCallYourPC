package com.lortzing.videocall;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.view.WindowInsets;
import android.view.WindowManager;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class MainActivity extends Activity {
    private static final int REQUEST_IMAGE = 2;

    private PairingViews views;
    private PairingController pairing;
    private int pairingGeneration;
    private PairingController.State pairingState;
    private boolean wasPairingBusy;
    private String lastControllerStatus = "";
    private boolean suppressSameStatus;
    private int currentTab = PairingViews.TAB_HOME;
    private AlertDialog forgetDialog;

    private ScreenSession active;
    private boolean decoding;
    private int decodeGeneration;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);

        views = new PairingViews(this, new PairingViews.Callbacks() {
            @Override public void onSelectTab(int tab) { selectTab(tab); }
            @Override public void onPickQrImage() { openPicker(); }
            @Override public void onPasteInvite(int targetTab) { pasteInvite(targetTab); }
            @Override public void onStartPairing(String invitation, String name) { startPairing(invitation, name); }
            @Override public void onConfirmPairing() { confirmPairing(); }
            @Override public void onCancelPairing() { cancelPairing(); }
            @Override public void onRequestForget(PairingController.Peer peer) { requestForget(peer); }
            @Override public void onStartTempCall(String invitation) { startTempCall(invitation); }
            @Override public void onHangupCall() { if (active != null) stop("已挂断"); }
        });

        setContentView(views.rootView());
        views.applySystemBars(getWindow(), false);
        views.rootView().setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.ime());
                views.applyInsets(bars.left, bars.top, bars.right, bars.bottom);
            } else {
                views.applyInsets(
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
            }
            return insets;
        });

        final int token = ++pairingGeneration;
        // 信令地址只从安装包内读取（空文件为未配置）；只在发起配对后的后台线程上读取，不占用界面线程。
        pairing = new PairingController(getNoBackupFilesDir(), state ->
            runOnUiThread(() -> onPairingChanged(token, state)), () -> {
                try (InputStream input = getAssets().open("SignalEndpoint.txt")) {
                    java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[256];
                    int count;
                    while (bytes.size() <= PairingController.MAX_ENDPOINT_BYTES
                            && (count = input.read(chunk)) > 0) {
                        bytes.write(chunk, 0, count);
                    }
                    return bytes.toByteArray();
                }
            });
        pairing.refresh();

        stop("");
    }

    private boolean isPairingBusy() {
        return pairingState != null && pairingState.busy;
    }

    private void selectTab(int tab) {
        if (active != null) return;
        if (tab != currentTab) {
            boolean cancelled = false;
            if (isPairingBusy() && pairing != null) {
                pairing.cancel();
                cancelled = true;
            }
            currentTab = tab;
            views.setActiveTab(tab);
            if (!cancelled && !decoding) {
                views.setStatus("", PairingViews.TONE_NEUTRAL);
            }
        }
    }

    private void openPicker() {
        if (active != null || decoding || isPairingBusy()) return;
        Intent intent;
        if (Build.VERSION.SDK_INT >= 33) {
            intent = new Intent(MediaStore.ACTION_PICK_IMAGES);
            intent.setType("image/*");
            // Single selection is the default. A multi-select limit of one cancels the picker.
        } else {
            intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("image/*");
        }
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        intent.putExtra(Intent.EXTRA_LOCAL_ONLY, true);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQUEST_IMAGE);
        } catch (ActivityNotFoundException ex) {
            views.setStatus("无法打开系统图片选择器，仍可粘贴邀请", PairingViews.TONE_WARN);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_IMAGE) return;
        if (result != RESULT_OK || data == null || active != null || decoding || isPairingBusy()) return;
        // A new selection supersedes any previous invitation, even on decode failure.
        views.clearPairInvite();
        views.clearTempInvite();
        ClipData clip = data.getClipData();
        if (clip != null && clip.getItemCount() > 1) {
            views.setStatus("请选用只含一个有效邀请二维码的图片", PairingViews.TONE_WARN);
            return;
        }
        Uri uri = data.getData();
        if (uri == null && clip != null && clip.getItemCount() == 1) uri = clip.getItemAt(0).getUri();
        if (uri == null) return;
        decoding = true;
        views.setDecoding(true);
        final int generation = ++decodeGeneration;
        final Uri picked = uri;
        views.setStatus("正在识别邀请二维码…", PairingViews.TONE_NEUTRAL);
        new Thread(() -> {
            byte[] bytes = null;
            String text = null;
            try {
                bytes = readLimited(picked);
                text = InviteImage.extract(bytes);
            } catch (Exception ignored) {
                text = null;
            } finally {
                if (bytes != null) Arrays.fill(bytes, (byte) 0);
            }
            final String shown = text;
            runOnUiThread(() -> applyImport(generation, shown));
        }).start();
    }

    private byte[] readLimited(Uri uri) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            return InvitationQR.readLimited(in);
        } catch (SecurityException | IOException ex) {
            throw new IOException();
        }
    }

    private void applyImport(int generation, String shown) {
        if (generation != decodeGeneration || active != null || isPairingBusy()
                || isFinishing() || isDestroyed()) return;
        decoding = false;
        views.setDecoding(false);
        if (shown == null) {
            views.setStatus("请选用只含一个有效邀请二维码的图片", PairingViews.TONE_WARN);
            return;
        }
        if (shown.startsWith("VCP2|")) {
            currentTab = PairingViews.TAB_PAIR;
            views.setActiveTab(PairingViews.TAB_PAIR);
            views.clearTempInvite();
            views.ensureDefaultPairName();
            views.setPairInviteText(shown);
            views.setStatus("已识别配对邀请（VCP2），请确认备注后点击「开始配对」", PairingViews.TONE_ACCENT);
            return;
        }
        if (shown.startsWith("VC1|")) {
            currentTab = PairingViews.TAB_TEMP;
            views.setActiveTab(PairingViews.TAB_TEMP);
            views.clearPairInvite();
            views.setTempInviteText(shown);
            views.setStatus("已识别一次性临时邀请（VC1），请确认后点击「发起临时直连」", PairingViews.TONE_ACCENT);
            return;
        }
        views.setStatus("请选用只含一个有效邀请二维码的图片", PairingViews.TONE_WARN);
    }

    private void pasteInvite(int targetTab) {
        if (active != null || decoding || isPairingBusy()) return;
        ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() < 1) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        CharSequence raw = clip.getItemAt(0).coerceToText(this);
        String text = raw == null ? "" : raw.toString().trim();
        if (text.isEmpty()) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        if (text.startsWith("VCP2|")) {
            currentTab = PairingViews.TAB_PAIR;
            views.setActiveTab(PairingViews.TAB_PAIR);
            views.clearTempInvite();
            views.ensureDefaultPairName();
            views.setPairInviteText(text);
            views.setStatus("已粘贴配对邀请（VCP2），请确认备注后点击「开始配对」", PairingViews.TONE_ACCENT);
            return;
        }
        if (text.startsWith("VC1|")) {
            currentTab = PairingViews.TAB_TEMP;
            views.setActiveTab(PairingViews.TAB_TEMP);
            views.clearPairInvite();
            views.setTempInviteText(text);
            views.setStatus("已粘贴一次性临时邀请（VC1），请确认后点击「发起临时直连」", PairingViews.TONE_ACCENT);
            return;
        }
        if (targetTab == PairingViews.TAB_PAIR) {
            views.setPairInviteText(text);
        } else {
            views.setTempInviteText(text);
        }
        views.setStatus("已粘贴文本，请确认为 VCP2| 配对邀请或 VC1| 临时邀请", PairingViews.TONE_WARN);
    }

    private void startPairing(String invitation, String name) {
        if (active != null || decoding || pairing == null || isPairingBusy()) return;
        String text = invitation == null ? "" : invitation.trim();
        String note = name == null ? "" : name.trim();
        if (note.isEmpty()) note = PairingViews.DEFAULT_MAC_NAME;
        if (text.isEmpty()) {
            views.setStatus("请粘贴或导入电脑的配对邀请", PairingViews.TONE_WARN);
            return;
        }
        if (text.startsWith("VC1|")) {
            views.setStatus("这是临时通话邀请（VC1），请在「临时连接」页使用", PairingViews.TONE_WARN);
            return;
        }
        if (!text.startsWith("VCP2|")) {
            views.setStatus("配对邀请无效，请确认以 VCP2| 开头", PairingViews.TONE_WARN);
            return;
        }
        suppressSameStatus = false;
        views.setStatus("", PairingViews.TONE_NEUTRAL);
        pairing.join(text, note);
    }

    private void confirmPairing() {
        if (active != null || pairing == null || !isPairingBusy()) return;
        if (pairingState.code == null || pairingState.code.isEmpty()) return;
        suppressSameStatus = false;
        pairing.confirm();
    }

    private void cancelPairing() {
        suppressSameStatus = false;
        if (pairing != null) pairing.cancel();
    }

    private void onPairingChanged(int token, PairingController.State state) {
        if (token != pairingGeneration || pairing == null || isFinishing() || isDestroyed()) return;
        boolean prevBusy = wasPairingBusy;
        pairingState = state;
        wasPairingBusy = state.busy;
        if (state.busy) {
            views.clearPairInvite();
        }
        views.renderPairingState(state);
        String nextStatus = state.status == null ? "" : state.status;
        boolean quietRefresh = suppressSameStatus && !state.busy && !prevBusy
            && nextStatus.equals(lastControllerStatus);
        suppressSameStatus = false;
        lastControllerStatus = nextStatus;
        if (state.busy) {
            views.setStatus("", PairingViews.TONE_NEUTRAL);
            return;
        }
        if (prevBusy && "配对完成".equals(nextStatus)) {
            currentTab = PairingViews.TAB_HOME;
            views.setActiveTab(PairingViews.TAB_HOME);
            views.ensureDefaultPairName();
        }
        if (!quietRefresh && !decoding && active == null && !nextStatus.isEmpty()) {
            views.setStatus(nextStatus, classifyStatusTone(nextStatus));
        }
    }

    private void requestForget(final PairingController.Peer peer) {
        if (peer == null || active != null || pairing == null || isFinishing() || isDestroyed()) return;
        dismissForgetDialog();
        int dialogTheme = views.isDarkTheme()
            ? android.R.style.Theme_Material_Dialog_Alert
            : android.R.style.Theme_Material_Light_Dialog_Alert;
        forgetDialog = new AlertDialog.Builder(this, dialogTheme)
            .setTitle("忘记这台电脑？")
            .setMessage("将从本机移除「" + peer.name + "」的可信配对记录。移除后不会自动恢复，再次使用需重新配对。")
            .setPositiveButton("忘记", (dialog, which) -> {
                suppressSameStatus = false;
                if (pairing != null) pairing.remove(peer.id);
            })
            .setNegativeButton("取消", null)
            .create();
        forgetDialog.show();
    }

    private void dismissForgetDialog() {
        if (forgetDialog != null) {
            if (forgetDialog.isShowing()) forgetDialog.dismiss();
            forgetDialog = null;
        }
    }

    private void startTempCall(String invitation) {
        if (decoding || isPairingBusy()) return;
        if (active != null) { stop("已挂断"); return; }
        String text = invitation == null ? "" : invitation.trim();
        if (text.isEmpty()) {
            views.setStatus("请粘贴或导入一次性临时邀请（VC1）", PairingViews.TONE_WARN);
            return;
        }
        if (text.startsWith("VCP2|")) {
            views.setStatus("这是配对邀请（VCP2），请在「配对电脑」页使用", PairingViews.TONE_WARN);
            return;
        }
        if (!text.startsWith("VC1|")) {
            views.setStatus("临时通话邀请无效，请确认以 VC1| 开头", PairingViews.TONE_WARN);
            return;
        }
        final Direct direct = new Direct();
        beginSession(new ScreenSession() {
            private volatile boolean closed;
            public boolean isOpen() { return !closed; }
            public byte[] frame() throws Exception { return direct.frame(); }
            public void ack() throws Exception { direct.ack(); }
            public void close() { closed = true; direct.close(); }
        }, () -> direct.connect(text, 18944));
    }

    // Called on the activity thread after the paired connection is verified.
    void startAuthenticated(ScreenSession session) {
        if (active != null || decoding || isPairingBusy() || isFinishing() || isDestroyed() || !session.isOpen()) {
            session.close();
            return;
        }
        beginSession(session, () -> {});
    }

    private interface Connect { void run() throws Exception; }

    private void beginSession(ScreenSession session, Connect connect) {
        dismissForgetDialog();
        decodeGeneration++;
        views.clearTempInvite();
        views.clearPairInvite();
        views.setStatus("", PairingViews.TONE_NEUTRAL);
        views.setCallMode(true, "正在建立加密直连…");
        views.applySystemBars(getWindow(), true);
        active = session;
        new Thread(() -> receive(session, connect)).start();
    }

    private void receive(ScreenSession session, Connect connect) {
        try (ScreenSession link = session) {
            connect.run();
            runOnUiThread(() -> { if (active == link) views.updateCallStatus("等待 Mac 接听…"); });
            while (true) {
                byte[] bytes = link.frame();
                if (bytes.length < 4 || bytes.length > ScreenReceiver.MAX_FRAME_BYTES ||
                    bytes[0] != (byte)0xff || bytes[1] != (byte)0xd8 ||
                    bytes[bytes.length - 2] != (byte)0xff || bytes[bytes.length - 1] != (byte)0xd9)
                    throw new IOException();
                BitmapFactory.Options opt = new BitmapFactory.Options();
                opt.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(bytes, 0, bytes.length, opt);
                if (!"image/jpeg".equals(opt.outMimeType) || opt.outWidth < 1 || opt.outHeight < 1
                        || opt.outWidth > 1280 || opt.outHeight > 1280)
                    throw new IOException();
                Bitmap frame = BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
                if (frame == null || frame.getWidth() != opt.outWidth || frame.getHeight() != opt.outHeight)
                    throw new IOException();
                CountDownLatch applied = new CountDownLatch(1);
                runOnUiThread(() -> {
                    if (active != link || !link.isOpen()) {
                        frame.recycle();
                        applied.countDown();
                        return;
                    }
                    views.updateCallStatus("加密直连 · Mac 主屏幕");
                    views.setCallFrame(frame);
                    applied.countDown();
                });
                if (!applied.await(3, TimeUnit.SECONDS) || !link.isOpen()) return;
                link.ack();
            }
        } catch (Exception ignored) {
            // Never log endpoint, invitation or frame data.
        } finally {
            runOnUiThread(() -> { if (active == session) stop("直连结束或不可达，请检查网络和邀请"); });
        }
    }

    private void stop(String reason) {
        if (active != null) active.close();
        active = null;
        views.setCallMode(false, "");
        views.applySystemBars(getWindow(), false);
        if (reason != null && !reason.isEmpty()) {
            views.setStatus(reason, classifyStatusTone(reason));
        } else {
            views.setStatus("", PairingViews.TONE_NEUTRAL);
        }
    }

    private static int classifyStatusTone(String message) {
        if (message == null || message.isEmpty()) return PairingViews.TONE_NEUTRAL;
        if (message.contains("配对完成") || message.contains("已移除") || message.contains("已识别") || message.contains("已粘贴")) {
            return PairingViews.TONE_ACCENT;
        }
        if (message.contains("失败") || message.contains("损坏") || message.contains("缺失")
                || message.contains("不符") || message.contains("不可用") || message.contains("撤销")
                || message.contains("中断") || message.contains("不可达")) {
            return PairingViews.TONE_DANGER;
        }
        if (message.contains("超时") || message.contains("取消") || message.contains("无效")
                || message.contains("无法") || message.contains("请在") || message.contains("上限")) {
            return PairingViews.TONE_WARN;
        }
        return PairingViews.TONE_NEUTRAL;
    }

    @Override public void onBackPressed() {
        if (active != null) {
            stop("已挂断");
            return;
        }
        if (isPairingBusy()) {
            if (pairing != null) pairing.cancel();
            return;
        }
        if (currentTab != PairingViews.TAB_HOME) {
            selectTab(PairingViews.TAB_HOME);
            return;
        }
        super.onBackPressed();
    }

    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        // Retain this activity, call session, and pairing state during rotation.
        views.applyOrientation(config.orientation == Configuration.ORIENTATION_LANDSCAPE);
        views.requestLayoutAndInsets();
    }

    @Override protected void onStop() {
        dismissForgetDialog();
        if (decoding) {
            decodeGeneration++;
            decoding = false;
            views.setDecoding(false);
            if (active == null) views.setStatus("", PairingViews.TONE_NEUTRAL);
        }
        if (pairing != null) pairing.cancel();
        if (active != null) stop("已挂断");
        super.onStop();
    }

    @Override protected void onRestart() {
        super.onRestart();
        if (pairing != null) {
            suppressSameStatus = true;
            pairing.refresh();
        }
    }

    @Override protected void onDestroy() {
        dismissForgetDialog();
        pairingGeneration++;
        PairingController current = pairing;
        pairing = null;
        if (current != null) current.close();
        if (active != null) {
            active.close();
            active = null;
        }
        super.onDestroy();
    }
}
