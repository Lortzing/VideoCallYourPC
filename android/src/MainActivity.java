package com.lortzing.videocall;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.LinearLayout;
import android.widget.Spinner;
import android.widget.TextView;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class MainActivity extends Activity {
    private Spinner videoPicker(LinearLayout box, String title, int[] values, String unit, int current) {
        TextView label = new TextView(this);
        label.setText(title);
        box.addView(label);
        Spinner picker = new Spinner(this);
        String[] labels = new String[values.length];
        int selected = 0;
        for (int i = 0; i < values.length; i++) {
            labels[i] = i == 0 ? "跟随 Mac" : values[i] + unit;
            if (current == values[i]) selected = i;
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, labels);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        picker.setAdapter(adapter);
        picker.setSelection(selected);
        box.addView(picker);
        return picker;
    }

    private void videoSettings() {
        CallTools owner = tools;
        android.content.SharedPreferences prefs = getSharedPreferences("video", MODE_PRIVATE);
        int level = prefs.getInt("level", 0);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, 0);
        Spinner side = videoPicker(box, "清晰度 · 画面长边", ToolWire.SIDES, " px",
            ToolWire.validVideo(level, 0) ? ToolWire.SIDES[level] : 0);
        int rate = prefs.getInt("fps", 0);
        Spinner fps = videoPicker(box, "帧率上限", ToolWire.RATES, " 帧/秒", rate);
        TextView note = new TextView(this);
        note.setText((owner == null ? "连接后自动应用" : owner.videoStatus())
            + "\n本机记住选择，实际帧率受网络和设备影响。切换显示器请在 Mac 上确认。");
        box.addView(note);
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.addView(box);
        new AlertDialog.Builder(this).setTitle("画面设置").setView(scroll)
            .setNegativeButton("取消", null).setPositiveButton("保存", (dialog, button) -> {
                prefs.edit().putInt("level", side.getSelectedItemPosition())
                    .putInt("fps", ToolWire.RATES[fps.getSelectedItemPosition()]).apply();
                int fields = (level == side.getSelectedItemPosition() ? 0 : 1)
                    | (rate == ToolWire.RATES[fps.getSelectedItemPosition()] ? 0 : 2);
                if (owner != null && owner == tools) owner.sendVideo(fields == 0 ? 3 : fields);
            }).show();
    }

    private static final int REQUEST_IMAGE = 2;
    private static final int REQUEST_MIC = 3;
    private static final int REQUEST_CAMERA = 4;
    private InviteScanner scanner;
    private boolean awaitingCamera, approvedScan;
    private CallTools tools;
    private InboxViews inbox;
    private CallTools requestingMic;

    private PairingViews views;
    private PairingController pairing;
    private int pairingGeneration;
    private PairingController.State pairingState;
    private boolean wasPairingBusy;
    private String lastControllerStatus = "";
    private boolean suppressSameStatus;
    private int currentTab = PairingViews.TAB_HOME;
    private AlertDialog forgetDialog;
    private AlertDialog voiceDemo;
    private CallAudio demoAudio;
    private PairingController.Peer repair, revoking;
    private boolean editing;
    private final java.util.concurrent.ThreadPoolExecutor lookups = new java.util.concurrent.ThreadPoolExecutor(
        2, 2, 15, TimeUnit.SECONDS, new java.util.concurrent.ArrayBlockingQueue<>(TrustedPeers.MAX_PEERS),
        task -> new Thread(task, "presence-lookup"));
    private final android.os.Handler leaseTimer = new android.os.Handler(android.os.Looper.getMainLooper());
    private volatile int lookupGeneration;
    private final CallDiagnostics history = new CallDiagnostics();
    private CallDiagnostics.Attempt attemptStats;

    private ScreenSession active;
    private Thread reader;
    private boolean frameDrawn;
    private final android.content.BroadcastReceiver screenOff = new android.content.BroadcastReceiver() {
        @Override public void onReceive(android.content.Context context, Intent intent) {
            if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction()) && inCall())
                stop("手机已锁屏或熄屏，通话已结束", CallDiagnostics.End.BACKGROUND);
        }
    };
    private volatile boolean hidden;
    private CountDownLatch pendingDraw;
    private long backDeadline;
    private int previousOrientation;
    private Runnable countdown;
    private PairedCalls pending;
    private String selectedPeer;
    private boolean resumed;
    private boolean checkedEndpoint;
    private boolean canUseRtc;
    private boolean decoding;
    private int decodeGeneration;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        registerReceiver(screenOff, new android.content.IntentFilter(Intent.ACTION_SCREEN_OFF));

        views = new PairingViews(this, new PairingViews.Callbacks() {
            @Override public void onSelectTab(int tab) { selectTab(tab); }
            @Override public void onPickQrImage() { openPicker(); }
            @Override public void onScan() { requestScan(); }
            @Override public void onRename(PairingController.Peer peer) { rename(peer); }
            @Override public void onRepair(PairingController.Peer peer, boolean revoked) {
                if (revoked) beginRepair(peer); else requestRepair(peer);
            }
            @Override public void onRefresh() { refreshPresence(); }
            @Override public void onVoiceDemo() { showVoiceDemo(); }
            @Override public void onDiagnostics() {
                if (inCall()) return;
                dismissForgetDialog();
                forgetDialog = new AlertDialog.Builder(MainActivity.this).setTitle("连接记录")
                    .setMessage(history.summary()).setPositiveButton("关闭", null).show();
            }
            @Override public void onPasteInvite(int targetTab) { pasteInvite(targetTab); }
            @Override public void onStartPairing(String invitation, String name) { startPairing(invitation, name); }
            @Override public void onConfirmPairing() { confirmPairing(); }
            @Override public void onCancelPairing() { cancelPairing(); }
            @Override public void onRequestForget(PairingController.Peer peer) { requestForget(peer); }
            @Override public void onCall(PairingController.Peer peer) { startPairedCall(peer); }
            @Override public void onStartTempCall(String invitation) { startTempCall(invitation); }
            @Override public void onRotate() {
                if (!inCall()) return;
                boolean wide = getResources().getConfiguration().orientation == Configuration.ORIENTATION_LANDSCAPE;
                setRequestedOrientation(wide ? android.content.pm.ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT
                    : android.content.pm.ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
            }
            @Override public void onHangupCall() { if (inCall()) stop("已挂断"); }
            @Override public void onInbox() {
                if (tools != null) tools.stopMic();
                if (!inCall() || selectedPeer != null) inbox.open(selectedPeer);
            }
            @Override public void onTalk(boolean down) { press(down); }
            @Override public void onVideo() { videoSettings(); }
            @Override public void onReplay() { if (tools != null) tools.replay(); }
            @Override public void onStopPrompt() { if (tools != null) tools.stopPrompts(); }
            @Override public void onBoard() { if (tools != null) tools.showBoard(); }
        });
        inbox = new InboxViews(this, views);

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
        // 信令地址只从安装包内读取（空文件为未配置），查询和配对都在后台进行。
        pairing = new PairingController(getNoBackupFilesDir(), state ->
            runOnUiThread(() -> onPairingChanged(token, state)), () -> SignalConfig.read(this));
        pairing.refresh();

        stop("");
    }

    private void showVoiceDemo() {
        if (!resumed || inCall() || voiceDemo != null || isPairingBusy() || decoding || editing) return;
        CallAudio audio = new CallAudio(this);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        body.setPadding(pad, pad, pad, 0);
        TextView sample = new TextView(this);
        sample.setText(CallAudio.SAMPLE);
        sample.setTextSize(17);
        body.addView(sample);
        TextView note = new TextView(this);
        note.setText("这里只读固定例句，系统默认声音可能联网。通话时可在 Mac「画面与声音」选晓晓或晓伊，手机直接播放。");
        note.setPadding(0, pad / 2, 0, pad / 2);
        body.addView(note);
        android.widget.Button system = new android.widget.Button(this);
        system.setText("试听手机系统默认声音");
        body.addView(system);
        android.widget.Button local = new android.widget.Button(this);
        local.setText("试听手机离线声音");
        body.addView(local);
        TextView status = new TextView(this);
        status.setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setPadding(0, pad / 2, 0, pad / 2);
        body.addView(status);
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.addView(body);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("语音试听").setView(scroll)
            .setNegativeButton("关闭", null).setNeutralButton("停止", null).create();
        voiceDemo = dialog;
        demoAudio = audio;
        dialog.setOnDismissListener(ignored -> {
            if (voiceDemo == dialog) closeVoiceDemo();
        });
        android.view.View.OnClickListener listen = button -> {
            if (!resumed || voiceDemo != dialog || inCall()) return;
            boolean useDefault = button == system;
            system.setEnabled(false);
            local.setEnabled(false);
            status.setText("正在准备声音…");
            java.util.function.Consumer<Boolean> done = ok -> {
                if (voiceDemo != dialog || !dialog.isShowing()) return;
                system.setEnabled(true);
                local.setEnabled(true);
                String detail = useDefault ? audio.sampleInfo() : "";
                String message = ok ? (useDefault ? "系统默认声音" : "手机离线声音") + " · 引擎报告播放结束"
                    : audio.playbackFailure().message;
                if (!ok && !useDefault && audio.playbackFailure().beforeSpeech())
                    message += "。实际通话会尝试由 Mac 离线合成。";
                status.setText(detail.isEmpty() ? message : message + "\n" + detail);
            };
            if (useDefault) audio.previewDefault(done);
            else audio.play(CallAudio.SAMPLE, done);
        };
        system.setOnClickListener(listen);
        local.setOnClickListener(listen);
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> audio.stopPrompt());
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v -> closeVoiceDemo());
    }

    private void closeVoiceDemo() {
        AlertDialog dialog = voiceDemo;
        if (dialog == null) return;
        voiceDemo = null;
        demoAudio.close();
        demoAudio = null;
        if (dialog.isShowing()) dialog.dismiss();
    }

    private void press(boolean down) {
        if (tools == null) return;
        if (!down) { tools.stopMic(); return; }
        if (!resumed || !hasWindowFocus() || !tools.canTalk() || requestingMic != null) return;
        if (checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestingMic = tools;
            requestPermissions(new String[]{android.Manifest.permission.RECORD_AUDIO}, REQUEST_MIC);
            return;
        }
        tools.talk();
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == REQUEST_CAMERA) {
            if (!awaitingCamera) return;
            awaitingCamera = false;
            approvedScan = results.length == 1 && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED;
            if (approvedScan) openScanner();
            else cancelScan("未允许相机，仍可从相册导入或粘贴邀请");
            return;
        }
        if (request != REQUEST_MIC) return;
        CallTools owner = requestingMic;
        requestingMic = null;
        if (owner == null || owner != tools) return;
        // Neither a delayed permission grant nor a still-depressed finger starts recording.
        views.updateCallStatus(results.length == 1 && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED
            ? "请重新按住说话" : "未允许麦克风，仍可看画面");
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (!focus && tools != null) tools.stopMic();
    }

    private boolean isPairingBusy() {
        return pairingState != null && pairingState.busy;
    }

    private void selectTab(int tab) {
        if (inCall() || decoding || editing) return;
        if (tab != currentTab) {
            boolean cancelled = false;
            if (isPairingBusy() && pairing != null) {
                pairing.cancel();
                cancelled = true;
            }
            currentTab = tab;
            if (tab != PairingViews.TAB_PAIR && repair != null) {
                repair = null;
                views.repairing(null);
            }
            views.setActiveTab(tab);
            refreshPresence();
            if (!cancelled && !decoding) {
                views.setStatus("", PairingViews.TONE_NEUTRAL);
            }
        }
    }

    private void requestScan() {
        if (!resumed || inCall() || decoding || isPairingBusy() || editing) return;
        views.clearPairInvite();
        views.clearTempInvite();
        decoding = true;
        decodeGeneration++;
        views.setDecoding(true);
        if (checkSelfPermission(android.Manifest.permission.CAMERA)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            awaitingCamera = true;
            requestPermissions(new String[]{android.Manifest.permission.CAMERA}, REQUEST_CAMERA);
            return;
        }
        approvedScan = true;
        openScanner();
    }

    private void openScanner() {
        if (!approvedScan || !resumed || !decoding || inCall() || isPairingBusy() || scanner != null) return;
        approvedScan = false;
        int token = decodeGeneration;
        views.setStatus("正在识别邀请二维码…", PairingViews.TONE_NEUTRAL);
        scanner = new InviteScanner(this, text -> {
            if (token != decodeGeneration || !resumed) return;
            scanner = null;
            if (text == null) cancelScan("未能扫码，仍可从相册导入或粘贴邀请");
            else if (text.isEmpty()) cancelScan("");
            else applyImport(token, text);
        });
        scanner.show();
    }

    private void cancelScan(String reason) {
        awaitingCamera = approvedScan = false;
        decodeGeneration++;
        if (scanner != null) scanner.close();
        scanner = null;
        decoding = false;
        views.setDecoding(false);
        views.setStatus(reason, PairingViews.TONE_WARN);
    }

    private void openPicker() {
        if (inCall() || decoding || isPairingBusy() || editing) return;
        views.clearPairInvite();
        views.clearTempInvite();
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
        if (result != RESULT_OK || data == null || inCall() || decoding || isPairingBusy()) return;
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
        if (generation != decodeGeneration || inCall() || isPairingBusy()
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
            if (repair != null) {
                views.setStatus("重新配对需要同一台 Mac 的 VCP2 邀请", PairingViews.TONE_WARN);
                return;
            }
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
        if (inCall() || decoding || isPairingBusy() || editing) return;
        views.clearPairInvite();
        views.clearTempInvite();
        ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() != 1) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        CharSequence raw = clip.getItemAt(0).getText();
        String text = raw == null ? "" : raw.toString().trim();
        if (text.isEmpty()) {
            views.setStatus("剪贴板中没有可粘贴的邀请", PairingViews.TONE_WARN);
            return;
        }
        try {
            applyImport(++decodeGeneration, text.startsWith("VCP2|")
                ? InvitationQR.canonicalPairing(text) : InvitationQR.canonical(text));
        } catch (IOException invalid) {
            views.setStatus("邀请无效，请重新粘贴 VCP2 或 VC1 邀请", PairingViews.TONE_WARN);
        }
    }

    private void startPairing(String invitation, String name) {
        if (inCall() || decoding || pairing == null || isPairingBusy()) return;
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
        pairing.join(text, note, repair);
    }

    private void confirmPairing() {
        if (inCall() || pairing == null || !isPairingBusy()) return;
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
        editing = false;
        wasPairingBusy = state.busy;
        if (selectedPeer != null && (state.busy || !isTrusted(selectedPeer))) {
            stop("配对状态已变化，直连已停止", CallDiagnostics.End.PAIRING_CHANGED);
        }
        if (state.busy) {
            views.clearPairInvite();
        }
        views.renderPairingState(state);
        if (!state.busy && revoking != null) {
            PairingController.Peer requested = revoking;
            revoking = null;
            for (PairingController.Peer old : state.revoked)
                if (old.id.equals(requested.id) && old.pairedAtMs == requested.pairedAtMs && resumed)
                    beginRepair(old);
        }
        if (!state.busy) inbox.sync(state.peers, state.recordsLoaded);
        if (!checkedEndpoint && !state.peers.isEmpty() && PairedCalls.available(this)) {
            checkedEndpoint = true;
            new Thread(() -> {
                String problem;
                try {
                    byte[] bytes = SignalConfig.read(getApplicationContext());
                    problem = bytes.length == 0 ? "未配置信令服务，仍可使用临时连接"
                        : SignalConfig.endpoint(bytes) == null ? "安装包内的信令地址配置无效" : null;
                    if (problem == null) SignalConfig.stun(getApplicationContext());
                } catch (IOException | RuntimeException error) {
                    problem = "无法读取安装包内的信令配置";
                }
                final String result = problem;
                runOnUiThread(() -> {
                    if (token != pairingGeneration || isFinishing() || isDestroyed()) return;
                    canUseRtc = result == null;
                    views.setPairedCallProblem(result);
                    refreshPresence();
                });
            }, "paired-call-config").start();
        }
        String nextStatus = state.status == null ? "" : state.status;
        boolean quietRefresh = suppressSameStatus && !state.busy && !prevBusy
            && nextStatus.equals(lastControllerStatus);
        suppressSameStatus = false;
        lastControllerStatus = nextStatus;
        if (state.busy) {
            views.setStatus("", PairingViews.TONE_NEUTRAL);
            return;
        }
        if (prevBusy && ("配对完成".equals(nextStatus) || nextStatus.startsWith("配对已保存"))) {
            if (repair != null) views.repairing(null);
            repair = null;
            currentTab = PairingViews.TAB_HOME;
            views.setActiveTab(PairingViews.TAB_HOME);
            views.ensureDefaultPairName();
        }
        if (!quietRefresh && !decoding && !inCall() && !nextStatus.isEmpty()) {
            views.setStatus(nextStatus, classifyStatusTone(nextStatus));
        }
        refreshPresence();
    }

    private void invalidatePresence() {
        lookupGeneration++;
        lookups.getQueue().clear();
        leaseTimer.removeCallbacksAndMessages(null);
    }

    private void refreshPresence() {
        invalidatePresence();
        if (!canUseRtc || pairingState == null || !resumed || inCall() || editing || isPairingBusy()
                || currentTab != PairingViews.TAB_HOME || pairing == null) return;
        int token = lookupGeneration;
        PairingController controller = pairing;
        java.util.ArrayList<PairingController.Peer> recent = new java.util.ArrayList<>(pairingState.peers);
        recent.sort((a, b) -> Long.compare(b.lastSuccessAtMs, a.lastSuccessAtMs));
        for (PairingController.Peer peer : recent) {
            views.availability(peer, "正在查询在线状态…");
            lookups.execute(() -> {
                if (token != lookupGeneration) return;
                PairingController.Availability value = controller.lookup(peer);
                runOnUiThread(() -> {
                    if (token != lookupGeneration || !resumed || inCall()) return;
                    long ttl = value.expires - System.currentTimeMillis();
                    if (value.expires == 0) views.availability(peer, value.label);
                    else if (ttl <= 0) views.availability(peer, value.afterExpiry(System.currentTimeMillis()));
                    else {
                        views.availability(peer, value.label);
                        leaseTimer.postDelayed(() -> {
                            if (token == lookupGeneration) views.availability(peer, value.afterExpiry(System.currentTimeMillis()));
                        }, Math.min(ttl, 90000));
                    }
                });
            });
        }
    }

    private boolean canEdit() {
        return resumed && !editing && pairing != null && !inCall() && !isPairingBusy() && !decoding
            && currentTab == PairingViews.TAB_HOME && !isFinishing() && !isDestroyed();
    }

    private boolean beginEdit() {
        if (!canEdit()) return false;
        editing = true;
        invalidatePresence();
        return true;
    }

    private void rename(PairingController.Peer peer) {
        if (!canEdit()) return;
        dismissForgetDialog();
        android.widget.EditText note = new android.widget.EditText(this);
        note.setSingleLine();
        note.setHint("电脑备注");
        note.setText(peer.name);
        note.setSelectAllOnFocus(true);
        note.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(128)});
        forgetDialog = new AlertDialog.Builder(this).setTitle("改名 · " + PairingViews.shortFingerprint(peer.id)).setView(note)
            .setPositiveButton("保存", (dialog, which) -> {
                if (beginEdit()) pairing.rename(peer, note.getText().toString());
            }).setNegativeButton("取消", null).show();
    }

    private void requestRepair(PairingController.Peer peer) {
        if (!canEdit()) return;
        dismissForgetDialog();
        forgetDialog = new AlertDialog.Builder(this).setTitle("重新配对？")
            .setMessage("将撤销「" + PairingViews.peerLabel(peer) + "」的旧配对并清空本机收件箱。请在原 Mac 重新生成邀请并核对新号码。取消后旧配对仍失效。")
            .setPositiveButton("撤销并重新配对", (dialog, which) -> {
                if (beginEdit()) { revoking = peer; pairing.revokeForRepair(peer); }
            }).setNegativeButton("取消", null).show();
    }

    private void beginRepair(PairingController.Peer peer) {
        if (!canEdit()) return;
        selectTab(PairingViews.TAB_PAIR);
        repair = peer;
        views.repairing(peer);
        views.clearTempInvite();
    }

    private void requestForget(final PairingController.Peer peer) {
        if (!canEdit()) return;
        final PairingController.State snapshot = pairingState;
        dismissForgetDialog();
        int dialogTheme = views.isDarkTheme()
            ? android.R.style.Theme_Material_Dialog_Alert
            : android.R.style.Theme_Material_Light_Dialog_Alert;
        forgetDialog = new AlertDialog.Builder(this, dialogTheme)
            .setTitle(peer == null ? "忘记全部电脑？" : "忘记这台电脑？")
            .setMessage("将从本机移除" + (peer == null ? "全部电脑" : "「" + PairingViews.peerLabel(peer) + "」") + "的配对记录和收件箱。再次使用需重新配对。")
            .setPositiveButton("忘记", (dialog, which) -> {
                suppressSameStatus = false;
                if (!beginEdit()) return;
                if (peer == null) pairing.forgetAll(snapshot); else pairing.forget(peer);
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
        if (inCall()) return;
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
        TemporaryScreen session = new TemporaryScreen();
        beginSession(session, () -> session.connect(text));
    }

    private boolean inCall() { return pending != null || active != null; }

    private boolean isTrusted(String id) {
        if (id == null || pairingState == null || pairing == null) return false;
        for (PairingController.Peer current : pairingState.peers) {
            if (id.equals(current.id)) return true;
        }
        return false;
    }

    private boolean canDial(String id) {
        return resumed && !editing && !isFinishing() && !isDestroyed() && !decoding && !isPairingBusy()
            && currentTab == PairingViews.TAB_HOME && isTrusted(id);
    }

    private void startPairedCall(PairingController.Peer peer) {
        if (peer == null || inCall() || !canDial(peer.id) || !canUseRtc) return;
        final PairedCalls attempt = new PairedCalls();
        pending = attempt;
        selectedPeer = peer.id;
        prepareCall("正在呼叫已配对的 Mac…");
        attempt.start(getApplicationContext(), peer.id, new PairedCalls.Listener() {
            @Override public void ready(ScreenSession session) {
                runOnUiThread(() -> {
                    // A posted result can outlive cancellation, rotation or a newer dial.
                    if (pending != attempt) { session.close(); return; }
                    if (!peer.id.equals(selectedPeer) || !canDial(peer.id) || !session.isOpen()
                            || peer.pairedAtMs != session.pairedAtMs()) {
                        session.close();
                        stop("本次呼叫已失效");
                        return;
                    }
                    pending = null;
                    attempt.close();
                    beginSession(session, () -> {});
                });
            }

            @Override public void failed(String message) {
                runOnUiThread(() -> { if (pending == attempt) stop(message, CallDiagnostics.End.DIAL_FAILED); });
            }
        });
    }

    private interface Connect { void run() throws Exception; }

    private void prepareCall(String status) {
        closeVoiceDemo();
        invalidatePresence();
        attemptStats = history.start(selectedPeer != null);
        dismissForgetDialog();
        inbox.dismiss();
        decodeGeneration++;
        views.clearTempInvite();
        views.clearPairInvite();
        views.setStatus("", PairingViews.TONE_NEUTRAL);
        previousOrientation = getRequestedOrientation();
        backDeadline = 0;
        views.setCallMode(true, status);
        views.applySystemBars(getWindow(), true);
    }

    private void beginSession(ScreenSession session, Connect connect) {
        if (selectedPeer == null) prepareCall("正在建立加密直连…");
        active = session;
        frameDrawn = false;
        final CallDiagnostics.Attempt stats = attemptStats;
        final CallTools current = new CallTools(this, views, session, inbox.bind(selectedPeer, session.pairedAtMs()), resumed, stats);
        tools = current;
        session.onPathChange(() -> {
            if (session.isOpen()) stats.path(session.reconnectMillis() > 0);
            if (!session.isOpen() || session.reconnectMillis() > 0) current.interruptPath();
            else current.restoredPath();
            runOnUiThread(() -> refreshCallStatus(session));
        });
        reader = new Thread(() -> receive(session, connect, current, stats), "screen-receiver");
        reader.start();
    }

    private void refreshCallStatus(ScreenSession link) {
        if (active != link || !link.isOpen()) return;
        if (countdown != null) views.rootView().removeCallbacks(countdown);
        countdown = null;
        long remaining = link.reconnectMillis();
        if (!link.isOpen()) return;
        if (remaining > 0) {
            views.updateCallStatus("正在重新连接 · " + ((remaining + 999) / 1000) + " 秒");
            countdown = () -> {
                if (active == link && link.reconnectMillis() > 0) refreshCallStatus(link);
            };
            views.rootView().postDelayed(countdown, Math.min(1000, remaining));
        } else {
            views.updateCallStatus(frameDrawn ? PairingViews.SHARING : "等待 Mac 接听…");
        }
    }

    private void receive(ScreenSession session, Connect connect, CallTools current, CallDiagnostics.Attempt stats) {
        CallDiagnostics.End failure = null;
        try (ScreenVideo video = new ScreenVideo(); ScreenSession link = session) {
            connect.run();
            stats.connected();
            runOnUiThread(() -> refreshCallStatus(link));
            boolean background = false;
            while (true) {
                byte[] bytes = link.frame();
                if (background) {
                    if (bytes.length != 1 || bytes[0] != 4) throw new java.io.IOException();
                    boolean resume = !hidden;
                    link.backgroundReceipt(resume);
                    stats.heartbeat();
                    background = !resume;
                    continue;
                }
                if (hidden && current.supportsBackground()) {
                    video.close();
                    link.backgroundReceipt(false);
                    stats.heartbeat();
                    background = true;
                    continue;
                }
                stats.received(link.directPath(), ScreenAVC.matches(bytes));
                Bitmap frame = video.decode(bytes, current.decoder());
                stats.decoded();
                boolean[] drawn = {false};
                do {
                    link.awaitReady();
                    CountDownLatch applied = new CountDownLatch(1);
                    runOnUiThread(() -> {
                        if (active != link || !link.isOpen()) {
                            frame.recycle();
                            applied.countDown();
                            return;
                        }
                        if (hidden || link.reconnectMillis() > 0 || !link.isOpen()) {
                            applied.countDown();
                            return;
                        }
                        pendingDraw = applied;
                        views.setCallFrame(frame, () -> {
                            if (active != link || pendingDraw != applied || !link.isOpen()) return;
                            pendingDraw = null;
                            drawn[0] = true;
                            stats.drawn();
                            // Subsequent frames still need an ACK, but do not overwrite tool feedback.
                            if (!frameDrawn) {
                                frameDrawn = true;
                                CallService.begin(this);
                                refreshCallStatus(link);
                            }
                            applied.countDown();
                        });
                    });
                    if (!applied.await(3, TimeUnit.SECONDS) || !link.isOpen()) return;
                    if (!drawn[0] && hidden) {
                        if (!current.supportsBackground()) return;
                        video.close();
                        link.backgroundReceipt(false);
                        stats.heartbeat();
                        background = true;
                        break;
                    }
                } while (!drawn[0]);
                if (background) continue;
                current.displayed();
                link.ack();
                stats.acknowledged();
            }
        } catch (java.net.SocketTimeoutException timeout) {
            failure = CallDiagnostics.End.TIMEOUT;
        } catch (Exception ignored) {
            // Never log endpoint, invitation or frame data.
        } finally {
            CallDiagnostics.End end = session.reconnectTimedOut() ? CallDiagnostics.End.TIMEOUT :
                failure != null ? failure : stats.failure();
            runOnUiThread(() -> { if (active == session) stop(session.reconnectTimedOut()
                ? "重新连接超时，请重新呼叫" : end == CallDiagnostics.End.TIMEOUT ? "等待 Mac 数据超时，直连已结束"
                : selectedPeer == null ? "直连结束或不可达，请检查网络和邀请" : "已配对的直连已结束，可重新呼叫",
                end); });
        }
    }

    private void releaseCall(CallDiagnostics.End end) {
        if (countdown != null) views.rootView().removeCallbacks(countdown);
        countdown = null;
        PairedCalls old = pending;
        ScreenSession link = active;
        CallService.end(this);
        pendingDraw = null;
        backDeadline = 0;
        frameDrawn = false;
        if (inCall() && !isDestroyed() && getRequestedOrientation() != previousOrientation)
            setRequestedOrientation(previousOrientation);
        Thread previous = reader;
        reader = null;
        pending = null;
        active = null;
        selectedPeer = null;
        requestingMic = null;
        if (tools != null) { tools.close(); tools = null; }
        inbox.dismiss();
        if (link != null || old != null) inbox.refresh(null);
        if (old != null) old.close();
        if (link != null) link.close();
        if (attemptStats != null) {
            attemptStats.finish(end, link != null && !link.isOpen());
            attemptStats = null;
        }
        if (previous != null) previous.interrupt();
    }

    private void stop(String reason) { stop(reason, CallDiagnostics.End.HANGUP); }

    private void stop(String reason, CallDiagnostics.End end) {
        boolean paired = selectedPeer != null;
        releaseCall(end);
        if (paired && pairing != null) {
            suppressSameStatus = true;
            pairing.refresh();
        }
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

    void endFromService() {
        if (inCall()) stop("已挂断");
    }

    void backgroundUnavailable() {
        if (hidden && inCall()) stop("后台服务不可用，已挂断", CallDiagnostics.End.BACKGROUND);
        else android.widget.Toast.makeText(this, "后台服务不可用，请保持通话界面打开", android.widget.Toast.LENGTH_LONG).show();
    }

    @Override public void onBackPressed() {
        if (inCall()) {
            long now = android.os.SystemClock.elapsedRealtime();
            if (backDeadline == 0 || now > backDeadline) {
                backDeadline = now + 2000;
                android.widget.Toast.makeText(this, "再按一次返回挂断通话", android.widget.Toast.LENGTH_SHORT).show();
                return;
            }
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
        if (tools != null) tools.stopMic();
        if (scanner != null) scanner.fitPreview();
        backDeadline = 0;
        // Retain this activity, call session, and pairing state during rotation.
        views.applyOrientation(config.orientation == Configuration.ORIENTATION_LANDSCAPE);
        views.requestLayoutAndInsets();
    }

    @Override protected void onResume() {
        super.onResume();
        hidden = false;
        resumed = true;
        openScanner();
        refreshPresence();
        if (tools != null) tools.foreground(true);
    }

    @Override protected void onPause() {
        resumed = false;
        closeVoiceDemo();
        backDeadline = 0;
        if (scanner != null) cancelScan("");
        invalidatePresence();
        if (tools != null) tools.foreground(false);
        inbox.dismiss();
        super.onPause();
    }

    @Override protected void onStop() {
        if (awaitingCamera || approvedScan || scanner != null) cancelScan("");
        dismissForgetDialog();
        if (decoding) {
            decodeGeneration++;
            decoding = false;
            views.setDecoding(false);
            if (!inCall()) views.setStatus("", PairingViews.TONE_NEUTRAL);
        }
        if (pairing != null) pairing.cancel();
        if (inCall()) {
            if (frameDrawn && tools != null && tools.supportsBackground() && CallService.running(this)
                    && getSystemService(android.os.PowerManager.class).isInteractive()
                    && !getSystemService(android.app.KeyguardManager.class).isKeyguardLocked()
                    && !isFinishing()) {
                hidden = true;
                views.clearCallFrame();
                if (pendingDraw != null) pendingDraw.countDown();
                pendingDraw = null;
            } else {
                stop("连接尚未就绪或不支持后台，通话已结束", CallDiagnostics.End.BACKGROUND);
            }
        }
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
        closeVoiceDemo();
        unregisterReceiver(screenOff);
        invalidatePresence();
        lookups.shutdownNow();
        dismissForgetDialog();
        pairingGeneration++;
        PairingController current = pairing;
        pairing = null;
        if (current != null) current.close();
        releaseCall(CallDiagnostics.End.BACKGROUND);
        inbox.close();
        super.onDestroy();
    }
}
