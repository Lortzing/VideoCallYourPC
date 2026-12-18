package com.lortzing.videocall;

import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsetsController;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.Collections;
import java.util.List;

/**
 * Android Batch 1 native views: trusted computers, VCP2 pairing with explicit
 * 6-digit verification, forget flow, and VC1 temporary call view.
 *
 * Pure Android framework Views (Java 8, minSdk 26), Studio Graphite x Signal Emerald.
 */
final class PairingViews {
    static final int TAB_HOME = 0;
    static final int TAB_PAIR = 1;
    static final int TAB_TEMP = 2;

    static final String DEFAULT_MAC_NAME = "我的 Mac";

    static final int TONE_NEUTRAL = 0;
    static final int TONE_ACCENT = 1;
    static final int TONE_WARN = 2;
    static final int TONE_DANGER = 3;

    interface Callbacks {
        void onSelectTab(int tab);
        void onPickQrImage();
        void onPasteInvite(int targetTab);
        void onStartPairing(String invitation, String name);
        void onConfirmPairing();
        void onCancelPairing();
        void onRequestForget(PairingController.Peer peer);
        void onStartTempCall(String invitation);
        void onHangupCall();
    }

    /** Studio Graphite x Signal Emerald tokens aligned with UI_HANDOFF_V2.md. */
    static final class Palette {
        final boolean dark;
        final int bgCanvas;
        final int bgSurface;
        final int bgSurfaceAlt;
        final int bgStageDark;
        final int borderDefault;
        final int accentPrimary;
        final int accentSoft;
        final int semanticAi;
        final int semanticWarn;
        final int semanticDanger;
        final int textPrimary;
        final int textSecondary;
        final int textMuted;
        final int onAccent;
        final int warnSoft;
        final int dangerSoft;
        final int ripple;

        private Palette(boolean dark) {
            this.dark = dark;
            if (dark) {
                bgCanvas = Color.parseColor("#0E1013");
                bgSurface = Color.parseColor("#16191E");
                bgSurfaceAlt = Color.parseColor("#1D2128");
                bgStageDark = Color.parseColor("#07080A");
                borderDefault = Color.parseColor("#262B34");
                accentPrimary = Color.parseColor("#22C993");
                accentSoft = Color.parseColor("#102B22");
                semanticAi = Color.parseColor("#60A5FA");
                semanticWarn = Color.parseColor("#F0A83C");
                semanticDanger = Color.parseColor("#F05252");
                textPrimary = Color.parseColor("#F1F4F8");
                textSecondary = Color.parseColor("#9CA5B4");
                textMuted = Color.parseColor("#747E8F");
                onAccent = Color.parseColor("#071610");
                warnSoft = Color.parseColor("#2C200E");
                dangerSoft = Color.parseColor("#301418");
                ripple = Color.parseColor("#33FFFFFF");
            } else {
                bgCanvas = Color.parseColor("#F5F6F7");
                bgSurface = Color.parseColor("#FFFFFF");
                bgSurfaceAlt = Color.parseColor("#EFF1F4");
                bgStageDark = Color.parseColor("#0D0F12");
                borderDefault = Color.parseColor("#DFE3E8");
                accentPrimary = Color.parseColor("#0D9468");
                accentSoft = Color.parseColor("#E6F6F0");
                semanticAi = Color.parseColor("#2563EB");
                semanticWarn = Color.parseColor("#B96E0B");
                semanticDanger = Color.parseColor("#D63342");
                textPrimary = Color.parseColor("#11161C");
                textSecondary = Color.parseColor("#525C69");
                textMuted = Color.parseColor("#747F8E");
                onAccent = Color.parseColor("#FFFFFF");
                warnSoft = Color.parseColor("#FEF4E5");
                dangerSoft = Color.parseColor("#FDECEF");
                ripple = Color.parseColor("#22000000");
            }
        }

        static Palette from(Context context) {
            int night = context.getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK;
            return new Palette(night == Configuration.UI_MODE_NIGHT_YES);
        }
    }

    private final Context context;
    private final Palette palette;
    private final Callbacks callbacks;
    private final float density;

    private final FrameLayout root;
    private final LinearLayout homeShell;
    private final LinearLayout callShell;

    // Top bar & segmented tabs
    private final TextView topActionBtn;
    private final TextView tabHomeBtn;
    private final TextView tabPairBtn;
    private final TextView tabTempBtn;

    // Banner
    private final TextView statusBanner;

    // Tab pages
    private final LinearLayout homeContainer;
    private final LinearLayout pairContainer;
    private final LinearLayout tempContainer;

    // Pairing form views
    private final LinearLayout pairFormCard;
    private final EditText pairNameInput;
    private final EditText pairInviteInput;
    private final Button pairPickBtn;
    private final Button pairPasteBtn;
    private final LinearLayout pairMismatchBox;
    private final Button pairStartBtn;

    // Pairing active / verification views
    private final LinearLayout pairActiveCard;
    private final TextView pairPhaseChip;
    private final TextView pairActiveStatus;
    private final ProgressBar pairProgress;
    private final LinearLayout pairCodeBox;
    private final TextView pairCodeText;
    private final TextView pairCodeMeta;
    private final Button pairConfirmBtn;
    private final Button pairCancelBtn;

    // Temporary VC1 form views
    private final EditText tempInviteInput;
    private final Button tempPickBtn;
    private final Button tempPasteBtn;
    private final LinearLayout tempMismatchBox;
    private final Button tempCallBtn;

    // Call stage views
    private final LinearLayout callTopBar;
    private final TextView callStatusText;
    private final ImageView callImage;
    private final LinearLayout callDock;
    private final TextView callDockLabel;
    private final Button callHangupBtn;

    private boolean pairingBusy;
    private boolean decoding;
    private boolean inCall;
    private String lastPendingName = DEFAULT_MAC_NAME;
    private List<PairingController.Peer> currentPeers = Collections.emptyList();

    PairingViews(Context context, Callbacks callbacks) {
        this.context = context;
        this.palette = Palette.from(context);
        this.callbacks = callbacks;
        this.density = context.getResources().getDisplayMetrics().density;

        root = new FrameLayout(context);
        root.setBackgroundColor(palette.bgCanvas);

        // --- Home / Management Shell ---
        homeShell = new LinearLayout(context);
        homeShell.setOrientation(LinearLayout.VERTICAL);
        homeShell.setBackgroundColor(palette.bgCanvas);

        // TopAppBar (MD3 left-aligned title)
        LinearLayout topBar = new LinearLayout(context);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(palette.bgSurface);
        topBar.setPadding(dp(20), dp(14), dp(16), dp(14));

        LinearLayout titleCol = new LinearLayout(context);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        TextView appTitle = new TextView(context);
        appTitle.setText("VideoCallYourPC");
        appTitle.setTextColor(palette.textPrimary);
        appTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        appTitle.setTypeface(mediumTypeface(), Typeface.BOLD);
        titleCol.addView(appTitle);

        TextView appSub = new TextView(context);
        appSub.setText("加密直连 · 仅直连无中继");
        appSub.setTextColor(palette.textSecondary);
        appSub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        titleCol.addView(appSub);
        topBar.addView(titleCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        topActionBtn = buildChipAction("+ 配对", palette.accentSoft, palette.accentPrimary);
        topActionBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_PAIR));
        topBar.addView(topActionBtn, wrapParams());
        homeShell.addView(topBar, matchWrapParams());

        View topDivider = new View(context);
        topDivider.setBackgroundColor(palette.borderDefault);
        homeShell.addView(topDivider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        // Segmented pill tabs
        LinearLayout tabWrap = new LinearLayout(context);
        tabWrap.setOrientation(LinearLayout.HORIZONTAL);
        tabWrap.setPadding(dp(16), dp(12), dp(16), dp(8));

        LinearLayout tabBar = new LinearLayout(context);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(dp(4), dp(4), dp(4), dp(4));
        tabBar.setBackground(roundedRect(palette.bgSurfaceAlt, dp(999), dp(1), palette.borderDefault));

        tabHomeBtn = buildTabSegment("我的电脑");
        tabPairBtn = buildTabSegment("配对电脑");
        tabTempBtn = buildTabSegment("临时连接");
        tabHomeBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_HOME));
        tabPairBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_PAIR));
        tabTempBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_TEMP));

        LinearLayout.LayoutParams segLp = new LinearLayout.LayoutParams(0, dp(38), 1f);
        tabBar.addView(tabHomeBtn, segLp);
        tabBar.addView(tabPairBtn, new LinearLayout.LayoutParams(0, dp(38), 1f));
        tabBar.addView(tabTempBtn, new LinearLayout.LayoutParams(0, dp(38), 1f));
        tabWrap.addView(tabBar, matchWrapParams());
        homeShell.addView(tabWrap, matchWrapParams());

        // Scrollable content area
        ScrollView scroll = new ScrollView(context);
        scroll.setFillViewport(true);
        LinearLayout body = new LinearLayout(context);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(16), dp(6), dp(16), dp(28));

        statusBanner = new TextView(context);
        statusBanner.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusBanner.setLineSpacing(dp(2), 1.0f);
        statusBanner.setPadding(dp(14), dp(11), dp(14), dp(11));
        statusBanner.setVisibility(View.GONE);
        LinearLayout.LayoutParams bannerLp = matchWrapParams();
        bannerLp.bottomMargin = dp(12);
        body.addView(statusBanner, bannerLp);

        // Page 0: Trusted computers
        homeContainer = new LinearLayout(context);
        homeContainer.setOrientation(LinearLayout.VERTICAL);
        body.addView(homeContainer, matchWrapParams());

        // Page 1: VCP2 Pairing
        pairContainer = new LinearLayout(context);
        pairContainer.setOrientation(LinearLayout.VERTICAL);

        pairFormCard = buildCard();
        pairFormCard.addView(buildCardTitle("添加可信电脑（VCP2）"));
        pairFormCard.addView(buildCardSubtitle("仅接受 Mac 的 VCP2 配对邀请。两端核对六位数字并手动确认后保存，默认每次手动接听。"));

        pairFormCard.addView(buildFieldLabel("电脑备注", dp(14)));
        pairNameInput = buildTextInput("例如：我的 Mac", false);
        pairNameInput.setText(DEFAULT_MAC_NAME);
        pairNameInput.setSelection(DEFAULT_MAC_NAME.length());
        pairNameInput.setFilters(new InputFilter[] { new InputFilter.LengthFilter(128) });
        pairFormCard.addView(pairNameInput, marginTop(matchWrapParams(), dp(6)));

        pairFormCard.addView(buildFieldLabel("配对邀请（VCP2）", dp(14)));
        pairInviteInput = buildTextInput("粘贴或从相册导入 VCP2 邀请", true);
        pairFormCard.addView(pairInviteInput, marginTop(matchWrapParams(), dp(6)));

        pairMismatchBox = buildMismatchCallout(
            "检测到一次性临时邀请（VC1），配对流程不会使用它。",
            "切至临时连接",
            this::movePairInviteToTemp);
        pairFormCard.addView(pairMismatchBox, marginTop(matchWrapParams(), dp(10)));

        LinearLayout pairImportRow = new LinearLayout(context);
        pairImportRow.setOrientation(LinearLayout.HORIZONTAL);
        pairPickBtn = buildTonalButton("从相册导入");
        pairPickBtn.setOnClickListener(v -> callbacks.onPickQrImage());
        pairPasteBtn = buildTonalButton("粘贴邀请");
        pairPasteBtn.setOnClickListener(v -> callbacks.onPasteInvite(TAB_PAIR));
        LinearLayout.LayoutParams halfLeft = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        halfLeft.rightMargin = dp(8);
        LinearLayout.LayoutParams halfRight = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        pairImportRow.addView(pairPickBtn, halfLeft);
        pairImportRow.addView(pairPasteBtn, halfRight);
        pairFormCard.addView(pairImportRow, marginTop(matchWrapParams(), dp(12)));

        pairStartBtn = buildPrimaryButton("开始配对");
        pairStartBtn.setOnClickListener(v -> {
            String note = pairNameInput.getText().toString().trim();
            if (note.isEmpty()) {
                note = DEFAULT_MAC_NAME;
                pairNameInput.setText(note);
                pairNameInput.setSelection(note.length());
            }
            lastPendingName = note;
            callbacks.onStartPairing(pairInviteInput.getText().toString(), note);
        });
        pairFormCard.addView(pairStartBtn, marginTop(matchWrapParams(), dp(14)));
        pairContainer.addView(pairFormCard, matchWrapParams());

        // Active Pairing & 6-digit verification card
        pairActiveCard = buildCard();
        pairActiveCard.setVisibility(View.GONE);

        pairPhaseChip = buildBadge("正在配对", palette.accentSoft, palette.accentPrimary);
        pairActiveCard.addView(pairPhaseChip, wrapParams());

        pairActiveStatus = new TextView(context);
        pairActiveStatus.setTextColor(palette.textPrimary);
        pairActiveStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        pairActiveStatus.setTypeface(mediumTypeface(), Typeface.BOLD);
        pairActiveStatus.setLineSpacing(dp(2), 1.0f);
        pairActiveCard.addView(pairActiveStatus, marginTop(matchWrapParams(), dp(12)));

        pairProgress = new ProgressBar(context);
        pairProgress.setIndeterminate(true);
        pairProgress.setIndeterminateTintList(ColorStateList.valueOf(palette.accentPrimary));
        LinearLayout.LayoutParams progLp = new LinearLayout.LayoutParams(dp(34), dp(34));
        progLp.topMargin = dp(16);
        progLp.gravity = Gravity.CENTER_HORIZONTAL;
        pairActiveCard.addView(pairProgress, progLp);

        pairCodeBox = new LinearLayout(context);
        pairCodeBox.setOrientation(LinearLayout.VERTICAL);
        pairCodeBox.setGravity(Gravity.CENTER_HORIZONTAL);
        pairCodeBox.setPadding(dp(18), dp(18), dp(18), dp(18));
        pairCodeBox.setBackground(roundedRect(palette.bgSurfaceAlt, dp(16), dp(1), palette.accentPrimary));
        pairCodeBox.setVisibility(View.GONE);

        TextView codeLabel = new TextView(context);
        codeLabel.setText("本轮六位安全码");
        codeLabel.setTextColor(palette.textSecondary);
        codeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        pairCodeBox.addView(codeLabel, wrapParams());

        pairCodeText = new TextView(context);
        pairCodeText.setTextColor(palette.textPrimary);
        pairCodeText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 34);
        pairCodeText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pairCodeText.setLetterSpacing(0.14f);
        pairCodeText.setGravity(Gravity.CENTER);
        if (Build.VERSION.SDK_INT >= 30) {
            pairCodeText.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
        }
        pairCodeBox.addView(pairCodeText, marginTop(wrapParams(), dp(8)));

        pairCodeMeta = new TextView(context);
        pairCodeMeta.setTextColor(palette.textSecondary);
        pairCodeMeta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        pairCodeMeta.setGravity(Gravity.CENTER);
        pairCodeMeta.setLineSpacing(dp(2), 1.0f);
        pairCodeBox.addView(pairCodeMeta, marginTop(matchWrapParams(), dp(10)));

        pairActiveCard.addView(pairCodeBox, marginTop(matchWrapParams(), dp(14)));

        pairConfirmBtn = buildPrimaryButton("号码一致，保存设备");
        pairConfirmBtn.setVisibility(View.GONE);
        pairConfirmBtn.setOnClickListener(v -> {
            pairConfirmBtn.setEnabled(false);
            pairConfirmBtn.setAlpha(0.55f);
            callbacks.onConfirmPairing();
        });
        pairActiveCard.addView(pairConfirmBtn, marginTop(matchWrapParams(), dp(16)));

        pairCancelBtn = buildDangerOutlineButton("取消配对");
        pairCancelBtn.setOnClickListener(v -> callbacks.onCancelPairing());
        pairActiveCard.addView(pairCancelBtn, marginTop(matchWrapParams(), dp(10)));

        pairContainer.addView(pairActiveCard, matchWrapParams());
        body.addView(pairContainer, matchWrapParams());

        // Page 2: Temporary VC1 Call
        tempContainer = new LinearLayout(context);
        tempContainer.setOrientation(LinearLayout.VERTICAL);

        LinearLayout tempCard = buildCard();
        tempCard.addView(buildCardTitle("临时一次性连接（VC1）"));
        tempCard.addView(buildCardSubtitle("仅本次手动直连查看 Mac 屏幕，不记住设备，也不会创建本机配对身份。"));

        tempCard.addView(buildFieldLabel("一次性通话邀请（VC1）", dp(14)));
        tempInviteInput = buildTextInput("粘贴或从相册导入 VC1 邀请", true);
        tempCard.addView(tempInviteInput, marginTop(matchWrapParams(), dp(6)));

        tempMismatchBox = buildMismatchCallout(
            "检测到长期配对邀请（VCP2），临时连接不会使用它。",
            "切至配对电脑",
            this::moveTempInviteToPair);
        tempCard.addView(tempMismatchBox, marginTop(matchWrapParams(), dp(10)));

        LinearLayout tempImportRow = new LinearLayout(context);
        tempImportRow.setOrientation(LinearLayout.HORIZONTAL);
        tempPickBtn = buildTonalButton("从相册导入");
        tempPickBtn.setOnClickListener(v -> callbacks.onPickQrImage());
        tempPasteBtn = buildTonalButton("粘贴邀请");
        tempPasteBtn.setOnClickListener(v -> callbacks.onPasteInvite(TAB_TEMP));
        LinearLayout.LayoutParams tLeft = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tLeft.rightMargin = dp(8);
        LinearLayout.LayoutParams tRight = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tempImportRow.addView(tempPickBtn, tLeft);
        tempImportRow.addView(tempPasteBtn, tRight);
        tempCard.addView(tempImportRow, marginTop(matchWrapParams(), dp(12)));

        tempCallBtn = buildPrimaryButton("发起临时直连");
        tempCallBtn.setOnClickListener(v -> callbacks.onStartTempCall(tempInviteInput.getText().toString()));
        tempCard.addView(tempCallBtn, marginTop(matchWrapParams(), dp(14)));

        tempContainer.addView(tempCard, matchWrapParams());
        body.addView(tempContainer, matchWrapParams());

        scroll.addView(body, matchWrapParams());
        homeShell.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // --- Cinema Dark Call Shell (VC1 / Authenticated ScreenSession) ---
        callShell = new LinearLayout(context);
        callShell.setOrientation(LinearLayout.VERTICAL);
        callShell.setBackgroundColor(palette.bgStageDark);
        callShell.setVisibility(View.GONE);

        callTopBar = new LinearLayout(context);
        callTopBar.setOrientation(LinearLayout.HORIZONTAL);
        callTopBar.setGravity(Gravity.CENTER_VERTICAL);
        callTopBar.setPadding(dp(16), dp(12), dp(16), dp(10));

        View liveDot = new View(context);
        liveDot.setBackground(roundedRect(palette.accentPrimary, dp(999), 0, 0));
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(8), dp(8));
        dotLp.rightMargin = dp(8);
        callTopBar.addView(liveDot, dotLp);

        callStatusText = new TextView(context);
        callStatusText.setTextColor(Color.parseColor("#F1F4F8"));
        callStatusText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        callStatusText.setTypeface(mediumTypeface(), Typeface.BOLD);
        callStatusText.setSingleLine(true);
        callStatusText.setEllipsize(TextUtils.TruncateAt.END);
        callTopBar.addView(callStatusText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        callImage = new ImageView(context);
        callImage.setScaleType(ImageView.ScaleType.FIT_CENTER);
        callImage.setContentDescription("Mac 主屏幕");
        callImage.setBackgroundColor(palette.bgStageDark);

        callDock = new LinearLayout(context);
        callDock.setBackgroundColor(Color.parseColor("#16191E"));
        callDock.setPadding(dp(16), dp(14), dp(16), dp(14));

        callDockLabel = new TextView(context);
        callDockLabel.setText("加密直连 · Mac 主屏幕");
        callDockLabel.setTextColor(Color.parseColor("#9CA5B4"));
        callDockLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);

        callHangupBtn = buildDangerSolidButton("挂断");
        callHangupBtn.setOnClickListener(v -> callbacks.onHangupCall());

        callShell.addView(callTopBar, matchWrapParams());
        callShell.addView(callImage, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        callShell.addView(callDock, matchWrapParams());

        root.addView(homeShell, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(callShell, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Watchers to keep mismatch notices and CTA enabled states fresh.
        TextWatcher watcher = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { syncFormControls(); }
        };
        pairInviteInput.addTextChangedListener(watcher);
        tempInviteInput.addTextChangedListener(watcher);

        boolean landscape = context.getResources().getConfiguration().orientation
            == Configuration.ORIENTATION_LANDSCAPE;
        applyOrientation(landscape);
        renderPeers(Collections.<PairingController.Peer>emptyList());
        setActiveTab(TAB_HOME);
        syncFormControls();
    }

    View rootView() {
        return root;
    }

    boolean isDarkTheme() {
        return palette.dark;
    }

    void applyInsets(int left, int top, int right, int bottom) {
        homeShell.setPadding(left, top, right, bottom);
        callShell.setPadding(left, top, right, bottom);
    }

    void applySystemBars(Window window, boolean callActive) {
        if (window == null) return;
        int barColor = callActive ? palette.bgStageDark : palette.bgCanvas;
        window.setStatusBarColor(barColor);
        window.setNavigationBarColor(callActive ? Color.parseColor("#16191E") : palette.bgCanvas);
        boolean lightIcons = !callActive && !palette.dark;
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController controller = window.getInsetsController();
            if (controller != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(lightIcons ? mask : 0, mask);
            }
        } else {
            View decor = window.getDecorView();
            int flags = decor.getSystemUiVisibility();
            int mask = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            decor.setSystemUiVisibility(lightIcons ? (flags | mask) : (flags & ~mask));
        }
    }

    void applyOrientation(boolean landscape) {
        callShell.removeAllViews();
        callDock.removeAllViews();
        if (landscape) {
            callShell.setOrientation(LinearLayout.HORIZONTAL);
            callTopBar.setVisibility(View.GONE);

            callDock.setOrientation(LinearLayout.VERTICAL);
            callDock.setGravity(Gravity.CENTER);
            callDock.setPadding(dp(12), dp(14), dp(12), dp(14));
            callDock.setBackground(borderLeft(Color.parseColor("#16191E"), Color.parseColor("#262B34")));

            callDockLabel.setGravity(Gravity.CENTER);
            callDockLabel.setMaxLines(3);
            callDockLabel.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams labelLp = matchWrapParams();
            labelLp.bottomMargin = dp(14);
            callDock.addView(callDockLabel, labelLp);
            callDock.addView(callHangupBtn, matchWrapParams());

            callShell.addView(callImage, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));
            callShell.addView(callDock, new LinearLayout.LayoutParams(dp(136), ViewGroup.LayoutParams.MATCH_PARENT));
        } else {
            callShell.setOrientation(LinearLayout.VERTICAL);
            callTopBar.setVisibility(View.VISIBLE);

            callDock.setOrientation(LinearLayout.HORIZONTAL);
            callDock.setGravity(Gravity.CENTER_VERTICAL);
            callDock.setPadding(dp(16), dp(14), dp(16), dp(14));
            callDock.setBackground(borderTop(Color.parseColor("#16191E"), Color.parseColor("#262B34")));

            callDockLabel.setGravity(Gravity.START);
            callDockLabel.setMaxLines(2);
            callDockLabel.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            labelLp.rightMargin = dp(12);
            callDock.addView(callDockLabel, labelLp);
            callDock.addView(callHangupBtn, new LinearLayout.LayoutParams(dp(116), ViewGroup.LayoutParams.WRAP_CONTENT));

            callShell.addView(callTopBar, matchWrapParams());
            callShell.addView(callImage, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
            callShell.addView(callDock, matchWrapParams());
        }
        callImage.requestLayout();
    }

    void requestLayoutAndInsets() {
        callImage.requestLayout();
        root.requestApplyInsets();
    }

    void setActiveTab(int tab) {
        homeContainer.setVisibility(tab == TAB_HOME ? View.VISIBLE : View.GONE);
        pairContainer.setVisibility(tab == TAB_PAIR ? View.VISIBLE : View.GONE);
        tempContainer.setVisibility(tab == TAB_TEMP ? View.VISIBLE : View.GONE);

        styleTabSegment(tabHomeBtn, tab == TAB_HOME);
        styleTabSegment(tabPairBtn, tab == TAB_PAIR);
        styleTabSegment(tabTempBtn, tab == TAB_TEMP);

        topActionBtn.setVisibility(tab == TAB_PAIR ? View.INVISIBLE : View.VISIBLE);
    }

    void setStatus(String message, int tone) {
        if (message == null || message.trim().isEmpty()) {
            statusBanner.setVisibility(View.GONE);
            statusBanner.setText("");
            return;
        }
        int bg;
        int fg;
        int stroke;
        switch (tone) {
            case TONE_ACCENT:
                bg = palette.accentSoft;
                fg = palette.accentPrimary;
                stroke = palette.accentPrimary;
                break;
            case TONE_WARN:
                bg = palette.warnSoft;
                fg = palette.semanticWarn;
                stroke = palette.semanticWarn;
                break;
            case TONE_DANGER:
                bg = palette.dangerSoft;
                fg = palette.semanticDanger;
                stroke = palette.semanticDanger;
                break;
            default:
                bg = palette.bgSurfaceAlt;
                fg = palette.textSecondary;
                stroke = palette.borderDefault;
                break;
        }
        statusBanner.setBackground(roundedRect(bg, dp(14), dp(1), stroke));
        statusBanner.setTextColor(fg);
        statusBanner.setText(message);
        statusBanner.setVisibility(View.VISIBLE);
    }

    void setDecoding(boolean busy) {
        decoding = busy;
        syncFormControls();
    }

    void setPairInviteText(String text) {
        pairInviteInput.setText(text == null ? "" : text);
        if (pairInviteInput.getText().length() > 0) {
            pairInviteInput.setSelection(pairInviteInput.getText().length());
        }
        syncFormControls();
    }

    void clearPairInvite() {
        pairInviteInput.setText("");
        syncFormControls();
    }

    void ensureDefaultPairName() {
        if (pairNameInput.getText().toString().trim().isEmpty()) {
            pairNameInput.setText(DEFAULT_MAC_NAME);
            pairNameInput.setSelection(DEFAULT_MAC_NAME.length());
        }
    }

    void setTempInviteText(String text) {
        tempInviteInput.setText(text == null ? "" : text);
        if (tempInviteInput.getText().length() > 0) {
            tempInviteInput.setSelection(tempInviteInput.getText().length());
        }
        syncFormControls();
    }

    void clearTempInvite() {
        tempInviteInput.setText("");
        syncFormControls();
    }

    void renderPairingState(PairingController.State state) {
        if (state == null) return;
        pairingBusy = state.busy;
        currentPeers = state.peers != null ? state.peers : Collections.<PairingController.Peer>emptyList();

        String homeLabel = currentPeers.isEmpty() ? "我的电脑" : "我的电脑 (" + currentPeers.size() + ")";
        tabHomeBtn.setText(homeLabel);

        renderPeers(currentPeers);

        if (state.busy) {
            pairFormCard.setVisibility(View.GONE);
            pairActiveCard.setVisibility(View.VISIBLE);
            String prompt = state.status == null || state.status.isEmpty() ? "正在连接电脑…" : state.status;
            pairActiveStatus.setText(prompt);

            boolean hasCode = state.code != null && !state.code.isEmpty();
            if (hasCode) {
                pairPhaseChip.setText("核对六位安全码");
                pairPhaseChip.setBackground(roundedRect(palette.accentSoft, dp(999), 0, 0));
                pairPhaseChip.setTextColor(palette.accentPrimary);
                pairProgress.setVisibility(View.GONE);
                pairCodeBox.setVisibility(View.VISIBLE);
                pairCodeText.setText(formatCode(state.code));
                pairCodeMeta.setText("备注：" + lastPendingName + "\n请确认 Mac 上显示完全一致的六位数字后再点击保存。");
                pairConfirmBtn.setVisibility(View.VISIBLE);
                pairConfirmBtn.setEnabled(true);
                pairConfirmBtn.setAlpha(1.0f);
                pairCancelBtn.setText("不一致 · 取消配对");
            } else {
                boolean confirming = prompt.contains("已确认");
                pairPhaseChip.setText(confirming ? "等待电脑确认" : "正在连接电脑");
                pairPhaseChip.setBackground(roundedRect(palette.bgSurfaceAlt, dp(999), 0, 0));
                pairPhaseChip.setTextColor(palette.textSecondary);
                pairProgress.setVisibility(View.VISIBLE);
                pairCodeBox.setVisibility(View.GONE);
                pairCodeText.setText("");
                pairConfirmBtn.setVisibility(View.GONE);
                pairCancelBtn.setText("取消配对");
            }
        } else {
            pairFormCard.setVisibility(View.VISIBLE);
            pairActiveCard.setVisibility(View.GONE);
            pairCodeText.setText("");
        }

        syncFormControls();
    }

    void setCallMode(boolean active, String callStatus) {
        inCall = active;
        homeShell.setVisibility(active ? View.GONE : View.VISIBLE);
        callShell.setVisibility(active ? View.VISIBLE : View.GONE);
        if (active) {
            updateCallStatus(callStatus);
        } else {
            callImage.setImageDrawable(null);
        }
        syncFormControls();
    }

    void updateCallStatus(String text) {
        String safe = text == null ? "" : text;
        callStatusText.setText(safe);
        callDockLabel.setText(safe);
    }

    void setCallFrame(Bitmap frame) {
        callImage.setImageBitmap(frame);
    }

    private void renderPeers(List<PairingController.Peer> peers) {
        homeContainer.removeAllViews();

        if (peers.isEmpty()) {
            LinearLayout emptyCard = buildCard();
            TextView pill = buildBadge("尚未配对电脑", palette.bgSurfaceAlt, palette.textSecondary);
            emptyCard.addView(pill, wrapParams());

            TextView title = buildCardTitle("添加你的第一台 Mac");
            emptyCard.addView(title, marginTop(matchWrapParams(), dp(12)));

            TextView desc = buildCardSubtitle(
                "在 Mac 端发起添加可信手机后，通过相册二维码或粘贴 VCP2 邀请完成双向六位码核对。配对完成后默认每次手动接听。");
            emptyCard.addView(desc, marginTop(matchWrapParams(), dp(6)));

            Button goPair = buildPrimaryButton("配对我的电脑（VCP2）");
            goPair.setOnClickListener(v -> callbacks.onSelectTab(TAB_PAIR));
            emptyCard.addView(goPair, marginTop(matchWrapParams(), dp(18)));

            Button goTemp = buildTonalButton("临时一次性连接（VC1）");
            goTemp.setOnClickListener(v -> callbacks.onSelectTab(TAB_TEMP));
            emptyCard.addView(goTemp, marginTop(matchWrapParams(), dp(10)));

            homeContainer.addView(emptyCard, matchWrapParams());
            return;
        }

        if (peers.size() == 1) {
            homeContainer.addView(buildPeerCard(peers.get(0), true), matchWrapParams());
        } else {
            TextView header = new TextView(context);
            header.setText("已配对的可信电脑（" + peers.size() + "）");
            header.setTextColor(palette.textSecondary);
            header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            header.setTypeface(mediumTypeface(), Typeface.BOLD);
            LinearLayout.LayoutParams hLp = matchWrapParams();
            hLp.leftMargin = dp(4);
            hLp.bottomMargin = dp(10);
            homeContainer.addView(header, hLp);

            for (int i = 0; i < peers.size(); i++) {
                LinearLayout card = buildPeerCard(peers.get(i), false);
                LinearLayout.LayoutParams lp = matchWrapParams();
                if (i > 0) lp.topMargin = dp(12);
                homeContainer.addView(card, lp);
            }
        }

        // Honest Batch 1 footer card for adding another Mac or using VC1 temporary call
        LinearLayout quickCard = new LinearLayout(context);
        quickCard.setOrientation(LinearLayout.HORIZONTAL);
        quickCard.setPadding(dp(4), dp(14), dp(4), dp(0));

        Button addBtn = buildTonalButton("配对另一台电脑");
        addBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_PAIR));
        Button tempBtn = buildTonalButton("临时连接（VC1）");
        tempBtn.setOnClickListener(v -> callbacks.onSelectTab(TAB_TEMP));

        LinearLayout.LayoutParams lLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lLp.rightMargin = dp(8);
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        quickCard.addView(addBtn, lLp);
        quickCard.addView(tempBtn, rLp);
        homeContainer.addView(quickCard, matchWrapParams());
    }

    private LinearLayout buildPeerCard(final PairingController.Peer peer, boolean hero) {
        LinearLayout card = buildCard();

        LinearLayout topRow = new LinearLayout(context);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView badge = buildBadge("已记住 · 默认手动接听", palette.accentSoft, palette.accentPrimary);
        topRow.addView(badge, wrapParams());

        View spacer = new View(context);
        topRow.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));

        TextView idTag = new TextView(context);
        idTag.setText(shortFingerprint(peer.id));
        idTag.setTextColor(palette.textMuted);
        idTag.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        idTag.setTypeface(Typeface.MONOSPACE);
        topRow.addView(idTag, wrapParams());
        card.addView(topRow, matchWrapParams());

        TextView nameView = new TextView(context);
        nameView.setText(peer.name);
        nameView.setTextColor(palette.textPrimary);
        nameView.setTextSize(TypedValue.COMPLEX_UNIT_SP, hero ? 22 : 18);
        nameView.setTypeface(mediumTypeface(), Typeface.BOLD);
        card.addView(nameView, marginTop(matchWrapParams(), dp(12)));

        TextView note = new TextView(context);
        note.setText("已完成本机可信登记；在线重拨尚未接入，当前仅保存配对关系，如需立即查看屏幕请使用临时连接。");
        note.setTextColor(palette.textSecondary);
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        note.setLineSpacing(dp(2), 1.0f);
        card.addView(note, marginTop(matchWrapParams(), dp(6)));

        LinearLayout actions = new LinearLayout(context);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER_VERTICAL);

        if (hero) {
            Button tempShortcut = buildPrimaryButton("临时连接（VC1）");
            tempShortcut.setOnClickListener(v -> callbacks.onSelectTab(TAB_TEMP));
            LinearLayout.LayoutParams mainLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            mainLp.rightMargin = dp(10);
            actions.addView(tempShortcut, mainLp);

            Button forgetBtn = buildDangerOutlineButton("忘记");
            forgetBtn.setOnClickListener(v -> callbacks.onRequestForget(peer));
            actions.addView(forgetBtn, new LinearLayout.LayoutParams(dp(92), ViewGroup.LayoutParams.WRAP_CONTENT));
        } else {
            View push = new View(context);
            actions.addView(push, new LinearLayout.LayoutParams(0, 1, 1f));
            Button forgetBtn = buildDangerOutlineButton("忘记这台电脑");
            forgetBtn.setOnClickListener(v -> callbacks.onRequestForget(peer));
            actions.addView(forgetBtn, wrapParams());
        }

        card.addView(actions, marginTop(matchWrapParams(), dp(16)));
        return card;
    }

    private void movePairInviteToTemp() {
        String text = pairInviteInput.getText().toString().trim();
        pairInviteInput.setText("");
        tempInviteInput.setText(text);
        callbacks.onSelectTab(TAB_TEMP);
    }

    private void moveTempInviteToPair() {
        String text = tempInviteInput.getText().toString().trim();
        tempInviteInput.setText("");
        pairInviteInput.setText(text);
        callbacks.onSelectTab(TAB_PAIR);
    }

    private void syncFormControls() {
        String pairText = pairInviteInput.getText().toString().trim();
        String tempText = tempInviteInput.getText().toString().trim();

        boolean pairHasVc1 = pairText.startsWith("VC1|");
        boolean tempHasVcp2 = tempText.startsWith("VCP2|");

        pairMismatchBox.setVisibility(pairHasVc1 ? View.VISIBLE : View.GONE);
        tempMismatchBox.setVisibility(tempHasVcp2 ? View.VISIBLE : View.GONE);

        boolean canInteract = !inCall && !decoding && !pairingBusy;
        pairPickBtn.setEnabled(canInteract);
        pairPasteBtn.setEnabled(canInteract);
        pairStartBtn.setEnabled(canInteract && !pairText.isEmpty() && !pairHasVc1);
        pairStartBtn.setAlpha(pairStartBtn.isEnabled() ? 1.0f : 0.45f);

        tempPickBtn.setEnabled(canInteract);
        tempPasteBtn.setEnabled(canInteract);
        tempCallBtn.setEnabled(canInteract && !tempText.isEmpty() && !tempHasVcp2);
        tempCallBtn.setAlpha(tempCallBtn.isEnabled() ? 1.0f : 0.45f);
    }

    // --- UI Builders ---

    private LinearLayout buildCard() {
        LinearLayout card = new LinearLayout(context);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(18), dp(18), dp(18));
        card.setBackground(roundedRect(palette.bgSurface, dp(20), dp(1), palette.borderDefault));
        return card;
    }

    private TextView buildCardTitle(String text) {
        TextView view = new TextView(context);
        view.setText(text);
        view.setTextColor(palette.textPrimary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        view.setTypeface(mediumTypeface(), Typeface.BOLD);
        return view;
    }

    private TextView buildCardSubtitle(String text) {
        TextView view = new TextView(context);
        view.setText(text);
        view.setTextColor(palette.textSecondary);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        view.setLineSpacing(dp(2), 1.0f);
        LinearLayout.LayoutParams lp = matchWrapParams();
        lp.topMargin = dp(6);
        view.setLayoutParams(lp);
        return view;
    }

    private TextView buildFieldLabel(String text, int topMarginDp) {
        TextView label = new TextView(context);
        label.setText(text);
        label.setTextColor(palette.textSecondary);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        label.setTypeface(mediumTypeface(), Typeface.BOLD);
        LinearLayout.LayoutParams lp = matchWrapParams();
        lp.topMargin = topMarginDp;
        label.setLayoutParams(lp);
        return label;
    }

    private EditText buildTextInput(String hint, boolean sensitive) {
        EditText edit = new EditText(context);
        edit.setHint(hint);
        edit.setHintTextColor(palette.textMuted);
        edit.setTextColor(palette.textPrimary);
        edit.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        edit.setSingleLine(true);
        edit.setMinimumHeight(dp(48));
        edit.setPadding(dp(14), dp(12), dp(14), dp(12));
        edit.setBackground(roundedRect(palette.bgSurfaceAlt, dp(14), dp(1), palette.borderDefault));
        if (sensitive) {
            edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            edit.setSaveEnabled(false);
            edit.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            if (Build.VERSION.SDK_INT >= 30) {
                edit.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
            }
        } else {
            edit.setInputType(InputType.TYPE_CLASS_TEXT);
        }
        return edit;
    }

    private LinearLayout buildMismatchCallout(String message, String actionLabel, final Runnable action) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(12), dp(10), dp(12), dp(10));
        box.setBackground(roundedRect(palette.warnSoft, dp(12), dp(1), palette.semanticWarn));
        box.setVisibility(View.GONE);

        TextView msg = new TextView(context);
        msg.setText(message);
        msg.setTextColor(palette.semanticWarn);
        msg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        box.addView(msg, matchWrapParams());

        TextView link = new TextView(context);
        link.setText(actionLabel + " →");
        link.setTextColor(palette.semanticWarn);
        link.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        link.setTypeface(mediumTypeface(), Typeface.BOLD);
        link.setPadding(0, dp(6), dp(8), dp(2));
        link.setOnClickListener(v -> action.run());
        box.addView(link, wrapParams());
        return box;
    }

    private TextView buildTabSegment(String label) {
        TextView seg = new TextView(context);
        seg.setText(label);
        seg.setGravity(Gravity.CENTER);
        seg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        seg.setSingleLine(true);
        seg.setEllipsize(TextUtils.TruncateAt.END);
        seg.setPadding(dp(8), 0, dp(8), 0);
        return seg;
    }

    private void styleTabSegment(TextView seg, boolean selected) {
        if (selected) {
            seg.setBackground(roundedRect(palette.bgSurface, dp(999), dp(1), palette.borderDefault));
            seg.setTextColor(palette.textPrimary);
            seg.setTypeface(mediumTypeface(), Typeface.BOLD);
        } else {
            seg.setBackground(null);
            seg.setTextColor(palette.textSecondary);
            seg.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
        }
    }

    private TextView buildBadge(String text, int bgColor, int fgColor) {
        TextView badge = new TextView(context);
        badge.setText(text);
        badge.setTextColor(fgColor);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        badge.setTypeface(mediumTypeface(), Typeface.BOLD);
        badge.setPadding(dp(10), dp(4), dp(10), dp(4));
        badge.setBackground(roundedRect(bgColor, dp(999), 0, 0));
        return badge;
    }

    private TextView buildChipAction(String text, int bgColor, int fgColor) {
        TextView chip = new TextView(context);
        chip.setText(text);
        chip.setTextColor(fgColor);
        chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        chip.setTypeface(mediumTypeface(), Typeface.BOLD);
        chip.setGravity(Gravity.CENTER);
        chip.setMinimumHeight(dp(36));
        chip.setPadding(dp(14), dp(6), dp(14), dp(6));
        chip.setBackground(pillRipple(bgColor, 0, 0));
        return chip;
    }

    private Button buildPrimaryButton(String text) {
        Button btn = baseButton(text);
        btn.setTextColor(palette.onAccent);
        btn.setBackground(pillRipple(palette.accentPrimary, 0, 0));
        return btn;
    }

    private Button buildTonalButton(String text) {
        Button btn = baseButton(text);
        btn.setTextColor(palette.textPrimary);
        btn.setBackground(pillRipple(palette.bgSurfaceAlt, dp(1), palette.borderDefault));
        return btn;
    }

    private Button buildDangerOutlineButton(String text) {
        Button btn = baseButton(text);
        btn.setTextColor(palette.semanticDanger);
        btn.setBackground(pillRipple(palette.dangerSoft, dp(1), palette.semanticDanger));
        return btn;
    }

    private Button buildDangerSolidButton(String text) {
        Button btn = baseButton(text);
        btn.setTextColor(Color.WHITE);
        btn.setBackground(pillRipple(palette.semanticDanger, 0, 0));
        return btn;
    }

    private Button baseButton(String text) {
        Button btn = new Button(context);
        btn.setText(text);
        btn.setAllCaps(false);
        btn.setStateListAnimator(null);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        btn.setTypeface(mediumTypeface(), Typeface.BOLD);
        btn.setMinimumHeight(dp(48));
        btn.setMinHeight(dp(48));
        btn.setPadding(dp(18), dp(10), dp(18), dp(10));
        return btn;
    }

    private Drawable pillRipple(int fillColor, int strokePx, int strokeColor) {
        GradientDrawable shape = roundedRect(fillColor, dp(999), strokePx, strokeColor);
        GradientDrawable mask = roundedRect(Color.WHITE, dp(999), 0, 0);
        return new RippleDrawable(ColorStateList.valueOf(palette.ripple), shape, mask);
    }

    private GradientDrawable roundedRect(int fillColor, int radiusPx, int strokePx, int strokeColor) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setCornerRadius(radiusPx);
        d.setColor(fillColor);
        if (strokePx > 0) d.setStroke(strokePx, strokeColor);
        return d;
    }

    private Drawable borderTop(int fillColor, int strokeColor) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fillColor);
        bg.setStroke(dp(1), strokeColor);
        return bg;
    }

    private Drawable borderLeft(int fillColor, int strokeColor) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fillColor);
        bg.setStroke(dp(1), strokeColor);
        return bg;
    }

    private static String formatCode(String code) {
        if (code == null) return "";
        String clean = code.trim();
        if (clean.length() == 6) {
            return clean.substring(0, 3) + " " + clean.substring(3);
        }
        return clean;
    }

    private static String shortFingerprint(String id) {
        if (id == null || id.length() < 8) return "";
        return "ID " + id.substring(0, 4) + "·" + id.substring(id.length() - 4);
    }

    private Typeface mediumTypeface() {
        return Typeface.create("sans-serif-medium", Typeface.NORMAL);
    }

    private int dp(int value) {
        return Math.round(value * density);
    }

    private static LinearLayout.LayoutParams matchWrapParams() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private static LinearLayout.LayoutParams wrapParams() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private static LinearLayout.LayoutParams marginTop(LinearLayout.LayoutParams lp, int topPx) {
        lp.topMargin = topPx;
        return lp;
    }
}
