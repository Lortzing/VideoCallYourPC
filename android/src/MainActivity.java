package com.lortzing.videocall;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.Intent;
import android.graphics.*;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.concurrent.*;

public class MainActivity extends Activity {
    private static final int REQUEST_IMAGE = 2;
    private ScreenSession active;
    private TextView status;
    private EditText invite;
    private ImageView image;
    private Button action;
    private Button importQr;
    private boolean decoding;
    private int decodeGeneration;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setGravity(Gravity.CENTER_HORIZONTAL);
        panel.setBackgroundColor(Color.rgb(14,30,39));
        panel.setPadding(36,64,36,64);
        panel.setOnApplyWindowInsetsListener((v,i) -> {
            v.setPadding(36+i.getSystemWindowInsetLeft(),64+i.getSystemWindowInsetTop(),
                36+i.getSystemWindowInsetRight(),64+i.getSystemWindowInsetBottom());
            return i;
        });
        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setTextSize(19);
        panel.addView(status);
        image = new ImageView(this);
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setContentDescription("Mac 主屏幕");
        panel.addView(image,new LinearLayout.LayoutParams(-1,0,1));
        importQr = new Button(this);
        importQr.setText("从照片导入邀请二维码");
        importQr.setOnClickListener(v -> openPicker());
        panel.addView(importQr,-1,-2);
        invite = new EditText(this);
        invite.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        invite.setHint("粘贴 Mac 的一次性邀请");
        invite.setHintTextColor(Color.LTGRAY);
        invite.setTextColor(Color.WHITE);
        invite.setSaveEnabled(false);
        invite.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        if (Build.VERSION.SDK_INT >= 30) {
            invite.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
        }
        panel.addView(invite, -1, -2);
        action = new Button(this);
        action.setOnClickListener(v -> beginCall());
        panel.addView(action,-1,-2);
        setContentView(panel);
        stop("VideoCallYourPC · 仅直连");
    }

    private void openPicker() {
        if (active != null || decoding) return;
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
            status.setText("无法打开系统图片选择器，仍可粘贴邀请");
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_IMAGE) return;
        if (result != RESULT_OK || data == null || active != null || decoding) return;
        // A new selection supersedes any previous invitation, even on decode failure.
        invite.setText("");
        ClipData clip = data.getClipData();
        if (clip != null && clip.getItemCount() > 1) {
            status.setText("请选用只含一个有效邀请二维码的图片");
            return;
        }
        Uri uri = data.getData();
        if (uri == null && clip != null && clip.getItemCount() == 1) uri = clip.getItemAt(0).getUri();
        if (uri == null) return;
        decoding = true;
        final int generation = ++decodeGeneration;
        final Uri picked = uri;
        status.setText("正在识别…");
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
        if (generation != decodeGeneration || active != null || isFinishing()) return;
        decoding = false;
        if (shown == null) {
            status.setText("请选用只含一个有效邀请二维码的图片");
            return;
        }
        invite.setText(shown);
        status.setText("已识别一次性邀请，请确认呼叫");
    }

    private void beginCall() {
        if (decoding) return;
        if (active != null) { stop("已挂断"); return; }
        String text = invite.getText().toString();
        if (text.trim().isEmpty()) return;
        final Direct direct = new Direct();
        beginSession(new ScreenSession() {
            private volatile boolean closed;
            public boolean isOpen() { return !closed; }
            public byte[] frame() throws Exception { return direct.frame(); }
            public void ack() throws Exception { direct.ack(); }
            public void close() { closed = true; direct.close(); }
        }, () -> direct.connect(text,18944));
    }

    // Called on the activity thread after the paired connection is verified.
    void startAuthenticated(ScreenSession session) {
        if (active != null || decoding || isFinishing() || isDestroyed() || !session.isOpen()) { session.close(); return; }
        beginSession(session, () -> {});
    }

    private interface Connect { void run() throws Exception; }

    private void beginSession(ScreenSession session, Connect connect) {
        decodeGeneration++;
        invite.setText("");
        invite.setVisibility(View.GONE);
        importQr.setVisibility(View.GONE);
        action.setText("挂断");
        status.setText("正在建立加密直连…");
        active = session;
        new Thread(() -> receive(session, connect)).start();
    }

    private void receive(ScreenSession session, Connect connect) {
        try (ScreenSession link = session) {
            connect.run();
            runOnUiThread(() -> { if (active == link) status.setText("等待 Mac 接听…"); });
            while (true) {
                byte[] bytes = link.frame();
                if (bytes.length < 4 || bytes.length > ScreenReceiver.MAX_FRAME_BYTES ||
                    bytes[0] != (byte)0xff || bytes[1] != (byte)0xd8 ||
                    bytes[bytes.length - 2] != (byte)0xff || bytes[bytes.length - 1] != (byte)0xd9)
                    throw new IOException();
                BitmapFactory.Options opt = new BitmapFactory.Options();
                opt.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(bytes,0,bytes.length,opt);
                if (!"image/jpeg".equals(opt.outMimeType) || opt.outWidth < 1 || opt.outHeight < 1 || opt.outWidth > 1280 || opt.outHeight > 1280)
                    throw new IOException();
                Bitmap frame = BitmapFactory.decodeByteArray(bytes,0,bytes.length);
                if (frame == null || frame.getWidth() != opt.outWidth || frame.getHeight() != opt.outHeight) throw new IOException();
                CountDownLatch applied = new CountDownLatch(1);
                runOnUiThread(() -> {
                    if (active != link || !link.isOpen()) {
                        frame.recycle();
                        applied.countDown();
                        return;
                    }
                    status.setText("加密直连 · Mac 主屏幕");
                    image.setImageBitmap(frame);
                    applied.countDown();
                });
                if (!applied.await(3,TimeUnit.SECONDS) || !link.isOpen()) return;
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
        image.setImageDrawable(null);
        status.setText(reason);
        invite.setVisibility(View.VISIBLE);
        importQr.setVisibility(View.VISIBLE);
        action.setText("呼叫我的 Mac");
    }

    @Override public void onConfigurationChanged(android.content.res.Configuration config) {
        super.onConfigurationChanged(config);
        // Retain this activity and session during rotation. The existing
        // weighted image view will fit the new available area.
        image.requestLayout();
        getWindow().getDecorView().requestApplyInsets();
    }

    @Override protected void onStop() {
        if (decoding) {
            decodeGeneration++;
            decoding = false;
            if (active == null) status.setText("VideoCallYourPC · 仅直连");
        }
        if (active != null) stop("已挂断");
        super.onStop();
    }
}
