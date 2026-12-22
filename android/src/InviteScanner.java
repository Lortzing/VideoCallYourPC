package com.lortzing.videocall;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.ImageFormat;
import android.hardware.camera2.*;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.WindowManager;
import java.util.Arrays;
import java.util.function.Consumer;

/** One user-requested, foreground-only camera session. All camera and QR work is serial. */
final class InviteScanner implements SurfaceHolder.Callback {
    private final Activity activity;
    private final Consumer<String> result;
    private final HandlerThread thread = new HandlerThread("invite-scanner");
    private final Handler worker;
    private final AlertDialog dialog;
    private volatile boolean closed;
    private CameraDevice camera;
    private CameraCaptureSession capture;
    private ImageReader images;
    private long next;
    // UI thread only. Do not create a session against the dialog's arbitrary layout size.
    private Size previewSize, buffer;
    private int sensorOrientation;
    private final SurfaceView view;
    private final android.widget.FrameLayout stage;

    void fitPreview() {
        if (closed || buffer == null || stage.getWidth() < 1 || stage.getHeight() < 1) return;
        int rotation = activity.getWindowManager().getDefaultDisplay().getRotation() * 90;
        int[] fitted = FrameZoom.previewSize(stage.getWidth(), stage.getHeight(), buffer.getWidth(),
            buffer.getHeight(), sensorOrientation, rotation);
        view.setLayoutParams(new android.widget.FrameLayout.LayoutParams(
            fitted[0], fitted[1], android.view.Gravity.CENTER));
    }
    private String deviceId;

    InviteScanner(Activity activity, Consumer<String> result) {
        this.activity = activity;
        this.result = result;
        view = new SurfaceView(activity);
        stage = new android.widget.FrameLayout(activity);
        stage.setBackgroundColor(android.graphics.Color.BLACK);
        stage.setMinimumHeight(activity.getResources().getDisplayMetrics().heightPixels / 2);
        stage.addView(view);
        stage.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob) -> {
            if (r-l != or-ol || b-t != ob-ot) fitPreview();
        });
        view.setSecure(true);
        view.setContentDescription("对准单个邀请二维码");
        view.getHolder().addCallback(this);
        dialog = new AlertDialog.Builder(activity).setTitle("对准单个邀请二维码")
            .setView(stage).setNegativeButton("取消", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(d -> finish(""));
        thread.start();
        worker = new Handler(thread.getLooper());
    }

    void show() {
        dialog.show();
        worker.postDelayed(() -> done(null), 45000);
    }

    private void done(String text) { activity.runOnUiThread(() -> finish(text)); }
    private void finish(String text) {
        if (closed) return;
        close();
        result.accept(text);
    }

    @Override public void surfaceCreated(SurfaceHolder holder) {
        worker.post(() -> selectSize(holder));
    }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        if (closed || previewSize == null || width != previewSize.getWidth() || height != previewSize.getHeight()) return;
        Surface preview = holder.getSurface();
        if (!preview.isValid()) return;
        String id = deviceId;
        previewSize = null;
        worker.post(() -> open(id, preview, width, height));
    }
    @Override public void surfaceDestroyed(SurfaceHolder holder) { finish(""); }

    private void selectSize(SurfaceHolder holder) {
        if (closed) return;
        try {
            CameraManager manager = activity.getSystemService(CameraManager.class);
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics info = manager.getCameraCharacteristics(id);
                if (!Integer.valueOf(CameraCharacteristics.LENS_FACING_BACK).equals(
                        info.get(CameraCharacteristics.LENS_FACING))) continue;
                StreamConfigurationMap map = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                if (map == null) continue;
                Size[] previews = map.getOutputSizes(SurfaceHolder.class);
                Size[] analysis = map.getOutputSizes(ImageFormat.YUV_420_888);
                if (previews == null || analysis == null) continue;
                Size best = null;
                for (Size size : analysis) {
                    int w = size.getWidth(), h = size.getHeight();
                    if (Math.max(w, h) <= 1280 && Math.min(w, h) <= 720 && Arrays.asList(previews).contains(size)
                            && (best == null || w * h > best.getWidth() * best.getHeight()))
                        best = size;
                }
                if (best == null || closed) continue;
                Size selected = best;
                activity.runOnUiThread(() -> {
                    if (closed) return;
                    Integer orientation = info.get(CameraCharacteristics.SENSOR_ORIENTATION);
                    sensorOrientation = orientation == null ? 90 : orientation;
                    buffer = selected;
                    fitPreview();
                    previewSize = selected;
                    deviceId = id;
                    holder.setFixedSize(selected.getWidth(), selected.getHeight());
                    // Already at the selected size? A resize callback is not guaranteed.
                    android.graphics.Rect frame = holder.getSurfaceFrame();
                    surfaceChanged(holder, 0, frame.width(), frame.height());
                });
                return;
            }
        } catch (CameraAccessException | RuntimeException ignored) {}
        done(null);
    }

    private void open(String id, Surface preview, int width, int height) {
        if (closed) return;
        try {
            CameraManager manager = activity.getSystemService(CameraManager.class);
            images = ImageReader.newInstance(width, height, ImageFormat.YUV_420_888, 2);
            images.setOnImageAvailableListener(this::decode, worker);
            if (closed) return;
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice value) {
                    if (closed) { failed(value); return; }
                    camera = value;
                    start(preview);
                }
                @Override public void onDisconnected(CameraDevice value) { failed(value); }
                @Override public void onError(CameraDevice value, int code) { failed(value); }
            }, worker);
            opening = true;
        } catch (CameraAccessException | RuntimeException unavailable) { done(null); }
    }

    private boolean opening;
    private void failed(CameraDevice value) {
        opening = false;
        value.close();
        if (closed) release(); else done(null);
    }

    private void start(Surface preview) {
        opening = false;
        try {
            Surface analysis = images.getSurface();
            CaptureRequest.Builder request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            request.addTarget(preview);
            request.addTarget(analysis);
            camera.createCaptureSession(Arrays.asList(preview, analysis), new CameraCaptureSession.StateCallback() {
                @Override public void onConfigured(CameraCaptureSession session) {
                    if (closed) { session.close(); return; }
                    capture = session;
                    try { session.setRepeatingRequest(request.build(), null, worker); }
                    catch (CameraAccessException | RuntimeException failure) { done(null); }
                }
                @Override public void onConfigureFailed(CameraCaptureSession session) { done(null); }
            }, worker);
        } catch (CameraAccessException | RuntimeException failure) { done(null); }
    }

    private void decode(ImageReader reader) {
        if (closed) return;
        try (Image image = reader.acquireLatestImage()) {
            long now = android.os.SystemClock.elapsedRealtime();
            if (image == null || now < next) return;
            next = now + 240;
            Image.Plane y = image.getPlanes()[0];
            if (y.getPixelStride() == 1)
                done(InvitationQR.camera(y.getBuffer(), image.getWidth(), image.getHeight(), y.getRowStride()));
        } catch (java.io.IOException | RuntimeException unreadable) {
            // Keep scanning until a single valid invitation, cancellation or timeout.
        }
    }

    void close() {
        if (closed) return;
        closed = true;
        dialog.dismiss();
        worker.post(this::release);
    }

    private void release() {
        if (capture != null) capture.close();
        if (camera != null) camera.close();
        if (images != null) images.close();
        // An in-flight open cannot be cancelled; close that device in its callback.
        if (!opening) thread.quitSafely();
    }
}
