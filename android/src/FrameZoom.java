package com.lortzing.videocall;

/** Transform relative to ImageView's centered, aspect-fitted image. */
final class FrameZoom {
    private float width, height, fittedWidth, fittedHeight;
    private float scale = 1f, x, y;

    float scale() { return scale; }
    float x() { return x; }
    float y() { return y; }

    void reset() {
        scale = 1f;
        x = y = 0f;
    }

    static int[] previewSize(int width, int height, int bufferWidth, int bufferHeight, int sensor, int rotation) {
        boolean swap = (sensor - rotation) % 180 != 0;
        int w = swap ? bufferHeight : bufferWidth, h = swap ? bufferWidth : bufferHeight;
        float factor = Math.min(width / (float)w, height / (float)h);
        return new int[]{Math.round(w * factor), Math.round(h * factor)};
    }

    void fit(int viewWidth, int viewHeight, int imageWidth, int imageHeight) {
        if (viewWidth <= 0 || viewHeight <= 0 || imageWidth <= 0 || imageHeight <= 0) return;
        width = viewWidth;
        height = viewHeight;
        float fit = Math.min(width / imageWidth, height / imageHeight);
        float nextWidth = fit * imageWidth, nextHeight = fit * imageHeight;
        // Retain the same relative focus when rotating or switching frame sizes.
        if (nextWidth == fittedWidth && nextHeight == fittedHeight) {
            constrain();
            return;
        }
        if (fittedWidth > 0 && fittedHeight > 0) {
            x *= nextWidth / fittedWidth;
            y *= nextHeight / fittedHeight;
        }
        fittedWidth = nextWidth;
        fittedHeight = nextHeight;
        constrain();
    }

    void toggle(float focusX, float focusY) {
        if (scale > 1.04f) reset();
        else pinch(1.8f / scale, focusX, focusY);
    }

    void pinch(float factor, float focusX, float focusY) {
        if (!(factor > 0) || !Float.isFinite(factor)) return;
        float next = Math.max(1f, Math.min(2.5f, scale * factor));
        float ratio = next / scale;
        x += (focusX - width / 2f - x) * (1f - ratio);
        y += (focusY - height / 2f - y) * (1f - ratio);
        scale = next;
        constrain();
    }

    void finishPinch() {
        if (scale <= 1.04f) reset();
    }

    void drag(float dx, float dy) {
        if (scale <= 1.04f) return;
        x += dx;
        y += dy;
        constrain();
    }

    private void constrain() {
        // Never pan into extra blank space, including on the letterboxed axis.
        float maxX = Math.max(0f, (fittedWidth * scale - width) / 2f);
        float maxY = Math.max(0f, (fittedHeight * scale - height) / 2f);
        x = Math.max(-maxX, Math.min(x, maxX));
        y = Math.max(-maxY, Math.min(y, maxY));
    }
}
