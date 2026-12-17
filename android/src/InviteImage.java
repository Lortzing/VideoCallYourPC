package com.lortzing.videocall;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import java.io.IOException;
import java.util.Arrays;

/** Decode one still image far enough to read a single local QR. The bitmap is not kept. */
final class InviteImage {
    private InviteImage() {}

    static String extract(byte[] data) throws IOException {
        InvitationQR.checkPayload(data);
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        bounds.inScaled = false;
        BitmapFactory.decodeByteArray(data, 0, data.length, bounds);
        InvitationQR.checkDimensions(bounds.outWidth, bounds.outHeight);
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inSampleSize = InvitationQR.sampleSize(bounds.outWidth, bounds.outHeight);
        options.inPreferredConfig = Bitmap.Config.ARGB_8888;
        options.inScaled = false;
        Bitmap bitmap = BitmapFactory.decodeByteArray(data, 0, data.length, options);
        if (bitmap == null) throw new IOException();
        if ((long) bitmap.getWidth() * (long) bitmap.getHeight() > InvitationQR.MAX_PIXELS) {
            bitmap.recycle();
            throw new IOException();
        }
        Bitmap scaled = bitmap;
        try {
            int max = Math.max(bitmap.getWidth(), bitmap.getHeight());
            if (max > InvitationQR.DECODE_EDGE) {
                float ratio = (float) InvitationQR.DECODE_EDGE / (float) max;
                int w = Math.max(1, Math.round(bitmap.getWidth() * ratio));
                int h = Math.max(1, Math.round(bitmap.getHeight() * ratio));
                scaled = Bitmap.createScaledBitmap(bitmap, w, h, false);
            }
            int width = scaled.getWidth();
            int height = scaled.getHeight();
            if (width < 1 || height < 1 || Math.max(width, height) > InvitationQR.DECODE_EDGE) throw new IOException();
            int[] pixels = new int[width * height];
            try {
                scaled.getPixels(pixels, 0, width, 0, 0, width, height);
                return InvitationQR.extract(pixels, width, height);
            } finally {
                Arrays.fill(pixels, 0);
            }
        } finally {
            if (scaled != bitmap) scaled.recycle();
            bitmap.recycle();
        }
    }
}
