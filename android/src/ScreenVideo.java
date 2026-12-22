package com.lortzing.videocall;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.ImageFormat;
import android.graphics.Rect;
import android.media.Image;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

/** One reader owns one decoder. Never render directly to a Surface ahead of the draw gate. */
final class ScreenVideo implements AutoCloseable {
    private static final String AVC = MediaFormat.MIMETYPE_VIDEO_AVC;
    private static final int YUV = MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible;
    private MediaCodec codec;
    private byte[] sps, pps;
    private long pts;

    private static MediaFormat format(int w, int h) {
        MediaFormat f = MediaFormat.createVideoFormat(AVC, w, h);
        f.setInteger(MediaFormat.KEY_COLOR_FORMAT, YUV);
        f.setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
        return f;
    }

    static String decoder() {
        try {
            MediaCodecList list = new MediaCodecList(MediaCodecList.REGULAR_CODECS);
            for (MediaCodecInfo info : list.getCodecInfos()) {
                if (info.isEncoder() || !Arrays.asList(info.getSupportedTypes()).contains(AVC)) continue;
                try {
                    MediaCodecInfo.CodecCapabilities caps = info.getCapabilitiesForType(AVC);
                    if (!caps.isFormatSupported(format(1280, 720)) || !caps.isFormatSupported(format(720, 1280))
                            || !Arrays.stream(caps.colorFormats).anyMatch(color -> color == YUV)) continue;
                    MediaCodecInfo.VideoCapabilities video = caps.getVideoCapabilities();
                    if (ScreenAVC.covers(video.getWidthAlignment(), video.getHeightAlignment(), (h, min, max) -> {
                            android.util.Range<Integer> widths = video.getSupportedWidthsFor(h);
                            return widths.contains(min) && widths.contains(max);
                        })) return info.getName();
                } catch (RuntimeException unsupported) { /* Try the next decoder. */ }
            }
        } catch (RuntimeException unavailable) { /* Remain on JPEG. */ }
        return null;
    }

    Bitmap decode(byte[] bytes, String decoder) throws IOException {
        if (ScreenAVC.matches(bytes)) {
            if (decoder == null) throw new IOException();
            ScreenAVC frame = new ScreenAVC(bytes);
            if (!ScreenAVC.negotiated(frame.width, frame.height)) throw new IOException();
            return decodeAVC(frame, decoder);
        }
        close();
        if (bytes.length < 4 || bytes.length > ScreenReceiver.MAX_FRAME_BYTES ||
                bytes[0] != (byte)0xff || bytes[1] != (byte)0xd8 ||
                bytes[bytes.length - 2] != (byte)0xff || bytes[bytes.length - 1] != (byte)0xd9)
            throw new IOException();
        BitmapFactory.Options opt = new BitmapFactory.Options();
        opt.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(bytes, 0, bytes.length, opt);
        if (!"image/jpeg".equals(opt.outMimeType) || opt.outWidth < 1 || opt.outHeight < 1
                || opt.outWidth > 1280 || opt.outHeight > 1280) throw new IOException();
        Bitmap frame = BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
        if (frame == null || frame.getWidth() != opt.outWidth || frame.getHeight() != opt.outHeight)
            throw new IOException();
        return frame;
    }

    private void configure(ScreenAVC frame, String name) throws IOException {
        if (codec != null && Arrays.equals(sps, frame.sps) && Arrays.equals(pps, frame.pps)) return;
        close();
        MediaFormat config = format(frame.width, frame.height);
        config.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, ScreenReceiver.MAX_FRAME_BYTES);
        config.setByteBuffer("csd-0", ByteBuffer.wrap(frame.sps));
        config.setByteBuffer("csd-1", ByteBuffer.wrap(frame.pps));
        codec = MediaCodec.createByCodecName(name);
        // This protocol waits for a drawn frame before sending the next IDR.
        // Opt in only when this decoder advertises low-latency output.
        boolean fast = false;
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            try {
                fast = codec.getCodecInfo().getCapabilitiesForType(AVC)
                    .isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency);
            } catch (RuntimeException ignored) {}
        }
        if (fast) config.setInteger(MediaFormat.KEY_LOW_LATENCY, 1);
        try {
            codec.configure(config, null, null, 0);
        } catch (RuntimeException unsupported) {
            if (!fast) throw unsupported;
            close();
            config.removeKey(MediaFormat.KEY_LOW_LATENCY);
            codec = MediaCodec.createByCodecName(name);
            codec.configure(config, null, null, 0);
        }
        codec.start();
        sps = frame.sps;
        pps = frame.pps;
    }

    private Bitmap decodeAVC(ScreenAVC frame, String decoder) throws IOException {
        configure(frame, decoder);
        int index = codec.dequeueInputBuffer(250000);
        if (index < 0) throw new IOException();
        ByteBuffer input = codec.getInputBuffer(index);
        if (input == null || input.remaining() < frame.annexB.length) throw new IOException();
        input.put(frame.annexB);
        pts += 66667;
        codec.queueInputBuffer(index, 0, frame.annexB.length, pts, MediaCodec.BUFFER_FLAG_KEY_FRAME);
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        boolean draining = false;
        long until = System.nanoTime() + 1000000000L;
        while (System.nanoTime() < until && !Thread.currentThread().isInterrupted()) {
            int output = codec.dequeueOutputBuffer(info, 80000);
            if (output == MediaCodec.INFO_TRY_AGAIN_LATER && !draining) {
                // Some decoders buffer even an IDR until EOS. No second frame can be
                // sent before this frame is displayed, so drain and recreate next time.
                int eos = codec.dequeueInputBuffer(80000);
                if (eos >= 0) {
                    codec.queueInputBuffer(eos, 0, 0, pts, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                    draining = true;
                }
            }
            if (output < 0) continue;
            try (Image image = codec.getOutputImage(output)) {
                if (info.presentationTimeUs != pts || image == null || info.size <= 0
                        || image.getFormat() != ImageFormat.YUV_420_888) throw new IOException();
                Rect bounds = image.getCropRect();
                if (bounds.width() != frame.width || bounds.height() != frame.height ||
                        (bounds.left & 1) != 0 || (bounds.top & 1) != 0) throw new IOException();
                Image.Plane[] planes = image.getPlanes();
                if (planes.length != 3) throw new IOException();
                int[] rgb = ScreenPixels.argb(frame.width, frame.height, bounds.left, bounds.top,
                    planes[0].getBuffer(), planes[0].getRowStride(), planes[0].getPixelStride(),
                    planes[1].getBuffer(), planes[1].getRowStride(), planes[1].getPixelStride(),
                    planes[2].getBuffer(), planes[2].getRowStride(), planes[2].getPixelStride());
                return Bitmap.createBitmap(rgb, frame.width, frame.height, Bitmap.Config.ARGB_8888);
            } finally {
                codec.releaseOutputBuffer(output, false);
                if (draining) close();
            }
        }
        throw new IOException();
    }

    @Override public void close() {
        MediaCodec old = codec;
        codec = null;
        sps = pps = null;
        if (old != null) old.release();
    }
}
