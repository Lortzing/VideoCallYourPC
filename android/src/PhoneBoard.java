package com.lortzing.videocall;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.util.JsonReader;
import android.util.JsonToken;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Read-only final marks, no history, URLs or HTML. Same logical coordinates as public/ink.js. */
final class PhoneBoard extends View {
    static List<BoardMark> parse(String text) throws IOException {
        List<BoardMark> marks = new ArrayList<>();
        int points = 0;
        try (JsonReader json = new JsonReader(new StringReader(text))) {
            json.setLenient(false);
            json.beginArray();
            while (json.hasNext()) {
                if (marks.size() >= 128) throw new IOException();
                Set<String> names = new HashSet<>();
                String tool = null, color = null, label = null;
                int size = 0;
                ArrayList<Integer> xy = new ArrayList<>();
                json.beginObject();
                while (json.hasNext()) {
                    String name = json.nextName();
                    if (!names.add(name)) throw new IOException();
                    switch (name) {
                        case "tool": tool = string(json); break;
                        case "color": color = string(json); break;
                        case "label": label = string(json); break;
                        case "size": size = number(json); break;
                        case "xy":
                            json.beginArray();
                            while (json.hasNext()) {
                                if (xy.size() % 2 == 0 && ++points > 4400) throw new IOException();
                                xy.add(number(json));
                            }
                            json.endArray();
                            break;
                        default: throw new IOException();
                    }
                }
                json.endObject();
                marks.add(new BoardMark(tool, color, size, xy, label));
            }
            json.endArray();
            if (marks.isEmpty() || json.peek() != JsonToken.END_DOCUMENT) throw new IOException();
        } catch (RuntimeException invalid) { throw new IOException("board rejected"); }
        return marks;
    }

    private static int number(JsonReader json) throws IOException {
        if (json.peek() != JsonToken.NUMBER) throw new IOException();
        String raw = json.nextString();
        if (!raw.matches("0|[1-9][0-9]{0,3}")) throw new IOException();
        return Integer.parseInt(raw);
    }

    private static String string(JsonReader json) throws IOException {
        if (json.peek() != JsonToken.STRING) throw new IOException();
        return json.nextString();
    }

    private final FrameZoom zoom = new FrameZoom();
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<BoardMark> marks;
    private Runnable displayed;
    private final GestureDetector drag;
    private final ScaleGestureDetector pinch;

    PhoneBoard(Context context, List<BoardMark> marks, Runnable displayed) {
        super(context);
        this.marks = marks;
        this.displayed = displayed;
        setContentDescription("查看画板");
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setStrokeJoin(Paint.Join.ROUND);
        pinch = new ScaleGestureDetector(context, new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override public boolean onScale(ScaleGestureDetector detector) {
                zoom.pinch(detector.getScaleFactor(), detector.getFocusX(), detector.getFocusY());
                invalidate();
                return true;
            }
            @Override public void onScaleEnd(ScaleGestureDetector detector) { zoom.finishPinch(); invalidate(); }
        });
        pinch.setQuickScaleEnabled(false);
        drag = new GestureDetector(context, new GestureDetector.SimpleOnGestureListener() {
            @Override public boolean onDown(MotionEvent event) { return true; }
            @Override public boolean onDoubleTap(MotionEvent event) {
                zoom.toggle(event.getX(), event.getY()); invalidate(); return true;
            }
            @Override public boolean onScroll(MotionEvent start, MotionEvent end, float x, float y) {
                if (!pinch.isInProgress() && end.getPointerCount() == 1) {
                    zoom.drag(-x, -y);
                    invalidate();
                }
                return true;
            }
        });
    }

    @Override public boolean onTouchEvent(MotionEvent event) {
        pinch.onTouchEvent(event);
        drag.onTouchEvent(event);
        return true;
    }

    @Override protected void onMeasure(int width, int height) {
        int w = MeasureSpec.getSize(width);
        setMeasuredDimension(w, resolveSize(2 * w / 3, height));
    }

    @Override protected void onDraw(Canvas canvas) {
        if (getWidth() <= 0 || getHeight() <= 0) return;
        zoom.fit(getWidth(), getHeight(), 1080, 720);
        float scale = zoom.scale() * Math.min(getWidth()/1080f, getHeight()/720f);
        int saved = canvas.save();
        canvas.translate(getWidth()/2f + zoom.x(), getHeight()/2f + zoom.y());
        canvas.scale(scale, scale);
        canvas.translate(-540, -360);
        canvas.clipRect(0, 0, 1080, 720);
        canvas.drawColor(Color.WHITE);
        for (BoardMark mark : marks) drawMark(canvas, mark);
        canvas.restoreToCount(saved);
        if (displayed != null && isShown()) {
            post(displayed);
            displayed = null;
        }
    }

    private void drawMark(Canvas canvas, BoardMark mark) {
        int[] points = mark.xy;
        int x = points[0], y = points[1];
        paint.setColor(Color.parseColor(mark.color));
        paint.setStrokeWidth(mark.size);
        paint.setStyle(Paint.Style.STROKE);
        if ("text".equals(mark.tool)) {
            paint.setStyle(Paint.Style.FILL);
            paint.setTextSize(24 + mark.size*2);
            paint.setTextScaleX(1);
            float width = paint.measureText(mark.label);
            if (width > 1068) paint.setTextScaleX(1068 / width);
            canvas.drawText(mark.label, Math.min(x, 1074 - paint.measureText(mark.label)),
                Math.min(y - paint.ascent(), 716 - paint.descent()), paint);
        } else if ("box".equals(mark.tool)) {
            canvas.drawRect(Math.min(x, points[2]), Math.min(y, points[3]),
                Math.max(x, points[2]), Math.max(y, points[3]), paint);
        } else {
            Path path = new Path();
            path.moveTo(x, y);
            if (points.length == 2) path.lineTo(x+.01f, y);
            for (int i = 2; i < points.length; i += 2) path.lineTo(points[i], points[i+1]);
            if ("arrow".equals(mark.tool)) {
                double angle = Math.atan2(points[3]-y, points[2]-x);
                double length = 22 + 1.5 * mark.size;
                for (double offset : new double[]{-.52, .52}) {
                    path.moveTo(points[2], points[3]);
                    path.lineTo((float)(points[2]-length*Math.cos(angle+offset)),
                        (float)(points[3]-length*Math.sin(angle+offset)));
                }
            }
            canvas.drawPath(path, paint);
        }
    }
}
