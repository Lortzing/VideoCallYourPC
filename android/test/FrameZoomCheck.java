package com.lortzing.videocall;

/** JVM-only geometry checks using synthetic view and window dimensions. */
public final class FrameZoomCheck {
    private static void expect(FrameZoom zoom, float scale, float x, float y) {
        if (!(Math.abs(zoom.scale() - scale) < .001f && Math.abs(zoom.x() - x) < .001f
                && Math.abs(zoom.y() - y) < .001f)) throw new AssertionError("unexpected transform");
    }

    public static void main(String[] args) {
        for (int sensor : new int[]{90,270}) {
            for (int rotation : new int[]{0,90,180,270}) {
                boolean portrait = rotation % 180 == 0;
                int[] size = FrameZoom.previewSize(1000, 800, 1280, 720, sensor, rotation);
                if (size[0] != (portrait ? 450 : 1000) || size[1] != (portrait ? 800 : 563))
                    throw new AssertionError("distorted scanner preview");
            }
        }
        FrameZoom zoom = new FrameZoom();
        zoom.fit(1000, 625, 1600, 1000);
        zoom.drag(30, 50);
        expect(zoom, 1, 0, 0);
        zoom.toggle(750, 187.5f);
        expect(zoom, 1.8f, -200, 100);
        zoom.fit(1000, 625, 1280, 800);
        expect(zoom, 1.8f, -200, 100);
        zoom.drag(2000, -2000);
        expect(zoom, 1.8f, 400, -250);
        zoom.fit(625, 1000, 1280, 800);
        expect(zoom, 1.8f, 250, 0);
        zoom.toggle(0, 0);
        expect(zoom, 1, 0, 0);

        // A tall shared window inside a landscape screen can pan only vertically.
        zoom.fit(1000, 500, 400, 800);
        zoom.pinch(3, 250, 150);
        expect(zoom, 2.5f, 0, 150);
        zoom.drag(-900, -900);
        expect(zoom, 2.5f, 0, -375);
        zoom.pinch(.41f, 500, 250);
        zoom.finishPinch();
        expect(zoom, 1, 0, 0);
        zoom.pinch(1.8f, 500, 250);
        zoom.drag(25, 150);
        zoom.reset();
        expect(zoom, 1, 0, 0);
        System.out.println("Android shared frame zoom, pan, rotation and reset passed");
    }
}
