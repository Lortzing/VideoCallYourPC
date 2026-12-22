package com.lortzing.videocall;

import java.io.IOException;
import java.util.List;

final class BoardMark {
    final String tool, color, label;
    final int size;
    final int[] xy;

    BoardMark(String tool, String color, int size, List<Integer> points, String label) throws IOException {
        if (tool == null || !tool.matches("pen|arrow|box|text") || color == null
            || !color.matches("#(142d38|147e64|155dce|d53544|c66a05)") || (size != 5 && size != 10 && size != 18)
            || points.size() < 2 || points.size() > 8800 || points.size() % 2 != 0
            || (("box".equals(tool) || "arrow".equals(tool)) && points.size() != 4)
            || ("text".equals(tool) ? points.size() != 2 || label == null || label.codePoints().allMatch(
                    c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0xfeff || c == 0x85)
                || label.length() > 60 || !java.nio.charset.StandardCharsets.UTF_8.newEncoder().canEncode(label)
                : label != null)) throw new IOException("invalid drawing");
        this.tool = tool;
        this.color = color;
        this.label = label;
        this.size = size;
        xy = new int[points.size()];
        for (int i = 0; i < xy.length; i++) {
            int point = points.get(i);
            if (point < 0 || point > (i%2 == 0 ? 1080 : 720)) throw new IOException("invalid point");
            xy[i] = point;
        }
    }
}
