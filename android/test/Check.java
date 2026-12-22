package com.lortzing.videocall;
import javax.imageio.ImageIO;
import java.io.*;

public class Check {
    public static void main(String[] args) throws Exception {
        BufferedReader pipe = new BufferedReader(new InputStreamReader(System.in));
        try (Direct link = new Direct()) {
            link.connect(pipe.readLine(),Integer.parseInt(pipe.readLine()));
            ToolWire tools = new ToolWire(false);
            boolean first = true;
            for (boolean red : new boolean[]{true,false,true}) {
                int rgb = ImageIO.read(new ByteArrayInputStream(link.frame())).getRGB(10,10);
                if (((rgb >> (red ? 16 : 0)) & 255) < 230) throw new AssertionError();
                link.ack();
                if (!first) continue;
                first = false;
                ToolWire.Event flags = tools.receive(link.frame(), false);
                ToolWire.Event sound = tools.receive(link.frame(), false);
                if (flags.flags != 3 || sound.data.length != 1280) throw new AssertionError();
                for (int i = 0; i < 3; i++) {
                    if (tools.receive(link.frame(), false) != null) throw new AssertionError();
                }
                ToolWire.Event parts = tools.receive(link.frame(), false);
                if (parts.type != 'B' || parts.text.length() != 60000) throw new AssertionError();
                link.sendTool(ToolWire.press(flags.id, true), () -> true);
                link.sendTool(ToolWire.pcm(flags.id, sound.data, sound.data.length), () -> true);
                link.sendTool(ToolWire.press(flags.id, false), () -> true);
                link.sendTool(ToolWire.ack(parts.id, ToolWire.RECEIVED), () -> true);
                if (!ToolWire.backgroundSupported(flags.id)) throw new AssertionError();
                for (byte code : new byte[]{3,3,4}) {
                    if (!java.util.Arrays.equals(link.frame(), new byte[]{4})) throw new AssertionError();
                    link.receipt(code);
                }
            }
        }
    }
}
