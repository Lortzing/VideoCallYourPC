package com.lortzing.videocall;
import javax.imageio.ImageIO;
import java.io.*;

public class Check {
    public static void main(String[] args) throws Exception {
        BufferedReader pipe = new BufferedReader(new InputStreamReader(System.in));
        try (Direct link = new Direct()) {
            link.connect(pipe.readLine(),Integer.parseInt(pipe.readLine()));
            for (boolean red : new boolean[]{true,false,true}) {
                int rgb = ImageIO.read(new ByteArrayInputStream(link.frame())).getRGB(10,10);
                if (((rgb >> (red ? 16 : 0)) & 255) < 230) throw new AssertionError();
                link.ack();
            }
        }
    }
}
