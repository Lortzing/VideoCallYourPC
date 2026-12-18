package com.lortzing.videocall;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.util.Arrays;
import javax.imageio.ImageIO;

// Synthetic Apple-generated invitations arrive through a private pipe only.
public final class AppleQRCheck {
    public static void main(String[] args) throws Exception {
        DataInputStream in = new DataInputStream(System.in);
        String expected = in.readUTF(); // VC1 and VCP2 text is ASCII.
        byte[] png = new byte[in.readInt()];
        in.readFully(png);
        InvitationQR.checkPayload(png);
        BufferedImage image = ImageIO.read(new ByteArrayInputStream(png));
        int w = image.getWidth(), h = image.getHeight();
        int[] rgb = image.getRGB(0,0,w,h,null,0,w);
        if (!expected.equals(InvitationQR.extract(rgb,w,h))) throw new AssertionError("QR mismatch");
        Arrays.fill(rgb,0);
        Arrays.fill(png,(byte)0);
    }
}
