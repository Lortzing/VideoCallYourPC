package com.lortzing.videocall;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/** Pipe-only partner for ToolInterop.swift. All fields are synthetic. */
public final class ToolInterop {
    private static void send(DataOutputStream out, byte[] data) throws IOException {
        ToolWire.validateSend(data);
        out.writeInt(data.length);
        out.write(data);
    }

    public static void main(String[] args) throws Exception {
        if (System.console() != null) throw new IOException("pipe required");
        DataInputStream in = new DataInputStream(System.in);
        DataOutputStream out = new DataOutputStream(System.out);
        ToolWire decoder = new ToolWire(true);
        UUID config = null;
        int count = in.readInt();
        if (count != 13) throw new IOException("test packet count");
        StringBuilder types = new StringBuilder();
        for (int i = 0; i < count; i++) {
            int size = in.readInt();
            if (size < 18 || size > ToolWire.MAX_PACKET) throw new IOException("test packet size");
            byte[] data = new byte[size];
            in.readFully(data);
            ToolWire.Event event = decoder.receive(data, false);
            if (event == null) continue;
            types.append(event.type);
            switch (event.type) {
                case 'C':
                    if (event.flags != 7) throw new IOException("configuration");
                    config = event.id;
                    if (!ToolWire.offersMP3(config)) throw new IOException("mp3 negotiation");
                    send(out, ToolWire.ack(config, ToolWire.RECEIVED));
                    send(out, ToolWire.press(config, true));
                    break;
                case 'Y':
                    if (event.data[0] != 3 || event.data[1] != 24) throw new IOException("video");
                    send(out, ToolWire.video(config, 2, 15, 3));
                    break;
                case 'D':
                    send(out, ToolWire.pcm(config, event.data, event.data.length));
                    send(out, ToolWire.press(config, false));
                    break;
                case 'R':
                    send(out, ToolWire.ack(event.id, ToolWire.DEFERRED));
                    send(out, ToolWire.ack(event.id, ToolWire.PLAYED));
                    break;
                case 'S':
                    if (!event.text.equals("合成语音☁️")) throw new IOException("speech");
                    send(out, decoder.requestSpeech(event.id, config));
                    break;
                case 'T':
                    if (event.data.length != 15002 || event.data[15001] != 11) throw new IOException("speech pcm");
                    send(out, ToolWire.ack(event.id, ToolWire.PLAYED));
                    break;
                case 'M':
                    if (event.data.length != 15001 || event.data[15000] != 42) throw new IOException("mp3");
                    send(out, ToolWire.ack(event.id, ToolWire.PLAYED));
                    break;
                case 'B':
                    if (event.text.getBytes(StandardCharsets.UTF_8).length < 15001 ||
                        !event.text.startsWith("[{") || !event.text.endsWith("}]")) throw new IOException("board");
                    send(out, ToolWire.ack(event.id, ToolWire.RECEIVED));
                    break;
                case 'I':
                    if (!event.text.equals("合成收件箱")) throw new IOException("inbox");
                    send(out, ToolWire.ack(event.id, ToolWire.RECEIVED));
                    break;
                case 'X': break;
                default: throw new IOException("unexpected type");
            }
        }
        if (!types.toString().equals("CYDRSTMBIX")) throw new IOException("tool order");
        decoder.interrupt();
        send(out, decoder.resumeRequest());
        if (decoder.resumeRequest() != null) throw new IOException("duplicate refresh");
        out.flush();
    }
}
