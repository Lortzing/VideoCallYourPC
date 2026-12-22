package com.lortzing.videocall;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.UUID;

/** No Android classes, capture, TTS engine, networking, or user files. */
public final class ToolWireCheck {
    private static int checks;
    private static int serial;
    private static UUID id() { return new UUID(1, ++serial); }
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("tool invariant");
        checks++;
    }
    private interface Attempt { void run() throws IOException; }
    private static void reject(Attempt action) {
        try { action.run(); throw new AssertionError("invalid input accepted"); }
        catch (IOException expected) { checks++; }
    }
    private static byte[] packet(char type, UUID id, byte... body) {
        return ByteBuffer.allocate(18 + body.length).put((byte)0x31).put((byte)type)
            .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).put(body).array();
    }
    private static byte[] board(UUID id, int total, int offset, int payload) {
        byte[] bytes = new byte[8 + payload];
        ByteBuffer.wrap(bytes).putInt(total).putInt(offset);
        Arrays.fill(bytes, 8, bytes.length, (byte)'a');
        return packet('B', id, bytes);
    }
    private static byte[] text(int length) {
        byte[] data = new byte[length];
        Arrays.fill(data, (byte)'x');
        return data;
    }
    private static void checkSpeech() throws Exception {
        ToolWire wire = new ToolWire(false);
        UUID config = id(), reply = new UUID(0x8000L, 8), ring = new UUID(0x8000L, 9);
        wire.receive(packet('C', config, (byte)0), false);
        wire.receive(packet('R', ring), false);
        check(wire.requestSpeech(ring, config) == null);
        wire.receive(packet('S', reply, text(1)), false);
        check(wire.requestSpeech(reply, id()) == null);
        ToolWire.validateSend(wire.requestSpeech(reply, config));
        reject(() -> ToolWire.validateSend(packet('V', id())));
        byte[] bad = packet('T', reply, ByteBuffer.allocate(10).putInt(3).putInt(0).array());
        reject(() -> wire.receive(bad, false));
        reject(() -> wire.receive(packet('T', reply, ByteBuffer.allocate(10)
            .putInt(15002).putInt(15000).array()), false));
        reject(() -> wire.receive(packet('T', reply, ByteBuffer.allocate(15008)
            .putInt(ToolWire.SPEECH_LIMIT + 2).putInt(0).array()), false));
        wire.cancelSpeech();
        check(wire.requestSpeech(reply, config) == null && wire.receive(bad, false) == null);
        for (int i=0; i<4; i++) {
            UUID id = new UUID(0x8000L, 10 + i);
            wire.receive(packet('S', id, text(2)), false);
            if (i == 0) wire.ended(id);
            if (i == 1) wire.receive(packet('X', id()), false);
            if (i == 2) wire.receive(packet('C', config = id(), (byte)0), false);
            if (i == 3) {
                check(wire.requestSpeech(id, config) != null);
                wire.interrupt();
            }
            check(wire.requestSpeech(id, config) == null);
        }
    }
    public static void main(String[] args) throws Exception {
        checkSpeech();
        ToolWire natural = new ToolWire(false);
        UUID capability = new UUID(0x564342314d318000L, 1);
        UUID msg = id();
        byte[] head = board(msg, 15001, 0, 15000), tail = board(msg, 15001, 15000, 1);
        head[1] = tail[1] = 'M';
        natural.receive(packet('C', id(), (byte)0), false);
        reject(() -> natural.receive(head, false));
        natural.receive(packet('C', capability, (byte)0), false);
        reject(() -> natural.receive(tail, false));
        byte[] oversized = board(msg, ToolWire.MP3_LIMIT + 1, 0, 15000);
        oversized[1] = 'M';
        reject(() -> natural.receive(oversized, false));
        check(natural.receive(head, false) == null);
        reject(() -> natural.receive(head, false));
        natural.receive(packet('X', id()), false);
        reject(() -> natural.receive(tail, false));
        check(natural.receive(head, false) == null && natural.receive(tail, false).data.length == 15001);
        check(natural.receive(head, false) == null && natural.receive(tail, false) == null);

        ToolPresentation visibility = new ToolPresentation(true);
        for (int mode = 0; mode < 4; mode++) {
            ToolWire live = new ToolWire(false);
            live.receive(packet('C', capability, (byte)0), false);
            if (mode == 2) visibility.foreground(false);
            check(live.receive(head, false, visibility.token()) == null);
            if (mode == 0) visibility.stopAudio();
            if (mode == 1) visibility.foreground(false);
            visibility.foreground(true);
            ToolWire.Event result = live.receive(tail, false, visibility.token());
            check(result != null && (result.data != null) == (mode == 3));
            check(live.receive(head, false, visibility.token()) == null);
        }
        check(ToolWire.backgroundSupported(new UUID(0x5643423100008000L, 1)));
        check(!ToolWire.backgroundSupported(null) && !ToolWire.backgroundSupported(new UUID(0x8000L, 1))
            && !ToolWire.backgroundSupported(new UUID(0x5643423100004000L, 1)));
        ToolWire video = new ToolWire(false);
        UUID channel = new UUID(0x8000L, 42);
        video.receive(packet('C', channel, (byte)0), false);
        for (int rate : ToolWire.RATES) {
            for (int side = 0; side < ToolWire.SIDES.length; side++) {
                ToolWire.validateSend(ToolWire.video(channel, side, rate, 3));
                check(video.receive(packet('Y', channel, (byte)side, (byte)rate), false).type == 'Y');
            }
        }
        check(video.receive(packet('Y', new UUID(0x8000L,43), (byte)0,(byte)0), false) == null);
        reject(() -> video.receive(packet('Y', channel, (byte)4,(byte)0), false));
        reject(() -> video.receive(packet('Y', channel, (byte)1,(byte)31), false));
        reject(() -> ToolWire.validateSend(packet('G', id(), (byte)1,(byte)10,(byte)0)));
        reject(() -> ToolWire.validateSend(packet('G', channel, (byte)1,(byte)10,(byte)4)));
        reject(() -> ToolWire.validateSend(packet('G', channel, (byte)1,(byte)10)));
        ToolPresentation presentation = new ToolPresentation(false);
        UUID boardId = id();
        check(!presentation.active() && !presentation.current(presentation.token()));
        presentation.board(boardId, 4);
        check(presentation.waiting(4) && presentation.drawn(4, presentation.open()) == null);
        presentation.foreground(true);
        Object oldAudio = presentation.token();
        int firstOpen = presentation.open();
        presentation.foreground(false);
        presentation.foreground(true);
        check(!presentation.current(oldAudio) && presentation.current(presentation.token()));
        check(presentation.drawn(4, firstOpen) == null && presentation.waiting(4));
        int automatic = presentation.open(), manual = presentation.open();
        check(presentation.drawn(4, automatic) == null);
        check(presentation.drawn(5, manual) == null);
        check(boardId.equals(presentation.drawn(4, manual)));
        check(presentation.drawn(4, manual) == null && !presentation.waiting(4));
        check(presentation.drawn(4, presentation.open()) == null);
        presentation.board(id(), 4);
        int superseded = presentation.open();
        presentation.board(id(), 4);
        check(presentation.drawn(4, superseded) == null);
        int interrupted = presentation.open();
        presentation.clear();
        check(presentation.drawn(4, interrupted) == null && !presentation.waiting(4));
        ToolWire temporary = new ToolWire(false);
        temporary.interrupt();
        check(temporary.resumeRequest() == null);
        check(temporary.receive(packet('R', id()), false) == null);
        reject(() -> temporary.receive(packet('C', id(), (byte)4), false));
        reject(() -> temporary.receive(packet('C', id(), (byte)8), false));
        UUID first = id();
        byte[] configuration = packet('C', first, (byte)3);
        check(TemporaryScreen.dispatch(configuration, p -> check(temporary.receive(p, false).flags == 3)));
        check(!TemporaryScreen.dispatch(new byte[]{(byte)0xff,(byte)0xd8}, null));
        reject(() -> TemporaryScreen.dispatch(configuration, null));
        reject(() -> temporary.receive(packet('I', id(), text(1)), false));
        check(temporary.receive(configuration, false) == null);
        byte[] pcm = packet('D', first, text(1280));
        check(temporary.receive(pcm, true) == null);
        check(temporary.receive(pcm, false).data.length == 1280);
        reject(() -> temporary.receive(packet('D', first, text(3)), false));
        reject(() -> temporary.receive(packet('D', first, text(1282)), false));
        reject(() -> temporary.receive(packet('D', first), false));
        temporary.interrupt();
        byte[] request = temporary.resumeRequest();
        check(Arrays.equals(request, packet('Q', first)));
        ToolWire.validateSend(request);
        check(temporary.resumeRequest() == null);
        reject(() -> ToolWire.validateSend(packet('Q', first, (byte)0)));
        check(temporary.receive(pcm, false) == null);
        check(temporary.receive(configuration, false) == null);
        temporary.receive(packet('C', id(), (byte)2), false);
        check(temporary.receive(pcm, false) == null);
        temporary.interrupt();
        temporary.receive(packet('C', id(), (byte)1), false);
        check(temporary.resumeRequest() == null);
        UUID ring = id();
        check(temporary.receive(packet('R', ring), true).type == 'R');
        check(temporary.receive(packet('R', ring), false) == null);
        check(temporary.receive(packet('X', id()), false).type == 'X');
        reject(() -> temporary.receive(packet('R', id(), (byte)0), false));
        reject(() -> temporary.receive(packet('S', id(), (byte)0xff), false));
        reject(() -> temporary.receive(packet('S', id(), text(301)), false));
        reject(() -> temporary.receive(packet('S', id(), (byte)' '), false));
        reject(() -> temporary.receive(packet('S', id(), (byte)'X', (byte)0), false));
        reject(() -> temporary.receive(packet('S', id(), "　".getBytes(StandardCharsets.UTF_8)), false));
        check(temporary.receive(packet('S', id(), text(300)), false).text.length() == 300);
        reject(() -> temporary.receive(packet('U', id(), text(2)), false));
        reject(() -> temporary.receive(packet('B', id(), text(16001)), false));
        UUID drawing = id();
        reject(() -> temporary.receive(board(drawing, 60001, 0, 15000), false));
        reject(() -> temporary.receive(board(drawing, 60000, 0, 14999), false));
        reject(() -> temporary.receive(board(drawing, 60000, 15000, 15000), false));
        check(temporary.receive(board(drawing, 60000, 0, 15000), false) == null);
        reject(() -> temporary.receive(board(id(), 60000, 15000, 15000), false));
        reject(() -> temporary.receive(board(drawing, 60000, 0, 15000), false));
        check(temporary.receive(board(drawing, 60000, 15000, 15000), false) == null);
        check(temporary.receive(board(drawing, 60000, 30000, 15000), false) == null);
        check(temporary.receive(board(drawing, 60000, 45000, 15000), false).text.length() == 60000);
        check(new BoardMark("box","#142d38",5,Arrays.asList(0,0,1080,720),null).xy.length == 4);
        reject(() -> new BoardMark("box","#142d38",5,Arrays.asList(0,0,1080,721),null));
        reject(() -> new BoardMark("image","#142d38",5,Arrays.asList(0,0),null));
        reject(() -> new BoardMark("arrow","#142d38",5,Arrays.asList(0,0),null));
        reject(() -> new BoardMark("text","#142d38",5,Arrays.asList(0,0),new String(text(61), StandardCharsets.US_ASCII)));
        reject(() -> new BoardMark("pen","#000000",5,Arrays.asList(0,0),null));
        reject(() -> new BoardMark("pen","#142d38",17,Arrays.asList(0,0),null));
        ToolWire wire = new ToolWire(true);
        wire.receive(packet('C', id(), (byte)3), false);
        reject(() -> wire.receive(packet('I', id(), text(5)), false));
        wire.receive(packet('C', id(), (byte)7), false);
        UUID item = id();
        check(wire.receive(packet('I', item, text(2000)), false).id.equals(item));
        check(wire.receive(packet('I', item, text(2000)), false).id.equals(item));
        reject(() -> wire.receive(packet('I', id(), text(2001)), false));
        check(Arrays.equals(ToolWire.ack(item, 1), packet('A', item, (byte)1)));
        check(Arrays.equals(ToolWire.press(first, true), packet('P', first, (byte)1)));
        check(Arrays.equals(ToolWire.pcm(first, text(1280), 640), packet('U', first, text(640))));
        reject(() -> ToolWire.validateSend(packet('I', id(), text(1))));
        reject(() -> ToolWire.validateSend(packet('P', id(), (byte)2)));
        reject(() -> ToolWire.validateSend(packet('U', id(), text(1))));
        reject(() -> ToolWire.validateSend(packet('A', id(), (byte)5)));
        reject(() -> ToolWire.validateSend(packet('A', id(), (byte)0)));
        File directory = Files.createTempDirectory("phone-inbox-test").toFile();
        try {
            String one = new String(new char[64]).replace('\0','a');
            String two = new String(new char[64]).replace('\0','b');
            PhoneInbox original = new PhoneInbox(directory, one, 10);
            original.store(item, "synthetic");
            check(!original.list().get(0).read);
            original.markRead(item);
            PhoneInbox reopen = new PhoneInbox(directory, one, 10);
            reopen.store(item, "synthetic");
            check(reopen.list().size() == 1 && reopen.list().get(0).read);
            reject(() -> reopen.store(item, "different"));
            check(new PhoneInbox(directory, one, 20).list().isEmpty());
            PhoneInbox another = new PhoneInbox(directory, two, 10);
            check(another.list().isEmpty());
            another.store(item, "other");
            original.erase();
            check(reopen.list().isEmpty() && another.list().size() == 1);
            another.erase();
        } finally {
            for (File child : directory.listFiles()) Files.deleteIfExists(child.toPath());
            Files.deleteIfExists(directory.toPath());
        }
        System.out.println("Android tools and isolated inbox checks passed: " + checks);
    }
}
