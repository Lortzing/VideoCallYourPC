package com.lortzing.videocall;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/** One instance for one authenticated connection. Only phone verbs can be encoded. */
final class ToolWire {
    static boolean backgroundSupported(UUID id) {
        return id != null && id.version() == 8 && id.getMostSignificantBits() >>> 32 == 0x56434231L;
    }
    static boolean offersMP3(UUID id) {
        return backgroundSupported(id) && id.getMostSignificantBits() >>> 16 == 0x564342314d31L;
    }
    static final int MP3_LIMIT = 720000;
    static final int MAX_PACKET = 16018;
    static final int MIC = 1, SOURCE = 2, INBOX = 4;
    static final int RECEIVED = 1, DEFERRED = 2, PLAYED = 3, FAILED = 4;
    private final boolean paired;
    private final Set<UUID> seen = new HashSet<>();
    private UUID config, drawingId, mp3Id;
    private ByteBuffer mp3;
    private Object mp3Visibility;
    private UUID lastConfig;
    private boolean refreshPending;
    private ByteBuffer drawing, spoken;
    private UUID awaitingSpeech;
    private final Set<UUID> eligible = new HashSet<>();
    synchronized void ended(UUID id) { eligible.remove(id); }
    private void resetSpeech() { eligible.clear(); cancelSpeech(); mp3 = null; mp3Id = null; mp3Visibility = null; }
    static final int SPEECH_LIMIT = 16000 * 2 * 120;

    synchronized void cancelSpeech() {
        awaitingSpeech = null;
        spoken = null;
    }

    synchronized byte[] requestSpeech(UUID id, UUID generation) {
        if (config == null || !config.equals(generation) || awaitingSpeech != null ||
            id.version() != 8 || !eligible.remove(id)) return null;
        awaitingSpeech = id;
        return packet('V', id, 0).array();
    }

    private Event rendered(UUID id, ByteBuffer in) throws IOException {
        if (!id.equals(awaitingSpeech)) return null;
        if (!in.hasRemaining()) {
            cancelSpeech();
            return new Event('T', id, null, null, 0);
        }
        require(in.remaining() >= 10);
        int total = in.getInt(), offset = in.getInt();
        require(total >= 2 && total <= SPEECH_LIMIT && total % 2 == 0 && offset >= 0 &&
            offset < total && offset % 15000 == 0 && in.remaining() == Math.min(15000, total - offset));
        if (spoken == null) {
            require(offset == 0);
            spoken = ByteBuffer.allocate(total);
        }
        require(spoken.capacity() == total && spoken.position() == offset);
        spoken.put(in);
        if (spoken.hasRemaining()) return null;
        byte[] pcm = spoken.array();
        cancelSpeech();
        return new Event('T', id, null, pcm, 0);
    }
    private int flags;

    ToolWire(boolean paired) { this.paired = paired; }

    static final class Event {
        final char type;
        final UUID id;
        final String text;
        final byte[] data;
        final int flags;
        Event(char type, UUID id, String text, byte[] data, int flags) {
            this.type = type;
            this.id = id;
            this.text = text;
            this.data = data;
            this.flags = flags;
        }
    }

    private static void require(boolean ok) throws IOException {
        if (!ok) throw new IOException("invalid tool packet");
    }

    static String decode(byte[] data) throws IOException {
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
    }

    static String text(byte[] data, int max) throws IOException {
        String value = decode(data);
        require(value.length() <= max && value.indexOf(0) < 0 && value.codePoints().anyMatch(
            c -> !Character.isWhitespace(c) && !Character.isSpaceChar(c) && c != 0x85));
        return value;
    }

    synchronized void interrupt() {
        resetSpeech();
        refreshPending = lastConfig != null;
        config = drawingId = null;
        drawing = null;
        flags = 0;
    }

    synchronized byte[] resumeRequest() {
        if (!refreshPending || config != null) return null;
        refreshPending = false;
        return packet('Q', lastConfig, 0).array();
    }

    Event receive(byte[] packet, boolean talking) throws IOException {
        return receive(packet, talking, this);
    }

    synchronized Event receive(byte[] packet, boolean talking, Object visible) throws IOException {
        require(packet != null && packet.length >= 18 && packet.length <= MAX_PACKET && packet[0] == 0x31);
        char type = (char)packet[1];
        ByteBuffer in = ByteBuffer.wrap(packet);
        in.position(2);
        UUID id = new UUID(in.getLong(), in.getLong());
        if (type == 'C') {
            require(in.remaining() == 1);
            int mask = in.get() & 0xff;
            require((mask & ~7) == 0 && (paired || (mask & INBOX) == 0));
            if (seen.contains(id)) return null;
            require(seen.size() < 4096);
            seen.add(id);
            drawing = null;
            drawingId = null;
            resetSpeech();
            config = id;
            lastConfig = id;
            refreshPending = false;
            flags = mask;
            return new Event(type, id, null, null, mask);
        }
        if (type == 'D') {
            require(in.remaining() >= 2 && in.remaining() <= 1280 && in.remaining() % 2 == 0);
            if (talking || !id.equals(config) || (flags & SOURCE) == 0) return null;
            byte[] bytes = new byte[in.remaining()];
            in.get(bytes);
            return new Event(type, id, null, bytes, 0);
        }
        if (config == null) return null;
        if (type == 'Y') {
            require(id.version() == 8 && in.remaining() == 2 && validVideo(packet[18], packet[19]));
            if (!id.equals(config)) return null;
            return new Event(type, id, null, new byte[]{in.get(), in.get()}, 0);
        }
        if (type == 'T') {
            if (talking) cancelSpeech();
            return rendered(id, in);
        }
        if (seen.contains(id)) return null;
        require(seen.size() < 4096);
        String text = null;
        switch (type) {
            case 'M':
                require(offersMP3(config) && in.remaining() >= 9);
                int size = in.getInt(), position = in.getInt();
                require(size > 0 && size <= MP3_LIMIT && position >= 0 && position < size
                    && position % 15000 == 0 && in.remaining() == Math.min(15000, size - position));
                if (mp3 == null) {
                    require(position == 0);
                    mp3 = ByteBuffer.allocate(size);
                    mp3Id = id;
                    mp3Visibility = visible;
                }
                require(id.equals(mp3Id) && mp3.capacity() == size && mp3.position() == position);
                mp3.put(in);
                if (mp3.hasRemaining()) return null;
                byte[] music = visible != null && visible == mp3Visibility ? mp3.array() : null;
                mp3Visibility = null;
                mp3 = null;
                mp3Id = null;
                seen.add(id);
                return new Event(type, id, null, music, 0);
            case 'R': case 'X':
                if (type == 'X') resetSpeech();
                require(!in.hasRemaining());
                break;
            case 'S': case 'I':
                require(type == 'S' || (paired && (flags & INBOX) != 0));
                byte[] data = new byte[in.remaining()];
                in.get(data);
                text = text(data, type == 'I' ? 2000 : 300);
                break;
            case 'B':
                require(in.remaining() > 8);
                int total = in.getInt(), offset = in.getInt();
                require(total >= 1 && total <= 60000 && offset >= 0 && offset < total
                    && in.remaining() == Math.min(15000, total - offset));
                if (drawing == null) {
                    require(offset == 0);
                    drawing = ByteBuffer.allocate(total);
                    drawingId = id;
                }
                require(id.equals(drawingId) && drawing.capacity() == total && offset == drawing.position());
                drawing.put(in);
                if (drawing.hasRemaining()) return null;
                text = decode(drawing.array());
                drawing = null;
                drawingId = null;
                break;
            default: throw new IOException("unknown tool");
        }
        // Repeated inbox delivery must ACK an already persisted result without resetting read status.
        if (type == 'S' && id.version() == 8) eligible.add(id);
        if (type != 'I') seen.add(id);
        return new Event(type, id, text, null, 0);
    }

    private static ByteBuffer packet(char type, UUID id, int size) {
        return ByteBuffer.allocate(18 + size).put((byte)0x31).put((byte)type)
            .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
    }

    static byte[] ack(UUID id, int status) {
        if (status < 1 || status > 4) throw new IllegalArgumentException();
        return packet('A', id, 1).put((byte)status).array();
    }

    static final int[] RATES = {0,5,10,15,24,30};
    static final int[] SIDES = {0,720,960,1280};
    static boolean validVideo(int level, int fps) {
        if (level < 0 || level >= SIDES.length) return false;
        for (int allowed : RATES) if (fps == allowed) return true;
        return false;
    }

    static byte[] video(UUID id, int level, int fps, int fields) {
        if (id.version() != 8 || !validVideo(level, fps) || fields < 0 || fields > 3) throw new IllegalArgumentException();
        return packet('G', id, 3).put((byte)level).put((byte)fps).put((byte)fields).array();
    }

    static byte[] avc(UUID id) { return packet('H', id, 0).array(); }

    static byte[] press(UUID id, boolean down) {
        return packet('P', id, 1).put((byte)(down ? 1 : 0)).array();
    }

    static byte[] pcm(UUID id, byte[] data, int length) {
        if (length < 2 || length > 1280 || length % 2 != 0 || length > data.length)
            throw new IllegalArgumentException();
        return packet('U', id, length).put(data, 0, length).array();
    }

    static void validateSend(byte[] data) throws IOException {
        require(data != null && data.length >= 18 && data[0] == 0x31);
        switch (data[1]) {
            case 'G': require(data.length == 21 && data[20] >= 0 && data[20] <= 3 && (data[8] & 0xf0) == 0x80 &&
                    validVideo(data[18], data[19])); break;
            case 'V': require(data.length == 18 && (data[8] & 0xf0) == 0x80); break;
            case 'H': case 'Q': require(data.length == 18); break;
            case 'A': require(data.length == 19 && data[18] >= 1 && data[18] <= 4); break;
            case 'P': require(data.length == 19 && (data[18] == 1 || data[18] == 0)); break;
            case 'U': require(data.length >= 20 && data.length <= 1298 && data.length % 2 == 0); break;
            default: throw new IOException("unknown phone tool");
        }
    }
}
