package com.lortzing.videocall;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.UUID;

/** Private, non-backed-up cache per Mac fingerprint and pairing epoch. Worker use only. */
final class PhoneInbox {
    static final int LIMIT = 128;
    private static final String PREFIX = "phone-inbox-";
    private final File file;
    static final class Item {
        final UUID id;
        final String text;
        boolean read;
        Item(UUID id, String text, boolean read) { this.id = id; this.text = text; this.read = read; }
    }

    PhoneInbox(File directory, String id, long pairedAt) {
        if (id == null || !id.matches("[a-f0-9]{64}") || pairedAt <= 0) throw new IllegalArgumentException();
        file = new File(directory, PREFIX + id + "-" + pairedAt + ".bin");
    }

    List<Item> list() throws IOException {
        List<Item> items = new ArrayList<>();
        if (!file.exists()) return items;
        HashSet<UUID> ids = new HashSet<>();
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new FileInputStream(file)))) {
            int count = in.readUnsignedShort();
            if (count > LIMIT) throw new IOException();
            for (int i = 0; i < count; i++) {
                UUID id = new UUID(in.readLong(), in.readLong());
                boolean read = in.readBoolean();
                int size = in.readUnsignedShort();
                if (size < 1 || size > 8000 || !ids.add(id)) throw new IOException();
                byte[] data = new byte[size];
                in.readFully(data);
                items.add(new Item(id, ToolWire.text(data, 2000), read));
            }
            if (in.read() != -1) throw new IOException();
        }
        return items;
    }

    private void save(List<Item> items) throws IOException {
        File tmp = File.createTempFile("inbox-", ".tmp", file.getParentFile());
        try {
            try (FileOutputStream stream = new FileOutputStream(tmp);
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(stream))) {
                out.writeShort(items.size());
                for (Item item : items) {
                    out.writeLong(item.id.getMostSignificantBits());
                    out.writeLong(item.id.getLeastSignificantBits());
                    out.writeBoolean(item.read);
                    byte[] data = item.text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    out.writeShort(data.length);
                    out.write(data);
                }
                out.flush();
                stream.getFD().sync();
            }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally { tmp.delete(); }
    }

    void store(UUID id, String text) throws IOException {
        if (text == null || text.trim().isEmpty() || text.length() > 2000) throw new IOException();
        List<Item> items = list();
        for (Item item : items) {
            if (item.id.equals(id)) {
                if (!item.text.equals(text)) throw new IOException();
                return;
            }
        }
        if (items.size() == LIMIT) {
            int index = items.size() - 1;
            while (index >= 0 && !items.get(index).read) index--;
            if (index < 0) throw new IOException();
            items.remove(index);
        }
        items.add(0, new Item(id, text, false));
        save(items);
    }

    void markRead(UUID id) throws IOException {
        List<Item> items = list();
        for (Item item : items) {
            if (!item.id.equals(id) || item.read) continue;
            item.read = true;
            save(items);
            return;
        }
    }

    void erase() throws IOException { Files.deleteIfExists(file.toPath()); }
}
