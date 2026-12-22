package com.lortzing.videocall;

import android.content.Context;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Both pairing and redial read the same installation asset on a worker. */
final class SignalConfig {
    private SignalConfig() {}

    static byte[] read(Context context) throws IOException {
        return asset(context, "SignalEndpoint.txt");
    }

    private static byte[] asset(Context context, String name) throws IOException {
        try (InputStream input = context.getAssets().open(name)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] chunk = new byte[256];
            int count;
            while (bytes.size() <= PairingController.MAX_ENDPOINT_BYTES
                    && (count = input.read(chunk)) > 0) {
                bytes.write(chunk, 0, count);
            }
            // Keep an oversized final chunk so both callers reject truncation.
            return bytes.toByteArray();
        }
    }

    static Stun stun(Context context) throws IOException {
        return parseStun(asset(context, "StunEndpoint.txt"));
    }

    /** Empty is explicitly disabled. Never infer a server from the signaling endpoint. */
    static Stun parseStun(byte[] data) {
        if (data == null || data.length > 264) throw new IllegalArgumentException("invalid STUN configuration");
        if (data.length == 0) return new Stun(null, 0);
        String text = new String(data, StandardCharsets.US_ASCII);
        int separator = text.lastIndexOf(':');
        if (!text.startsWith("stun:") || separator <= 5 || !text.substring(separator + 1).matches("[1-9][0-9]{0,4}"))
            throw new IllegalArgumentException("invalid STUN configuration");
        return new Stun(text.substring(5, separator), Integer.parseInt(text.substring(separator + 1)));
    }

    static final class Stun {
        final String host;
        final int port;

        Stun(String host, int port) {
            this.host = host;
            this.port = port;
            if (host == null && port == 0) return;
            if (host == null || host.length() > 253 || port < 1 || port > 65535
                    || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")
                    || host.equals("home.arpa") || host.endsWith(".home.arpa"))
                throw new IllegalArgumentException("invalid STUN configuration");
            String[] labels = host.split("[.]", -1);
            if (labels.length < 2 || !labels[labels.length - 1].matches("[a-z]{2,63}"))
                throw new IllegalArgumentException("invalid STUN host");
            for (String label : labels)
                if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
                    throw new IllegalArgumentException("invalid STUN host");
        }
    }

    static String endpoint(byte[] data) {
        if (data == null || data.length == 0 || data.length > PairingController.MAX_ENDPOINT_BYTES) return null;
        String text = new String(data, StandardCharsets.US_ASCII);
        if (!text.startsWith("https://")) return null;
        try {
            return PairedRouteStore.canonicalEndpoint(text);
        } catch (PairedRouteStore.Failure | RuntimeException invalid) {
            return null;
        }
    }
}
