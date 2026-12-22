package com.lortzing.videocall;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/** Select an installed, local voice before handing any text to the engine. */
final class OfflineSpeech {
    enum Result { READY, MISSING, REJECTED, CANCELLED }

    private final LinkedHashMap<String, Option> options = new LinkedHashMap<>();
    private final String local;

    private static final class Option {
        final int priority, quality;
        final BooleanSupplier select;
        Option(int priority, int quality, BooleanSupplier select) {
            this.quality = quality;
            this.priority = priority;
            this.select = select;
        }
    }

    OfflineSpeech(Locale locale) { local = locale.getLanguage(); }

    void add(String name, Locale locale, boolean network, boolean missing, BooleanSupplier select) {
        add(name, locale, network, missing, 0, select);
    }

    void add(String name, Locale locale, boolean network, boolean missing, int quality, BooleanSupplier select) {
        if (network || missing || name == null || name.isEmpty() || locale == null) return;
        String language = locale.getLanguage();
        boolean chinese = language.equals(Locale.CHINESE.getLanguage());
        if (language.isEmpty() || (!chinese && !language.equals(local))) return;
        int priority = chinese ? ("CN".equals(locale.getCountry()) ? 0 : 1) : 2;
        options.putIfAbsent(name, new Option(priority, quality, select));
    }

    Result prepare(BooleanSupplier active) {
        List<Option> ordered = new ArrayList<>(options.values());
        ordered.sort(Comparator.comparingInt((Option option) -> option.priority)
            .thenComparing((a, b) -> Integer.compare(b.quality, a.quality)));
        for (Option option : ordered) {
            if (!active.getAsBoolean()) return Result.CANCELLED;
            try {
                if (option.select.getAsBoolean()) return Result.READY;
            } catch (RuntimeException unsupported) {
                // An unusable voice should not invalidate other installed voices.
            }
        }
        return ordered.isEmpty() ? Result.MISSING : Result.REJECTED;
    }
}
