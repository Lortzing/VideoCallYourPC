package com.lortzing.videocall;

import android.content.Context;

/** The default APK retains temporary calls without linking the RTC SDK. */
final class PairedDialer {
    static final boolean ENABLED = false;
    static PairedCalls.Dial open(Context context, String endpoint) { return null; }
}
