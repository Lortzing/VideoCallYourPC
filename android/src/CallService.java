package com.lortzing.videocall;

import android.app.*;
import android.content.Intent;
import android.os.IBinder;
import java.lang.ref.WeakReference;

/** Keeps an existing, visible-started connection alive. Never creates or recovers a call. */
public final class CallService extends Service {
    private static final String CHANNEL = "direct-call";
    private static final int NOTICE = 19;
    private static WeakReference<MainActivity> owner = new WeakReference<>(null);
    private static int generation;
    private static boolean ready;

    // All access on the main thread. A late notification action cannot end a later call.
    static void begin(MainActivity activity) {
        if (owner.get() != null) return;
        owner = new WeakReference<>(activity);
        ready = false;
        try {
            activity.startForegroundService(new Intent(activity, CallService.class)
                .putExtra("generation", ++generation));
        } catch (RuntimeException unavailable) {
            owner.clear();
            activity.backgroundUnavailable();
        }
    }

    static boolean running(MainActivity activity) { return ready && owner.get() == activity; }
    static void end(MainActivity activity) {
        if (owner.get() != activity) return;
        owner.clear();
        ready = false;
        activity.stopService(new Intent(activity, CallService.class));
    }

    @Override public int onStartCommand(Intent incoming, int flags, int startId) {
        MainActivity activity = owner.get();
        if (activity == null) {
            stopSelf(startId);
        } else if (incoming != null && incoming.getIntExtra("generation", -1) == generation) {
            if ("hangup".equals(incoming.getAction())) {
                activity.endFromService();
            } else {
                try {
                    NotificationManager manager = getSystemService(NotificationManager.class);
                    manager.createNotificationChannel(new NotificationChannel(CHANNEL, "通话", NotificationManager.IMPORTANCE_LOW));
                    PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
                    PendingIntent stop = PendingIntent.getService(this, generation, new Intent(this, CallService.class)
                        .setAction("hangup").putExtra("generation", generation), PendingIntent.FLAG_IMMUTABLE);
                    startForeground(NOTICE, new Notification.Builder(this, CHANNEL)
                        .setSmallIcon(android.R.drawable.stat_sys_phone_call)
                        .setContentTitle("VideoCallYourPC 通话中").setContentText("点按返回通话")
                        .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                        .addAction(new Notification.Action.Builder(null, "挂断", stop).build()).build());
                    ready = true;
                } catch (RuntimeException unavailable) {
                    end(activity);
                    activity.backgroundUnavailable();
                }
            }
        }
        return START_NOT_STICKY;
    }

    @Override public void onTaskRemoved(Intent intent) {
        MainActivity activity = owner.get();
        if (activity != null) activity.endFromService();
        stopSelf();
    }

    @Override public void onDestroy() {
        ready = false;
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent) { return null; }
}
