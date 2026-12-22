package com.lortzing.videocall;

import android.content.Context;
import org.webrtc.Logging;
import org.webrtc.PeerConnectionFactory;

/** RTC variant only. The process owns one SDK factory, never a shared call. */
final class PairedDialer implements PairedCalls.Dial {
    static final boolean ENABLED = true;
    private static PeerConnectionFactory factory;
    private final TrustedDial dial;

    private static synchronized PeerConnectionFactory factory(Context app) {
        if (factory == null) {
            PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(app)
                .setInjectableLogger((message, severity, tag) -> {}, Logging.Severity.LS_NONE)
                .createInitializationOptions());
            PeerConnectionFactory.Options options = new PeerConnectionFactory.Options();
            // No Android network state permission. Use the SDK's interface enumeration.
            options.disableNetworkMonitor = true;
            factory = PeerConnectionFactory.builder().setOptions(options).createPeerConnectionFactory();
        }
        return factory;
    }

    static PairedCalls.Dial open(Context app, String endpoint) throws java.io.IOException {
        SignalConfig.Stun stun = SignalConfig.stun(app);
        return new PairedDialer(new TrustedDial(app.getNoBackupFilesDir(), endpoint, factory(app), stun.host, stun.port));
    }

    private PairedDialer(TrustedDial dial) { this.dial = dial; }

    @Override public void start(String peerId, PairedCalls.Listener listener) {
        dial.start(peerId, new TrustedDial.Listener() {
            public void ready(ScreenSession session) { listener.ready(session); }
            public void failed(TrustedDial.Failure failure) { listener.failed(message(failure.code())); }
        });
    }

    @Override public void cancel() { dial.cancel(); }

    static String message(TrustedDial.Code code) {
        switch (code) {
            case OFFLINE: return "电脑当前未在线，请在电脑上开启待机";
            case BUSY: return "电脑正忙，请稍后再试";
            case EXPIRED: return "呼叫已超时，请重新呼叫";
            case REVOKED: return "配对已撤销，请重新配对";
            case UNKNOWN_DEVICE:
            case PEER_CHANGED:
            case PAIRING_CHANGED: return "配对记录有变，请刷新设备列表";
            case ROUTE_MISSING:
            case ROUTE_CHANGED: return "未找到有效的呼叫登记，请重新配对并完成登记";
            case ROUTE_STORE_CORRUPT:
            case ROUTE_STORE_UNAVAILABLE:
            case STORE_UNAVAILABLE: return "无法读取配对或呼叫登记记录";
            case IDENTITY_MISSING:
            case IDENTITY_CHANGED:
            case IDENTITY_MARKER_MISSING:
            case IDENTITY_MARKER_INVALID:
            case IDENTITY_UNAVAILABLE: return "无法核验本机原身份，请检查配对";
            case CANCELLED:
            case CLOSED: return "呼叫已取消";
            case NEGOTIATION_FAILED: return "未能建立直连，请检查双方网络后重试";
            default: return "呼叫失败，请检查信令服务或稍后重试";
        }
    }
}
