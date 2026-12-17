package com.lortzing.videocall;

import java.util.Collections;
import java.util.Map;
import java.util.function.Consumer;
import org.webrtc.RTCStats;
import org.webrtc.RTCStatsCollectorCallback;
import org.webrtc.RTCStatsReport;
import org.webrtc.CandidatePairChangeEvent;
import org.webrtc.IceCandidate;
import org.webrtc.PeerConnection;
import org.webrtc.SessionDescription;

// Optional N04 adapter. The host owns one instance per peer connection.
// A rejected event terminates this generation. Do not forward it to WebRTC.
final class DirectRTC {
    private final ICENegotiation gate = new ICENegotiation();

    private boolean connected;

    // Local configuration only. Accept a DNS name, never a URL or credentials.
    static PeerConnection.RTCConfiguration configuration(String stunHost, int port) {
        if (stunHost == null && port == 0)
            return new PeerConnection.RTCConfiguration(Collections.emptyList());
        if (stunHost == null || stunHost.length() > 253 || port < 1 || port > 65535)
            throw new IllegalArgumentException("invalid STUN endpoint");
        String[] labels = stunHost.split("[.]", -1);
        if (labels.length < 2 || !labels[labels.length - 1].matches("[A-Za-z]{2,63}"))
            throw new IllegalArgumentException("invalid STUN host");
        for (String label : labels)
            if (!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"))
                throw new IllegalArgumentException("invalid STUN host");
        PeerConnection.IceServer server = PeerConnection.IceServer.builder("stun:" + stunHost + ":" + port)
            .createIceServer();
        return new PeerConnection.RTCConfiguration(Collections.singletonList(server));
    }

    private ICENegotiation.Side offerSide;
    private String local, remote;
    private long revision;

    synchronized void description(ICENegotiation.Side side, SessionDescription sdp) {
        boolean valid = side != null && sdp != null && (offerSide == null
            ? sdp.type == SessionDescription.Type.OFFER
            : side != offerSide && sdp.type == SessionDescription.Type.ANSWER);
        if (!valid) {
            close();
            throw new DirectICE.Rejected("invalid-description-order");
        }
        try {
            gate.description(side,sdp.description);
            if (offerSide == null) offerSide = side;
        } catch (DirectICE.Rejected error) {
            close();
            throw error;
        }
    }

    synchronized void candidate(ICENegotiation.Side side, IceCandidate value) {
        try {
            gate.trickle(side,new String[]{value == null ? null : value.sdp});
        } catch (DirectICE.Rejected error) {
            close();
            throw error;
        }
    }

    synchronized void selected(CandidatePairChangeEvent event) {
        invalidate();
        String a = event == null || event.local == null ? null : event.local.sdp;
        String b = event == null || event.remote == null ? null : event.remote.sdp;
        gate.selected(a,b);
        if (connected && gate.verifiedDirect()) {
            local = a;
            remote = b;
        }
    }

    private void invalidate() {
        revision++;
        local = remote = null;
    }

    synchronized void close() {
        invalidate();
        connected = false;
        gate.close();
    }

    synchronized void state(PeerConnection.IceConnectionState state) {
        connected = state == PeerConnection.IceConnectionState.CONNECTED || state == PeerConnection.IceConnectionState.COMPLETED;
        if (state == null || state == PeerConnection.IceConnectionState.CLOSED ||
                state == PeerConnection.IceConnectionState.FAILED) close();
        else if (connected) gate.pathReady();
        else {
            invalidate();
            gate.pathLost();
        }
    }

    // Never expose a cached "direct" flag. Validate a fresh local stats report
    // on demand, even if a pair-change notification was missed.
    void checkCurrent(PeerConnection connection, Consumer<Boolean> result) {
        connection.getStats(statsCheck(result));
    }

    synchronized RTCStatsCollectorCallback statsCheck(Consumer<Boolean> result) {
        final long token = ++revision;
        final long start = System.nanoTime();
        return report -> {
            boolean ok;
            synchronized (this) {
                ok = false;
                if (token == revision) {
                    revision++;
                    if (connected && local != null && remote != null && gate.verifiedDirect()) {
                        ok = System.nanoTime() - start < 2_000_000_000L && matches(report);
                        if (!ok) close();
                    }
                }
            }
            result.accept(ok);
        };
    }

    // The prototype uses one bundled transport. Multiple or missing transports
    // cannot prove which path is carrying the data channel.
    private boolean matches(RTCStatsReport report) {
        if (report == null || report.getStatsMap() == null) return false;
        Map<String,RTCStats> rows = report.getStatsMap();
        RTCStats transport = null;
        for (RTCStats row : rows.values()) {
            if (row == null || row.getMembers() == null) return false;
            if (!"transport".equals(row.getType())) continue;
            if (transport != null) return false;
            transport = row;
        }
        if (transport == null) return false;
        RTCStats pair = linked(rows,transport,"selectedCandidatePairId","candidate-pair");
        if (pair == null || !"succeeded".equals(pair.getMembers().get("state"))) return false;
        return endpoint(linked(rows,pair,"localCandidateId","local-candidate"),local)
            && endpoint(linked(rows,pair,"remoteCandidateId","remote-candidate"),remote);
    }

    private static RTCStats linked(Map<String,RTCStats> rows, RTCStats parent, String field, String type) {
        Object id = parent.getMembers().get(field);
        if (!(id instanceof String)) return null;
        RTCStats row = rows.get(id);
        return row != null && id.equals(row.getId()) && type.equals(row.getType()) ? row : null;
    }

    private static boolean endpoint(RTCStats row, String candidate) {
        if (row == null) return false;
        String[] fields = candidate.split(" ");
        Map<String,Object> values = row.getMembers();
        Object address = values.get("address");
        if (address == null) address = values.get("ip");
        if (!(address instanceof String) || ((String)address).length() > 253) return false;
        String normalized;
        try { normalized = ICENegotiation.normalizedAddress((String)address); }
        catch (DirectICE.Rejected invalid) { return false; }
        return fields[2].equals(values.get("protocol"))
            && ICENegotiation.normalizedAddress(fields[4]).equals(normalized)
            && fields[5].equals(String.valueOf(values.get("port")))
            && fields[7].equals(values.get("candidateType"));
    }
}
