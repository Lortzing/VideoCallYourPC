package com.lortzing.videocall;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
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
    private final LongSupplier monotonicNanos;

    DirectRTC() { this(System::nanoTime); }

    DirectRTC(LongSupplier monotonicNanos) {
        this.monotonicNanos = java.util.Objects.requireNonNull(monotonicNanos);
    }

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
        checkCurrent(connection, Collections.<String>emptyList(), Collections.<String>emptyList(), result);
    }

    // localCandidates and remoteCandidates are the candidate texts this
    // generation already verified. They only allow recovery from the report
    // itself; the gate still decides whether each one was announced.
    void checkCurrent(PeerConnection connection, List<String> localCandidates, List<String> remoteCandidates,
                      Consumer<Boolean> result) {
        connection.getStats(statsCheck(localCandidates, remoteCandidates, result));
    }

    synchronized RTCStatsCollectorCallback statsCheck(Consumer<Boolean> result) {
        return statsCheck(Collections.<String>emptyList(), Collections.<String>emptyList(), result);
    }

    // Create the callback before requesting statistics. Deliver the report to
    // that callback so intervening path changes invalidate outstanding work.
    synchronized RTCStatsCollectorCallback statsCheck(List<String> localCandidates, List<String> remoteCandidates,
                                                      Consumer<Boolean> result) {
        final long token = ++revision;
        final boolean startedConnected = connected;
        final long start = monotonicNanos.getAsLong();
        // Copy now: later edits to the caller's lists cannot change this request.
        final List<String> locals = localCandidates == null
            ? Collections.<String>emptyList() : new ArrayList<String>(localCandidates);
        final List<String> remotes = remoteCandidates == null
            ? Collections.<String>emptyList() : new ArrayList<String>(remoteCandidates);
        return report -> {
            boolean ok;
            synchronized (this) {
                final long elapsed = monotonicNanos.getAsLong() - start;
                final boolean fresh = elapsed >= 0 && elapsed < 2_000_000_000L;
                ok = false;
                if (token == revision) {
                    revision++;
                    // A selected-pair event may precede the final local description.
                    // Recover from fresh local stats only, never a queued event.
                    if (startedConnected && connected && local == null && !locals.isEmpty() && !remotes.isEmpty()
                            && fresh) {
                        // More than one generation may announce is refused, not ignored.
                        RTCStats[] rows = locals.size() <= DirectICE.MAX_SDP_CANDIDATES
                            && remotes.size() <= DirectICE.MAX_SDP_CANDIDATES ? selectedRows(report) : null;
                        String a = rows == null ? null : recoverable(rows[0], locals);
                        String b = rows == null ? null : recoverable(rows[1], remotes);
                        if (a == null || b == null) close();
                        else {
                            try {
                                gate.selected(a, b);
                                if (connected && gate.verifiedDirect()) {
                                    local = a;
                                    remote = b;
                                }
                            } catch (DirectICE.Rejected error) {
                                close();
                            }
                        }
                    }
                    if (connected && local != null && remote != null && gate.verifiedDirect()) {
                        ok = fresh && matches(report);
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
        RTCStats[] rows = selectedRows(report);
        return rows != null && endpoint(rows[0], local) && endpoint(rows[1], remote);
    }

    // The selected pair of the one transport, once DTLS is up. A transport
    // without a connected state and a named cipher proves nothing.
    private static RTCStats[] selectedRows(RTCStatsReport report) {
        if (report == null || report.getStatsMap() == null) return null;
        Map<String,RTCStats> rows = report.getStatsMap();
        RTCStats transport = null;
        for (RTCStats row : rows.values()) {
            if (row == null || row.getMembers() == null) return null;
            if (!"transport".equals(row.getType())) continue;
            if (transport != null) return null;
            transport = row;
        }
        if (transport == null) return null;
        Object dtlsState = transport.getMembers().get("dtlsState");
        Object cipher = transport.getMembers().get("dtlsCipher");
        if (!"connected".equals(dtlsState) || !(cipher instanceof String) || ((String)cipher).isEmpty()) return null;
        RTCStats pair = linked(rows,transport,"selectedCandidatePairId","candidate-pair");
        if (pair == null || !"succeeded".equals(pair.getMembers().get("state"))) return null;
        RTCStats left = linked(rows,pair,"localCandidateId","local-candidate");
        RTCStats right = linked(rows,pair,"remoteCandidateId","remote-candidate");
        return left == null || right == null ? null : new RTCStats[] {left, right};
    }

    private static RTCStats linked(Map<String,RTCStats> rows, RTCStats parent, String field, String type) {
        Object id = parent.getMembers().get(field);
        if (!(id instanceof String)) return null;
        RTCStats row = rows.get(id);
        return row != null && id.equals(row.getId()) && type.equals(row.getType()) ? row : null;
    }

    // Recovery is restricted to announced data-channel endpoints. A newly
    // discovered prflx still requires an actual SDK pair-change event.
    private static String recoverable(RTCStats row, List<String> candidates) {
        for (String candidate : candidates) {
            if (recoverable(row, candidate)) return candidate;
        }
        return null;
    }

    private static boolean recoverable(RTCStats row, String candidate) {
        if (candidate == null || candidate.length() > DirectICE.MAX_CANDIDATE_BYTES) return false;
        Object type = row.getMembers().get("candidateType");
        if (!"host".equals(type) && !"srflx".equals(type)) return false;
        // fields[1] is the component whether or not the "candidate:" prefix is present.
        String[] fields = candidate.split(" ");
        return fields.length >= 8 && "1".equals(fields[1]) && endpoint(row, candidate);
    }

    private static boolean endpoint(RTCStats row, String candidate) {
        if (row == null || candidate == null) return false;
        String[] fields = candidate.split(" ");
        if (fields.length < 8) return false;
        Map<String,Object> values = row.getMembers();
        Object address = values.get("address");
        if (address == null) address = values.get("ip");
        if (!(address instanceof String) || ((String)address).length() > 253) return false;
        String normalized, expected;
        try {
            normalized = ICENegotiation.normalizedAddress((String)address);
            expected = ICENegotiation.normalizedAddress(fields[4]);
        }
        catch (DirectICE.Rejected invalid) { return false; }
        return fields[2].equals(values.get("protocol"))
            && expected.equals(normalized)
            && fields[5].equals(String.valueOf(values.get("port")))
            && fields[7].equals(values.get("candidateType"));
    }
}
