package com.lortzing.videocall;

import java.lang.reflect.Constructor;
import java.util.*;
import java.util.function.Consumer;
import org.webrtc.RTCStats;
import org.webrtc.RTCStatsReport;
import org.webrtc.RTCStatsCollectorCallback;
import org.webrtc.CandidatePairChangeEvent;
import org.webrtc.IceCandidate;
import org.webrtc.PeerConnection;
import org.webrtc.SessionDescription;

// Synthetic candidates and documentation addresses only: no network, no
// devices, no UI, no native code. Mirrors the recovery checks of
// test/DirectRTCCheck.swift.
public final class DirectRTCCheck {
    static void check(boolean condition) { if (!condition) throw new AssertionError(); }

    static final String PREFIX = "candidate:1 1 udp 123 192.0.2.1 51000 typ ";
    static final String HOST = PREFIX + "host";
    static final String RELAY = PREFIX + "relay";
    static final String SRFLX = PREFIX + "srflx raddr 192.0.2.9 rport 9";
    static final String REMOTE_HOST = "candidate:1 1 udp 123 192.0.2.2 52000 typ host";
    static final String COMPONENT2 = "candidate:1 2 udp 123 192.0.2.1 51000 typ host";
    static final String PRFLX = "candidate:3 1 udp 1845501695 203.0.113.7 40010 typ prflx raddr 192.0.2.1 rport 51001";
    static final String TRANSIENT = "candidate:3 1 udp 1845501695 203.0.113.7 40010 typ prflx";
    static final String CIPHER = "TLS_AES_128_GCM_SHA256";

    static final IceCandidate host = new IceCandidate("0",0,HOST);
    static final IceCandidate relay = new IceCandidate("0",0,RELAY);

    static void row(Map<String,RTCStats> rows,String id,String type,Object... fields) {
        Map<String,Object> members = new HashMap<>();
        for (int i=0;i<fields.length;i+=2) members.put((String)fields[i],fields[i+1]);
        rows.put(id,new RTCStats(1,type,id,members));
    }

    // One bundled transport, its selected pair and the two candidate rows.
    static RTCStatsReport report(String localType, String remoteType, Object dtlsState, Object cipher) {
        Map<String,RTCStats> rows = new HashMap<>();
        row(rows,"t","transport","selectedCandidatePairId","p","dtlsState",dtlsState,"dtlsCipher",cipher);
        row(rows,"p","candidate-pair","state","succeeded","localCandidateId","a","remoteCandidateId","b");
        row(rows,"a","local-candidate","protocol","udp","address","192.0.2.1","port",51000,"candidateType",localType);
        row(rows,"b","remote-candidate","protocol","udp","address","192.0.2.1","port",51000,"candidateType",remoteType);
        return new RTCStatsReport(1,rows);
    }

    static RTCStatsReport report(String remoteType) {
        return report("host",remoteType,"connected",CIPHER);
    }

    static RTCStatsReport good() { return report("host"); }

    // The report for a local endpoint at the prflx address and a host remote.
    static RTCStatsReport discovered(String localType) {
        Map<String,RTCStats> rows = new HashMap<>();
        row(rows,"t","transport","selectedCandidatePairId","p","dtlsState","connected","dtlsCipher",CIPHER);
        row(rows,"p","candidate-pair","state","succeeded","localCandidateId","a","remoteCandidateId","b");
        row(rows,"a","local-candidate","protocol","udp","address","203.0.113.7","port",40010,"candidateType",localType);
        row(rows,"b","remote-candidate","protocol","udp","address","192.0.2.1","port",51000,"candidateType","host");
        return new RTCStatsReport(1,rows);
    }

    // SDK creates this event from JNI. Use its real class without loading native code.
    static final Constructor<CandidatePairChangeEvent> EVENT = eventConstructor();

    static Constructor<CandidatePairChangeEvent> eventConstructor() {
        try {
            Constructor<CandidatePairChangeEvent> event = CandidatePairChangeEvent.class.getDeclaredConstructor(
                IceCandidate.class,IceCandidate.class,int.class,String.class,int.class);
            event.setAccessible(true);
            return event;
        } catch (ReflectiveOperationException error) {
            throw new ExceptionInInitializerError(error);
        }
    }

    static CandidatePairChangeEvent event(IceCandidate local, IceCandidate remote) {
        try { return EVENT.newInstance(local,remote,0,"test",0); }
        catch (ReflectiveOperationException error) { throw new AssertionError(error); }
    }

    static DirectRTC negotiation(IceCandidate local, IceCandidate remote) {
        return negotiation(new DirectRTC(),local,remote);
    }

    static DirectRTC negotiation(DirectRTC rtc, IceCandidate local, IceCandidate remote) {
        rtc.description(ICENegotiation.Side.LOCAL,new SessionDescription(SessionDescription.Type.OFFER,"v=0"));
        rtc.description(ICENegotiation.Side.REMOTE,new SessionDescription(SessionDescription.Type.ANSWER,"v=0"));
        if (local != null) rtc.candidate(ICENegotiation.Side.LOCAL,local);
        if (remote != null) rtc.candidate(ICENegotiation.Side.REMOTE,remote);
        return rtc;
    }

    static DirectRTC connected(IceCandidate local, IceCandidate remote) {
        DirectRTC rtc = negotiation(local,remote);
        rtc.state(PeerConnection.IceConnectionState.CONNECTED);
        return rtc;
    }

    static DirectRTC ready() { return connected(host,host); }

    static final boolean[] RESULT = {false};
    static final Consumer<Boolean> RECORD = value -> RESULT[0] = value;

    static boolean deliver(RTCStatsCollectorCallback callback, RTCStatsReport report) {
        RESULT[0] = false;
        callback.onStatsDelivered(report);
        return RESULT[0];
    }

    // One request through the original interface, answered at once.
    static boolean current(DirectRTC rtc) { return current(rtc,good()); }

    static boolean current(DirectRTC rtc, RTCStatsReport report) {
        return deliver(rtc.statsCheck(RECORD),report);
    }

    // One request that may recover from the report itself.
    static boolean recover(DirectRTC rtc, List<String> locals, List<String> remotes, RTCStatsReport report) {
        return deliver(rtc.statsCheck(locals,remotes,RECORD),report);
    }

    static boolean recover(DirectRTC rtc, String local, String remote, RTCStatsReport report) {
        return recover(rtc,Collections.singletonList(local),Collections.singletonList(remote),report);
    }

    // A rejected event terminated the generation: nothing opens it again.
    static void dead(DirectRTC rtc) {
        check(!current(rtc));
        try { rtc.candidate(ICENegotiation.Side.LOCAL,host); throw new AssertionError("reopened after close"); }
        catch (DirectICE.Rejected expected) { check("negotiation-closed".equals(expected.code())); }
        rtc.state(PeerConnection.IceConnectionState.CONNECTED);
        try { rtc.selected(event(host,host)); throw new AssertionError("selected after close"); }
        catch (DirectICE.Rejected expected) { check("negotiation-closed".equals(expected.code())); }
        check(!recover(rtc,HOST,HOST,good()));
    }

    static void refuses(DirectRTC rtc, List<String> locals, List<String> remotes, RTCStatsReport report) {
        check(!recover(rtc,locals,remotes,report));
        dead(rtc);
    }

    static void refuses(DirectRTC rtc, String local, String remote, RTCStatsReport report) {
        refuses(rtc,Collections.singletonList(local),Collections.singletonList(remote),report);
    }

    static void configuration() {
        check(DirectRTC.configuration(null,0).iceServers.isEmpty());
        PeerConnection.RTCConfiguration config = DirectRTC.configuration("stun.example.test",3478);
        check(config.iceServers.size() == 1);
        check(config.iceServers.get(0).urls.equals(java.util.Collections.singletonList("stun:stun.example.test:3478")));
        for (String value : new String[]{"turn:evil.test","turns:evil.test","a@evil.test","a.test?transport=tcp",
                "a.test\n","a.test:123","bad..test","127.0.0.1"}) {
            try { DirectRTC.configuration(value,3478); throw new AssertionError(); }
            catch (IllegalArgumentException expected) { }
        }
    }

    static void selection() {
        DirectRTC invalid = new DirectRTC();
        try {
            invalid.description(ICENegotiation.Side.LOCAL,
                new SessionDescription(SessionDescription.Type.PRANSWER,"v=0"));
            throw new AssertionError("accepted provisional answer");
        } catch (DirectICE.Rejected expected) { }
        DirectRTC rtc = connected(host,host);
        check(!current(rtc));
        rtc.selected(event(host,host));
        check(current(rtc));
        RTCStatsCollectorCallback old = rtc.statsCheck(ok -> check(!ok));
        rtc.state(PeerConnection.IceConnectionState.DISCONNECTED);
        check(!current(rtc));
        rtc.selected(event(host,host));
        check(!current(rtc));
        rtc.state(PeerConnection.IceConnectionState.CONNECTED);
        check(!current(rtc));
        rtc.selected(event(host,host));
        old.onStatsDelivered(good());
        check(current(rtc));
        rtc.statsCheck(ok -> check(!ok)).onStatsDelivered(report("relay"));
        check(!current(rtc));
        try { rtc.selected(event(host,host)); throw new AssertionError(); }
        catch (DirectICE.Rejected expected) { check("negotiation-closed".equals(expected.code())); }
        DirectRTC other = new DirectRTC();
        other.description(ICENegotiation.Side.REMOTE,new SessionDescription(SessionDescription.Type.OFFER,"v=0"));
        other.description(ICENegotiation.Side.LOCAL,new SessionDescription(SessionDescription.Type.ANSWER,"v=0"));
        other.state(PeerConnection.IceConnectionState.CONNECTED);
        try { other.selected(event(host,relay)); throw new AssertionError(); }
        catch (DirectICE.Rejected expected) { check("relay-not-allowed".equals(expected.code())); }
    }

    static void recovery() {
        DirectRTC fresh = ready();
        check(!current(fresh));
        check(recover(fresh,HOST,HOST,good()));

        // A request made before a disconnect cannot restore the path afterwards.
        RTCStatsCollectorCallback late = fresh.statsCheck(Collections.singletonList(HOST),
            Collections.singletonList(HOST),RECORD);
        fresh.state(PeerConnection.IceConnectionState.DISCONNECTED);
        fresh.state(PeerConnection.IceConnectionState.CONNECTED);
        check(!deliver(late,good()));
        check(!current(fresh));
        // Only a new request, answered with new statistics, may recover.
        check(recover(fresh,HOST,HOST,good()));

        // A request made before the path is ready cannot revive it either.
        DirectRTC early = negotiation(host,host);
        RTCStatsCollectorCallback before = early.statsCheck(Collections.singletonList(HOST),
            Collections.singletonList(HOST),RECORD);
        early.state(PeerConnection.IceConnectionState.CONNECTED);
        check(!deliver(before,good()));
        check(!current(early));
        check(recover(early,HOST,HOST,good()));

        // A pair-change event after recovery is still checked by the gate.
        fresh.selected(event(host,host));
        check(current(fresh));

        // Recovery follows the report: a later mismatch closes the generation.
        DirectRTC drift = ready();
        check(recover(drift,HOST,HOST,good()));
        check(!current(drift,report("srflx")));
        dead(drift);

        // Announced srflx endpoints recover like host endpoints.
        IceCandidate mapped = new IceCandidate("0",0,SRFLX);
        DirectRTC srflx = connected(mapped,mapped);
        check(recover(srflx,SRFLX,SRFLX,report("srflx","srflx","connected",CIPHER)));

        // Without candidate lists nothing is recovered, and nothing is closed.
        DirectRTC quiet = ready();
        check(!recover(quiet,(List<String>)null,(List<String>)null,good()));
        check(!current(quiet));
        check(recover(quiet,HOST,HOST,good()));

        // The request keeps its own copy of the lists.
        DirectRTC copied = ready();
        List<String> locals = new ArrayList<>(Collections.singletonList(HOST));
        List<String> remotes = new ArrayList<>(Collections.singletonList(HOST));
        RTCStatsCollectorCallback request = copied.statsCheck(locals,remotes,RECORD);
        locals.clear();
        remotes.clear();
        check(deliver(request,good()));

        // The supplied text cannot create trust: the gate decides.
        refuses(ready(),HOST,REMOTE_HOST,good());
        DirectRTC unannounced = connected(null,null);
        refuses(unannounced,HOST,HOST,good());
        refuses(ready(),PRFLX,HOST,discovered("prflx"));
        refuses(ready(),TRANSIENT,HOST,discovered("prflx"));
        refuses(ready(),PRFLX,HOST,discovered("host"));
        refuses(ready(),HOST,HOST,discovered("prflx"));
        refuses(ready(),RELAY,HOST,report("relay"));
        refuses(ready(),HOST,HOST,report("relay","host","connected",CIPHER));
        refuses(ready(),RELAY,RELAY,report("relay","relay","connected",CIPHER));
        refuses(connected(new IceCandidate("0",0,COMPONENT2),host),COMPONENT2,HOST,good());
        refuses(ready(),Collections.nCopies(DirectICE.MAX_SDP_CANDIDATES + 1,HOST),
            Collections.singletonList(HOST),good());
        refuses(ready(),Arrays.asList((String)null),Collections.singletonList(HOST),good());
        refuses(ready(),Collections.singletonList("candidate:1 1 udp"),Collections.singletonList(HOST),good());
        refuses(ready(),Collections.singletonList(""),Collections.singletonList(HOST),good());

        // Without a connected DTLS transport and a named cipher nothing is direct.
        for (Object[] transport : new Object[][] {{"connecting",CIPHER},{null,CIPHER},{"connected",null},
                {"connected",""},{"connected",Integer.valueOf(1)}}) {
            RTCStatsReport insecure = report("host","host",transport[0],transport[1]);
            refuses(ready(),HOST,HOST,insecure);
            DirectRTC selected = ready();
            selected.selected(event(host,host));
            check(!current(selected,insecure));
            dead(selected);
        }

        // Multiple or missing transports cannot prove which path carries the channel.
        Map<String,RTCStats> two = new HashMap<>(good().getStatsMap());
        row(two,"t2","transport","selectedCandidatePairId","p","dtlsState","connected","dtlsCipher",CIPHER);
        refuses(ready(),HOST,HOST,new RTCStatsReport(1,two));
        Map<String,RTCStats> none = new HashMap<>(good().getStatsMap());
        none.remove("t");
        refuses(ready(),HOST,HOST,new RTCStatsReport(1,none));
    }

    static void timing() {
        for (boolean selected : new boolean[]{true,false}) {
            for (long elapsed : new long[]{-1L,0L,1_999_999_999L,2_000_000_000L,2_000_000_001L}) {
                long[] now = {10_000_000_000L};
                DirectRTC rtc = negotiation(new DirectRTC(() -> now[0]),host,host);
                rtc.state(PeerConnection.IceConnectionState.CONNECTED);
                if (selected) rtc.selected(event(host,host));
                RTCStatsCollectorCallback callback = selected ? rtc.statsCheck(RECORD)
                    : rtc.statsCheck(Collections.singletonList(HOST),Collections.singletonList(HOST),RECORD);
                now[0] += elapsed;
                boolean expected = elapsed >= 0 && elapsed < 2_000_000_000L;
                check(deliver(callback,good()) == expected);
                check(!deliver(callback,good()));
                if (!expected && selected) dead(rtc);
                else if (!expected) check(!current(rtc));
            }
        }
        refuses(ready(),HOST.replace("192.0.2.1","bad::address"),HOST,good());
    }

    public static void main(String[] args) throws Exception {
        timing();
        configuration();
        selection();
        recovery();
        System.out.println("Android WebRTC SDK configuration and synthetic selection checks passed");
    }
}
