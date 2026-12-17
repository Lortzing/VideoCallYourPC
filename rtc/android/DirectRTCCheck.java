package com.lortzing.videocall;

import java.lang.reflect.Constructor;
import java.util.*;
import org.webrtc.RTCStats;
import org.webrtc.RTCStatsReport;
import org.webrtc.RTCStatsCollectorCallback;
import org.webrtc.CandidatePairChangeEvent;
import org.webrtc.IceCandidate;
import org.webrtc.PeerConnection;
import org.webrtc.SessionDescription;

public final class DirectRTCCheck {
    static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    static void row(Map<String,RTCStats> rows,String id,String type,Object... fields) {
        Map<String,Object> members = new HashMap<>();
        for (int i=0;i<fields.length;i+=2) members.put((String)fields[i],fields[i+1]);
        rows.put(id,new RTCStats(1,type,id,members));
    }
    static RTCStatsReport report(String type) {
        Map<String,RTCStats> rows = new HashMap<>();
        row(rows,"t","transport","selectedCandidatePairId","p");
        row(rows,"p","candidate-pair","state","succeeded","localCandidateId","a","remoteCandidateId","b");
        row(rows,"a","local-candidate","protocol","udp","address","192.0.2.1","port",51000,"candidateType","host");
        row(rows,"b","remote-candidate","protocol","udp","address","192.0.2.1","port",51000,"candidateType",type);
        return new RTCStatsReport(1,rows);
    }
    static boolean current(DirectRTC rtc) {
        boolean[] result = {false};
        rtc.statsCheck(value -> result[0]=value).onStatsDelivered(report("host"));
        return result[0];
    }
    public static void main(String[] args) throws Exception {
        check(DirectRTC.configuration(null,0).iceServers.isEmpty());
        PeerConnection.RTCConfiguration config = DirectRTC.configuration("stun.example.test",3478);
        check(config.iceServers.size() == 1);
        check(config.iceServers.get(0).urls.equals(java.util.Collections.singletonList("stun:stun.example.test:3478")));
        for (String value : new String[]{"turn:evil.test","turns:evil.test","a@evil.test","a.test?transport=tcp",
                "a.test\n","a.test:123","bad..test","127.0.0.1"}) {
            try { DirectRTC.configuration(value,3478); throw new AssertionError(); }
            catch (IllegalArgumentException expected) { }
        }
        DirectRTC invalid = new DirectRTC();
        try {
            invalid.description(ICENegotiation.Side.LOCAL,
                new SessionDescription(SessionDescription.Type.PRANSWER,"v=0"));
            throw new AssertionError("accepted provisional answer");
        } catch (DirectICE.Rejected expected) { }
        DirectRTC rtc = new DirectRTC();
        rtc.description(ICENegotiation.Side.LOCAL,new SessionDescription(SessionDescription.Type.OFFER,"v=0"));
        rtc.description(ICENegotiation.Side.REMOTE,new SessionDescription(SessionDescription.Type.ANSWER,"v=0"));
        String prefix = "candidate:1 1 udp 123 192.0.2.1 51000 typ ";
        IceCandidate host = new IceCandidate("0",0,prefix+"host");
        IceCandidate relay = new IceCandidate("0",0,prefix+"relay");
        rtc.candidate(ICENegotiation.Side.LOCAL,host);
        rtc.candidate(ICENegotiation.Side.REMOTE,host);
        rtc.state(PeerConnection.IceConnectionState.CONNECTED);
        check(!current(rtc));
        // SDK creates this event from JNI. Use its real class without loading native code.
        Constructor<CandidatePairChangeEvent> event = CandidatePairChangeEvent.class.getDeclaredConstructor(
            IceCandidate.class,IceCandidate.class,int.class,String.class,int.class);
        event.setAccessible(true);
        rtc.selected(event.newInstance(host,host,0,"test",0));
        check(current(rtc));
        RTCStatsCollectorCallback old = rtc.statsCheck(ok -> check(!ok));
        rtc.state(PeerConnection.IceConnectionState.DISCONNECTED);
        check(!current(rtc));
        rtc.selected(event.newInstance(host,host,0,"test",0));
        check(!current(rtc));
        rtc.state(PeerConnection.IceConnectionState.CONNECTED);
        check(!current(rtc));
        rtc.selected(event.newInstance(host,host,0,"test",0));
        old.onStatsDelivered(report("host"));
        check(current(rtc));
        rtc.statsCheck(ok -> check(!ok)).onStatsDelivered(report("relay"));
        check(!current(rtc));
        try { rtc.selected(event.newInstance(host,host,0,"test",0)); throw new AssertionError(); }
        catch (DirectICE.Rejected expected) { check("negotiation-closed".equals(expected.code())); }
        DirectRTC other = new DirectRTC();
        other.description(ICENegotiation.Side.REMOTE,new SessionDescription(SessionDescription.Type.OFFER,"v=0"));
        other.description(ICENegotiation.Side.LOCAL,new SessionDescription(SessionDescription.Type.ANSWER,"v=0"));
        other.state(PeerConnection.IceConnectionState.CONNECTED);
        try { other.selected(event.newInstance(host,relay,0,"test",0)); throw new AssertionError(); }
        catch (DirectICE.Rejected expected) { check("relay-not-allowed".equals(expected.code())); }
        System.out.println("Android WebRTC SDK configuration and synthetic selection checks passed");
    }
}
