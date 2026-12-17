package com.lortzing.videocall;

import static com.lortzing.videocall.ICENegotiation.Side.*;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

public final class ICENegotiationCheck {
    static final String HOST = "candidate:1 1 udp 123 192.0.2.1 51000 typ host";
    static final String RELAY = HOST.replace("host", "relay");
    static final String SRFLX = "candidate:2 1 udp 456 203.0.113.7 40000 typ srflx raddr 192.0.2.1 rport 51000";
    static final String PRFLX = "candidate:3 1 udp 1845501695 203.0.113.8 40001 typ prflx raddr 192.0.2.10 rport 54321";
    static final String PRFLX_OTHER = "candidate:4 1 udp 1845501695 203.0.113.8 40002 typ prflx raddr 192.0.2.10 rport 54321";
    static final String PRFLX_REMOTE = "candidate:5 1 udp 1845501695 198.51.100.9 40003 typ prflx raddr 192.0.2.20 rport 54322";
    static final String MALFORMED = "candidate:1 1 udp 123 192.0.2.1 51000 typ host extra";
    static final String[] INVALID = {RELAY, null, "candidate:1 1 udp 123 192.0.2.1 51000", MALFORMED};

    static void check(boolean result) { if (!result) throw new AssertionError(); }

    /** 拒绝后必须整轮关闭，且错误只含固定代码、不含候选内容，记录已清除。 */
    static void reject(ICENegotiation gate, String code, Runnable action) {
        try {
            action.run();
            throw new AssertionError("accepted a rejected operation");
        } catch (DirectICE.Rejected error) {
            if (code != null) check(code.equals(error.code()));
            String message = error.getMessage();
            check(("ice-policy: " + error.code()).equals(message));
            // 固定代码本身可以含 "candidate" 字样，这里只确认没有任何地址或端口。
            check(!message.contains("192.0.2.") && !message.contains("203.0.113.")
                && !message.contains("198.51.100.") && !message.contains("51000"));
        }
        check(!gate.verifiedDirect());
        try {
            gate.description(LOCAL, "v=0");
            throw new AssertionError("reopened");
        } catch (DirectICE.Rejected error) {
            check("negotiation-closed".equals(error.code()));
        }
        check(remembered(gate) == 0);
    }

    static void reject(ICENegotiation gate, Runnable action) { reject(gate, null, action); }

    static String candidate(String foundation, int component, String transport, long priority,
                            String address, int port, String type) {
        String base = type.equals("host") ? "" : " raddr 192.0.2.10 rport 54321";
        return "candidate:" + foundation + " " + component + " " + transport + " " + priority + " "
            + address + " " + port + " typ " + type + base;
    }

    /** 两侧先各给一份空 SDP，再把已宣布的候选用 trickle 送进去。 */
    static ICENegotiation gate(String[] local, String[] remote) {
        ICENegotiation gate = new ICENegotiation();
        gate.description(LOCAL, "v=0");
        gate.description(REMOTE, "v=0");
        if (local.length > 0) gate.trickle(LOCAL, local);
        if (remote.length > 0) gate.trickle(REMOTE, remote);
        return gate;
    }

    static ICENegotiation announced(String local, String remote) {
        return gate(new String[]{local}, new String[]{remote});
    }

    static ICENegotiation configured() {
        ICENegotiation gate = new ICENegotiation();
        gate.description(LOCAL, "v=0\r\na=" + HOST + "\r\n");
        gate.description(REMOTE, "v=0");
        gate.trickle(REMOTE, new String[]{HOST});
        check(!gate.verifiedDirect());
        gate.pathReady();
        gate.selected(HOST, HOST);
        check(gate.verifiedDirect());
        return gate;
    }

    static int total(ICENegotiation gate, ICENegotiation.Side side) {
        return gate.trickle(side, new String[0]);
    }

    static void selectedRejected(ICENegotiation gate, String code, String local, String remote) {
        gate.pathReady();
        reject(gate, code, () -> gate.selected(local, remote));
    }

    /** 只读实例内存里的记录条数，用来确认关闭即清除。 */
    @SuppressWarnings("unchecked")
    static int remembered(ICENegotiation gate) {
        try {
            Field field = ICENegotiation.class.getDeclaredField("announced");
            field.setAccessible(true);
            int size = 0;
            for (Set<String> keys : (List<Set<String>>) field.get(gate)) size += keys.size();
            return size;
        } catch (ReflectiveOperationException error) {
            throw new AssertionError(error);
        }
    }

    static void budgetAndLifecycle() {
        ICENegotiation gate = configured();
        check(remembered(gate) == 2);
        String[] batch = new String[64];
        Arrays.fill(batch, HOST);
        check(gate.trickle(LOCAL, Arrays.copyOf(batch, 63)) == 64);
        check(gate.trickle(REMOTE, Arrays.copyOf(batch, 63)) == 64);
        gate.pathLost();
        check(!gate.verifiedDirect());
        gate.selected(HOST, HOST);
        check(!gate.verifiedDirect());
        gate.pathReady();
        gate.selected(HOST, HOST);
        check(gate.verifiedDirect());
        reject(gate, "too-many-candidates", () -> gate.trickle(LOCAL, new String[]{HOST}));
        ICENegotiation empty = new ICENegotiation(), early = new ICENegotiation();
        reject(empty, "missing-description", () -> empty.trickle(REMOTE, new String[0]));
        reject(early, "incomplete-negotiation", () -> early.selected(HOST, HOST));
        ICENegotiation duplicate = configured(), late = configured();
        reject(duplicate, "duplicate-description", () -> duplicate.description(REMOTE, "v=0"));
        reject(late, "relay-not-allowed", () -> late.trickle(LOCAL, new String[]{HOST, RELAY}));
        ICENegotiation noSide = configured();
        reject(noSide, "invalid-side", () -> noSide.trickle(null, new String[0]));
        ICENegotiation lenient = new ICENegotiation();
        reject(lenient, "invalid-structure", () -> lenient.description(LOCAL, "v=0\r\n a=" + HOST + "\r\n"));
        for (String invalid : INVALID) {
            ICENegotiation next = configured();
            reject(next, () -> next.selected(HOST, invalid));
        }
        ICENegotiation ended = configured();
        ended.close();
        reject(ended, "negotiation-closed", () -> ended.selected(HOST, HOST));
    }

    /** 初始与 pathLost 之后，没有 pathReady 的有效选中一律丢弃。 */
    static void readiness() {
        ICENegotiation initial = announced(HOST, HOST);
        initial.selected(HOST, HOST);
        check(!initial.verifiedDirect());
        initial.selected(HOST, PRFLX);
        check(!initial.verifiedDirect());
        check(total(initial, REMOTE) == 1);
        initial.pathReady();
        initial.selected(HOST, PRFLX);
        check(initial.verifiedDirect());
        check(total(initial, REMOTE) == 2);

        ICENegotiation stale = announced(HOST, HOST);
        stale.pathReady();
        stale.selected(HOST, HOST);
        check(stale.verifiedDirect());
        stale.pathLost();
        check(!stale.verifiedDirect());
        stale.selected(HOST, PRFLX);
        stale.selected(HOST, PRFLX_OTHER);
        check(!stale.verifiedDirect());
        check(total(stale, REMOTE) == 1);
        stale.pathReady();
        stale.selected(HOST, PRFLX);
        check(stale.verifiedDirect());
        check(total(stale, REMOTE) == 2);

        ICENegotiation fromDirect = configured();
        fromDirect.pathLost();
        reject(fromDirect, "relay-not-allowed", () -> fromDirect.selected(HOST, RELAY));
        for (boolean ready : new boolean[]{false, true}) {
            for (String invalid : INVALID) {
                ICENegotiation next = announced(HOST, HOST);
                next.pathReady();
                next.pathLost();
                if (ready) next.pathReady();
                reject(next, () -> next.selected(HOST, invalid));
            }
        }
        ICENegotiation normalized = announced(HOST.replace("192.0.2.1","2001:db8::1"),
            HOST.replace("192.0.2.1","Peer.example"));
        normalized.pathReady();
        normalized.selected(HOST.replace("192.0.2.1","2001:0DB8:0:0:0:0:0:1"),
            HOST.replace("192.0.2.1","peer.example"));
        check(normalized.verifiedDirect());
        ICENegotiation offline = announced(HOST, HOST);
        offline.pathLost();
        reject(offline, "unannounced-candidate", () -> offline.selected(SRFLX, HOST));
    }

    /** host 与 srflx 必须命中本侧已宣布的记录。 */
    static void announcement() {
        selectedRejected(announced(HOST, HOST), "unannounced-candidate", SRFLX, HOST);
        selectedRejected(announced(HOST, HOST), "unannounced-candidate", HOST, SRFLX);
        selectedRejected(announced(SRFLX, SRFLX), "unannounced-candidate", HOST, SRFLX);
        selectedRejected(announced(HOST, SRFLX), "unannounced-candidate", SRFLX, HOST);
        // 换侧：各自宣布的候选只在各自一侧有效。
        selectedRejected(announced(HOST, SRFLX), "unannounced-candidate", SRFLX, HOST);
        selectedRejected(gate(new String[0], new String[]{HOST}), "unannounced-candidate", HOST, HOST);
        selectedRejected(gate(new String[]{HOST}, new String[0]), "unannounced-candidate", HOST, HOST);
        // 换端口、换 component、换 transport、换地址。
        selectedRejected(announced(HOST, HOST), "unannounced-candidate",
            candidate("1", 1, "udp", 123, "192.0.2.1", 51001, "host"), HOST);
        selectedRejected(announced(HOST, HOST), "unannounced-candidate", HOST,
            candidate("1", 1, "udp", 123, "192.0.2.1", 51001, "host"));
        selectedRejected(announced(HOST, HOST), "unannounced-candidate",
            candidate("1", 2, "udp", 123, "192.0.2.1", 51000, "host"), HOST);
        selectedRejected(announced(HOST, HOST), "unannounced-candidate",
            candidate("1", 1, "tcp", 123, "192.0.2.1", 51000, "host"), HOST);
        selectedRejected(announced(HOST, HOST), "unannounced-candidate",
            candidate("1", 1, "udp", 123, "192.0.2.2", 51000, "host"), HOST);
        // 同一地址端口，类型不同也不算已宣布。
        selectedRejected(announced(HOST, HOST), "unannounced-candidate",
            candidate("1", 1, "udp", 123, "203.0.113.7", 40000, "host"), HOST);
        // foundation 与 priority 不参与比对。
        ICENegotiation loose = announced(HOST, HOST);
        loose.pathReady();
        loose.selected(candidate("zz+/9", 1, "udp", 1, "192.0.2.1", 51000, "host"),
            candidate("other", 1, "udp", 2147483647L, "192.0.2.1", 51000, "host"));
        check(loose.verifiedDirect());
        // 没有 "candidate:" 前缀的写法同样识别。
        ICENegotiation bare = announced(HOST, HOST);
        bare.pathReady();
        bare.selected(HOST.substring(10), HOST.substring(10));
        check(bare.verifiedDirect());
    }

    /** SDP 与 trickle 都算已宣布。 */
    static void sdpAndTrickle() {
        ICENegotiation gate = new ICENegotiation();
        gate.description(LOCAL, "v=0\r\na=" + HOST + "\r\na=" + SRFLX + "\r\n");
        gate.description(REMOTE, "v=0\r\na=" + HOST + "\r\n");
        check(gate.trickle(REMOTE, new String[]{SRFLX, PRFLX}) == 3);
        check(remembered(gate) == 5);
        gate.pathReady();
        gate.selected(SRFLX, SRFLX);
        check(gate.verifiedDirect());
        gate.selected(HOST, PRFLX);
        check(gate.verifiedDirect());
        check(total(gate, LOCAL) == 2);
        check(total(gate, REMOTE) == 3);
        // remote-candidates 行只占额度，不算已宣布的候选。
        ICENegotiation listed = new ICENegotiation();
        listed.description(LOCAL, "v=0\r\na=" + HOST + "\r\na=remote-candidates:1 192.0.2.1 51000\r\n");
        listed.description(REMOTE, "v=0\r\na=" + HOST + "\r\n");
        check(total(listed, LOCAL) == 2);
        selectedRejected(listed, "unannounced-candidate", SRFLX, HOST);
    }

    /** prflx 首次计入该侧总额，重复选中同一条不重扣，满额后新的 prflx 被拒绝。 */
    static void peerReflexive() {
        ICENegotiation gate = announced(HOST, HOST);
        gate.pathReady();
        gate.selected(HOST, PRFLX);
        check(gate.verifiedDirect());
        check(total(gate, REMOTE) == 2);
        gate.selected(HOST, PRFLX);
        gate.selected(HOST, candidate("zz+/9", 1, "udp", 7, "203.0.113.8", 40001, "prflx"));
        check(gate.verifiedDirect());
        check(total(gate, REMOTE) == 2);
        gate.selected(HOST, PRFLX_OTHER);
        check(total(gate, REMOTE) == 3);
        // 同一条 prflx 按侧记账：远端已记过不再扣，本端首次选中扣本端。
        gate.selected(PRFLX, PRFLX);
        check(total(gate, LOCAL) == 2);
        check(total(gate, REMOTE) == 3);
        // 已经宣布过的 prflx 选中时不计费。
        ICENegotiation known = announced(HOST, HOST);
        check(known.trickle(REMOTE, new String[]{PRFLX}) == 2);
        known.pathReady();
        known.selected(HOST, PRFLX);
        check(known.verifiedDirect());
        check(total(known, REMOTE) == 2);

        String[] batch = new String[64];
        Arrays.fill(batch, HOST);
        ICENegotiation full = announced(HOST, HOST);
        check(full.trickle(LOCAL, Arrays.copyOf(batch, 63)) == 64);
        check(full.trickle(REMOTE, Arrays.copyOf(batch, 63)) == 64);
        selectedRejected(full, "too-many-candidates", HOST, PRFLX);
        ICENegotiation fullKnown = announced(HOST, HOST);
        check(fullKnown.trickle(REMOTE, new String[]{PRFLX}) == 2);
        check(fullKnown.trickle(REMOTE, Arrays.copyOf(batch, 62)) == 64);
        fullKnown.pathReady();
        fullKnown.selected(HOST, PRFLX);
        check(fullKnown.verifiedDirect());
        // 先发现的 prflx 占满额度后仍可重复选中，新的 prflx 被拒绝。
        ICENegotiation filled = announced(HOST, HOST);
        check(filled.trickle(REMOTE, Arrays.copyOf(batch, 62)) == 63);
        filled.pathReady();
        filled.selected(HOST, PRFLX);
        check(filled.verifiedDirect());
        check(total(filled, REMOTE) == 64);
        filled.selected(HOST, PRFLX);
        check(filled.verifiedDirect());
        reject(filled, "too-many-candidates", () -> filled.selected(HOST, PRFLX_OTHER));
        // 一侧通过、另一侧满额时整轮拒绝，先核验的一侧也不记账。
        ICENegotiation partial = announced(HOST, HOST);
        check(partial.trickle(REMOTE, Arrays.copyOf(batch, 63)) == 64);
        selectedRejected(partial, "too-many-candidates", PRFLX, PRFLX_REMOTE);
    }

    /** 记录只在实例内存里，实例之间不共享，关闭即清除。 */
    static void privacy() {
        ICENegotiation first = announced(HOST, HOST);
        ICENegotiation second = new ICENegotiation();
        second.description(LOCAL, "v=0");
        second.description(REMOTE, "v=0");
        selectedRejected(second, "unannounced-candidate", HOST, HOST);
        check(remembered(first) == 2);
        check(!first.toString().contains("192.0.2.1"));

        ICENegotiation gate = announced(HOST, HOST);
        check(gate.trickle(REMOTE, new String[]{SRFLX, PRFLX}) == 3);
        check(remembered(gate) == 4);
        gate.pathReady();
        gate.selected(HOST, PRFLX);
        check(remembered(gate) == 4);
        gate.close();
        check(remembered(gate) == 0);
        gate.pathReady();
        gate.pathLost();
        reject(gate, "negotiation-closed", () -> gate.selected(HOST, HOST));
        check(remembered(gate) == 0);
    }

    public static void main(String[] args) {
        budgetAndLifecycle();
        String transientPeer = HOST.replace("typ host","typ prflx");
        check("prflx".equals(DirectICE.sdkCandidate(transientPeer)));
        try { DirectICE.checkCandidate(transientPeer); throw new AssertionError(); }
        catch (DirectICE.Rejected expected) { check("invalid-field".equals(expected.code())); }
        for (String invalid : new String[]{transientPeer + " rport 0",transientPeer + " raddr 192.0.2.1",
                transientPeer.replace("prflx","srflx")}) {
            try { DirectICE.sdkCandidate(invalid); throw new AssertionError(); }
            catch (DirectICE.Rejected expected) { check("invalid-field".equals(expected.code())); }
        }
        readiness();
        announcement();
        sdpAndTrickle();
        peerReflexive();
        privacy();
        System.out.println("Java ICE negotiation checks passed");
    }
}
