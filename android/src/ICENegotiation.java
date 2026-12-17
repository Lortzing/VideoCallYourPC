package com.lortzing.videocall;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// One authenticated ICE generation. Never call selected with a peer's claim.
//
// 状态机：
//   初始与 pathLost 之后 ready 为假。宿主确认连接成功后调用 pathReady()，
//   此后 selected() 才可能把本轮标为直连。
//   未 ready 时收到的有效 selected 一律丢弃：不缓存、不计费、不恢复；
//   但 relay 或非法候选仍然关闭整轮。
//
// 选中对核验：
//   两侧已通过 SDP 或 trickle 交换的候选按侧记录，键为
//   component、transport、address、port、type 五个字段的联合，
//   不比较 foundation 和 priority。host 与 srflx 必须命中本侧已宣布的记录，
//   未宣布一律拒绝。prflx 允许由本地连通性检查新发现，首次选中计入该侧
//   MAX_SDP_CANDIDATES 总额，重复选中同一条不再计费。
//
// 记录只保存在本实例内存里，close() 立即清除，不写任何文件或静态状态。
// 任何拒绝都关闭整轮，错误只含固定代码，不含候选内容。
final class ICENegotiation {
    enum Side { LOCAL, REMOTE }

    private static final String PRFLX = "prflx";

    private final int[] totals = {-1, -1};
    private final List<Set<String>> announced = new ArrayList<Set<String>>(2);
    private boolean closed, direct, ready;

    ICENegotiation() {
        announced.add(new HashSet<String>());
        announced.add(new HashSet<String>());
    }

    private void require(boolean valid, String code) {
        if (closed) throw new DirectICE.Rejected("negotiation-closed");
        if (!valid) {
            close();
            throw new DirectICE.Rejected(code);
        }
    }

    synchronized void description(Side side, String sdp) {
        require(side != null, "invalid-side");
        int index = side.ordinal();
        require(totals[index] == -1, "duplicate-description");
        try {
            int total = DirectICE.countDirectSDP(sdp);
            // countDirectSDP 通过后，候选行只可能是以 "a=candidate:" 开头的行。
            List<String> keys = new ArrayList<String>();
            for (String line : sdp.split("\r\n|\n|\r", -1)) {
                if (line.startsWith("a=candidate:")) {
                    String candidate = line.substring(2);
                    DirectICE.checkCandidate(candidate);
                    keys.add(key(candidate));
                }
            }
            announced.get(index).addAll(keys);
            totals[index] = total;
        } catch (RuntimeException error) {
            close();
            throw error;
        }
    }

    synchronized int trickle(Side side, String[] candidates) {
        require(side != null, "invalid-side");
        int index = side.ordinal();
        require(totals[index] >= 0, "missing-description");
        require(candidates != null, "invalid-input");
        require(candidates.length <= DirectICE.MAX_SDP_CANDIDATES - totals[index], "too-many-candidates");
        try {
            List<String> keys = new ArrayList<String>(candidates.length);
            for (String value : candidates) {
                DirectICE.checkCandidate(value);
                keys.add(key(value));
            }
            announced.get(index).addAll(keys);
            return totals[index] += candidates.length;
        } catch (RuntimeException error) {
            close();
            throw error;
        }
    }

    /** 宿主确认连接成功时调用。关闭后调用无效，不会重新打开本轮。 */
    synchronized void pathReady() {
        if (!closed) ready = true;
    }

    synchronized void selected(String local, String remote) {
        require(totals[0] >= 0 && totals[1] >= 0, "incomplete-negotiation");
        String localType, remoteType;
        try {
            // 无论是否 ready 都先做策略检查：relay 与非法候选始终关闭整轮。
            String[] types = DirectICE.selectedPairTypes(local, remote);
            localType = types[0];
            remoteType = types[1];
        } catch (RuntimeException error) {
            close();
            throw error;
        }
        // 断线期间的旧事件：有效但丢弃，不缓存、不计费、不恢复。
        String localKey = key(local), remoteKey = key(remote);
        boolean localKnown = announced.get(0).contains(localKey);
        boolean remoteKnown = announced.get(1).contains(remoteKey);
        require(localKnown || PRFLX.equals(localType), "unannounced-candidate");
        require(remoteKnown || PRFLX.equals(remoteType), "unannounced-candidate");
        if (!ready) return;
        boolean localNew = !localKnown && PRFLX.equals(localType);
        boolean remoteNew = !remoteKnown && PRFLX.equals(remoteType);
        require(!localNew || totals[0] < DirectICE.MAX_SDP_CANDIDATES, "too-many-candidates");
        require(!remoteNew || totals[1] < DirectICE.MAX_SDP_CANDIDATES, "too-many-candidates");
        // 两侧都核验通过后才写入，避免只给一侧记账。
        if (localNew) {
            announced.get(0).add(localKey);
            totals[0]++;
        }
        if (remoteNew) {
            announced.get(1).add(remoteKey);
            totals[1]++;
        }
        direct = true;
    }

    synchronized boolean verifiedDirect() { return direct && !closed; }

    synchronized void pathLost() {
        direct = false;
        ready = false;
    }

    synchronized void close() {
        closed = true;
        direct = false;
        ready = false;
        for (Set<String> keys : announced) keys.clear();
    }

    /**
     * 候选在通过 DirectICE.checkCandidate 之后取五字段联合键。
     * 五个字段都不含 '|'，拼成的键没有歧义。
     */
    static String normalizedAddress(String value) {
        if (value.indexOf(':') < 0) return value.toLowerCase(java.util.Locale.ROOT);
        byte[] bytes = DirectICE.numericIPv6(value);
        if (bytes == null || bytes.length != 16) throw new DirectICE.Rejected("invalid-field");
        return java.util.Arrays.toString(bytes);
    }

    private static String key(String candidate) {
        String body = candidate.startsWith("candidate:") ? candidate.substring(10) : candidate;
        String[] tokens = body.split(" ", -1);
        return tokens[1] + '|' + tokens[2] + '|' + normalizedAddress(tokens[4]) + '|' + tokens[5] + '|' + tokens[7];
    }
}
