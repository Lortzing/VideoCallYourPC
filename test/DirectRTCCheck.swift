import Foundation

/// Offline checks for native/DirectRTC.swift, mirroring rtc/android/DirectRTCCheck.java.
/// Synthetic candidates and documentation addresses only: no network, no
/// devices, no keychain, no UI, no SDK. The clock is injected.
@main struct DirectRTCCheck {
    // MARK: - Synthetic inputs

    static let host = "candidate:1 1 udp 123 192.0.2.1 51000 typ host"
    static let relay = "candidate:1 1 udp 123 192.0.2.1 51000 typ relay"
    static let prflx = "candidate:3 1 udp 1845501695 203.0.113.7 40010 typ prflx raddr 192.0.2.1 rport 51001"
    static let remoteHost = "candidate:1 1 udp 123 192.0.2.2 52000 typ host"

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var value: UInt64

        init(_ value: UInt64 = 1_000_000_000) { self.value = value }

        var now: UInt64 {
            lock.lock()
            defer { lock.unlock() }
            return value
        }

        func advance(_ nanoseconds: UInt64) {
            lock.lock()
            value &+= nanoseconds
            lock.unlock()
        }

        func step(to newValue: UInt64) {
            lock.lock()
            value = newValue
            lock.unlock()
        }
    }

    static func text(_ value: String) -> NSObject { value as NSString }

    static func number(_ value: Int) -> NSObject { NSNumber(value: value) }

    static func row(_ id: String, _ type: String, _ values: [String: NSObject]) -> DirectRTC.Statistics {
        DirectRTC.Statistics(id: id, type: type, values: values)
    }

    static func report(_ rows: DirectRTC.Statistics...) -> DirectRTC.StatisticsReport {
        var map: [String: DirectRTC.Statistics] = [:]
        for row in rows { map[row.id] = row }
        return DirectRTC.StatisticsReport(timestamp: 1, statistics: map)
    }

    /// A candidate row of a statistics report: `type` is the candidate type,
    /// `as` is the row's own type (`local-candidate` or `remote-candidate`).
    static func candidateRow(_ id: String, _ type: String, as rowType: String, proto: String = "udp",
                             address: NSObject = text("192.0.2.1"),
                             port: NSObject = number(51000)) -> DirectRTC.Statistics {
        row(id, rowType, ["protocol": text(proto), "address": address, "port": port,
                          "candidateType": text(type)])
    }

    static func transportRow(_ pair: String = "p") -> DirectRTC.Statistics {
        row("t", "transport", ["selectedCandidatePairId": text(pair)])
    }

    static func pairRow(state: String = "succeeded", local: String = "a",
                        remote: String = "b") -> DirectRTC.Statistics {
        row("p", "candidate-pair", ["state": text(state), "localCandidateId": text(local),
                                    "remoteCandidateId": text(remote)])
    }

    /// The report for a selected pair. Without explicit rows both candidates
    /// are the documentation host `192.0.2.1:51000` with the given types.
    static func pairReport(localType: String = "host", remoteType: String = "host",
                           local: DirectRTC.Statistics? = nil,
                           remote: DirectRTC.Statistics? = nil) -> DirectRTC.StatisticsReport {
        report(transportRow(), pairRow(),
               local ?? candidateRow("a", localType, as: "local-candidate"),
               remote ?? candidateRow("b", remoteType, as: "remote-candidate"))
    }

    static func good(_ remoteType: String = "host") -> DirectRTC.StatisticsReport {
        pairReport(remoteType: remoteType)
    }

    /// The report for the pair `prflx` (local) and `host` (remote).
    static func discoveredReport() -> DirectRTC.StatisticsReport {
        pairReport(local: candidateRow("a", "prflx", as: "local-candidate", address: text("203.0.113.7"), port: number(40010)),
                   remote: candidateRow("b", "host", as: "remote-candidate", address: text("192.0.2.1"), port: number(51000)))
    }

    static let v6 = "candidate:1 1 udp 123 2001:db8::1 51000 typ host"
    static let named = "candidate:1 1 udp 123 Phone.Example.Test 51000 typ host"

    static func selected(_ local: String, _ remote: String) throws -> DirectRTC {
        let rtc = DirectRTC()
        try rtc.description(.local, kind: .offer, sdp: "v=0")
        try rtc.description(.remote, kind: .answer, sdp: "v=0")
        try rtc.candidate(.local, local)
        try rtc.candidate(.remote, remote)
        rtc.state(.connected)
        try rtc.selected(local: local, remote: remote)
        return rtc
    }

    static func v6Ready() throws -> DirectRTC { try selected(v6, host) }

    static func namedReady() throws -> DirectRTC { try selected(named, host) }

    // MARK: - Helpers

    static func check(_ condition: Bool, _ label: String) {
        precondition(condition, label)
    }

    static let secrets = ["192.0.2", "203.0.113", "2001:db8", "51000", "52000", "40000",
                          "40010", "51001", "3478", "candidate:", "example.test", " typ ",
                          "udp", "tcp", "srflx", "prflx"]

    static let knownCodes = Set(DirectICEError.allCases.map(\.code) + [
        "invalid-description-order", "negotiation-closed", "duplicate-description",
        "missing-description", "incomplete-negotiation", "unannounced-candidate",
        "invalid-stun-endpoint", "invalid-stun-host",
    ])

    static func strings(in value: Any, depth: Int = 0) -> [String] {
        guard depth < 8 else { return [] }
        var found: [String] = []
        if let text = value as? String { found.append(text) }
        for child in Mirror(reflecting: value).children {
            found += strings(in: child.value, depth: depth + 1)
        }
        return found
    }

    /// True when the instance still holds any candidate content in memory.
    static func retains(_ rtc: DirectRTC) -> Bool {
        strings(in: rtc).contains { text in secrets.contains { text.contains($0) } }
    }

    /// The operation must be rejected with exactly this code, and the error
    /// must not carry any input.
    static func rejects(_ code: String, _ label: String, _ operation: () throws -> Void) {
        do {
            try operation()
            fatalError("accepted: \(label)")
        } catch let error as DirectRTC.Rejected {
            check(error.code == code, "\(label): \(error.code)")
            check(knownCodes.contains(error.code), "\(label): unknown code")
            for text in [String(describing: error), String(reflecting: error)] + strings(in: error) {
                check(!secrets.contains { text.contains($0) }, "error exposes input: \(label)")
            }
        } catch {
            fatalError("\(label): unexpected error type")
        }
    }

    static func ready(_ clock: Clock = Clock()) throws -> DirectRTC {
        let rtc = DirectRTC(clock: { clock.now })
        try rtc.description(.local, kind: .offer, sdp: "v=0")
        try rtc.description(.remote, kind: .answer, sdp: "v=0")
        try rtc.candidate(.local, host)
        try rtc.candidate(.remote, host)
        rtc.state(.connected)
        return rtc
    }

    /// One request, answered at once.
    static func current(_ rtc: DirectRTC, _ report: DirectRTC.StatisticsReport? = good()) -> Bool {
        var result = false
        rtc.statsCheck { result = $0 }(report)
        return result
    }

    /// A rejected event terminated the generation: nothing opens it again.
    static func dead(_ rtc: DirectRTC, _ label: String) {
        check(!current(rtc), label)
        rejects("negotiation-closed", label) { try rtc.candidate(.local, host) }
        rtc.state(.connected)
        rejects("negotiation-closed", label) { try rtc.selected(local: host, remote: host) }
        check(!current(rtc), label)
    }

    static func mismatch(_ label: String, _ make: () -> DirectRTC.StatisticsReport?) throws {
        let rtc = try ready()
        try rtc.selected(local: host, remote: host)
        check(!current(rtc, make()), label)
        rejects("negotiation-closed", label) { try rtc.selected(local: host, remote: host) }
    }

    static func accepts(_ label: String, _ report: DirectRTC.StatisticsReport) throws {
        let rtc = try ready()
        try rtc.selected(local: host, remote: host)
        check(current(rtc, report), label)
    }

    // MARK: - Configuration

    static func configuration() throws {
        let configured = try DirectRTC.stunEndpoint("stun:stun.example.test:3478")
        check(configured.host == "stun.example.test" && configured.port == 3478, "packaged STUN")
        check((try? DirectRTC.stunEndpoint(nil))?.host == nil, "no default STUN")
        for value in ["stun:s.test:0","turn:s.test:3478","stun:s.test:080","stun:s.test:80/path",
                      "stun:s.local:80","stun:127.0.0.1:80","stun:s.test:65536","stun:S.test:80"] {
            check((try? DirectRTC.stunEndpoint(value)) == nil, "invalid packaged STUN")
        }
        check(try DirectRTC.configuration().iceServers.isEmpty, "no endpoint")
        check(try DirectRTC.configuration(stunHost: nil, port: 0).iceServers.isEmpty, "nil endpoint")
        let config = try DirectRTC.configuration(stunHost: "stun.example.test", port: 3478)
        check(config.iceServers.count == 1, "one server")
        check(config.iceServers[0].urls == ["stun:stun.example.test:3478"], "stun url")

        for (host, port, url) in [
            ("STUN.Example.TEST", 1, "stun:STUN.Example.TEST:1"),
            ("a-b.c-d.test", 65535, "stun:a-b.c-d.test:65535"),
            (String(repeating: "a", count: 63) + ".test", 3478,
             "stun:" + String(repeating: "a", count: 63) + ".test:3478"),
        ] {
            let server = try DirectRTC.configuration(stunHost: host, port: port).iceServers
            check(server.count == 1 && server[0].urls == [url], "accepted host \(host)")
        }

        // Not a plain DNS name: schemes, credentials, queries, ports, line
        // breaks, empty labels and numeric addresses.
        for value in ["turn:evil.test", "turns:evil.test", "a@evil.test", "a.test?transport=tcp",
                      "a.test\n", "a.test:123", "bad..test", "127.0.0.1", "", ".", "a.test.",
                      "localhost", "a.b", "1.2.3.4", "a.1", "a.test1", "a.-test", "a.test-",
                      "a.test ", " a.test", "a..b.test", "a.test\r\n", "stun:a.test",
                      "a.test/path", "a.test#x", "a_evil.test", "a.test%00",
                      String(repeating: "a", count: 64) + ".test", "a." + String(repeating: "b", count: 64),
                      "测试.test", "a.t\u{00e9}st"] {
            rejects("invalid-stun-host", "stun host") {
                _ = try DirectRTC.configuration(stunHost: value, port: 3478)
            }
        }
        for (host, port) in [
            (String?.some("stun.example.test"), 0),
            (String?.some("stun.example.test"), 65536),
            (String?.some("stun.example.test"), -1),
            (String?.some("stun.example.test"), Int.max),
            (String?.none, 3478),
            (String?.some(String(repeating: "a", count: 254)), 3478),
        ] {
            rejects("invalid-stun-endpoint", "stun endpoint") {
                _ = try DirectRTC.configuration(stunHost: host, port: port)
            }
        }
        rejects("invalid-stun-host", "single 253-byte label") {
            _ = try DirectRTC.configuration(stunHost: String(repeating: "a", count: 253), port: 3478)
        }
    }

    // MARK: - Description order

    static func descriptionOrder() throws {
        // Only an offer may come first, from either side.
        for side in [ICENegotiation.Side.local, .remote] {
            for kind in DirectRTC.DescriptionKind.allCases where kind != .offer {
                let label = "first \(kind.rawValue) from \(side)"
                let rtc = DirectRTC()
                rejects("invalid-description-order", label) {
                    try rtc.description(side, kind: kind, sdp: "v=0")
                }
                dead(rtc, label)
            }
        }

        // The answer must come from the other side.
        let wrong: [(String, ICENegotiation.Side, DirectRTC.DescriptionKind,
                     ICENegotiation.Side, DirectRTC.DescriptionKind)] = [
            ("offer then offer", .local, .offer, .local, .offer),
            ("offer then offer from the other side", .local, .offer, .remote, .offer),
            ("offer then answer from the same side", .local, .offer, .local, .answer),
            ("remote offer then answer from remote", .remote, .offer, .remote, .answer),
            ("offer then pranswer", .local, .offer, .remote, .pranswer),
            ("offer then rollback", .remote, .offer, .local, .rollback),
        ]
        for (label, firstSide, firstKind, secondSide, secondKind) in wrong {
            let rtc = DirectRTC()
            try rtc.description(firstSide, kind: firstKind, sdp: "v=0")
            rejects("invalid-description-order", label) {
                try rtc.description(secondSide, kind: secondKind, sdp: "v=0")
            }
            dead(rtc, label)
        }

        // Both orders of the sides are valid.
        for (offerSide, answerSide) in [(ICENegotiation.Side.local, ICENegotiation.Side.remote),
                                        (.remote, .local)] {
            let rtc = DirectRTC()
            try rtc.description(offerSide, kind: .offer, sdp: "v=0")
            try rtc.description(answerSide, kind: .answer, sdp: "v=0")
            // A third description from the offering side is out of order.
            rejects("invalid-description-order", "third from the offerer") {
                try rtc.description(offerSide, kind: .answer, sdp: "v=0")
            }
            dead(rtc, "third from the offerer")
        }

        // A third description from the answering side is in order but a
        // duplicate, and the policy still rejects it.
        let rtc = DirectRTC()
        try rtc.description(.local, kind: .offer, sdp: "v=0")
        try rtc.description(.remote, kind: .answer, sdp: "v=0")
        rejects("duplicate-description", "third from the answerer") {
            try rtc.description(.remote, kind: .answer, sdp: "v=0")
        }
        dead(rtc, "third from the answerer")

        // A description whose SDP the policy refuses also ends the generation.
        let broken = DirectRTC()
        rejects("invalid-character", "sdp with a control character") {
            try broken.description(.local, kind: .offer, sdp: "v=0\u{0}")
        }
        dead(broken, "sdp with a control character")
    }

    // MARK: - Candidates and selection

    static func candidates() throws {
        let early = DirectRTC()
        rejects("missing-description", "candidate before description") {
            try early.candidate(.local, host)
        }
        dead(early, "candidate before description")

        for (label, value, code) in [
            ("nil candidate", String?.none, "invalid-input"),
            ("empty candidate", String?.some(""), "invalid-input"),
            ("relay candidate", String?.some(relay), "relay-not-allowed"),
            ("line break", String?.some("candidate:1 1 udp 123 192.0.2.1 51000 typ host\n"), "line-break"),
            ("unknown attribute", String?.some(host + " budget 1"), "unknown-attribute"),
            ("truncated", String?.some("candidate:1 1 udp 123 192.0.2.1 51000 typ"), "invalid-structure"),
            ("sdp line in a trickle", String?.some("a=" + host), "invalid-field"),
        ] {
            let rtc = DirectRTC()
            try rtc.description(.local, kind: .offer, sdp: "v=0")
            try rtc.description(.remote, kind: .answer, sdp: "v=0")
            rejects(code, label) { try rtc.candidate(.local, value) }
            dead(rtc, label)
        }

        // Selection needs both descriptions.
        let half = DirectRTC()
        try half.description(.local, kind: .offer, sdp: "v=0")
        half.state(.connected)
        rejects("incomplete-negotiation", "selected with one description") {
            try half.selected(local: host, remote: host)
        }
        dead(half, "selected with one description")

        for (label, local, remote, code) in [
            ("nil local", String?.none, String?.some(host), "invalid-input"),
            ("nil remote", String?.some(host), String?.none, "invalid-input"),
            ("relay remote", String?.some(host), String?.some(relay), "relay-not-allowed"),
            ("relay local", String?.some(relay), String?.some(host), "relay-not-allowed"),
            ("unannounced local", String?.some(remoteHost), String?.some(host), "unannounced-candidate"),
            ("unannounced remote", String?.some(host), String?.some(remoteHost), "unannounced-candidate"),
        ] {
            let rtc = try ready()
            rejects(code, label) { try rtc.selected(local: local, remote: remote) }
            check(rtc.recovery == .ended, "outer gate sealed on invalid selection")
            dead(rtc, label)
        }

        let reselection = try ready()
        try reselection.selected(local: host, remote: host)
        let before = reselection.selectionGeneration
        check(current(reselection), "initial selection proof")
        try reselection.selected(local: host, remote: host)
        check(before != reselection.selectionGeneration && !reselection.enableRecovery(), "stale selection proof rejected")
        check(current(reselection) && reselection.enableRecovery(), "fresh selection proof accepted")

        // A candidate announced on one side only cannot be used on the other.
        let oneSided = DirectRTC()
        try oneSided.description(.local, kind: .offer, sdp: "v=0")
        try oneSided.description(.remote, kind: .answer, sdp: "v=0")
        try oneSided.candidate(.local, host)
        oneSided.state(.connected)
        rejects("unannounced-candidate", "announced on one side") {
            try oneSided.selected(local: host, remote: host)
        }
        dead(oneSided, "announced on one side")
    }

    // MARK: - Connection and selection events

    static func mediaRecovery() throws {
        for expires in [false,true] {
            let clock = Clock(), rtc = try ready(clock)
            try rtc.selected(local: host, remote: host)
            check(current(rtc) && rtc.enableRecovery(), "verified handoff arms recovery")
            let old = rtc.statsCheck { check(!$0, "old statistics invalidated") }
            let oldPath = rtc.pathGeneration
            rtc.state(.disconnected)
            clock.advance(6_000_000_000)
            rtc.state(.checking)
            rtc.state(.disconnected)
            check(rtc.recovery == .waiting && rtc.pathGeneration == oldPath + 1, "repeated loss")
            clock.advance(expires ? 2_000_000_000 : 1_999_999_999)
            rtc.state(.connected)
            old(good())
            if expires {
                check(rtc.recovery == .ended && !rtc.finishRecovery(), "fixed eight-second deadline")
                rtc.state(.completed)
                check(rtc.recovery == .ended, "late completion remains closed")
            } else {
                check(rtc.recovery == .checking && !rtc.finishRecovery(), "connected requires proof")
                try rtc.selected(local: host, remote: host)
                check(!rtc.finishRecovery(), "selection alone is insufficient")
                check(current(rtc) && rtc.finishRecovery() && rtc.recovery == .normal, "fresh stats restore")
                check(oldPath != rtc.pathGeneration, "in-flight stats must retry after a full recovery")
                rtc.state(.disconnected)
                clock.step(to: 0)
                check(rtc.recovery == .ended, "clock rollback closes")
            }
        }
    }

    static func events() throws {
        let rtc = try ready()
        check(!current(rtc), "not direct before a selected pair")
        try rtc.selected(local: host, remote: host)
        check(current(rtc), "verified pair")

        // A check that was already outstanding when the path dropped.
        let old = rtc.statsCheck { check(!$0, "stale after disconnect") }
        rtc.state(.disconnected)
        check(!current(rtc), "disconnected")
        try rtc.selected(local: host, remote: host)
        check(!current(rtc), "pair selected while disconnected")
        rtc.state(.connected)
        check(!current(rtc), "reconnected without a new pair")
        try rtc.selected(local: host, remote: host)
        old(good())
        check(current(rtc), "verified pair after recovery")

        var relayResult = true
        rtc.statsCheck { relayResult = $0 }(good("relay"))
        check(!relayResult, "statistics contradicting the verified pair")
        rejects("negotiation-closed", "closed after contradicting statistics") {
            try rtc.selected(local: host, remote: host)
        }

        // Relay on the other side of the exchange, in both description orders.
        for (offerSide, answerSide) in [(ICENegotiation.Side.local, ICENegotiation.Side.remote),
                                        (.remote, .local)] {
            let other = DirectRTC()
            try other.description(offerSide, kind: .offer, sdp: "v=0")
            try other.description(answerSide, kind: .answer, sdp: "v=0")
            try other.candidate(offerSide, host)
            try other.candidate(answerSide, host)
            other.state(.connected)
            rejects("relay-not-allowed", "relay pair") {
                try other.selected(local: host, remote: relay)
            }
            dead(other, "relay pair")
        }

        // Every non-connected state drops the proof; completed counts as connected.
        for state in DirectRTC.IceConnectionState.allCases {
            let rtc = try ready()
            try rtc.selected(local: host, remote: host)
            rtc.state(state)
            switch state {
            case .connected, .completed:
                check(current(rtc), "still direct in \(state)")
            case .failed, .closed:
                check(!current(rtc), "ended in \(state)")
                rejects("negotiation-closed", "selected after \(state)") {
                    try rtc.selected(local: host, remote: host)
                }
            case .new, .checking, .disconnected:
                check(!current(rtc), "not direct in \(state)")
                // The generation survives: reconnect and select again.
                rtc.state(.connected)
                try rtc.selected(local: host, remote: host)
                check(current(rtc), "recovered from \(state)")
            }
        }
    }

    // MARK: - Statistics reports

    static func reports() throws {
        try accepts("baseline", good())
        try accepts("port as text", pairReport(local: candidateRow("a", "host", as: "local-candidate", port: text("51000"))))
        try accepts("port as Int32", pairReport(local: candidateRow("a", "host", as: "local-candidate", port: NSNumber(value: Int32(51000)))))
        try accepts("port as Int64", pairReport(local: candidateRow("a", "host", as: "local-candidate", port: NSNumber(value: Int64(51000)))))
        try accepts("port as UInt16", pairReport(local: candidateRow("a", "host", as: "local-candidate", port: NSNumber(value: UInt16(51000)))))
        try accepts("port as UInt64", pairReport(local: candidateRow("a", "host", as: "local-candidate", port: NSNumber(value: UInt64(51000)))))
        try accepts("address under ip", pairReport(local: row("a", "local-candidate", [
            "protocol": text("udp"), "ip": text("192.0.2.1"), "port": number(51000),
            "candidateType": text("host"),
        ])))
        try accepts("address wins over ip", pairReport(local: row("a", "local-candidate", [
            "protocol": text("udp"), "address": text("192.0.2.1"), "ip": text("192.0.2.9"),
            "port": number(51000), "candidateType": text("host"),
        ])))
        try accepts("other rows present", report(
            transportRow(), pairRow(), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"),
            row("d", "data-channel", ["state": text("open")]),
            row("i", "inbound-rtp", ["bytesReceived": number(12)]),
            row("s", "stream", ["id": text("s")])))

        // Exactly one transport.
        try mismatch("two transports") {
            report(transportRow(), row("t2", "transport", ["selectedCandidatePairId": text("q")]),
                   pairRow(), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("two transports, same pair") {
            report(transportRow(), row("t2", "transport", ["selectedCandidatePairId": text("p")]),
                   pairRow(), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("no transport") {
            report(pairRow(), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("empty report") { DirectRTC.StatisticsReport(statistics: [:]) }

        // The selected pair.
        try mismatch("pair in progress") {
            report(transportRow(), pairRow(state: "in-progress"), candidateRow("a", "host", as: "local-candidate"),
                   candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair failed") { report(transportRow(), pairRow(state: "failed"), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate")) }
        try mismatch("pair state missing") {
            report(transportRow(), row("p", "candidate-pair", ["localCandidateId": text("a"), "remoteCandidateId": text("b")]),
                   candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair state as a number") {
            report(transportRow(), row("p", "candidate-pair", ["state": number(1), "localCandidateId": text("a"), "remoteCandidateId": text("b")]),
                   candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair id missing") {
            report(transportRow(), row("p", "candidate-pair", ["state": text("succeeded")]),
                   candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair id as a number") {
            report(transportRow(), row("p", "candidate-pair", ["state": text("succeeded"), "localCandidateId": text("a"), "remoteCandidateId": number(1)]),
                   candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair row absent") { report(transportRow(), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate")) }
        try mismatch("pair row of another type") {
            report(transportRow(), row("p", "remote-candidate", ["state": text("succeeded"), "localCandidateId": text("a"), "remoteCandidateId": text("b")]),
                   candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("pair row id differs from its key") {
            DirectRTC.StatisticsReport(statistics: [
                "t": transportRow(),
                "p": row("q", "candidate-pair", ["state": text("succeeded"), "localCandidateId": text("a"), "remoteCandidateId": text("b")]),
                "a": candidateRow("a", "host", as: "local-candidate"), "b": candidateRow("b", "host", as: "remote-candidate"),
            ])
        }
        try mismatch("local id names a remote candidate") {
            report(transportRow(), pairRow(local: "b"), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("remote id names a local candidate") {
            report(transportRow(), pairRow(remote: "a"), candidateRow("a", "host", as: "local-candidate"), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("local candidate row absent") {
            report(transportRow(), pairRow(), candidateRow("b", "host", as: "remote-candidate"))
        }
        try mismatch("remote candidate row absent") {
            report(transportRow(), pairRow(), candidateRow("a", "host", as: "local-candidate"))
        }
        try mismatch("candidate row id differs from its key") {
            DirectRTC.StatisticsReport(statistics: [
                "t": transportRow(), "p": pairRow(),
                "a": candidateRow("x", "host", as: "local-candidate"), "b": candidateRow("b", "host", as: "remote-candidate"),
            ])
        }

        // Endpoints, one field at a time, on each side.
        let cases: [(String, [String: NSObject])] = [
            ("port", ["port": number(51001)]),
            ("port with a leading zero", ["port": text("051000")]),
            ("port as a fraction", ["port": NSNumber(value: 51000.5)]),
            ("port as a whole double", ["port": NSNumber(value: 51000.0)]),
            ("port as a boolean", ["port": NSNumber(value: true)]),
            ("port negative", ["port": number(-51000)]),
            ("port missing", ["port": NSNull()]),
            ("protocol", ["protocol": text("tcp")]),
            ("protocol missing", ["protocol": NSNull()]),
            ("protocol as a number", ["protocol": number(17)]),
            ("address", ["address": text("192.0.2.9")]),
            ("address missing", ["address": NSNull()]),
            ("address as a number", ["address": number(1)]),
            ("address too long", ["address": text(String(repeating: "a", count: 254))]),
            ("address not an address", ["address": text("192.0.2.256")]),
            ("type", ["candidateType": text("srflx")]),
            ("type relay", ["candidateType": text("relay")]),
            ("type missing", ["candidateType": NSNull()]),
        ]
        for (label, values) in cases {
            var changed: [String: NSObject] = ["protocol": text("udp"), "address": text("192.0.2.1"),
                                               "port": number(51000), "candidateType": text("host")]
            for (key, value) in values { changed[key] = value }
            try mismatch("local \(label)") {
                pairReport(local: DirectRTC.Statistics(id: "a", type: "local-candidate", values: changed))
            }
            try mismatch("remote \(label)") {
                pairReport(remote: DirectRTC.Statistics(id: "b", type: "remote-candidate", values: changed))
            }
        }
        try mismatch("nil report") { nil }

        // A prflx pair the connectivity check discovered: accepted once the
        // path is ready, and only the statistics for that pair prove it.
        let rtc = try ready()
        try rtc.selected(local: host, remote: host)
        check(current(rtc, good()), "host pair")
        try rtc.selected(local: prflx, remote: host)
        check(current(rtc, discoveredReport()), "prflx pair")
        check(!current(rtc, good()), "statistics of the previous pair")
        rejects("negotiation-closed", "after statistics of the previous pair") {
            try rtc.selected(local: prflx, remote: host)
        }

        // Addresses compare as addresses: IPv6 in any spelling, names in any case.
        for address in ["2001:db8::1", "2001:0DB8:0:0:0:0:0:1", "2001:db8:0:0:0:0:0:0001"] {
            let rtc = try v6Ready()
            check(current(rtc, pairReport(local: candidateRow("a", "host", as: "local-candidate", address: text(address)))),
                  "IPv6 spelling \(address)")
        }
        for address in ["2001:db8::2", "2001:db8:::1", "2001:db8::1%en0", "192.0.2.1"] {
            let rtc = try v6Ready()
            check(!current(rtc, pairReport(local: candidateRow("a", "host", as: "local-candidate", address: text(address)))),
                  "IPv6 mismatch \(address)")
            rejects("negotiation-closed", "IPv6 mismatch \(address)") {
                try rtc.selected(local: v6, remote: host)
            }
        }

        let namedRtc = try namedReady()
        check(current(namedRtc, pairReport(local: candidateRow("a", "host", as: "local-candidate", address: text("phone.example.test")))),
              "name in another case")
        check(!current(namedRtc, pairReport(local: candidateRow("a", "host", as: "local-candidate", address: text("other.example.test")))),
              "another name")
    }

    // MARK: - Expiry, generations and ordering

    static func timing() throws {
        // The answer must arrive inside the window, counted from the request.
        let clock = Clock()
        let inside = try ready(clock)
        try inside.selected(local: host, remote: host)
        let fresh = inside.statsCheck { check($0, "inside the window") }
        clock.advance(1_999_999_999)
        fresh(good())
        check(current(inside), "still usable after an answer in time")

        let atWindow = try ready(clock)
        try atWindow.selected(local: host, remote: host)
        let exact = atWindow.statsCheck { check(!$0, "exactly at the window") }
        clock.advance(2_000_000_000)
        exact(good())
        rejects("negotiation-closed", "expired statistics") {
            try atWindow.selected(local: host, remote: host)
        }

        let expired = try ready(clock)
        try expired.selected(local: host, remote: host)
        let late = expired.statsCheck { check(!$0, "expired") }
        clock.advance(3_000_000_000)
        late(good())
        rejects("negotiation-closed", "expired statistics") {
            try expired.selected(local: host, remote: host)
        }

        // A clock that steps backwards cannot make a check look fresh.
        let backwards = try ready(clock)
        try backwards.selected(local: host, remote: host)
        let pending = backwards.statsCheck { check(!$0, "clock stepped back") }
        clock.step(to: clock.now &- 1)
        pending(good())
        rejects("negotiation-closed", "clock stepped back") {
            try backwards.selected(local: host, remote: host)
        }

        // A newer request supersedes an older one, whichever answers first.
        let ordered = try ready()
        try ordered.selected(local: host, remote: host)
        let first = ordered.statsCheck { check(!$0, "superseded") }
        var answers = 0
        let second = ordered.statsCheck { answers += 1; check($0 == (answers == 1), "newest answers once") }
        first(good())
        second(good())
        second(good())
        check(answers == 2, "every delivery is answered")

        // Events of a later generation make an outstanding request stale; the
        // generation itself stays usable.
        let stale = try ready()
        try stale.selected(local: host, remote: host)
        let beforeDrop = stale.statsCheck { check(!$0, "stale after a drop") }
        stale.state(.disconnected)
        beforeDrop(good())
        stale.state(.connected)
        try stale.selected(local: host, remote: host)
        check(current(stale), "usable after a stale answer")

        // A new selected pair supersedes the proof of the previous one.
        let pair = try ready()
        try pair.selected(local: host, remote: host)
        let beforeSwitch = pair.statsCheck { check(!$0, "stale after a new pair") }
        try pair.selected(local: prflx, remote: host)
        beforeSwitch(good())
        check(current(pair, discoveredReport()), "current pair after a stale answer")
        check(!current(pair, good()), "statistics of the superseded pair")
        rejects("negotiation-closed", "after statistics of the superseded pair") {
            try pair.selected(local: host, remote: host)
        }

        // Late events after the generation ended.
        let ended = try ready()
        try ended.selected(local: host, remote: host)
        ended.close()
        check(!current(ended), "closed")
        ended.state(.connected)
        ended.state(.completed)
        rejects("negotiation-closed", "selected after close") {
            try ended.selected(local: host, remote: host)
        }
        let lateAfterClose = ended.statsCheck { check(!$0, "late after close") }
        lateAfterClose(good())
        check(!current(ended), "still closed")
    }

    // MARK: - Privacy

    static func privacy() throws {
        let rtc = try ready()
        try rtc.selected(local: host, remote: host)
        check(retains(rtc), "the selected pair is remembered while it is current")
        rtc.close()
        check(!retains(rtc), "close forgets the selected pair")
    }

    // MARK: - Threads

    static func concurrency() throws {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0

            func add() {
                lock.lock()
                value += 1
                lock.unlock()
            }

            var count: Int {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
        }

        let rtc = try ready()
        try rtc.selected(local: host, remote: host)
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "direct-rtc-check", attributes: .concurrent)
        let deliveries = Counter()
        let falseDeliveries = Counter()
        for _ in 0..<200 {
            queue.async(group: group) {
                let handler = rtc.statsCheck { ok in
                    deliveries.add()
                    if !ok { falseDeliveries.add() }
                }
                try? rtc.selected(local: host, remote: host)
                rtc.state(.connected)
                handler(good())
            }
        }
        group.wait()
        check(deliveries.count == 200, "every request was answered once")

        rtc.close()
        let after = Counter()
        for _ in 0..<200 {
            queue.async(group: group) {
                rtc.statsCheck { if $0 { after.add() } }(good())
                rtc.state(.connected)
                try? rtc.selected(local: host, remote: host)
            }
        }
        group.wait()
        check(after.count == 0, "nothing is direct after close")
    }

    static func recovery() throws {
        let rtc = try ready()
        var accepted = false
        rtc.statsCheck(localCandidates:[host],remoteCandidates:[host]) { accepted = $0 }(good())
        check(accepted, "fresh stats identify an announced pair without an event")
        let late = rtc.statsCheck(localCandidates:[host],remoteCandidates:[host]) { accepted = $0 }
        rtc.state(.disconnected)
        rtc.state(.connected)
        late(good())
        check(!accepted && !current(rtc), "old stats cannot restore after reconnect")
        let missing = try ready()
        missing.statsCheck(localCandidates:[host],remoteCandidates:[remoteHost]) { accepted = $0 }(good())
        check(!accepted, "wrong endpoint")
        dead(missing,"mismatched stats close the generation")
        let unannounced = DirectRTC()
        try unannounced.description(.local,kind:.offer,sdp:"v=0")
        try unannounced.description(.remote,kind:.answer,sdp:"v=0")
        unannounced.state(.connected)
        unannounced.statsCheck(localCandidates:[host],remoteCandidates:[host]) { accepted = $0 }(good())
        check(!accepted,"supplying an unannounced candidate cannot create trust")
        let mapped = try ready()
        mapped.statsCheck(localCandidates:[prflx],remoteCandidates:[host]) { accepted = $0 }(discoveredReport())
        check(!accepted,"no implicit prflx from unverified input")
    }

    static func main() throws {
        let transient = "candidate:3 1 udp 1845501695 203.0.113.7 40010 typ prflx"
        let pair = try DirectICE.sdkPair(local:host,remote:transient)
        check(pair.remoteType == "prflx","SDK transient prflx")
        check((try? DirectICE.assertDirectCandidate(transient)) == nil,"wire base required")
        for invalid in [transient + " rport 0", transient + " raddr 192.0.2.1",
                        transient.replacingOccurrences(of:"prflx",with:"srflx")] {
            check((try? DirectICE.sdkPair(local:host,remote:invalid)) == nil,"incomplete base refused")
        }
        var recent = RecentInterfaces()
        let clock = ContinuousClock.now
        recent.remember(RecentInterfaces.tag(host)!, for: "one", at: clock)
        let fresh = host.replacingOccurrences(of: "51000", with: "51010")
        let original = "v=0\r\na=\(remoteHost)\r\na=mid:0\r\na=\(fresh)\r\n"
        let ordered = "v=0\r\na=\(fresh)\r\na=mid:0\r\na=\(remoteHost)\r\n"
        check(recent.preferred(original, for: "two", at: clock) == original, "pair isolation")
        check(recent.preferred(original, for: "one", at: clock) == ordered, "recent, fresh port")
        check(recent.preferred(remoteHost, for: "one", at: clock) == remoteHost, "no reinsertion")
        check(RecentInterfaces.tag(relay) == nil && RecentInterfaces.tag(transient) == nil, "no transient")
        check(recent.preferred(original, for: "one", at: clock + .seconds(600)) == original, "expired")
        try recovery()
        try configuration()
        try descriptionOrder()
        try candidates()
        try events()
        try mediaRecovery()
        try reports()
        try timing()
        try privacy()
        try concurrency()
        print("Apple DirectRTC configuration, event and synthetic statistics checks passed")
    }
}
