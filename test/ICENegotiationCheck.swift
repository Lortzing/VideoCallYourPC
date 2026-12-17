import Foundation

/// Synthetic candidates only: documentation addresses, no network, no devices.
@main struct ICENegotiationCheck {
    static func candidate(_ type: String = "host", component: String = "1", transport: String = "udp",
                          foundation: String = "1", priority: Int = 123,
                          address: String = "192.0.2.1", port: Int = 51000, base: String? = nil) -> String {
        var text = "candidate:\(foundation) \(component) \(transport) \(priority) \(address) \(port) typ \(type)"
        if let base { text += " raddr \(base) rport 51001" }
        return text
    }

    static let localHost = candidate()
    static let remoteHost = candidate(address: "192.0.2.2", port: 52000)
    static let localSrflx = candidate("srflx", foundation: "2", priority: 1686052607,
                                      address: "203.0.113.1", port: 40000, base: "192.0.2.1")
    static let remoteSrflx = candidate("srflx", foundation: "2", priority: 1686052607,
                                       address: "203.0.113.2", port: 40001, base: "192.0.2.2")
    static let localPrflx = candidate("prflx", foundation: "3", priority: 1845501695,
                                      address: "203.0.113.7", port: 40010, base: "192.0.2.1")
    static let remotePrflx = candidate("prflx", foundation: "3", priority: 1845501695,
                                       address: "203.0.113.8", port: 40011, base: "192.0.2.2")
    static let relay = candidate("relay", address: "203.0.113.9", port: 3478, base: "192.0.2.1")

    static func sdp(_ candidates: [String], extra: [String] = []) -> String {
        "v=0\r\n" + (candidates.map { "a=" + $0 } + extra).map { $0 + "\r\n" }.joined()
    }

    static func described(local: [String] = [localHost], remote: [String] = [remoteHost],
                          localExtra: [String] = [], remoteExtra: [String] = []) throws -> ICENegotiation {
        let gate = ICENegotiation()
        try gate.description(.local, sdp: sdp(local, extra: localExtra))
        try gate.description(.remote, sdp: sdp(remote, extra: remoteExtra))
        return gate
    }

    static func expect(_ value: Int, _ expected: Int) {
        precondition(value == expected, "total \(value), expected \(expected)")
    }

    /// The announced total of a side, read through the existing trickle return value.
    static func total(_ gate: ICENegotiation, _ side: ICENegotiation.Side) throws -> Int {
        try gate.trickle(side, candidates: [])
    }

    // MARK: - Rejection and privacy

    static func strings(in value: Any, depth: Int = 0) -> [String] {
        guard depth < 8 else { return [] }
        var found: [String] = []
        if let text = value as? String { found.append(text) }
        for child in Mirror(reflecting: value).children {
            found += strings(in: child.value, depth: depth + 1)
        }
        return found
    }

    static let secrets = ["192.0.2", "203.0.113", "2001:db8", "51000", "51001", "52000",
                          "40000", "40001", "40010", "40011", "3478", "example.test",
                          "candidate:", "udp", "tcp", "host", "srflx", "prflx"]

    /// True when the gate still holds any candidate content in memory.
    static func retains(_ gate: ICENegotiation) -> Bool {
        strings(in: gate).contains { text in secrets.contains { text.contains($0) } }
    }

    /// Every rejection closes the whole round, exposes no input and leaves nothing behind.
    static func reject(_ gate: ICENegotiation, _ label: String, _ operation: () throws -> Void) {
        do {
            try operation()
            fatalError("accepted invalid operation: \(label)")
        } catch {
            for text in [String(describing: error), String(reflecting: error)] {
                precondition(!secrets.contains { text.contains($0) }, "error exposes input: \(label)")
            }
        }
        precondition(!gate.verifiedDirect, label)
        do { try gate.description(.local, sdp: "v=0"); fatalError("reopened: \(label)") }
        catch ICENegotiation.Failure.closed {}
        catch { fatalError("not closed: \(label)") }
        gate.pathReady()
        precondition(!gate.verifiedDirect, label)
        precondition(!retains(gate), "closed gate still remembers candidates: \(label)")
    }

    static func accepts(_ gate: ICENegotiation, _ label: String,
                        local: String, remote: String) throws {
        try gate.selected(local: local, remote: remote)
        precondition(gate.verifiedDirect, label)
    }

    // MARK: - Checks

    /// pathReady is required initially and after every pathLost; a selected pair
    /// that arrives without it is not cached and does not restore the path.
    static func readiness() throws {
        let gate = try described()
        precondition(!gate.verifiedDirect)
        try gate.selected(local: localHost, remote: remoteHost)
        precondition(!gate.verifiedDirect)
        gate.pathReady()
        precondition(!gate.verifiedDirect)
        try accepts(gate, "first pair after pathReady", local: localHost, remote: remoteHost)

        gate.pathLost()
        precondition(!gate.verifiedDirect)
        try gate.selected(local: localHost, remote: remoteHost)
        precondition(!gate.verifiedDirect)
        gate.pathReady()
        precondition(!gate.verifiedDirect)
        try accepts(gate, "pair after recovery", local: localHost, remote: remoteHost)

        // pathReady is idempotent and does not by itself drop a live path.
        gate.pathReady()
        precondition(gate.verifiedDirect)
        gate.pathLost()
        gate.pathLost()
        precondition(!gate.verifiedDirect)
    }

    /// host and srflx must have been exchanged on the side that reports them and
    /// match on component, transport, address, port and type.
    static func announcements() throws {
        // Unannounced host or srflx on either side.
        for (label, local, remote) in [
            ("unannounced local host", candidate(port: 51001), remoteHost),
            ("unannounced remote host", localHost, candidate(address: "192.0.2.3", port: 52000)),
            ("unannounced local srflx", localSrflx, remoteHost),
            ("unannounced remote srflx", localHost, remoteSrflx),
            ("announced on the other side only", localHost, localHost),
        ] {
            let gate = try described()
            gate.pathReady()
            reject(gate, label) { try gate.selected(local: local, remote: remote) }
        }

        // Swapping the sides of announced candidates.
        let swapped = try described(local: [localHost, localSrflx], remote: [remoteHost, remoteSrflx])
        swapped.pathReady()
        reject(swapped, "sides swapped") { try swapped.selected(local: remoteHost, remote: localHost) }
        reject(swapped, "srflx sides swapped") { try swapped.selected(local: remoteSrflx, remote: localSrflx) }

        // One field changed at a time, against the same announced host.
        for (label, local) in [
            ("port changed", candidate(port: 51001)),
            ("component changed", candidate(component: "2")),
            ("transport changed", candidate(transport: "tcp")),
            ("type changed", candidate("srflx", base: "192.0.2.1")),
            ("address changed", candidate(address: "192.0.2.9")),
        ] {
            let gate = try described()
            gate.pathReady()
            reject(gate, label) { try gate.selected(local: local, remote: remoteHost) }
        }
        // Foundation and priority are not part of the match.
        let loose = try described()
        loose.pathReady()
        try accepts(loose, "foundation and priority differ",
                    local: candidate(foundation: "abc+/9", priority: 2122260223), remote: remoteHost)

        // srflx matches srflx.
        let mapped = try described(local: [localHost, localSrflx], remote: [remoteHost, remoteSrflx])
        mapped.pathReady()
        try accepts(mapped, "announced srflx pair",
                    local: candidate("srflx", foundation: "77", priority: 1, address: "203.0.113.1",
                                     port: 40000, base: "192.0.2.1"),
                    remote: remoteSrflx)

        // Candidates announced by trickle count as announced too.
        let trickled = try described()
        try trickled.trickle(.local, candidates: [localSrflx])
        try trickled.trickle(.remote, candidates: [remoteSrflx])
        trickled.pathReady()
        try accepts(trickled, "trickled srflx pair", local: localSrflx, remote: remoteSrflx)

        // Several candidates per side, different components and transports.
        let many = try described(
            local: [localHost, candidate(component: "2", port: 51002),
                    candidate(transport: "tcp", foundation: "4", port: 9), localSrflx],
            remote: [remoteHost, candidate(component: "2", address: "192.0.2.2", port: 52002),
                     candidate(transport: "tcp", foundation: "4", address: "192.0.2.2", port: 9),
                     remoteSrflx])
        many.pathReady()
        try accepts(many, "second component",
                    local: candidate(component: "2", port: 51002),
                    remote: candidate(component: "2", address: "192.0.2.2", port: 52002))
        try accepts(many, "tcp pair",
                    local: candidate(transport: "tcp", foundation: "4", port: 9),
                    remote: candidate(transport: "tcp", foundation: "4", address: "192.0.2.2", port: 9))

        // Addresses compare as addresses: IPv6 in any spelling, names in any case.
        let v6 = "2001:db8::1"
        let v4mapped = candidate(address: "::ffff:192.0.2.10", port: 53000)
        let named = candidate(address: "Phone.Example.Test", port: 53001)
        let forms = try described(local: [candidate(address: v6, port: 53000), v4mapped, named],
                                  remote: [candidate(address: "2001:0DB8:0:0:0:0:0:2", port: 53000)])
        forms.pathReady()
        try accepts(forms, "IPv6 spelling", local: candidate(address: "2001:0db8:0:0::1", port: 53000),
                    remote: candidate(address: "2001:db8::2", port: 53000))
        try accepts(forms, "IPv4-mapped spelling", local: candidate(address: "::FFFF:C000:20A", port: 53000),
                    remote: candidate(address: "2001:db8::2", port: 53000))
        try accepts(forms, "name case", local: candidate(address: "phone.example.test", port: 53001),
                    remote: candidate(address: "2001:db8::2", port: 53000))
        reject(forms, "other IPv6 address") {
            try forms.selected(local: candidate(address: "2001:db8::3", port: 53000),
                               remote: candidate(address: "2001:db8::2", port: 53000))
        }

        // A remote-candidates line carries no transport or type, so it does not
        // announce a candidate for selection; it still counts against the total.
        let listed = try described(remote: [candidate(address: "192.0.2.4", port: 52001)],
                                   remoteExtra: ["a=remote-candidates:1 192.0.2.2 52000"])
        expect(try total(listed, .remote), 2)
        listed.pathReady()
        reject(listed, "only in remote-candidates") {
            try listed.selected(local: localHost, remote: remoteHost)
        }

        // An announced prflx is charged when it is announced, not again when selected.
        let announced = try described(local: [localHost, localPrflx])
        expect(try total(announced, .local), 2)
        announced.pathReady()
        try accepts(announced, "announced prflx", local: localPrflx, remote: remoteHost)
        expect(try total(announced, .local), 2)
    }

    /// A prflx may be new; each new one is charged once against its own side.
    static func discovered() throws {
        let gate = try described()
        gate.pathReady()
        try accepts(gate, "new local prflx", local: localPrflx, remote: remoteHost)
        expect(try total(gate, .local), 2)
        expect(try total(gate, .remote), 1)
        try accepts(gate, "same prflx again", local: localPrflx, remote: remoteHost)
        try accepts(gate, "same prflx with another foundation",
                    local: candidate("prflx", foundation: "9", priority: 7, address: "203.0.113.7",
                                     port: 40010, base: "192.0.2.1"),
                    remote: remoteHost)
        expect(try total(gate, .local), 2)

        // The remote side is charged on its own total.
        try accepts(gate, "new remote prflx", local: localHost, remote: remotePrflx)
        expect(try total(gate, .local), 2)
        expect(try total(gate, .remote), 2)

        // A different port is a different candidate.
        let moved = candidate("prflx", address: "203.0.113.7", port: 40012, base: "192.0.2.1")
        try accepts(gate, "prflx on another port", local: moved, remote: remoteHost)
        expect(try total(gate, .local), 3)
        try accepts(gate, "prflx on another port again", local: moved, remote: remoteHost)
        expect(try total(gate, .local), 3)

        // One free slot left on each side: the prflx takes it.
        let nearlyFull = try described(local: Array(repeating: localHost, count: 63))
        nearlyFull.pathReady()
        try accepts(nearlyFull, "prflx takes the last slot", local: localPrflx, remote: remoteHost)
        expect(try total(nearlyFull, .local), 64)
        try accepts(nearlyFull, "prflx in the last slot again", local: localPrflx, remote: remoteHost)
        expect(try total(nearlyFull, .local), 64)
        reject(nearlyFull, "prflx beyond the total") { try nearlyFull.trickle(.local, candidates: [localHost]) }
        let full = try described(local: Array(repeating: localHost, count: 64))
        full.pathReady()
        reject(full, "prflx over a full side") { try full.selected(local: localPrflx, remote: remoteHost) }
        let fullRemote = try described(remote: Array(repeating: remoteHost, count: 64))
        fullRemote.pathReady()
        reject(fullRemote, "prflx over a full remote side") {
            try fullRemote.selected(local: localHost, remote: remotePrflx)
        }
    }

    /// While the path is lost a valid pair changes nothing; relay and illegal
    /// candidates still close the round.
    static func staleWhileDisconnected() throws {
        let gate = try described()
        gate.pathReady()
        try accepts(gate, "live pair", local: localHost, remote: remoteHost)
        gate.pathLost()
        expect(try total(gate, .local), 1)

        try gate.selected(local: localHost, remote: remoteHost)

        // A prflx in a stale event is neither charged nor remembered.
        try gate.selected(local: localPrflx, remote: remotePrflx)
        precondition(!gate.verifiedDirect)
        expect(try total(gate, .local), 1)
        expect(try total(gate, .remote), 1)

        // Recovery needs a new pair; the same prflx is then new and charged once.
        gate.pathReady()
        precondition(!gate.verifiedDirect)
        try accepts(gate, "pair after recovery", local: localPrflx, remote: remotePrflx)
        expect(try total(gate, .local), 2)
        expect(try total(gate, .remote), 2)
        try accepts(gate, "same pair again", local: localPrflx, remote: remotePrflx)
        expect(try total(gate, .local), 2)
        expect(try total(gate, .remote), 2)

        // A prflx discovered while disconnected, then selected while live.
        let later = try described()
        later.pathReady()
        try accepts(later, "live pair", local: localHost, remote: remoteHost)
        later.pathLost()
        try later.selected(local: localPrflx, remote: remoteHost)
        expect(try total(later, .local), 1)
        later.pathReady()
        try accepts(later, "prflx after recovery", local: localPrflx, remote: remoteHost)
        expect(try total(later, .local), 2)

        // Rejections are not relaxed while disconnected.
        for (label, local, remote) in [
            ("relay while disconnected", localHost, relay),
            ("relay case while disconnected", localHost, candidate("RELAY", address: "203.0.113.9",
                                                                    port: 3478, base: "192.0.2.1")),
            ("unknown type while disconnected", localHost, candidate("foo")),
            ("nil while disconnected", localHost, nil),
            ("malformed while disconnected", localHost, "candidate:1 1 udp 123 192.0.2.2 typ host"),
            ("unannounced while disconnected", candidate(port: 51001), remoteHost),
        ] {
            let lost = try described()
            lost.pathReady()
            try accepts(lost, "live pair", local: localHost, remote: remoteHost)
            lost.pathLost()
            reject(lost, label) { try lost.selected(local: local, remote: remote) }
        }
        let incomplete = ICENegotiation()
        try incomplete.description(.local, sdp: sdp([localHost]))
        reject(incomplete, "incomplete while disconnected") {
            try incomplete.selected(local: localHost, remote: remoteHost)
        }
    }

    /// Ordering, limits and closing behave as before.
    static func closing() throws {
        let gate = try described()
        gate.pathReady()
        try accepts(gate, "live pair", local: localHost, remote: remoteHost)
        let a = try gate.trickle(.local, candidates: Array(repeating: localHost, count: 63))
        let b = try gate.trickle(.remote, candidates: Array(repeating: remoteHost, count: 63))
        precondition(a == 64 && b == 64)
        gate.pathLost()
        precondition(!gate.verifiedDirect)
        gate.pathReady()
        try accepts(gate, "pair after recovery", local: localHost, remote: remoteHost)
        reject(gate, "over the total") { try gate.trickle(.local, candidates: [localHost]) }

        let empty = ICENegotiation()
        reject(empty, "trickle without description") { try empty.trickle(.remote, candidates: []) }
        let early = ICENegotiation()
        reject(early, "selected without descriptions") { try early.selected(local: localHost, remote: remoteHost) }
        let duplicate = try described()
        reject(duplicate, "duplicate description") { try duplicate.description(.remote, sdp: "v=0") }
        let batch = try described()
        reject(batch, "relay in a trickle batch") { try batch.trickle(.local, candidates: [localHost, relay]) }
        let loose = try described()
        reject(loose, "candidate line in another spelling") {
            try loose.description(.remote, sdp: "v=0\r\ncandidate:" + remoteHost + "\r\n")
        }
        let notCandidate = try described()
        reject(notCandidate, "candidate with a line break") {
            try notCandidate.trickle(.remote, candidates: [remoteHost + "\r\na=" + relay])
        }

        for (label, local, remote) in [
            ("relay", localHost, relay),
            ("relay as local", relay, remoteHost),
            ("nil", localHost, nil),
            ("empty", "", remoteHost),
        ] {
            let ready = try described()
            ready.pathReady()
            reject(ready, label) { try ready.selected(local: local, remote: remote) }
            let unready = try described()
            reject(unready, label + " before pathReady") { try unready.selected(local: local, remote: remote) }
        }

        let ended = try described()
        ended.pathReady()
        try accepts(ended, "live pair", local: localHost, remote: remoteHost)
        ended.close()
        precondition(!ended.verifiedDirect)
        ended.pathReady()
        ended.pathLost()
        precondition(!ended.verifiedDirect)
        precondition(!retains(ended))
        reject(ended, "closed") { try ended.selected(local: localHost, remote: remoteHost) }
        do { try ended.trickle(.local, candidates: [localHost]); fatalError("reopened") }
        catch ICENegotiation.Failure.closed {}
        catch { fatalError("not closed") }
    }

    /// The gate keeps candidates only in its own memory and only while open.
    static func privacy() throws {
        let gate = try described(local: [localHost, localSrflx], remote: [remoteHost])
        try gate.trickle(.local, candidates: [localPrflx])
        precondition(retains(gate))
        gate.pathReady()
        try accepts(gate, "live pair", local: localPrflx, remote: remoteHost)
        precondition(retains(gate))

        // Rejection clears what was remembered, like close does.
        let rejected = try described(local: [localHost, localSrflx], remote: [remoteHost])
        rejected.pathReady()
        reject(rejected, "rejected pair") { try rejected.selected(local: localHost, remote: relay) }

        // A path loss keeps the exchange for the rest of the session.
        let lost = try described()
        lost.pathReady()
        try accepts(lost, "live pair", local: localHost, remote: remoteHost)
        lost.pathLost()
        precondition(retains(lost))
        lost.close()
        precondition(!retains(lost))

        // The fixed errors carry no input.
        for error in [DirectICEError.relayNotAllowed, DirectICEError.typeNotAllowed] {
            let text = String(describing: error) + String(reflecting: error)
            precondition(!secrets.contains { text.contains($0) })
        }
    }

    static func main() throws {
        try readiness()
        try announcements()
        try discovered()
        try staleWhileDisconnected()
        try closing()
        try privacy()
        print("Swift ICE negotiation checks passed")
    }
}
