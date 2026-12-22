import Foundation

// Retain neither SDP nor reusable endpoints. Before signing a new local
// description, prefer the same interface *if the SDK gathered it again*.
// Keep the SDK's priorities and every candidate. ICE controls actual checks.
struct RecentInterfaces {
    private var entries = [String:(Int,ContinuousClock.Instant)]()
    static func tag(_ candidate: String) -> Int? {
        let fields = candidate.split(separator: " ")
        guard fields.count >= 8, fields[2].lowercased() == "udp",
              fields[6] == "typ", fields[7] == "host" || fields[7] == "srflx" else { return nil }
        var hash = Hasher()
        hash.combine(fields[7])
        hash.combine(fields[4].lowercased())
        return hash.finalize()
    }
    mutating func remember(_ tag: Int, for scope: String, at now: ContinuousClock.Instant = .now) {
        entries[scope] = (tag,now)
        if entries.count > 12, let oldest = entries.min(by: { $0.value.1 < $1.value.1 }) {
            entries[oldest.key] = nil
        }
    }
    mutating func preferred(_ sdp: String, for scope: String, at now: ContinuousClock.Instant = .now) -> String {
        entries = entries.filter { now >= $0.value.1 && now - $0.value.1 < .seconds(600) }
        guard let (tag,_) = entries[scope] else { return sdp }
        var lines = sdp.components(separatedBy: "\r\n")
        let slots = lines.indices.filter { lines[$0].hasPrefix("a=candidate:") }
        guard let first = slots.first, let match = slots.first(where: { Self.tag(lines[$0]) == tag }),
              first != match else { return sdp }
        let preferred = lines[match]
        var prior = lines[first]
        lines[first] = preferred
        for slot in slots.dropFirst() where slot <= match {
            swap(&prior, &lines[slot])
        }
        return lines.joined(separator: "\r\n")
    }
}

/// Optional N04 adapter: the policy around one WebRTC peer connection.
/// The host owns one instance per peer connection and feeds it the events the
/// SDK reports. A rejected event terminates this generation. Do not forward
/// it to WebRTC.
///
/// Pure Swift on purpose: no WebRTC SDK, no network, no DNS, no keychain, no
/// persistence, no UI. The host maps the SDK's types onto the small value
/// types below, so the same rules can be tested offline.
///
/// Statistics are modelled after `RTCStatisticsReport`: a dictionary of
/// records keyed by id, each record carrying its own `id`, `type` and `values`.
/// The host can map a report without reformatting it:
/// `StatisticsReport(timestamp: report.timestampUs, statistics: report.statistics.mapValues { Statistics(id: $0.id, type: $0.type, values: $0.values) })`.
/// There is deliberately no way to read a cached "direct" flag: the caller
/// only learns the answer of a fresh statistics check.
final class DirectRTC {
    // MARK: - SDK-shaped value types

    /// Session description kinds of `RTCSdpType`. Only offer and answer are
    /// accepted, in that order.
    enum DescriptionKind: String, Equatable, CaseIterable {
        case offer, pranswer, answer, rollback
    }

    /// `RTCIceConnectionState` in the order the SDK declares it.
    enum IceConnectionState: Equatable, CaseIterable {
        case new, checking, connected, completed, disconnected, failed, closed
    }

    /// One STUN server. `urls` never carries credentials or a TURN scheme.
    struct IceServer: Equatable {
        let urls: [String]
    }

    /// `RTCConfiguration` reduced to what this adapter builds: STUN only.
    struct Configuration: Equatable {
        let iceServers: [IceServer]
    }

    /// One row of a statistics report.
    struct Statistics {
        let id: String
        let type: String
        let values: [String: NSObject]

        init(id: String, type: String, values: [String: NSObject]) {
            self.id = id
            self.type = type
            self.values = values
        }
    }

    /// `RTCStatisticsReport`: the timestamp in microseconds and the rows by id.
    struct StatisticsReport {
        let timestamp: Int64
        let statistics: [String: Statistics]

        init(timestamp: Int64 = 0, statistics: [String: Statistics]) {
            self.timestamp = timestamp
            self.statistics = statistics
        }
    }

    /// Fixed rejection. The code comes from a closed set and there is no
    /// associated value, so no candidate text, address or SDP can reach it.
    struct Rejected: Error, Equatable, CustomStringConvertible {
        let code: String

        fileprivate init(_ code: String) { self.code = code }

        var message: String { "ice-policy: " + code }
        var description: String { message }
    }

    // MARK: - State

    private let lock = NSLock()
    private let gate = ICENegotiation()
    private let clock: () -> UInt64
    private let statsWindow: UInt64

    private var connected = false
    private var offerSide: ICENegotiation.Side?
    private var local: String?
    private var remote: String?
    private var revision: UInt64 = 0
    private var mediaActive = false
    private var sealed = false
    private var loss: UInt64?
    private var interruptions: UInt64 = 0
    var pathGeneration: UInt64 { lock.withLock { interruptions } }
    private var proof: UInt64?
    // Diagnostic labels only. They neither carry endpoints nor authorize media.
    var selectedTypes: [String] {
        lock.withLock {
            guard !sealed, connected, proof == revision, let local, let remote else { return [] }
            return [local,remote].compactMap { candidate in
                let parts = candidate.split(separator: " ")
                guard parts.count >= 8, ["host","prflx","srflx"].contains(parts[7]) else { return nil }
                return String(parts[7])
            }
        }
    }
    // Process-local hash, never a usable endpoint. Only a live SDK proof may seed it.
    var provedInterface: Int? {
        lock.withLock {
            guard !sealed, connected, proof == revision, let local else { return nil }
            return RecentInterfaces.tag(local)
        }
    }
    // A new selection invalidates an already completed sample, even when
    // ICE stayed connected and the delivery actor has not resumed yet.
    private var selections: UInt64 = 0
    var selectionGeneration: UInt64 { lock.withLock { selections } }

    enum Recovery: Equatable { case normal, waiting, checking, ended }

    // The deadline starts at the first SDK event, even if no frames arrive.
    // Neither a new selected pair nor a repeated disconnect resets it.
    private func recoveryLocked() -> Recovery {
        if sealed { return .ended }
        guard let loss else { return .normal }
        let now = clock()
        guard now >= loss, now - loss < 8_000_000_000 else {
            closeLocked()
            return .ended
        }
        return connected ? .checking : .waiting
    }

    var recovery: Recovery { lock.withLock { recoveryLocked() } }

    func enableRecovery() -> Bool {
        lock.withLock {
            guard !sealed, connected, proof == revision else { return false }
            mediaActive = true
            return true
        }
    }

    func finishRecovery() -> Bool {
        lock.withLock {
            guard recoveryLocked() == .checking, proof == revision else { return false }
            loss = nil
            return true
        }
    }

    /// - Parameters:
    ///   - clock: monotonic clock in nanoseconds. A clock that steps backwards
    ///     makes a check look expired, which is the safe direction.
    ///   - statsWindow: how long a statistics request may stay outstanding.
    init(clock: @escaping () -> UInt64 = { DispatchTime.now().uptimeNanoseconds },
         statsWindow: UInt64 = 2_000_000_000) {
        self.clock = clock
        self.statsWindow = statsWindow
    }

    // MARK: - Local configuration

    static func stunEndpoint(_ value: Any?) throws -> (host: String?, port: Int) {
        guard let value else { return (nil, 0) }
        guard let text = value as? String, text.utf8.count <= 264 else { throw Rejected("invalid-stun-endpoint") }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "stun", let port = Int(parts[2]), String(port) == parts[2]
        else { throw Rejected("invalid-stun-endpoint") }
        let host = String(parts[1])
        guard host == host.lowercased(), host != "home.arpa",
              ![".local", ".localhost", ".internal", ".home.arpa"].contains(where: host.hasSuffix)
        else { throw Rejected("invalid-stun-host") }
        _ = try configuration(stunHost: host, port: port)
        return (host, port)
    }

    /// Local configuration only. Accept a DNS name, never a URL or credentials.
    /// No endpoint at all means no ICE servers; anything else must be a plain
    /// host name and a port.
    static func configuration(stunHost: String? = nil, port: Int = 0) throws -> Configuration {
        if stunHost == nil && port == 0 { return Configuration(iceServers: []) }
        guard let stunHost, stunHost.utf8.count <= 253, port >= 1, port <= 65535 else {
            throw Rejected("invalid-stun-endpoint")
        }
        guard isStunHost(stunHost) else { throw Rejected("invalid-stun-host") }
        let server = IceServer(urls: ["stun:" + stunHost + ":" + String(port)])
        return Configuration(iceServers: [server])
    }

    /// At least two labels, an alphabetic top-level label of 2 to 63 letters,
    /// and every label `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?`.
    private static func isStunHost(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map { Array($0.utf8) }
        guard labels.count >= 2, let top = labels.last,
              top.count >= 2, top.count <= 63, top.allSatisfy(isLetter) else { return false }
        return labels.allSatisfy { label in
            guard let first = label.first, let last = label.last, label.count <= 63,
                  isAlphaNumeric(first), isAlphaNumeric(last) else { return false }
            return label.dropFirst().dropLast().allSatisfy { isAlphaNumeric($0) || $0 == 0x2d }
        }
    }

    private static func isLetter(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a)
    }

    private static func isDigit(_ byte: UInt8) -> Bool { byte >= 0x30 && byte <= 0x39 }

    private static func isAlphaNumeric(_ byte: UInt8) -> Bool { isLetter(byte) || isDigit(byte) }

    // MARK: - Events

    /// The first description must be an offer; the second must be the answer
    /// from the other side. Anything else closes the generation.
    func description(_ side: ICENegotiation.Side, kind: DescriptionKind, sdp: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let valid = offerSide == nil
            ? kind == .offer
            : (side != offerSide && kind == .answer)
        guard valid else {
            closeLocked()
            throw Rejected("invalid-description-order")
        }
        do {
            try gate.description(side, sdp: sdp)
            if offerSide == nil { offerSide = side }
        } catch {
            closeLocked()
            throw Rejected(Self.code(of: error))
        }
    }

    /// A trickled candidate, as the full candidate text of `RTCIceCandidate`.
    func candidate(_ side: ICENegotiation.Side, _ sdp: String?) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let sdp else {
            closeLocked()
            throw Rejected("invalid-input")
        }
        do {
            try gate.trickle(side, candidates: [sdp])
        } catch {
            closeLocked()
            throw Rejected(Self.code(of: error))
        }
    }

    /// The pair the SDK reports as selected. Every new event invalidates what
    /// the previous one proved, whether or not this one is accepted.
    func selected(local: String?, remote: String?) throws {
        lock.lock()
        defer { lock.unlock() }
        invalidateLocked()
        do {
            try gate.selected(local: local, remote: remote)
        } catch {
            closeLocked()
            throw Rejected(Self.code(of: error))
        }
        if connected, gate.verifiedDirect {
            self.local = local
            self.remote = remote
        }
    }

    /// `RTCPeerConnection.iceConnectionState`. A late `connected` after a
    /// closed or failed generation cannot reopen it: the gate stays sealed.
    func state(_ state: IceConnectionState) {
        lock.lock()
        defer { lock.unlock() }
        guard recoveryLocked() != .ended else { return }
        connected = state == .connected || state == .completed
        switch state {
        case .closed, .failed:
            closeLocked()
        case .connected, .completed:
            gate.pathReady()
        case .new, .checking, .disconnected:
            if mediaActive && loss == nil {
                loss = clock()
                interruptions &+= 1
            }
            invalidateLocked()
            gate.pathLost()
        }
    }

    /// Ends the generation and forgets the selected candidates.
    func close() {
        lock.lock()
        closeLocked()
        lock.unlock()
    }

    private func closeLocked() {
        sealed = true
        invalidateLocked()
        connected = false
        gate.close()
    }

    private func invalidateLocked() {
        selections &+= 1
        revision &+= 1
        local = nil
        remote = nil
    }

    // MARK: - Statistics

    /// Never expose a cached "direct" flag. Validate a fresh local statistics
    /// report on demand, even if a pair-change notification was missed.
    ///
    /// Create the callback before requesting statistics. Deliver the report to
    /// that callback so intervening path changes invalidate outstanding work.
    /// The result handler runs outside the lock once per delivery.
    func statsCheck(localCandidates: [String] = [], remoteCandidates: [String] = [],
                    _ result: @escaping (Bool) -> Void) -> (StatisticsReport?) -> Void {
        lock.lock()
        revision &+= 1
        let token = revision
        let startedConnected = connected
        lock.unlock()
        let start = clock()
        return { report in
            let now = self.clock()
            var ok = false
            self.lock.lock()
            if token == self.revision {
                self.revision &+= 1
                // A selected-pair event may precede the final local description.
                // Recover from fresh local stats only, never a queued event.
                if startedConnected, self.connected, self.local == nil,
                   now &- start < self.statsWindow,
                   !localCandidates.isEmpty, !remoteCandidates.isEmpty {
                    do {
                        guard localCandidates.count <= DirectICE.maxSDPCandidates,
                              remoteCandidates.count <= DirectICE.maxSDPCandidates,
                              let (left,right) = Self.selectedRows(report),
                              let a = localCandidates.first(where:{ Self.recoverable(left,$0) }),
                              let b = remoteCandidates.first(where:{ Self.recoverable(right,$0) })
                        else { throw Rejected("unverified-path") }
                        try self.gate.selected(local:a,remote:b)
                        self.local = a
                        self.remote = b
                    } catch {
                        #if RTC_PEER_LOOP
                        print("RTC failed to match selected rows to announced endpoints")
                        #endif
                        self.closeLocked()
                    }
                }
                if self.connected, let local = self.local, let remote = self.remote,
                   self.gate.verifiedDirect {
                    ok = (now &- start) < self.statsWindow
                        && Self.matches(report, local: local, remote: remote)
                    if !ok {
                        #if RTC_PEER_LOOP
                        if now &- start >= self.statsWindow { print("RTC statistics expired") }
                        else if let (left,right) = Self.selectedRows(report) {
                            print(Self.endpoint(left,local) ? "RTC remote selection mismatch" : "RTC local selection mismatch")
                            let announced = localCandidates.contains { Self.recoverable(left,$0) }
                                && remoteCandidates.contains { Self.recoverable(right,$0) }
                            print(announced ? "RTC alternate announced pair" : "RTC no matching announced pair")
                        } else { print("RTC selected rows unavailable") }
                        #endif
                        self.closeLocked()
                    }
                    else if self.recoveryLocked() == .ended { ok = false }
                    else { self.proof = self.revision }
                }
            }
            self.lock.unlock()
            result(ok)
        }
    }

    /// The prototype uses one bundled transport. Multiple or missing transports
    /// cannot prove which path is carrying the data channel.
    private static func matches(_ report: StatisticsReport?, local: String, remote: String) -> Bool {
        guard let (left,right) = selectedRows(report) else { return false }
        return endpoint(left,local) && endpoint(right,remote)
    }

    private static func selectedRows(_ report: StatisticsReport?) -> (Statistics,Statistics)? {
        guard let report else { return nil }
        let rows = report.statistics
        var transport: Statistics?
        for row in rows.values where row.type == "transport" {
            if transport != nil { return nil }
            transport = row
        }
        guard let transport else { return nil }
        guard let pair = linked(rows, transport, "selectedCandidatePairId", "candidate-pair"),
              pair.values["state"] as? String == "succeeded" else { return nil }
        guard let left = linked(rows,pair,"localCandidateId","local-candidate"),
              let right = linked(rows,pair,"remoteCandidateId","remote-candidate")
        else { return nil }
        return (left,right)
    }

    private static func linked(_ rows: [String: Statistics], _ parent: Statistics,
                               _ field: String, _ type: String) -> Statistics? {
        guard let id = parent.values[field] as? String, let row = rows[id],
              id == row.id, type == row.type else { return nil }
        return row
    }

    // Recovery is restricted to announced data-channel endpoints. A newly
    // discovered prflx still requires an actual SDK pair-change event.
    private static func recoverable(_ row: Statistics, _ candidate: String) -> Bool {
        guard candidate.utf8.count <= DirectICE.maxCandidateBytes,
              let type = row.values["candidateType"] as? String,
              type == "host" || type == "srflx",
              candidate.split(separator:" ").dropFirst().first == "1" else { return false }
        return endpoint(row,candidate)
    }

    /// The row must describe the candidate that was verified: same transport,
    /// address (compared in normalized form), port and type.
    private static func endpoint(_ row: Statistics?, _ candidate: String) -> Bool {
        guard let row else { return false }
        let fields = candidate.split(separator: " ", omittingEmptySubsequences: false)
        guard fields.count >= 8 else { return false }
        let values = row.values
        guard let address = (values["address"] ?? values["ip"]) as? String,
              address.utf8.count <= 253, let reported = ICENegotiation.canonicalAddress(address),
              let expected = ICENegotiation.canonicalAddress(String(fields[4])),
              String(fields[2]) == values["protocol"] as? String,
              String(fields[5]) == port(values["port"]),
              String(fields[7]) == values["candidateType"] as? String else { return false }
        return expected == reported
    }

    /// An integer port as the SDK reports it. Fractions, booleans and negative
    /// numbers cannot prove the port, so they fail closed.
    private static func port(_ value: NSObject?) -> String? {
        if let text = value as? String { return text }
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFNumberGetTypeID() else {
            return nil
        }
        switch String(cString: number.objCType) {
        case "c", "C", "s", "S", "i", "I", "l", "L", "q", "Q":
            guard number.int64Value >= 0 else { return nil }
            return String(number.uint64Value)
        default:
            return nil
        }
    }

    // MARK: - Errors

    /// The gate's failures as the fixed codes the other platforms use.
    private static func code(of error: Error) -> String {
        if let error = error as? DirectICEError { return error.code }
        if let failure = error as? ICENegotiation.Failure {
            switch failure {
            case .closed: return "negotiation-closed"
            case .duplicateDescription: return "duplicate-description"
            case .missingDescription: return "missing-description"
            case .incomplete: return "incomplete-negotiation"
            case .unannouncedCandidate: return "unannounced-candidate"
            }
        }
        return "unexpected-error"
    }
}

/// Every mutable field is guarded by `lock`, so the instance can be shared
/// with the SDK's callback queues.
extension DirectRTC: @unchecked Sendable {}
