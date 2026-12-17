import Foundation

/// One instance per authenticated ICE generation. Selection is local evidence
/// only. The host still needs a live channel and explicit media authorization.
///
/// State rules:
/// - A selected pair only becomes direct after `pathReady()`; initially and
///   after `pathLost()` the gate is not ready, and a valid `selected` in that
///   state is neither cached, charged nor able to restore the path.
/// - host and srflx candidates must have been exchanged on the side that
///   reports them (SDP or trickle) and match on component, transport,
///   address, port and type. Foundation and priority are not part of the match.
/// - prflx candidates may be discovered by the connectivity check, so they
///   need not be announced; each new one is charged once against that side's
///   64-candidate total.
/// - Every rejection closes the whole round and clears what was remembered.
final class ICENegotiation {
    enum Side { case local, remote }
    enum Failure: Error {
        case closed, duplicateDescription, missingDescription, incomplete, unannouncedCandidate
    }

    /// Identity of a candidate for pair matching. Deliberately excludes the
    /// foundation and the priority, which are not stable across generations.
    private struct CandidateKey: Hashable {
        let component: String
        let transport: String
        let address: String
        let port: String
        let type: String
    }

    private static let candidatePrefix = Array("candidate:".utf8)
    private static let sdpCandidatePrefix = Array("a=candidate:".utf8)

    private let lock = NSLock()
    private var totals: [Side:Int] = [:]
    private var announced: [Side: Set<CandidateKey>] = [:]
    private var closed = false
    private var direct = false
    private var ready = false

    var verifiedDirect: Bool {
        lock.lock()
        defer { lock.unlock() }
        return direct && !closed
    }

    private func seal() {
        closed = true
        direct = false
        ready = false
        totals.removeAll()
        announced.removeAll()
    }

    private func check<T>(_ operation: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw Failure.closed }
        do { return try operation() }
        catch {
            seal()
            throw error
        }
    }

    func description(_ side: Side, sdp: String) throws {
        try check {
            guard totals[side] == nil else { throw Failure.duplicateDescription }
            totals[side] = try DirectICE.countDirectSDP(sdp)
            announced[side] = Set(try Self.keys(inSDP: sdp))
        }
    }

    @discardableResult
    func trickle(_ side: Side, candidates: [String]) throws -> Int {
        try check {
            guard let prior = totals[side] else { throw Failure.missingDescription }
            guard candidates.count <= DirectICE.maxSDPCandidates - prior else {
                throw DirectICEError.tooManyCandidates
            }
            var keys: [CandidateKey] = []
            for value in candidates {
                let type = try DirectICE.assertDirectCandidate(value)
                keys.append(try Self.key(of: value, type: type))
            }
            totals[side] = prior + candidates.count
            announced[side, default: []].formUnion(keys)
            return prior + candidates.count
        }
    }

    func selected(local: String?, remote: String?) throws {
        try check {
            guard totals.count == 2 else { throw Failure.incomplete }
            guard let local, let remote else { throw DirectICEError.invalidInput }
            let pair = try DirectICE.assertDirectCandidatePair(local: local, remote: remote)
            try admit(.local, local, pair.localType)
            try admit(.remote, remote, pair.remoteType)
            guard ready else { return }
            direct = true
        }
    }

    /// The host calls this when the connection has succeeded. Without it a
    /// selected pair stays local evidence that does not make the path direct.
    /// A closed gate ignores it.
    func pathReady() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        ready = true
    }

    func pathLost() {
        lock.lock()
        ready = false
        direct = false
        lock.unlock()
    }

    func close() {
        lock.lock()
        seal()
        lock.unlock()
    }

    // MARK: - Selection

    /// The candidate must have been announced on this side, unless it is a
    /// prflx that the connectivity check discovered. A new prflx is charged
    /// once; while the path is not ready nothing is remembered or charged.
    private func admit(_ side: Side, _ text: String, _ type: String) throws {
        let key = try Self.key(of: text, type: type)
        if announced[side]?.contains(key) == true { return }
        guard type == "prflx" else { throw Failure.unannouncedCandidate }
        guard ready else { return }
        guard let total = totals[side], total < DirectICE.maxSDPCandidates else {
            throw DirectICEError.tooManyCandidates
        }
        totals[side] = total + 1
        announced[side, default: []].insert(key)
    }

    // MARK: - Candidate identity

    /// Extracts the matching identity from a candidate that DirectICE accepted.
    /// Anything unexpected fails closed with a fixed error.
    private static func key(of text: String, type: String) throws -> CandidateKey {
        let bytes = Array(text.utf8)
        let body = bytes.starts(with: candidatePrefix) ? bytes.dropFirst(candidatePrefix.count) : bytes[...]
        let tokens = body.split(separator: 0x20, omittingEmptySubsequences: false)
            .map { String(decoding: $0, as: UTF8.self) }
        guard tokens.count >= 8, tokens[6] == "typ", tokens[7] == type,
              let address = canonicalAddress(tokens[4]) else {
            throw DirectICEError.invalidStructure
        }
        return CandidateKey(component: tokens[1], transport: tokens[2],
                            address: address, port: tokens[5], type: type)
    }

    /// Candidate lines of an SDP that DirectICE has to accept. Lines that look
    /// like candidates in any other spelling are rejected by countDirectSDP.
    private static func keys(inSDP sdp: String) throws -> [CandidateKey] {
        let bytes = Array(sdp.utf8)
        var keys: [CandidateKey] = []
        var line: [UInt8] = []
        for index in 0...bytes.count {
            if index == bytes.count || bytes[index] == 0x0d || bytes[index] == 0x0a {
                if line.starts(with: sdpCandidatePrefix) {
                    let text = String(decoding: line.dropFirst(2), as: UTF8.self)
                    let type = try DirectICE.assertDirectCandidate(text)
                    keys.append(try key(of: text, type: type))
                }
                line = []
            } else {
                line.append(bytes[index])
            }
        }
        return keys
    }

    /// IPv4 stays as written (DirectICE only accepts its canonical form),
    /// IPv6 is compared in its expanded lower-case form and names in lower case.
    static func canonicalAddress(_ value: String) -> String? {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty else { return nil }
        if bytes.contains(0x3a) { return canonicalIPv6(bytes) }
        if bytes.contains(where: { !isDigit($0) && $0 != 0x2e }) {
            return String(decoding: bytes.map { ($0 >= 0x41 && $0 <= 0x5a) ? $0 + 0x20 : $0 }, as: UTF8.self)
        }
        return value
    }

    private static func isDigit(_ byte: UInt8) -> Bool { byte >= 0x30 && byte <= 0x39 }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        isDigit(byte) || (byte >= 0x41 && byte <= 0x46) || (byte >= 0x61 && byte <= 0x66)
    }

    private static func hexValue(_ byte: UInt8) -> UInt16 {
        if byte <= 0x39 { return UInt16(byte - 0x30) }
        return UInt16((byte | 0x20) - 0x61 + 10)
    }

    /// Eight groups of four lower-case hex digits, or nil when the text is
    /// not an IPv6 address in the form DirectICE accepts.
    private static func canonicalIPv6(_ bytes: [UInt8]) -> String? {
        let parts = bytes.split(separator: 0x3a, omittingEmptySubsequences: false).map(Array.init)
        var before: [UInt16] = []
        var after: [UInt16] = []
        var gapLength = 0
        var seenGap = false
        var index = 0
        while index < parts.count {
            let part = parts[index]
            if part.isEmpty {
                if seenGap { return nil }
                seenGap = true
                while index < parts.count, parts[index].isEmpty {
                    gapLength += 1
                    index += 1
                }
                continue
            }
            guard let groups = ipv6Groups(part),
                  index == parts.count - 1 || !part.contains(0x2e) else { return nil }
            if seenGap { after.append(contentsOf: groups) } else { before.append(contentsOf: groups) }
            index += 1
        }
        let count = before.count + after.count
        if seenGap {
            if before.isEmpty && after.isEmpty {
                guard gapLength == 3, count == 0 else { return nil }
            } else if before.isEmpty || after.isEmpty {
                guard gapLength == 2 else { return nil }
            } else {
                guard gapLength == 1 else { return nil }
            }
            guard count < 8 else { return nil }
        } else {
            guard count == 8 else { return nil }
        }
        let groups = before + Array(repeating: UInt16(0), count: 8 - count) + after
        let digits = Array("0123456789abcdef")
        return groups.map { value in
            String([digits[Int(value >> 12) & 15], digits[Int(value >> 8) & 15],
                    digits[Int(value >> 4) & 15], digits[Int(value) & 15]])
        }.joined(separator: ":")
    }

    /// One part of an IPv6 address: up to four hex digits, or an IPv4 tail
    /// that stands for two groups.
    private static func ipv6Groups(_ part: [UInt8]) -> [UInt16]? {
        if part.contains(0x2e) {
            let octets = part.split(separator: 0x2e, omittingEmptySubsequences: false).map(Array.init)
            guard octets.count == 4 else { return nil }
            var values: [UInt16] = []
            for octet in octets {
                guard !octet.isEmpty, octet.count <= 3, octet.allSatisfy(isDigit),
                      octet.count == 1 || octet[0] != 0x30 else { return nil }
                var number = 0
                for byte in octet { number = number * 10 + Int(byte - 0x30) }
                guard number <= 255 else { return nil }
                values.append(UInt16(number))
            }
            return [values[0] << 8 | values[1], values[2] << 8 | values[3]]
        }
        guard !part.isEmpty, part.count <= 4, part.allSatisfy(isHexDigit) else { return nil }
        var number: UInt16 = 0
        for byte in part { number = number << 4 | hexValue(byte) }
        return [number]
    }
}
