#if os(macOS)
import Foundation

// The file is a preference, never proof of identity. Only an authenticated
// call carrying this same pair generation can consume it.
final class StandbyGrant {
    enum Mode: String, Codable, CaseIterable {
        case manual, once, quarter, hour, eightHours, longTerm
        var title: String {
            switch self {
            case .manual: return "每次手动接听"
            case .once: return "15 分钟内仅一次"
            case .quarter: return "15 分钟内不限次"
            case .hour: return "1 小时内不限次"
            case .eightHours: return "8 小时内不限次"
            case .longTerm: return "长期无人值守"
            }
        }
        var duration: TimeInterval? {
            switch self {
            case .manual, .longTerm: return nil
            case .once, .quarter: return 900
            case .hour: return 3600
            case .eightHours: return 28800
            }
        }
    }
    enum Failure: Error { case changed, confirmation }
    struct Binding: Codable, Equatable {
        let id: String
        let local: Data
        let remote: Data
        let pairedAtMs: Int64
    }
    struct Record: Codable, Equatable {
        let binding: Binding
        let mode: Mode
        let issued: Date
        let tick: TimeInterval
        let process: UUID
        var expiry: Date? { mode.duration.map { issued.addingTimeInterval($0) } }
    }
    private static let process = UUID()
    private static let origin = ContinuousClock.now
    private let wall: () -> Date
    private let elapsed: () -> TimeInterval
    private let file: any TrustedPeerStorage
    private let host: AutoAnswerGuard
    private let peers: TrustedPeerStore
    private(set) var selected: Record?
    private var consumed = false
    private var attempted = false
    private var invalidated = false

    init(directory: URL, peers: TrustedPeerStore, wall: @escaping () -> Date = Date.init,
         elapsed: (() -> TimeInterval)? = nil) throws {
        self.peers = peers
        self.wall = wall
        self.elapsed = elapsed ?? {
            let delta = Self.origin.duration(to: .now).components
            return Double(delta.seconds) + Double(delta.attoseconds) / 1e18
        }
        file = try PrivateFileTrustedPeerStorage(directory: directory, fileName: "screen-grants-v1.bin")
        host = try AutoAnswerGuard(directory: directory)
    }

    func binding(id: String, local: Data) throws -> Binding {
        guard local.count == 32, !peers.hasUnsavedRevocation,
              let peer = try peers.peer(peerID: id), !peer.isRevoked else { throw Failure.changed }
        return Binding(id: id, local: local, remote: peer.fingerprint, pairedAtMs: peer.pairedAtMs)
    }

    private func read() throws -> [String:Record] {
        guard let data = try file.load() else { return [:] }
        return try PropertyListDecoder().decode([String:Record].self, from: data)
    }

    private func valid(_ record: Record) -> Bool {
        let age = wall().timeIntervalSince(record.issued)
        guard age.isFinite, age >= 0 else { return false }
        guard let duration = record.mode.duration else { return record.mode == .longTerm }
        let ticks = elapsed() - record.tick
        return record.process == Self.process && ticks >= 0 && ticks < duration &&
            age < duration && abs(ticks - age) < 3
    }

    func preference(_ pair: Binding) throws -> Record? {
        guard let item = try file.gate.withLock({ try read()[pair.id] }),
              item.binding == pair, valid(item) else { return nil }
        return item
    }

    private func write(_ item: Record?, for pair: Binding, replacing expected: Record? = nil) throws {
        try file.gate.withLock {
            var all = try read()
            if let expected, all[pair.id] != expected { throw Failure.changed }
            all[pair.id] = item
            try file.save(PropertyListEncoder().encode(all))
        }
    }

    // A failed write may have reached disk. Leave the guard marker in place
    // until the user has reviewed the list and reset all automatic grants.
    func configure(_ pair: Binding, mode: Mode, confirmed: Bool) throws {
        guard mode == .manual || confirmed else { throw Failure.confirmation }
        guard try binding(id: pair.id, local: pair.local) == pair else { throw Failure.changed }
        try host.beginStandby(ledger: peers)
        do {
            let item = Record(binding: pair, mode: mode, issued: wall(), tick: elapsed(), process: Self.process)
            try write(mode == .manual ? nil : item, for: pair)
            try host.endStandby(ledger: peers)
        } catch { host.abandon(); throw error }
    }

    func reviewSubject() throws -> AutoAnswerReviewSubject? {
        do { return try host.readMarker().map { .run($0.runID) } }
        catch AutoAnswerGuardError.unreadableMarker { return .unreadableMarker }
    }

    // Remove the preference before touching the trust ledger. When standby
    // already owns a marker it must remain until revocation has finished.
    func beforeRevocation(_ pair: Binding) throws {
        if try reviewSubject() == nil { try host.beginStandby(ledger: peers) }
        do { try write(nil, for: pair) }
        catch { host.abandon(); throw error }
    }

    func resetAfterReview(_ review: AutoAnswerLocalReview) throws {
        try host.recover(review: review, ledger: peers)
        do {
            try file.gate.withLock { try file.save(PropertyListEncoder().encode([String:Record]())) }
            try host.endStandby(ledger: peers)
        } catch { host.abandon(); throw error }
    }

    // One run marker for the whole set. Reservation alone grants no screen access.
    func reserve() throws {
        guard !attempted, selected == nil, !invalidated else { throw Failure.changed }
        try host.beginStandby(ledger: peers)
    }

    func activateReserved(_ pair: Binding, expected: Record) throws {
        guard host.isArmed, !attempted, selected == nil, !invalidated,
              try binding(id: pair.id, local: pair.local) == pair,
              try preference(pair) == expected else { throw Failure.changed }
        selected = expected
    }

    func arm(_ pair: Binding) throws {
        guard !attempted, selected == nil, try preference(pair) != nil else { return }
        try host.beginStandby(ledger: peers)
        do {
            guard try binding(id: pair.id, local: pair.local) == pair,
                  let item = try preference(pair) else { throw Failure.changed }
            selected = item
        } catch {
            try close()
            throw error
        }
    }

    var current: Bool {
        guard let item = selected, !invalidated, valid(item), host.isArmed else {
            invalidated = true
            return false
        }
        return true
    }

    func check() -> Bool {
        guard current, let item = selected,
              let peer = try? peers.peer(peerID: item.binding.id),
              peer.fingerprint == item.binding.remote,
              host.withCurrentTrust(peerID: peer.peerID, key: peer.key, pairedAtMs: item.binding.pairedAtMs,
                                    decision: { true }) == true,
              (try? file.gate.withLock({ try read()[peer.peerID] == (consumed ? nil : item) })) == true
        else { invalidated = true; return false }
        return true
    }

    func admit(_ pair: Binding, callID: String, context: AccessContext) -> Bool {
        guard !attempted else { return false }
        attempted = true
        guard check(), let item = selected, item.binding == pair,
              let peer = try? peers.peer(peerID: pair.id), peer.fingerprint == pair.remote,
              let owner = AccessDeviceID(pair.local.base64EncodedString()),
              let id = AccessDeviceID(pair.id), let phone = DeviceIdentity(device: id, keyFingerprint: pair.remote),
              let now = TimeSample(wall: wall()),
              let request = AccessRequest(callID: callID, presented: phone,
                authenticated: AuthenticatedCaller(identity: phone, method: .pairedKey), target: owner)
        else { return false }
        let policy = AccessPolicyEngine(owner: owner)
        let grant: GrantRecord?
        if let end = item.expiry {
            grant = item.mode == .once ? .singleUse(device: phone, startsAt: item.issued, expiresAt: end)
                : .window(device: phone, startsAt: item.issued, expiresAt: end)
        } else {
            grant = .longTerm(device: phone, startsAt: item.issued, locallyConfirmed: true)
        }
        guard let grant, policy.trust(phone), policy.setGrant(grant),
              let permit = host.admit(request, verifiedKey: peer.key, grantPairedAtMs: pair.pairedAtMs,
                  policy: policy, at: now, context: context), permit.screen, permit.voice == .notRequested
        else { return false }
        if item.mode == .once {
            do { try write(nil, for: pair, replacing: item); consumed = true }
            catch { host.abandon(); return false }
        }
        return check()
    }

    func close() throws {
        selected = nil
        if host.runID != nil { try host.endStandby(ledger: peers) }
    }
}
#endif
