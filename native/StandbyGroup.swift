#if os(macOS)
import Foundation

// One explicit list, one call owner. A route can win only after its complete
// authenticated handoff. No other route ever receives a capture grant.
@MainActor final class StandbyGroup: PairedScreenAttempt {
    struct Entry {
        let id: String
        let attempt: PairedScreenAttempt
        let activate: @MainActor () throws -> Bool
    }
    private let entries: [Entry]
    private var winner: Entry?
    private(set) var repeatAllowed = false
    var selectedIDs: Set<String> { Set(entries.map(\.id)).subtracting(failed) }
    private var cancelled = false
    private var waiting: CheckedContinuation<ScreenConnection, Error>?
    private var jobs = [Task<Void,Never>]()
    private var remaining = 0
    private var failed = Set<String>()
    private var released = Set<String>()
    private var confirmed = true
    var failedCount: Int { failed.count }
    private var endReservation: (() throws -> Void)?
    private var reservationFailure = false
    init(_ entries: [Entry], endReservation: (() throws -> Void)? = nil) throws {
        self.endReservation = endReservation
        guard (2...12).contains(entries.count), Set(entries.map(\.id)).count == entries.count,
              entries.allSatisfy({ !$0.id.isEmpty && $0.attempt.isCurrent }) else { throw LinkError.invalid }
        self.entries = entries
    }
    var selectedID: String? { winner?.id }
    var isCurrent: Bool {
        !cancelled && (winner?.attempt.isCurrent ?? entries.allSatisfy { failed.contains($0.id) || $0.attempt.isCurrent })
    }
    var automatic: Bool { winner?.attempt.automatic == true }
    var cleanupFailed: Bool { reservationFailure || entries.contains { $0.attempt.cleanupFailed } }
    func monitorGrant() -> Bool { winner?.attempt.monitorGrant() ?? true }
    func authorizeScreen(unlocked: Bool, permitted: Bool) -> Bool {
        isCurrent && winner?.attempt.authorizeScreen(unlocked: unlocked, permitted: permitted) == true
    }
    func firstDisplay() { if isCurrent { winner?.attempt.firstDisplay() } }
    func validate() async throws {
        guard isCurrent, let winner else { throw ScreenStreamError.closed }
        try await winner.attempt.validate()
        guard isCurrent else { throw ScreenStreamError.closed }
    }
    func connect() async throws -> ScreenConnection {
        guard jobs.isEmpty, isCurrent, !Task.isCancelled else { throw ScreenStreamError.closed }
        remaining = entries.count
        return try await withCheckedThrowingContinuation { reply in
            waiting = reply
            for entry in entries {
                jobs.append(Task { [self] in
                    do {
                        try Task.checkCancellation()
                        let link = try await entry.attempt.connect()
                        guard waiting != nil, isCurrent, link.isAuthorized, !Task.isCancelled else {
                            link.close()
                            throw ScreenStreamError.closed
                        }
                        do { repeatAllowed = try entry.activate() }
                        catch { link.close(); throw error }
                        winner = entry
                        let pending = waiting
                        waiting = nil
                        for (index, other) in entries.enumerated() where other.id != entry.id {
                            other.attempt.cancel()
                            jobs[index].cancel()
                        }
                        pending?.resume(returning: link)
                    } catch {
                        remaining -= 1
                        if waiting != nil { failed.insert(entry.id) }
                        if remaining == 0 || !isCurrent {
                            waiting?.resume(throwing: error)
                            waiting = nil
                        }
                        entry.attempt.cancel()
                        if !(await entry.attempt.release()) { confirmed = false }
                        released.insert(entry.id)
                    }
                })
            }
        }
    }
    func cancel() {
        guard !cancelled else { return }
        cancelled = true
        for job in jobs { job.cancel() }
        for entry in entries { entry.attempt.cancel() }
        waiting?.resume(throwing: ScreenStreamError.closed)
        waiting = nil
    }
    func release() async -> Bool {
        cancel()
        for job in jobs { await job.value }
        for entry in entries where !released.contains(entry.id) {
            if !(await entry.attempt.release()) { confirmed = false }
            released.insert(entry.id)
        }
        do { try endReservation?() } catch { reservationFailure = true }
        endReservation = nil
        return confirmed
    }
    func failureMessage(_ error: Error) -> String {
        winner?.attempt.failureMessage(error) ?? "多设备待机未能建立，请检查各设备的登记和授权"
    }
}
#endif
