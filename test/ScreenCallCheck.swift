import Foundation

// Never accept or capture. Exercise the actual Mac call owner with a mock channel.
@MainActor private final class MockScreen: ScreenConnection {
    var pending: CheckedContinuation<Data,Error>?
    var closed = false
    var isAuthorized = true
    func send(_ bytes:Data) async throws { fatalError("sent before answer") }
    func receive() async throws -> Data {
        try await withCheckedThrowingContinuation { pending = $0 }
    }
    func close() {
        closed = true
        pending?.resume(throwing:ScreenStreamError.closed)
        pending = nil
    }
    func prematureAck() {
        pending?.resume(returning:Data([2]))
        pending = nil
    }
}

@main struct ScreenCallCheck {
    @MainActor static func main() async throws {
        let call = Call(), first = MockScreen(), second = MockScreen()
        call.startAuthenticated(first)
        call.startAuthenticated(second)
        precondition(second.closed)
        await Task.yield()
        for _ in 0..<100 where first.pending == nil { await Task.yield() }
        precondition(call.phase == .ringing && first.pending != nil)
        call.stop()
        precondition(first.closed && call.phase == .idle)
        let third = MockScreen()
        call.startAuthenticated(third)
        for _ in 0..<100 where third.pending == nil { await Task.yield() }
        precondition(call.phase == .ringing && third.pending != nil)
        third.prematureAck()
        for _ in 0..<100 where !third.closed { await Task.yield() }
        precondition(third.closed && call.phase == .idle)
        let revoked = MockScreen()
        call.startAuthenticated(revoked)
        for _ in 0..<100 where revoked.pending == nil { await Task.yield() }
        precondition(call.phase == .ringing)
        revoked.isAuthorized = false
        precondition(call.authorizedIncoming() == nil)
        precondition(revoked.closed && call.phase == .idle)
        print("Mac pre-answer, busy and stale session checks passed")
    }
}
