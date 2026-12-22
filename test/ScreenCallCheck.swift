import Foundation

// Never accept or capture. Exercise the actual Mac call owner with a mock channel.
@MainActor private final class MockScreen: ScreenConnection {
    var pending: CheckedContinuation<Data,Error>?
    var closed = false
    var isAuthorized = true
    var sends = 0, failOn = 2
    var synthetic = false
    func send(_ bytes:Data) async throws {
        precondition(synthetic)
        sends += 1
        if sends == failOn {
            isAuthorized = false
            throw ScreenStreamError.closed
        }
    }
    func receive() async throws -> Data {
        try await withCheckedThrowingContinuation { pending = $0 }
    }
    func close() {
        closed = true
        pending?.resume(throwing:ScreenStreamError.closed)
        pending = nil
    }
    func prematureAck(_ value: UInt8 = 2) {
        pending?.resume(returning:Data([value]))
        pending = nil
    }
}

@MainActor private final class SuspendedAttempt: PairedScreenAttempt {
    var isCurrent = true
    let media = MockScreen()
    var pending: CheckedContinuation<Void,Never>?
    var cancelled = false
    var releases = 0
    var confirmed = true
    var automatic: Bool { media.synthetic }
    func authorizeScreen(unlocked: Bool, permitted: Bool) -> Bool { automatic && unlocked && permitted }
    func connect() async throws -> ScreenConnection {
        await withCheckedContinuation { pending = $0 }
        return media
    }
    func deliver() { pending?.resume(); pending = nil }
    func validate() async throws { precondition(automatic) }
    func cancel() { cancelled = true }
    func release() async -> Bool {
        precondition(cancelled && media.closed)
        releases += 1
        return confirmed
    }
    func failureMessage(_ error: Error) -> String { "closed" }
}

@main struct ScreenCallCheck {
    @MainActor static func wait(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw ScreenStreamError.closed }
            try await Task.sleep(for: .milliseconds(1))
        }
    }
    @MainActor static func main() async throws {
        let frameToken = UUID()
        var progress = Call.FrameProgress.sending(frameToken)
        precondition(progress.timeoutMessage.contains("Mac 发送"))
        precondition(!progress.sent(UUID()) && progress.sent(frameToken))
        precondition(progress.timeoutMessage.contains("手机确认"))
        progress = .preparing
        precondition(!progress.sent(frameToken) && progress.timeoutMessage.contains("准备"))
        progress = .sending(UUID())
        precondition(!progress.sent(frameToken))
        for mode in 0...3 {
            let call = Call(), one = SuspendedAttempt(), two = SuspendedAttempt()
            var arms = [String]()
            let group = try StandbyGroup([
                .init(id: "one", attempt: one, activate: { arms.append("one"); return false }),
                .init(id: "two", attempt: two, activate: { arms.append("two"); return false })
            ])
            precondition(call.startPaired(group))
            try await wait { one.pending != nil && two.pending != nil }
            precondition(call.waitingIDs == ["one","two"] && call.pairedPeerID == nil)
            if mode == 0 {
                call.setPaused(true)
                one.deliver()
                two.deliver()
                try await wait { call.available }
                precondition(arms.isEmpty && one.media.closed && two.media.closed)
            } else {
                if mode == 2 {
                    one.media.isAuthorized = false
                    one.deliver()
                    try await wait { call.waitingIDs == ["two"] }
                }
                two.deliver()
                if mode == 3 { one.deliver() }
                try await wait { call.phase == .ringing }
                precondition(call.pairedPeerID == "two" && call.waitingIDs.isEmpty && one.cancelled)
                if mode == 1 { one.deliver() }
                try await wait { one.media.closed }
                precondition(arms == ["two"] && call.authorizedIncoming() === two.media)
                two.isCurrent = false
                try await wait { call.available }
            }
            precondition(one.releases == 1 && two.releases == 1 && two.media.closed)
        }
        print("Multi-standby pause, partial failure, single winner, late handoff and revocation passed")
        let receipt = FrameReceipt(), previous = NSObject(), next = NSObject()
        var visible = false
        let abandoned = Task { try await receipt.wait(for: previous) { visible = true } }
        try await wait { visible }
        receipt.cancel()
        do { try await abandoned.value; fatalError("cancelled view acknowledged") }
        catch ScreenStreamError.closed {}
        visible = false
        let presented = Task { try await receipt.wait(for: next) { visible = true } }
        try await wait { visible }
        precondition(!receipt.applied(previous))
        precondition(receipt.applied(next))
        precondition(!receipt.applied(next))
        try await presented.value
        print("Cancelled, stale and duplicate frame receipts rejected")
        let call = Call(), first = MockScreen(), second = MockScreen()
        call.setPaused(true)
        let blocked = MockScreen()
        call.startAuthenticated(blocked)
        precondition(blocked.closed && !call.startPaired(SuspendedAttempt()))
        call.setPaused(false)
        call.startAuthenticated(first)
        call.startAuthenticated(second)
        precondition(second.closed)
        await Task.yield()
        for _ in 0..<100 where first.pending == nil { await Task.yield() }
        precondition(call.phase == .ringing && first.pending != nil)
        call.setPaused(true)
        precondition(first.closed && call.phase == .idle && call.paused)
        call.setPaused(false)
        precondition(call.available)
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

        let late = SuspendedAttempt()
        late.confirmed = false
        precondition(call.startPaired(late))
        try await wait { late.pending != nil }
        precondition(call.phase == .connecting && call.authorizedIncoming() == nil)
        precondition(!call.startPaired(SuspendedAttempt()))
        call.stop()
        call.stop()
        precondition(late.cancelled && call.releasing && late.releases == 0)
        precondition(!call.startPaired(SuspendedAttempt()))
        late.deliver()
        try await wait { !call.releasing }
        precondition(call.phase == .idle && late.releases == 1 && call.offlineUnconfirmed)
        precondition(call.message.contains("未确认"))

        let parked = SuspendedAttempt()
        parked.media.synthetic = true
        precondition(call.startPaired(parked))
        try await wait { parked.pending != nil }
        parked.media.synthetic = false
        try await wait { call.status.contains("手动接听") }
        parked.isCurrent = false
        try await wait { parked.cancelled }
        parked.deliver()
        try await wait { !call.releasing }
        precondition(parked.media.closed && parked.releases == 1 && call.phase == .idle)

        for beforeHandoff in [true,false] {
            let attempt = SuspendedAttempt()
            precondition(call.startPaired(attempt))
            try await wait { attempt.pending != nil }
            if beforeHandoff { attempt.isCurrent = false }
            attempt.deliver()
            if !beforeHandoff {
                try await wait { call.phase == .ringing }
                precondition(call.authorizedIncoming() === attempt.media)
                attempt.isCurrent = false
                // No interaction or incoming message to drive cleanup.
            }
            try await wait { attempt.releases == 1 && !call.releasing }
            precondition(call.phase == .idle && !call.offlineUnconfirmed)
        }
        print("Paired cancellation, late delivery, revocation and offline uncertainty passed")
        for invalid in [true, false] {
            let attempt = SuspendedAttempt()
            attempt.media.synthetic = true
            attempt.media.failOn = -1
            precondition(call.startPaired(attempt))
            try await wait { attempt.pending != nil }
            attempt.deliver()
            try await wait { call.automaticallyAnswered && attempt.media.pending != nil }
            if invalid {
                try await call.sendSyntheticFirstFrame(Data([1]))
                attempt.media.prematureAck(3)
                try await wait { call.available }
                precondition(!call.receivedFirstAck && call.diagnostics.frames == 0)
                continue
            }
            for (ack, hidden, count) in [(2,false,1), (3,true,1), (3,true,1), (4,false,1), (2,false,2)] {
                try await call.sendSyntheticFirstFrame(call.phoneInBackground ? Data([4]) : Data([1]))
                attempt.media.prematureAck(UInt8(ack))
                try await wait { attempt.media.pending != nil }
                precondition(call.phoneInBackground == hidden && call.diagnostics.frames == count)
            }
            call.stop()
            try await wait { call.available }
            precondition(!call.phoneInBackground)
        }
        print("Background before first display rejected, heartbeat and resume do not count as displays")
        for mode in 0...2 {
            let attempt = SuspendedAttempt()
            attempt.media.synthetic = true
            var restarts = 0
            precondition(call.startPaired(attempt))
            call.returnToStandby = { restarts += 1 }
            try await wait { attempt.pending != nil }
            attempt.deliver()
            try await wait { call.automaticallyAnswered && attempt.media.pending != nil }
            try await call.sendSyntheticFirstFrame(Data([1]))
            attempt.media.prematureAck()
            try await wait { call.receivedFirstAck }
            if mode == 2 { call.waitForCapture(Task { false }) }
            do { try await call.sendSyntheticFirstFrame(Data([1])); fatalError("sent after close") }
            catch ScreenStreamError.closed {}
            if mode == 1 { call.setPaused(true) }
            try await wait { call.available }
            precondition(restarts == (mode == 0 ? 1 : 0))
            if mode == 2 { precondition(call.message.contains("未确认采集已停止")) }
            call.setPaused(false)
        }
        print("Sender-first close, pause and failed capture teardown suppressing rearm passed")
    }
}
