#if os(macOS)
import ScreenCaptureKit

// A stop that races startCapture must wait for it to settle before stopping.
// The call's release barrier joins both the display and shared-audio streams.
@MainActor final class CaptureLifetime {
    private var starting = false
    private var closing = false
    private var started = false
    private var ready: CheckedContinuation<Void,Never>?
    private var cleanup: Task<Bool,Never>?
    private var end: (() async throws -> Void)?

    func start(_ stream: SCStream) async throws {
        try await start(begin: { try await stream.startCapture() },
                        end: { try await stream.stopCapture() })
    }
    func start(begin: () async throws -> Void, end: @escaping () async throws -> Void) async throws {
        guard !starting, !started, !closing else { throw CancellationError() }
        self.end = end
        starting = true
        defer { starting = false; ready?.resume(); ready = nil }
        try await begin()
        started = true
        if closing { throw CancellationError() }
    }
    @discardableResult func stop() -> Task<Bool,Never> {
        if let cleanup { return cleanup }
        closing = true
        let work = Task { [self] in
            if starting { await withCheckedContinuation { ready = $0 } }
            defer { end = nil }
            guard started else { return true }
            do { try await end?(); return true }
            catch { return false }
        }
        cleanup = work
        return work
    }
}
#endif
