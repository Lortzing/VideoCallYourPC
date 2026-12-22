import Foundation

// One owner per selected pairing. A signed dial is permission to negotiate,
// never permission to capture. Keep the owner alive across local hangups.
@MainActor final class RendezvousFlow {
    enum Event: Equatable {
        case offline, available, waiting
        case incoming(RendezvousCall)
        case verified(RendezvousCall, String)
    }
    private enum Phase { case idle, offer, answer, ready, connected }
    private let client: RendezvousClient
    private var phase = Phase.idle
    private var generation = UUID()
    private var busy = false
    private var retired = [String:Int64]()
    private var description: SignedDescription?
    private var last: Int64 = 0
    private var closed = false
    private var idleWaiters: [CheckedContinuation<Void,Never>] = []
    private var ending: Task<Void,Never>?
    private(set) var call: RendezvousCall?

    var role:PresenceRole { client.signer.role }

    init(_ client:RendezvousClient) { self.client = client }

    private func check(_ token:UUID) throws {
        guard generation == token, !Task.isCancelled else { throw RendezvousError.callMismatch }
        let now = try client.clock()
        guard now >= last else { throw RendezvousError.clockAnomaly }
        last = now
        retired = retired.filter { $0.value > now }
        if let call, phase != .connected, call.expiresAtMs <= now { throw RendezvousError.callExpired }
        _ = try client.checkedPair()
    }

    private func bind(_ next:RendezvousCall) throws {
        guard next.expiresAtMs > last, next.expiresAtMs-last <= 30000,
              retired[next.session] == nil else { throw RendezvousError.callMismatch }
        let pair = try client.checkedPair()
        description = try SignedDescription(role:client.signer.role.signalRole, mac:pair.mac, phone:pair.phone,
            session:next.session, expiresAt:UInt64(next.expiresAtMs),
            now:{ [client] in UInt64(exactly:(try? client.clock()) ?? -1) ?? UInt64.max },
            signer:{ try pair.key.sign($0) })
        call = next
        phase = .offer
    }

    private func perform<T>(_ operation:(UUID) async throws -> T) async throws -> T {
        guard !busy else { throw RendezvousError.busy }
        busy = true
        defer {
            busy = false
            // finish() may be waiting for this operation to leave.
            let waiters = idleWaiters
            idleWaiters = []
            for waiter in waiters { waiter.resume() }
        }
        let token = generation
        do {
            try check(token)
            let result = try await operation(token)
            try check(token)
            return result
        } catch {
            if generation == token {
                let abandoned = call
                invalidate()
                if let abandoned, let now = try? client.clock(), now >= last, now < abandoned.expiresAtMs {
                    // The cancelled request must not cancel its own cleanup.
                    await Task { try? await self.hangup(abandoned) }.value
                }
            }
            throw error
        }
    }

    func dial() async throws -> RendezvousCall {
        guard !closed, client.signer.role == .phone, call == nil else { throw RendezvousError.invalidRequest }
        return try await perform { token in
            guard case .dialed(let id) = try await client.dial() else { throw RendezvousError.malformedResponse }
            do { try check(token) } catch {
                retired[id.session] = id.expiresAtMs
                // The cancelled request must not cancel its own hangup.
                await Task { try? await self.hangup(id) }.value
                throw error
            }
            try bind(id)
            return id
        }
    }

    func poll() async throws -> Event {
        guard !closed, phase != .connected else { throw RendezvousError.invalidRequest }
        return try await perform { try await snapshot($0) }
    }

    // One structured task owns the slot through sleeps and requests. The caller
    // cancels and awaits that task before withdrawing the registration.
    typealias Pause = @MainActor (Duration) async throws -> Void

    func waitForIncoming(pause:Pause = { try await Task.sleep(for:$0) }) async throws -> RendezvousCall {
        guard !closed, role == .mac, call == nil else { throw RendezvousError.invalidRequest }
        return try await perform { token in
            var delay = 1
            while true {
                try check(token)
                do {
                    switch try await snapshot(token) {
                    case .incoming(let id): return id
                    case .available, .waiting: delay = 1
                    default: throw RendezvousError.malformedResponse
                    }
                } catch RendezvousError.transport {
                    try check(token)
                    delay = min(8,delay * 2)
                }
                try await pause(.seconds(delay))
            }
        }
    }

    func withdraw() async throws {
        guard !closed, role == .mac, call == nil else { throw RendezvousError.invalidRequest }
        try await perform { _ in
            guard case .offline = try await client.goOffline() else { throw RendezvousError.malformedResponse }
        }
    }

    func waitForDescription(_ id:RendezvousCall, pause:Pause = { try await Task.sleep(for:$0) }) async throws -> String {
        guard !closed, call == id, phase == (role == .mac ? .answer : .offer) else { throw RendezvousError.callMismatch }
        return try await perform { token in
            var delay:Int64 = 250
            while true {
                try check(token)
                do {
                    switch try await snapshot(token) {
                    case .verified(let current,let sdp) where current == id: return sdp
                    case .waiting: delay = 250
                    default: throw RendezvousError.callMismatch
                    }
                } catch RendezvousError.transport {
                    // Only repeat a lookup/registration, never dial or submit.
                    try check(token)
                    delay = min(2000,delay * 2)
                }
                try await pause(.milliseconds(min(delay,id.expiresAtMs-last)))
            }
        }
    }

    private func snapshot(_ token:UUID) async throws -> Event {
        let mac = client.signer.role == .mac
        let result = try await (mac ? client.register(expecting:call) : client.lookup(expecting:call))
        try check(token)
        switch result {
        case .offline: return .offline
        case .online, .registered: return .available
        case .incoming(let id):
            guard mac, call == nil, retired[id.session] == nil else { return .waiting }
            try bind(id)
            return .incoming(id)
        case .snapshot(let id, let packet):
            // A phone never adopts an offer for a dial it did not start.
            guard id == call, let description else { return .waiting }
            guard mac ? phase == .answer : phase == .offer else { return .waiting }
            let sdp = try description.receive(packet.packet)
            phase = mac ? .ready : .answer
            return .verified(id,sdp)
        case .dialed: throw RendezvousError.malformedResponse
        }
    }

    func submit(_ sdp:String, for id:RendezvousCall) async throws {
        let mac = client.signer.role == .mac
        guard !closed, id == call, let description, mac ? phase == .offer : phase == .answer
        else { throw RendezvousError.callMismatch }
        try await perform { token in
            let packet = try description.send(sdp)
            try check(token)
            try await client.submit(packet,call:id)
            try check(token)
            phase = mac ? .answer : .ready
        }
    }

    // Recheck the server slot immediately before handing the verified channel
    // to the local call owner. Once handed off, media has no server dependency.
    func claim(_ id:RendezvousCall) async throws {
        guard !closed, call == id, phase == .ready else { throw RendezvousError.callMismatch }
        try await perform { token in
            let result = try await (client.signer.role == .mac
                ? client.register(expecting:id) : client.lookup(expecting:id))
            try check(token)
            guard case .snapshot(let live, _) = result, live == id else { throw RendezvousError.callMismatch }
            phase = .connected
            description = nil
        }
    }

    func isCurrent(_ id:RendezvousCall) -> Bool {
        guard !closed, phase == .connected, call == id else { return false }
        do { try check(generation); return true }
        catch { invalidate(); return false }
    }

    // Close synchronously. A delayed teardown from an old channel must never
    // terminate a newly dialed call, even on the same peer.
    func ended(_ id:RendezvousCall) {
        guard id == call else { return }
        invalidate()
        let prior = ending
        ending = Task {
            await prior?.value
            if let now = try? client.clock(), id.expiresAtMs > now { try? await hangup(id) }
        }
    }

    func invalidate() {
        if let call { retired[call.session] = call.expiresAtMs }
        generation = UUID()
        call = nil
        description = nil
        phase = .idle
    }

    func stop() async throws {
        let old = call
        invalidate()
        if let old, old.expiresAtMs > (try client.clock()) { try await hangup(old) }
    }

    // Close this round for good: drop the current call (signed hangup while it is
    // still valid), then take the Mac offline. Unlike withdraw() this does not go
    // through perform's busy gate, so a poll or a wait for a description that is
    // still parked cannot keep the Mac registered. In-flight work is invalidated
    // first and allowed to exit before anything is sent, so a registration that
    // was halfway through cannot land after the withdrawal. A closed flow never
    // registers, polls, dials, submits or claims again; the next round needs a
    // new flow. Throws when going offline was not confirmed.
    func finish() async throws {
        closed = true
        let old = call
        invalidate()
        // Suspend, not spin: the parked operation may be waiting on the network.
        await withCheckedContinuation { (continuation: CheckedContinuation<Void,Never>) in
            if busy { idleWaiters.append(continuation) } else { continuation.resume() }
        }
        await ending?.value
        ending = nil
        if let old, old.expiresAtMs > (try client.clock()) { try? await hangup(old) }
        guard role == .mac else { return }
        guard case .offline = try await client.goOffline() else { throw RendezvousError.malformedResponse }
    }

    private func hangup(_ id:RendezvousCall) async throws {
        let pair = try client.checkedPair()
        let message = Data("{\"seq\":2,\"session\":\"\(id.session)\",\"type\":\"hangup\"}".utf8)
        let bytes = try SignalInput.encode(role:client.signer.role.signalRole, mac:pair.mac, phone:pair.phone,
            session:id.session, expiresAt:UInt64(id.expiresAtMs), message:message)
        let signature = try pair.key.sign(bytes)
        guard client.signer.localKey.verify(signature,for:bytes) else { throw RendezvousError.invalidRequest }
        try await client.submit(.init(message:message,signature:signature),call:id)
    }
}
