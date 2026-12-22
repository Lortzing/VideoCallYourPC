#if canImport(WebRTC)
import Foundation
import WebRTC

// Delegate callbacks may run on SDK threads. Never block them on statistics
// or perform synchronous peer teardown from inside the callback.
private final class ScreenInbox: NSObject, RTCDataChannelDelegate {
    private let lock = NSLock()
    private var ended = false
    var active:Bool { lock.withLock { !ended } }
    let pipe = AsyncThrowingStream<Data,Error>.makeStream(bufferingPolicy:.bufferingOldest(128))
    func dataChannelDidChangeState(_ channel:RTCDataChannel) {
        if channel.readyState == .closed || channel.readyState == .closing { finish() }
    }
    func dataChannel(_ channel:RTCDataChannel, didReceiveMessageWith buffer:RTCDataBuffer) {
        guard buffer.isBinary, (1...ScreenStream.chunk+ScreenStream.header).contains(buffer.data.count),
              case .enqueued = pipe.continuation.yield(buffer.data) else { finish(); return }
    }
    func finish() {
        lock.withLock { ended = true }
        pipe.continuation.finish(throwing:ScreenStreamError.closed)
    }
}

@MainActor final class ScreenChannel: ScreenConnection {
    private let mac:Bool
    private let channel:RTCDataChannel
    private let connection:RTCPeerConnection
    private let gate:DirectRTC
    private let local:[String], remote:[String]
    private let valid:() -> Bool
    private var onEnd: (() -> Void)?
    var selectedTypes: [String] { gate.selectedTypes }
    var isAuthorized:Bool { !closed && inbox.active && gate.recovery != .ended && valid() }
    var recovering:Bool { gate.recovery != .normal }
    private var checkingRecovery = false
    private var droppedSpeechID: Data?

    // Called only after the call owner has revalidated its paired session.
    func checkRecovery() async throws {
        guard isAuthorized else { throw ScreenStreamError.closed }
        guard gate.recovery == .checking, !checkingRecovery else { return }
        checkingRecovery = true
        defer { checkingRecovery = false }
        let verified = await statistics()
        guard isAuthorized, !Task.isCancelled else { throw ScreenStreamError.closed }
        if verified { _ = gate.finishRecovery() }
    }

    // Use only after both signed descriptions have been exchanged. The
    // signaling lease ends independently of media once the handoff succeeds.
    static func claim(_ id:RendezvousCall, flow:RendezvousFlow,
                      channel:RTCDataChannel, connection:RTCPeerConnection, gate:DirectRTC,
                      local:[String], remote:[String]) async throws -> ScreenChannel {
        do {
            try await flow.claim(id)
            let link = try ScreenChannel(mac:flow.role == .mac,channel:channel,connection:connection,gate:gate,
                local:local,remote:remote,valid:{ flow.isCurrent(id) })
            link.onEnd = { flow.ended(id) }
            try await link.verify(activate: true)
            return link
        } catch {
            flow.ended(id)
            gate.close()
            channel.close()
            connection.close()
            throw error
        }
    }

    private let inbox = ScreenInbox()
    private var stream = ScreenStream()
    private var closed = false
    private var reading = false
    private var sending = false

    // The owner retains the PeerConnection delegate and forwards ICE changes
    // into the same gate that validated the two signed descriptions.
    init(mac:Bool, channel:RTCDataChannel, connection:RTCPeerConnection, gate:DirectRTC,
         local:[String], remote:[String], valid:@escaping () -> Bool) throws {
        guard channel.readyState == .open, channel.isOrdered, valid() else { throw ScreenStreamError.invalid }
        self.mac = mac
        self.channel = channel
        self.connection = connection
        self.gate = gate
        self.local = local
        self.remote = remote
        self.valid = valid
        channel.delegate = inbox
    }

    /// 宿主追加的释放动作（例如释放持有连接的引擎）。与本层自己的结束回调一起在 close 时执行一次。
    func addEndHandler(_ handler: @escaping () -> Void) {
        let previous = onEnd
        onEnd = { previous?(); handler() }
    }

    // Full duplex tools, JPEG fragments and receipts share one statistics
    // gate. Overlapping requests would invalidate each other's proofs.
    private var sampling = false
    private var samplers: [CheckedContinuation<Void, Never>] = []
    private func statistics() async -> Bool {
        if sampling {
            await withCheckedContinuation { samplers.append($0) }
        }
        sampling = true
        defer {
            if samplers.isEmpty { sampling = false }
            else { samplers.removeFirst().resume() }
        }
        guard isAuthorized, !Task.isCancelled else { return false }
        let result = DirectSignal<Bool>()
        gate.checkCurrent(connection,localCandidates:local,remoteCandidates:remote) {
            result.resolve(.success($0))
        }
        return (try? await result.wait(until: .now + .seconds(2))) == true
    }
    #if RTC_PEER_LOOP
    func simulatePath(_ state: DirectRTC.IceConnectionState) { gate.state(state) }
    #endif
    private func verify(activate: Bool = false) async throws {
        var remaining = 3
        while isAuthorized && !Task.isCancelled {
            if recovering {
                try await Task.sleep(for: .milliseconds(50))
                continue
            }
            let generation = gate.pathGeneration
            let selection = gate.selectionGeneration
            let direct = await statistics()
            if recovering || generation != gate.pathGeneration { continue }
            // A selected-pair callback can invalidate an in-flight stats request.
            // Never accept that proof. A rejected path seals the gate and
            // cannot be retried. Only an open, current transport may resample.
            let validProof = direct && selection == gate.selectionGeneration && (!activate || gate.enableRecovery())
            if !validProof, isAuthorized, channel.readyState == .open, remaining > 0 {
                remaining -= 1
                try await Task.sleep(for: .milliseconds(50))
                continue
            }
            guard validProof, isAuthorized, !Task.isCancelled, channel.readyState == .open else {
                #if RTC_PEER_LOOP
                print(activate ? "RTC admission proof failed" : "RTC media proof failed")
                #endif
                throw ScreenStreamError.unverified
            }
            return
        }
        throw ScreenStreamError.closed
    }
    private func write(_ packet:Data) throws {
        guard !recovering, channel.sendData(RTCDataBuffer(data:packet,isBinary:true)) else { throw ScreenStreamError.closed }
    }
    func send(_ bytes:Data) async throws {
        try await sendScreen(bytes,allowed:{true})
    }
    func sendTool(_ bytes:Data, allowed:() -> Bool) async throws {
        guard bytes.first == 0x31, (18...16018).contains(bytes.count) else { throw ScreenStreamError.invalid }
        let generation = gate.pathGeneration
        guard allowed(), !recovering else { return }
        if bytes[1] == 68 || bytes[1] == 85, channel.bufferedAmount > 65536 { return }
        if bytes[1] == 77 {
            // M has no empty failure packet. Pace the bounded MP3 and allow cancellation.
            let until = ContinuousClock.now + .seconds(2)
            repeat {
                try await Task.sleep(for: .milliseconds(25))
                guard allowed(), !recovering, generation == gate.pathGeneration else { return }
            } while channel.bufferedAmount > 65536 && ContinuousClock.now < until
        }
        if bytes[1] == 84 {
            // Rendered audio is ordered. Yield to frames rather than filling the data channel.
            let speechID = Data(bytes[2..<18])
            if speechID == droppedSpeechID { return }
            let until = ContinuousClock.now + .seconds(2)
            while channel.bufferedAmount > 65536 {
                guard allowed(), !recovering, generation == gate.pathGeneration else { return }
                if ContinuousClock.now >= until {
                    droppedSpeechID = speechID
                    try await verify()
                    guard allowed(), !recovering, generation == gate.pathGeneration else { return }
                    try write(Data(bytes.prefix(18))) // fail this utterance only
                    return
                }
                try await Task.sleep(for: .milliseconds(25))
            }
        }
        try await verify()
        guard allowed(), !recovering, generation == gate.pathGeneration else { return }
        try write(bytes)
    }
    func sendScreen(_ bytes:Data, allowed:() -> Bool) async throws {
        guard !sending else { close(); throw ScreenStreamError.invalid }
        sending = true
        defer { sending = false }
        do {
            if mac {
                try stream.begin(bytes)
                while stream.hasNext {
                    try await verify()
                    guard allowed() else { throw ScreenStreamError.closed }
                    try write(stream.next())
                }
            } else {
                guard bytes == Data([2]) else { throw ScreenStreamError.invalid }
                try await verify()
                try write(stream.displayed())
            }
        } catch { close(); throw error }
    }
    func receive() async throws -> Data {
        guard !reading else { close(); throw ScreenStreamError.invalid }
        reading = true
        defer { reading = false }
        do {
            for try await packet in inbox.pipe.stream {
                try await verify()
                if packet.first == 0x31 {
                    guard (18...16018).contains(packet.count) else { throw ScreenStreamError.invalid }
                    return packet
                }
                if mac {
                    try stream.acknowledge(packet)
                    return Data([packet[packet.startIndex] - 0x10])
                }
                if let image = try stream.receive(packet) { return image }
            }
            throw ScreenStreamError.closed
        } catch { close(); throw error }
    }
    func close() {
        guard !closed else { return }
        closed = true
        stream.close()
        onEnd?()
        onEnd = nil
        inbox.finish()
        gate.close()
        channel.delegate = nil
        channel.close()
        connection.close()
    }
}
#endif
