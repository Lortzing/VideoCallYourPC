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
    var isAuthorized:Bool { !closed && inbox.active && valid() }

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
            try await link.verify()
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

    private func verify() async throws {
        guard !closed, inbox.active, valid(), !Task.isCancelled else { throw ScreenStreamError.closed }
        let direct = await withCheckedContinuation { continuation in
            gate.checkCurrent(connection,localCandidates:local,remoteCandidates:remote) {
                continuation.resume(returning:$0)
            }
        }
        guard direct, !closed, inbox.active, valid(), !Task.isCancelled, channel.readyState == .open
        else { throw ScreenStreamError.unverified }
    }
    private func write(_ packet:Data) throws {
        guard channel.sendData(RTCDataBuffer(data:packet,isBinary:true)) else { throw ScreenStreamError.closed }
    }
    func send(_ bytes:Data) async throws {
        try await sendScreen(bytes,allowed:{true})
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
                if mac {
                    try stream.acknowledge(packet)
                    return Data([2])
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
