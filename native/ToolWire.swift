import Foundation

// Zero selects the local adaptive plan on Mac and follows Mac on phones.
struct VideoPreference: Equatable, Sendable {
    static let sides = [0, 720, 960, 1280]
    static let rates = [0, 5, 10, 15, 24, 30]
    let side: Int
    let fps: Int
    init(side: Int = 0, fps: Int = 0) {
        self.side = Self.sides.contains(side) ? side : 0
        self.fps = Self.rates.contains(fps) ? fps : 0
    }
    init?(_ body: Data) {
        guard body.count == 2, let q = body.first, Int(q) < Self.sides.count,
              let f = body.last, Self.rates.contains(Int(f)) else { return nil }
        self.init(side: Self.sides[Int(q)], fps: Int(f))
    }
    var bytes: Data { Data([UInt8(Self.sides.firstIndex(of: side)!), UInt8(fps)]) }
    // Initial settings after reconnect must not undo later local changes.
    func applying(_ request: Self, fields: UInt8, previous: Self?, defaults: Self) -> Self {
        let useSide = fields == 0 ? previous?.side != request.side : fields & 1 != 0
        let useRate = fields == 0 ? previous?.fps != request.fps : fields & 2 != 0
        return Self(side: useSide ? (request.side == 0 ? defaults.side : request.side) : side,
                    fps: useRate ? (request.fps == 0 ? defaults.fps : request.fps) : fps)
    }
    static func load(_ store: UserDefaults = .standard) -> Self {
        Self(side: store.integer(forKey: "video.side"), fps: store.integer(forKey: "video.fps"))
    }
    func save(_ store: UserDefaults = .standard) {
        store.set(side, forKey: "video.side")
        store.set(fps, forKey: "video.fps")
    }
}

// One authenticated record. The underlying connection authenticates the
// sender and enforces ordering. Message IDs are never access credentials.
struct ToolPacket: Equatable, Sendable {
    enum Kind: UInt8, Sendable {
        case config = 67, ring = 82, speech = 83, stop = 88, board = 66, inbox = 73, source = 68
        case videoPreference = 71, videoApplied = 89
        case requestSpeech = 86, renderedSpeech = 84, mp3 = 77
        case receipt = 65, press = 80, mic = 85, refresh = 81, h264 = 72
        var phone: Bool { self == .videoPreference || self == .requestSpeech || self == .receipt || self == .press || self == .mic || self == .refresh || self == .h264 }
        var audio: Bool { self == .mic || self == .source }
    }
    enum Fault: Error { case invalid }
    let kind: Kind
    let id: UUID
    let body: Data
    init(_ kind: Kind, _ id: UUID, _ body: Data = Data()) {
        self.kind = kind
        self.id = id
        self.body = Data(body)
    }
    var bytes: Data {
        Data([0x31, kind.rawValue]) + withUnsafeBytes(of: id.uuid) { Data($0) } + body
    }
    var value: UInt8 { body.first ?? 0 }
    var text: String { String(decoding: body, as: UTF8.self) }
    init(_ data: Data, fromPhone: Bool) throws {
        guard (18...16018).contains(data.count), data.first == 0x31,
              let kind = Kind(rawValue: data[data.startIndex + 1]), kind.phone == fromPhone
        else { throw Fault.invalid }
        let raw = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 2, as: uuid_t.self) }
        self.init(kind, UUID(uuid: raw), data.dropFirst(18))
        guard valid else { throw Fault.invalid }
    }
    // An application-defined UUIDv8 for S and C. Older UUIDv4 senders never get a new verb.
    static func speechID() -> UUID { capabilityID() }
    static func capabilityID() -> UUID {
        var value = UUID().uuid
        value.6 = 0x80 | (value.6 & 0x0f)
        return UUID(uuid: value)
    }
    // C-v8 "VCB1": a phone may ask to exchange heartbeats after the first display.
    static func backgroundConfigID() -> UUID {
        var value = capabilityID().uuid
        (value.0, value.1, value.2, value.3) = (0x56, 0x43, 0x42, 0x31)
        (value.4, value.5) = (0x4d, 0x31)
        return UUID(uuid: value)
    }
    static func offersMP3(_ id: UUID) -> Bool {
        let v = id.uuid
        return v.6 >> 4 == 8 && (v.0,v.1,v.2,v.3,v.4,v.5) == (0x56,0x43,0x42,0x31,0x4d,0x31)
    }
    static let mp3Limit = 720000
    static let speechLimit = 16000 * 2 * 120
    fileprivate var valid: Bool {
        switch kind {
        case .videoPreference:
            return id.uuid.6 >> 4 == 8 && body.count == 3 && body.last! <= 3 && VideoPreference(body.prefix(2)) != nil
        case .videoApplied: return id.uuid.6 >> 4 == 8 && VideoPreference(body) != nil
        case .config: return body.count == 1 && value < 8
        case .ring, .stop, .refresh, .h264: return body.isEmpty
        case .receipt: return body.count == 1 && (1...4).contains(value)
        case .press: return body.count == 1 && value <= 1
        case .mic, .source: return (2...1280).contains(body.count) && body.count.isMultiple(of: 2)
        case .speech, .inbox:
            guard body.count <= 8000, let text = String(data: body, encoding: .utf8) else { return false }
            return text.utf16.count <= (kind == .speech ? 300 : 2000) &&
                !text.contains("\0") && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .requestSpeech: return body.isEmpty && id.uuid.6 >> 4 == 8
        case .renderedSpeech:
            guard id.uuid.6 >> 4 == 8 else { return false }
            if body.isEmpty { return true } // unavailable
            guard (10...15008).contains(body.count), body.count.isMultiple(of: 2) else { return false }
            let (length, offset) = fragment
            return (2...Self.speechLimit).contains(length) && length.isMultiple(of: 2) &&
                offset < length && offset % 15000 == 0 && body.count == 8 + min(15000, length - offset)
        case .mp3, .board:
            guard (9...15008).contains(body.count) else { return false }
            let (length, offset) = fragment
            return (1...(kind == .mp3 ? Self.mp3Limit : 60000)).contains(length) && offset < length && offset % 15000 == 0 &&
                body.count == 8 + min(15000, length - offset)
        }
    }
    fileprivate var fragment: (Int, Int) {
        body.withUnsafeBytes { bytes in
            (Int(UInt32(bigEndian: bytes.loadUnaligned(as: UInt32.self))),
             Int(UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: 4, as: UInt32.self))))
        }
    }
    static func mp3(_ data: Data, id: UUID) throws -> [ToolPacket] {
        guard (1...mp3Limit).contains(data.count) else { throw Fault.invalid }
        return fragments(.mp3, data, id)
    }
    static func drawing(_ data: Data, id: UUID) throws -> [ToolPacket] {
        guard (1...60000).contains(data.count) else { throw Fault.invalid }
        return fragments(.board, data, id)
    }
    static func render(_ data: Data, id: UUID) throws -> [ToolPacket] {
        guard id.uuid.6 >> 4 == 8, (2...speechLimit).contains(data.count),
              data.count.isMultiple(of: 2) else { throw Fault.invalid }
        return fragments(.renderedSpeech, data, id)
    }
    private static func fragments(_ kind: Kind, _ data: Data, _ id: UUID) -> [ToolPacket] {
        func word(_ n: Int) -> Data { withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) } }
        return stride(from: 0, to: data.count, by: 15000).map { offset in
            let body = word(data.count) + word(offset) + data.dropFirst(offset).prefix(15000)
            return ToolPacket(kind, id, body)
        }
    }
}

struct ToolDrawing {
    let kind: ToolPacket.Kind
    init(kind: ToolPacket.Kind = .board) { self.kind = kind }
    private(set) var id: UUID?
    private var total = 0
    private var parts = Data()
    mutating func append(_ packet: ToolPacket) throws -> Data? {
        guard packet.kind == kind, (kind == .board || kind == .mp3), packet.valid else { throw ToolPacket.Fault.invalid }
        let (length, offset) = packet.fragment
        if id == nil { id = packet.id; total = length }
        guard packet.id == id, length == total, offset == parts.count else { throw ToolPacket.Fault.invalid }
        parts.append(packet.body.dropFirst(8))
        guard parts.count == length else { return nil }
        defer { self = ToolDrawing(kind: kind) }
        return parts
    }
}

@MainActor protocol ToolEndpoint: AnyObject {
    func begin(_ pipe: ToolPipe, peer: String?, automatic: Bool, window: Bool)
    func receive(_ packet: ToolPacket) throws
    func interrupted(_ paused: Bool)
    func end()
}

// An instance belongs to exactly one call. No old asynchronous sender can
// acquire another channel. Never enqueue audio to be replayed on recovery.
@MainActor final class ToolPipe {
    let id = UUID()
    private weak var endpoint: (any ToolEndpoint)?
    private let link: ScreenConnection
    private let allowed: () -> Bool
    private let failure: () -> Void
    private var pending = [ToolPacket]()
    private var worker: Task<Void, Never>?
    private var generation = 0
    private var speechGeneration = 0
    private var audioGeneration = 0
    private var closed = false
    private(set) var paused = false
    var ready: Bool { !closed && !paused && !link.recovering && link.isAuthorized && allowed() }

    init(_ endpoint: any ToolEndpoint, link: ScreenConnection,
         allowed: @escaping () -> Bool, failure: @escaping () -> Void) {
        self.endpoint = endpoint
        self.link = link
        self.allowed = allowed
        self.failure = failure
    }
    func receive(_ data: Data, fromPhone: Bool) throws {
        let packet = try ToolPacket(data, fromPhone: fromPhone)
        guard ready else { return }
        try endpoint?.receive(packet)
    }
    @discardableResult func send(_ packet: ToolPacket) -> Bool { send([packet]) }
    @discardableResult func send(_ batch: [ToolPacket]) -> Bool {
        guard ready, !batch.isEmpty, batch.count + pending.count <= 32,
              batch.allSatisfy({ $0.valid }) else { return false }
        if batch.first?.kind.audio == true && pending.count >= 3 { return false }
        pending.append(contentsOf: batch)
        if worker == nil { worker = Task { await self.drain() } }
        return true
    }
    func cancelRenderedSpeech() {
        speechGeneration &+= 1
        pending.removeAll { $0.kind == .renderedSpeech || $0.kind == .mp3 }
    }
    var canSendSpeech: Bool { ready && pending.count < 3 }
    func mute() {
        audioGeneration &+= 1
        pending.removeAll { $0.kind.audio || ($0.kind == .press && $0.value == 1) }
    }
    private func drain() async {
        defer { worker = nil }
        while ready, !pending.isEmpty {
            let packet = pending.removeFirst()
            let token = generation
            let voice = speechGeneration
            let sound = audioGeneration
            let sensitive = packet.kind.audio || (packet.kind == .press && packet.value == 1)
            do {
                try await link.sendTool(packet.bytes) {
                    self.ready && token == self.generation && (!sensitive || self.audioGeneration == sound) &&
                        ((packet.kind != .renderedSpeech && packet.kind != .mp3) || voice == self.speechGeneration)
                }
            } catch {
                if token != generation { continue }
                if !closed && !link.recovering { failure() }
                return
            }
        }
    }
    func interrupt(_ value: Bool) {
        guard !closed, paused != value else { return }
        paused = value
        generation += 1
        pending.removeAll()
        endpoint?.interrupted(value)
    }
    func close() {
        guard !closed else { return }
        closed = true
        pending.removeAll()
        worker?.cancel()
        endpoint?.end()
        endpoint = nil
    }
}
