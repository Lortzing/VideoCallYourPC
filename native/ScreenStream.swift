import Foundation
import ImageIO
import UniformTypeIdentifiers

// One transport per authenticated call. Data([2]) is the existing in-process
// acknowledgement. The RTC transport binds it to a specific frame on the wire.
@MainActor protocol ScreenConnection: AnyObject {
    var selectedTypes: [String] { get }
    var isAuthorized: Bool { get }
    var recovering: Bool { get }
    func checkRecovery() async throws
    func send(_ bytes:Data) async throws
    func sendScreen(_ bytes:Data, allowed:() -> Bool) async throws
    func sendTool(_ bytes:Data, allowed:() -> Bool) async throws
    func receive() async throws -> Data
    func close()
}

extension ScreenConnection {
    var selectedTypes: [String] { [] }
    var isAuthorized:Bool { true }
    var recovering:Bool { false }
    func checkRecovery() async throws {}
    func sendTool(_ bytes:Data, allowed:() -> Bool) async throws {
        guard allowed() else { return }
        try await send(bytes)
    }
    func sendScreen(_ bytes:Data, allowed:() -> Bool) async throws {
        guard allowed() else { throw ScreenStreamError.closed }
        try await send(bytes)
    }
}

enum ScreenStreamError: Error { case invalid, closed, unverified }

// A decoded image waits for its own view callback. Cancel wakes the reader
// even when the view disappears before the next refresh.
@MainActor final class FrameReceipt {
    private var pending: (ObjectIdentifier, CheckedContinuation<Void,Error>)?

    func isPending(_ image: AnyObject) -> Bool {
        pending?.0 == ObjectIdentifier(image)
    }

    func wait(for image: AnyObject, publish: () -> Void) async throws {
        guard pending == nil, !Task.isCancelled else { throw ScreenStreamError.closed }
        try await withCheckedThrowingContinuation { continuation in
            pending = (ObjectIdentifier(image), continuation)
            publish()
        }
    }

    @discardableResult func applied(_ image: AnyObject) -> Bool {
        guard let (id, continuation) = pending, id == ObjectIdentifier(image) else { return false }
        pending = nil
        continuation.resume()
        return true
    }

    func cancel() {
        let previous = pending
        pending = nil
        previous?.1.resume(throwing: ScreenStreamError.closed)
    }
}

enum ScreenJPEG {
    static let limit = 2 * 1024 * 1024

    // Inspect dimensions before allocating a decoded bitmap.
    static func decode(_ bytes:Data) throws -> CGImage {
        guard bytes.count <= limit, bytes.starts(with:[0xff,0xd8]), bytes.suffix(2) == Data([0xff,0xd9]),
              let source = CGImageSourceCreateWithData(bytes as CFData,nil),
              CGImageSourceGetType(source) as String? == UTType.jpeg.identifier,
              CGImageSourceGetCount(source) == 1,
              let info = CGImageSourceCopyPropertiesAtIndex(source,0,nil) as? [CFString:Any],
              let width = info[kCGImagePropertyPixelWidth] as? Int,
              let height = info[kCGImagePropertyPixelHeight] as? Int,
              (1...1280).contains(width), (1...1280).contains(height),
              let image = CGImageSourceCreateImageAtIndex(source,0,[kCGImageSourceShouldCacheImmediately:true] as CFDictionary),
              CGImageSourceGetStatusAtIndex(source,0) == .statusComplete,
              image.width == width, image.height == height else { throw ScreenStreamError.invalid }
        return image
    }
}

// Big-endian frame number, full length and offset. The reliable ordered
// channel must deliver every piece exactly once, including the final short one.
struct ScreenStream {
    static let chunk = 16384
    static let header = 13
    private var number: UInt32 = 1
    private var total = 0
    private var frame = Data()
    private enum State { case idle, sending, waiting, receiving, displaying, closed }
    private var state = State.idle

    private func word(_ value:UInt32) -> Data {
        withUnsafeBytes(of:value.bigEndian) { Data($0) }
    }
    private var ack: Data { Data([0x12]) + word(number) }
    mutating func close() {
        state = .closed
        frame = Data()
        total = 0
    }
    private mutating func invalid() -> ScreenStreamError {
        close()
        return .invalid
    }
    private mutating func advance() {
        if number == UInt32.max { close() }
        else { state = .idle; number += 1 }
    }

    mutating func begin(_ data:Data) throws {
        guard state == .idle, (1...ScreenJPEG.limit).contains(data.count) else { throw invalid() }
        frame = data
        total = data.count
        state = .sending
    }
    mutating func next() throws -> Data {
        guard state == .sending else { throw invalid() }
        let size = min(frame.count, Self.chunk)
        var packet = Data([0x11])
        packet.append(word(number))
        packet.append(word(UInt32(total)))
        packet.append(word(UInt32(total-frame.count)))
        packet.append(frame.prefix(size))
        frame = frame.dropFirst(size)
        if frame.isEmpty { frame = Data(); state = .waiting }
        return packet
    }
    var hasNext: Bool { state == .sending }

    mutating func acknowledge(_ packet:Data) throws {
        guard state == .waiting, packet.count == 5, let type = packet.first,
              (0x12...0x14).contains(type), packet.dropFirst() == word(number) else { throw invalid() }
        advance()
    }
    mutating func receive(_ packet:Data) throws -> Data? {
        guard state == .idle || state == .receiving, packet.count > Self.header,
              packet.first == 0x11 else { throw invalid() }
        func read(_ start:Int) -> Int {
            packet.dropFirst(start).prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        }
        let length = read(5)
        guard read(1) == Int(number), (1...ScreenJPEG.limit).contains(length),
              state == .idle || total == length, read(9) == frame.count,
              packet.count-Self.header == min(Self.chunk,length-frame.count) else { throw invalid() }
        total = length
        state = .receiving
        frame.append(packet.dropFirst(Self.header))
        guard frame.count == length else { return nil }
        let result = frame
        frame = Data()
        state = .displaying
        return result
    }
    mutating func displayed() throws -> Data {
        guard state == .displaying else { throw invalid() }
        let packet = ack
        advance()
        return packet
    }
}
