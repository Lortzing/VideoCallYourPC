import Foundation
import CoreGraphics

@main
enum ScreenCodecCheck {
    private static func image(_ width: Int, _ height: Int, reverse: Bool = false) -> CGImage {
        let context = bitmap(width, height)
        for half in 0...1 {
            let red = (half == 0) != reverse
            context.setFillColor(red: red ? 1 : 0, green: 0, blue: red ? 0 : 1, alpha: 1)
            context.fill(CGRect(x: 0, y: half * height / 2, width: width, height: (height + 1) / 2))
        }
        return context.makeImage()!
    }

    private static func bitmap(_ width: Int, _ height: Int) -> CGContext {
        CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4,
                  space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    }

    private static func verify(_ data: Data, _ width: Int, _ height: Int, reverse: Bool = false) throws {
        let frame = try ScreenH264.decode(data)
        precondition(frame.width == width && frame.height == height)
        let context = bitmap(width, height)
        context.draw(frame, in: CGRect(x: 0, y: 0, width: width, height: height))
        let pixels = context.data!.assumingMemoryBound(to: UInt8.self)
        for y in [height/4, 3*height/4] {
            let index = (y * width + width/2) * 4
            let blue = (y < height/2) != reverse
            precondition(pixels[index + (blue ? 2 : 0)] > 180 && pixels[index + (blue ? 0 : 2)] < 70)
        }
    }

    private static func reject<T>(_ action: () throws -> T) {
        do {
            _ = try action()
            preconditionFailure("invalid frame accepted")
        } catch {}
    }

    private static func malformed(_ valid: Data) throws {
        func next(_ offset: Int) -> Int {
            let length = valid.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: offset, as: UInt32.self).bigEndian) }
            return offset + 4 + length
        }
        let pps = next(8), access = next(pps)
        func changed(_ offset: Int, _ replacement: [UInt8]) {
            var data = valid
            data.replaceSubrange(offset..<(offset + replacement.count), with: replacement)
            reject { try ScreenH264.decode(data) }
        }
        changed(0, [0])
        changed(4, [0, 14])
        changed(4, [2, 129])
        changed(4, [5, 2])
        changed(4, [2, 126]) // Even but disagrees with the SPS.
        changed(6, [1, 102])
        for position in [8, pps, access] {
            changed(position, [0, 0, 0, 0])
            changed(position, [255, 255, 255, 255])
            changed(position + 4, [0x81])
            changed(position + 4, [0x61])
            changed(position + 4, [0])
        }
        changed(8, [0, 0, 16, 1])
        changed(pps, [0, 0, 16, 1])
        changed(12, [0x68])
        changed(pps + 4, [0x67])
        for count in [0, 4, 7, 8, 12, pps, access, access + 4, valid.count - 1] {
            reject { try ScreenH264.decode(valid.prefix(count)) }
        }
        let delimiter = Data([0, 0, 0, 2, 9, 0xf0])
        reject { try ScreenH264.decode(valid.prefix(access) + delimiter) }
        var excess = valid
        for _ in 1...64 { excess.append(delimiter) }
        reject { try ScreenH264.decode(excess) }
        reject { try ScreenH264.decode(valid + Data([0])) }
        reject { try ScreenH264.decode(valid + Data(count: 2 * 1024 * 1024 + 1 - valid.count)) }
        try verify((Data([42]) + valid).dropFirst(), 640, 360)
    }

    private static func check(_ encoder: ScreenEncoder) throws {
        let first = try encoder.encode(image(640, 360), bitrate: 2_000_000)
        let second = try encoder.encode(image(640, 360, reverse: true), bitrate: 900_000, fps: 30)
        let third = try encoder.encode(image(1280, 722), bitrate: 3_000_000, fps: 5)
        try verify(third, 1280, 722)
        try verify(second, 640, 360, reverse: true)
        try verify(first, 640, 360)
        try malformed(first)
    }

    static func main() {
        let encoder = ScreenEncoder()
        reject { try encoder.encode(image(641, 360), bitrate: 100_000) }
        reject { try encoder.encode(image(1282, 360), bitrate: 100_000) }
        reject { try encoder.encode(image(640, 14), bitrate: 100_000) }
        reject { try encoder.encode(image(640, 360), bitrate: 0) }
        reject { try encoder.encode(image(640, 360), bitrate: 900_000, fps: 31) }
        var ran = false
        for hardware in [true, false] {
            let name = hardware ? "hardware" : "software"
            do {
                try check(hardware ? encoder : ScreenEncoder(testSoftware: true))
                print(name, "H.264 synthetic round trip passed")
                ran = true
            } catch ScreenCodecFailure.unavailable(let status) {
                print(name, "encoder unavailable", status)
            } catch {
                print(name, "failed", error)
                exit(1)
            }
        }
        if !ran { exit(1) }
    }
}
