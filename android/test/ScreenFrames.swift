import Foundation
import CoreGraphics

// Synthetic only. Binary output is consumed directly by the JVM via an anonymous pipe.
@main enum ScreenFrames {
    static func main() {
        guard isatty(STDOUT_FILENO) == 0 else { exit(2) }
        let software = ScreenEncoder(testSoftware: true)
        let hardware = ScreenEncoder()
        do {
            for (width, height) in [(640,360), (1280,722), (360,640)] {
                guard let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
                        bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
                        bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue) else { exit(2) }
                ctx.setFillColor(red: 1, green: 0, blue: 0, alpha: 1)
                ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
                guard let image = ctx.makeImage() else { exit(2) }
                let payload: Data
                do { payload = try software.encode(image, bitrate: 1_500_000) }
                catch { payload = try hardware.encode(image, bitrate: 1_500_000) }
                var length = UInt32(payload.count).bigEndian
                withUnsafeBytes(of: &length) { FileHandle.standardOutput.write(Data($0)) }
                FileHandle.standardOutput.write(payload)
            }
        } catch {
            FileHandle.standardError.write(Data("Synthetic AVC encoder unavailable\n".utf8))
            exit(2)
        }
    }
}
