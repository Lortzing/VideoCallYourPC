import AppKit
import CoreImage
import ScreenCaptureKit

// One short-lived process per authorized call. Only a length-prefixed JPEG
// stream goes to the parent's pipe. No files, listening sockets or audio.
final class Frames: NSObject, SCStreamOutput, SCStreamDelegate {
    let context = CIContext(options: [.cacheIntermediates: false])
    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    var stream: SCStream?
    var displayID: CGDirectDisplayID = 0
    func emit(_ image: CIImage) {
        guard let data = context.jpegRepresentation(of: image, colorSpace: colorSpace,
            options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.72]),
            data.count <= 2 * 1024 * 1024 else { exit(3) }
        var size = UInt32(data.count).bigEndian
        let output = FileHandle.standardOutput
        output.write(Data(bytes: &size, count: 4))
        output.write(data)
    }
    func stream(_ stream: SCStream, didStopWithError error: Error) { exit(4) }
    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, sampleBuffer.isValid,
              let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let code = attachments.first?[.status] as? Int, let status = SCFrameStatus(rawValue: code) else { return }
        if status == .idle || status == .started { return }
        guard status == .complete, let buffer = sampleBuffer.imageBuffer else { exit(5) }
        autoreleasepool { emit(CIImage(cvPixelBuffer: buffer)) }
    }
    func begin() async throws {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first(where: { $0.displayID == CGMainDisplayID() }) else { exit(6) }
        displayID = display.displayID
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let cfg = SCStreamConfiguration()
        let scale = min(1, 1600 / Double(max(display.width, display.height)))
        cfg.width = max(2, Int(Double(display.width) * scale) / 2 * 2)
        cfg.height = max(2, Int(Double(display.height) * scale) / 2 * 2)
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: 15)
        cfg.queueDepth = 3
        cfg.showsCursor = true
        cfg.capturesAudio = false
        cfg.pixelFormat = kCVPixelFormatType_32BGRA
        let source = SCStream(filter: filter, configuration: cfg, delegate: self)
        stream = source
        try source.addStreamOutput(self, type: .screen, sampleHandlerQueue: DispatchQueue(label: "display.frames"))
        try await source.startCapture()
    }
}

private func activeSession() -> Bool {
    guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
    return session[kCGSessionOnConsoleKey as String] as? Bool == true &&
        session["CGSSessionScreenIsLocked"] as? Bool != true
}

@main struct Display {
    static func main() async {
        guard CommandLine.arguments.count == 2 else { exit(1) }
        let mode = CommandLine.arguments[1]
        if mode == "request" { exit(CGRequestScreenCaptureAccess() ? 0 : 2) }
        // Stop even on a static desktop if the parent has vanished.
        FileHandle.standardInput.readabilityHandler = { input in
            if input.availableData.isEmpty { exit(0) }
        }
        let frames = Frames()
        if mode == "test" {
            var red = true
            while true {
                let color = red ? CIColor.red : CIColor.blue
                frames.emit(CIImage(color: color).cropped(to: CGRect(x: 0, y: 0, width: 320, height: 200)))
                red.toggle()
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        guard mode == "main", CGPreflightScreenCaptureAccess() else { exit(2) }
        guard activeSession() else { exit(5) }
        let center = DistributedNotificationCenter.default()
        _ = center.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in exit(5) }
        let workspace = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.screensDidSleepNotification] {
            _ = workspace.addObserver(forName: event, object: nil, queue: .main) { _ in exit(5) }
        }
        do {
            try await frames.begin()
            while true {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                if !activeSession() || CGMainDisplayID() != frames.displayID { exit(5) }
            }
        } catch { exit(4) }
    }
}
