#if os(macOS)
import AppKit
import CoreImage
import ScreenCaptureKit

// Do not queue the display stream behind the network. Retain at most one
// pending surface and one being processed. Idle frames repeat the last
// encoded picture at low frequency, only while the stream is healthy.
final class ScreenFeed: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    struct Sample {
        let pixel: CVPixelBuffer
        let generation: UInt64
    }
    private let lock = NSLock()
    private var latest: Sample?
    private var terminal = false
    private var activity: UInt64 = 0
    private var captured = 0, skipped = 0
    private var consumed: UInt64 = 0
    private let queue = DispatchQueue(label: "vcpc.latest.screen")
    @MainActor private let lifetime = CaptureLifetime()
    var live: Bool { lock.withLock { !terminal } }

    @MainActor func start(_ filter: SCContentFilter) async throws {
        let size = filter.contentRect.size
        let scale = max(1, CGFloat(filter.pointPixelScale))
        let config = SCStreamConfiguration()
        (config.width, config.height) = try VideoPlan.size(width: size.width * scale, height: size.height * scale, side: 1280)
        config.queueDepth = 4
        config.minimumFrameInterval = CMTime(value: 1, timescale: 30)
        config.pixelFormat = kCVPixelFormatType_32BGRA
        config.showsCursor = true
        config.capturesAudio = false
        let value = SCStream(filter: filter, configuration: config, delegate: self)
        try value.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
        try await lifetime.start(value)
    }
    @discardableResult @MainActor func stop() -> Task<Bool,Never> {
        finish()
        return lifetime.stop()
    }
    private func finish() {
        lock.withLock { terminal = true; latest = nil }
    }
    func stream(_ stream: SCStream, didStopWithError error: Error) { finish() }
    func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, sample.isValid,
              let rows = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[SCStreamFrameInfo:Any]],
              let raw = rows.first?[.status] as? Int, let status = SCFrameStatus(rawValue: raw) else { return }
        switch status {
        case .complete:
            guard let pixel = sample.imageBuffer else { return }
            publish(pixel)
        case .idle, .started: break
        default: finish()
        }
    }
    func publish(_ pixel: CVPixelBuffer) {
        lock.withLock {
            guard !terminal else { return }
            if activity != consumed { skipped += 1 }
            activity &+= 1
            captured += 1
            latest = Sample(pixel: pixel, generation: activity)
        }
    }
    func take(repeatLast: Bool) -> (Sample,Int,Int)? {
        lock.withLock {
            guard !terminal, let latest, repeatLast || consumed != activity else { return nil }
            consumed = activity
            return (latest,captured,skipped)
        }
    }
}

actor ScreenCompressor {
    private let ci = CIContext(options: [.cacheIntermediates: false])
    private let encoder = ScreenEncoder()
    private var failed = false
    func encode(_ sample: ScreenFeed.Sample, plan: VideoPlan, h264: Bool) throws -> (Data,Bool) {
        let input = CIImage(cvPixelBuffer: sample.pixel)
        let original = input.extent.size
        let (w,h) = try VideoPlan.size(width: original.width, height: original.height, side: plan.side, h264: h264 && !failed)
        let resized = input.transformed(by: .init(scaleX: CGFloat(w)/original.width, y: CGFloat(h)/original.height))
        guard let image = ci.createCGImage(resized, from: CGRect(x: 0,y: 0,width: w,height: h))
        else { throw ScreenStreamError.invalid }
        if h264 && !failed && min(w,h) >= 64 {
            if let bytes = try? encoder.encode(image, bitrate: plan.bitrate, fps: plan.fps), bytes.count <= ScreenJPEG.limit {
                return (bytes,false)
            }
            failed = true
        }
        guard let jpeg = NSBitmapImageRep(cgImage: image).representation(using: .jpeg,
                  properties: [.compressionFactor: plan.quality]), jpeg.count <= ScreenJPEG.limit
        else { throw ScreenStreamError.invalid }
        return (jpeg,failed)
    }
}
#endif
