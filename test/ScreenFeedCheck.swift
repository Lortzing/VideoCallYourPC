import Foundation
import CoreVideo

@main @MainActor struct ScreenFeedCheck {
    static func surface(_ color: UInt32) -> CVPixelBuffer {
        var buffer: CVPixelBuffer?
        precondition(CVPixelBufferCreate(nil, 1280, 720, kCVPixelFormatType_32BGRA, nil, &buffer) == kCVReturnSuccess)
        let pixel = buffer!
        CVPixelBufferLockBaseAddress(pixel, [])
        let address = CVPixelBufferGetBaseAddress(pixel)!.assumingMemoryBound(to: UInt32.self)
        address.initialize(repeating: color, count: CVPixelBufferGetBytesPerRow(pixel) * 720 / 4)
        CVPixelBufferUnlockBaseAddress(pixel, [])
        return pixel
    }

    static func main() async throws {
        var pending: CheckedContinuation<Void,Never>?
        var endings = 0
        let lifetime = CaptureLifetime()
        let start = Task {
            try await lifetime.start(begin: { await withCheckedContinuation { pending = $0 } },
                                     end: { endings += 1 })
        }
        while pending == nil { await Task.yield() }
        let stop = lifetime.stop()
        await Task.yield()
        precondition(endings == 0)
        pending?.resume()
        do { try await start.value; fatalError("late capture started") } catch is CancellationError {}
        let closed = await stop.value
        let again = await lifetime.stop().value
        precondition(closed && again && endings == 1)
        let bad = CaptureLifetime()
        try await bad.start(begin: {}, end: { throw ScreenStreamError.invalid })
        let failed = await bad.stop().value
        precondition(!failed)
        print("Late capture start, ordered stop and failed shutdown reporting passed")
        var plan = VideoPlan()
        for (delay, size, useJPEG) in [(65, 105000, true), (300, 90000, false), (70, 400000, false)] {
            var compare = VideoPlan()
            compare.observeCodec(compressed: false, ms: 350, bytes: 40000)
            for _ in 0..<4 {
                precondition(!compare.preferJPEG)
                compare.observeCodec(compressed: true, ms: 300, bytes: 7500)
            }
            precondition(compare.preferJPEG)
            for _ in 0..<4 { compare.observeCodec(compressed: false, ms: UInt64(delay), bytes: size) }
            precondition(compare.preferJPEG == useJPEG)
            for _ in 0..<10 { compare.observeCodec(compressed: true, ms: 400, bytes: 7500) }
            precondition(compare.preferJPEG == useJPEG)
        }
        let original = plan.side
        plan.observe(ms: 300, bytes: 500)
        precondition(plan.side == original)
        plan.observe(ms: 300, bytes: 500)
        precondition(plan.side == original)
        for _ in 0..<2 { plan.observe(ms: 300, bytes: 100000) }
        precondition(plan.side == 720)
        for _ in 0..<5 { plan.observe(ms: 900, bytes: 90000) }
        precondition(plan.side == 480)
        for _ in 0..<36 { plan.observe(ms: 75, bytes: 60000) }
        precondition(plan.side == 1280)
        var manual = plan
        manual.preference = VideoPreference(side: 1280, fps: 30)
        for _ in 0..<6 { manual.observe(ms: 900, bytes: 200000) }
        precondition(manual.side == 1280 && manual.interval == 34 && manual.fps == 30)
        manual.preference = VideoPreference(side: 720)
        precondition(manual.side == 720 && manual.fps == 5)
        manual.preference = VideoPreference(fps: 10)
        precondition(manual.side == 480 && manual.interval == 100)
        var stats = CallDiagnostics(.temporary)
        for i in 0...30 { stats.confirmed(size: 100, compressed: false, candidates: [], now: UInt64(i*100)) }
        precondition(stats.confirmedFPS == 10)
        let even = try VideoPlan.size(width: 953, height: 603, side: plan.side)
        precondition(even == (952,602))
        for (w,h) in [(1280,800), (800,1280), (1280,1280), (1280,722)] {
            let (x,y) = try VideoPlan.size(width: Double(w), height: Double(h), side: 1280, h264: true)
            precondition(min(x,y) <= 720 && max(x,y) <= 1280 && (x|y)&1 == 0)
        }
        precondition((try? VideoPlan.size(width: .nan, height: 120, side: plan.side)) == nil)
        let feed = ScreenFeed(), worker = ScreenCompressor()
        let red = surface(0xffff0000), blue = surface(0xff0000ff)
        for _ in 0..<30 { feed.publish(red) }
        feed.publish(blue)
        let (latest, total, dropped) = feed.take(repeatLast: false)!
        precondition(latest.pixel === blue && total == 31 && dropped == 30)
        precondition(feed.take(repeatLast: false) == nil && feed.take(repeatLast: true)?.0.pixel === blue)
        var sender = ScreenStream(), receiver = ScreenStream()
        var report = CallDiagnostics(.paired)
        report.startViewing(10)
        for i in 0..<3 {
            plan.observe(ms: 900, bytes: 20000)
            let (data, fallback) = try await worker.encode(latest, plan: plan, h264: i > 0)
            precondition(!fallback)
            try sender.begin(data)
            var assembled: Data?
            while sender.hasNext { assembled = try receiver.receive(sender.next()) }
            guard let assembled, assembled == data else { fatalError("bad reassembly") }
            let image = try i > 0 ? ScreenH264.decode(assembled) : ScreenJPEG.decode(assembled)
            precondition(image.width == plan.side)
            try sender.acknowledge(receiver.displayed())
            report.confirmed(size: data.count, compressed: i > 0, candidates: ["private", "host"], now: UInt64(40+i))
        }
        precondition(report.frames == 3 && report.h264 == 2 && report.first == 30 && !report.summary.contains("private"))
        feed.stop()
        feed.publish(red)
        precondition(!feed.live && feed.take(repeatLast: true) == nil)
        print("Latest-only synthetic surfaces, adaptive JPEG / hardware H264, display ACK and diagnostic filtering passed")
    }
}
