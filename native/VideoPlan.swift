import Foundation

// One outstanding image, one newest capture. ACK time includes decode and
// composition, not just network RTT. A single late frame must not cause churn.
struct VideoPlan {
    private(set) var level = 2
    private var slow = 0, fast = 0
    var preference = VideoPreference()
    // Probe once per call when even small IDRs repeatedly take a long time to
    // display. Compare actual ACK times, without assuming a decoder fault.
    private var lateAVC = 0, probeFrames = 0
    private var avcTotal: UInt64 = 0, jpegTotal: UInt64 = 0
    private var probeDone = false
    private(set) var preferJPEG = false
    mutating func observeCodec(compressed: Bool, ms: UInt64, bytes: Int) {
        guard !probeDone else { return }
        if !preferJPEG {
            guard compressed, ms >= 180, ms < 1500, bytes < 64000 else {
                lateAVC = 0
                avcTotal = 0
                return
            }
            lateAVC += 1
            avcTotal += ms
            preferJPEG = lateAVC == 4
        } else if !compressed {
            probeFrames += 1
            jpegTotal += ms
            if bytes > 350000 || ms > 800 {
                preferJPEG = false
                probeDone = true
            } else if probeFrames == 4 {
                preferJPEG = jpegTotal * 4 < avcTotal * 3
                probeDone = true
            }
        }
    }
    private var picture: Int {
        preference.side == 0 ? level : VideoPreference.sides.firstIndex(of: preference.side)!
    }
    var side: Int { [480, 720, 960, 1280][picture] }
    var quality: Double { [0.55, 0.66, 0.76, 0.84][picture] }
    var fps: Int { preference.fps == 0 ? [5, 8, 12, 15][level] : preference.fps }
    var interval: UInt64 { UInt64((1000 + fps - 1) / fps) }
    var bitrate: Int { [900000, 2100000, 4200000, 7000000][picture] * fps / 15 }
    mutating func observe(ms: UInt64, bytes: Int) {
        // A late ACK for a small frame is weak evidence of a bandwidth limit.
        // Avoid successively shrinking text to 480 px on decoder-bound phones.
        let congested = (ms > 230 && bytes > 64000) || bytes > 350000
        slow = congested ? slow + 1 : 0
        fast = ms < 105 && bytes < 200000 ? fast + 1 : 0
        if slow >= 2 || (ms > 800 && bytes > 64000) { level = max(0, level - 1); slow = 0 }
        if fast >= 12 { level = min(3, level + 1); fast = 0 }
    }
    static func size(width: Double, height: Double, side: Int, h264: Bool = false) throws -> (Int,Int) {
        guard width.isFinite, height.isFinite, min(width,height) >= 16, (16...1280).contains(side)
        else { throw ScreenStreamError.invalid }
        // Keep both landscape and portrait within the advertised AVC envelope.
        let limit = h264 ? 720 / min(width, height) : 1
        let factor = min(1, limit, Double(side) / max(width, height))
        let w = Int(width * factor) & ~1, h = Int(height * factor) & ~1
        guard min(w,h) >= 16 else { throw ScreenStreamError.invalid }
        return (w, h)
    }
}

// This type deliberately has no fields for addresses, IDs, errors, names or content.
struct CallDiagnostics {
    enum Kind: String { case none = "", temporary = "VC1", paired = "RTC" }
    enum Stage: String { case opening = "协商", direct = "已直连", sharing = "等待首帧", shown = "首帧已确认", ended = "已结束" }
    static var now: UInt64 { DispatchTime.now().uptimeNanoseconds / 1_000_000 }
    private(set) var kind: Kind = .none
    var stage: Stage = .opening
    private(set) var frames = 0, bytes = 0, h264 = 0
    var dropped = 0, recoveries = 0, captured = 0, encoded = 0, decoded = 0
    var encoderFailed = false, latencyJPEG = false
    private(set) var first: UInt64?, last: UInt64?
    private var start: UInt64?
    private var sampleStart: UInt64?
    private var sampleFrames = 0
    private(set) var confirmedFPS: Double?
    private var types = ""
    init(_ kind: Kind = .none) { self.kind = kind }
    mutating func startViewing(_ now: UInt64 = Self.now) {
        stage = .sharing
        start = now
    }
    mutating func pauseSampling() {
        confirmedFPS = nil
        sampleStart = nil
    }
    mutating func confirmed(size: Int, compressed: Bool, candidates: [String], now: UInt64 = Self.now) {
        if first == nil, let start, now >= start { first = now - start }
        if let sampleStart, now >= sampleStart, now - sampleStart >= 3000 {
            confirmedFPS = Double(frames + 1 - sampleFrames) * 1000 / Double(now - sampleStart)
            self.sampleStart = nil
        }
        frames += 1
        if sampleStart == nil { sampleStart = now; sampleFrames = frames }
        if compressed { h264 += 1 }
        bytes += size
        last = now
        stage = .shown
        types = candidates.count == 2 && candidates.allSatisfy { ["host","srflx","prflx"].contains($0) }
            ? candidates.joined(separator: "/") : ""
    }
    var summary: String {
        guard kind != .none else { return "" }
        var rows = [kind.rawValue, stage.rawValue]
        if !types.isEmpty { rows.append(types) }
        if let first { rows.append("首帧 \(first) ms") }
        #if os(macOS)
        rows.append("采集 \(captured) · 编码 \(encoded) · 丢弃 \(dropped)")
        #else
        rows.append("解码 \(decoded)")
        #endif
        rows.append("显示确认 \(frames) · H.264 \(h264) · \(bytes / 1024) KiB")
        if let confirmedFPS { rows.append(String(format: "最近确认 %.1f 帧/秒", confirmedFPS)) }
        if recoveries > 0 { rows.append("恢复 \(recoveries)") }
        if encoderFailed { rows.append("硬编不可用，使用 JPEG") }
        else if latencyJPEG { rows.append("按确认耗时切换 JPEG") }
        return rows.joined(separator: " · ")
    }
}
