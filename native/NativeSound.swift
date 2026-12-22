import AVFoundation
import Foundation

// 16 kHz signed mono PCM. Each producer owns one converter on a serial queue.
// A bounded stream separates realtime callbacks from network backpressure.
final class VoiceFrames: @unchecked Sendable {
    static let format = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: 16000,
                                      channels: 1, interleaved: true)!
    let frames = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(3))
    private var converter: AVAudioConverter?
    private var rest = Data()
    func finish() { frames.continuation.finish() }
    func consume(_ input: AVAudioPCMBuffer) {
        if let pcm = convert(input) { append(pcm) }
    }
    func convert(_ input: AVAudioPCMBuffer) -> Data? {
        guard input.frameLength > 0, input.frameLength <= 32768, input.format.sampleRate >= 8000 else { return nil }
        if input.format == Self.format {
            guard let ptr = input.int16ChannelData?[0] else { return nil }
            return Data(bytes: ptr, count: Int(input.frameLength) * 2)
        }
        if converter?.inputFormat != input.format {
            converter = AVAudioConverter(from: input.format, to: Self.format)
        }
        guard let converter, let out = AVAudioPCMBuffer(pcmFormat: Self.format,
            frameCapacity: AVAudioFrameCount(ceil(Double(input.frameLength) * 16000 / input.format.sampleRate)) + 64)
        else { return nil }
        var provided = false
        var error: NSError?
        let status = converter.convert(to: out, error: &error) { _, result in
            guard !provided else { result.pointee = .noDataNow; return nil }
            provided = true
            result.pointee = .haveData
            return input
        }
        guard status != .error, out.frameLength > 0, let ptr = out.int16ChannelData?[0] else { return nil }
        return Data(bytes: ptr, count: Int(out.frameLength) * 2)
    }
    private func append(_ data: Data) {
        rest.append(data)
        while rest.count >= 1280 {
            frames.continuation.yield(Data(rest.prefix(1280)))
            rest.removeFirst(1280)
        }
    }

    // Two locally generated chimes. No remote audio resource or text service.
    static func chime() -> Data {
        var bytes = Data()
        func add<T: FixedWidthInteger>(_ v: T) {
            withUnsafeBytes(of: v.littleEndian) { bytes.append(contentsOf: $0) }
        }
        let count = 14400
        bytes.append(Data("RIFF".utf8))
        add(UInt32(36 + count * 2))
        bytes.append(Data("WAVEfmt ".utf8))
        add(UInt32(16)); add(UInt16(1)); add(UInt16(1)); add(UInt32(16000))
        add(UInt32(32000)); add(UInt16(2)); add(UInt16(16))
        bytes.append(Data("data".utf8)); add(UInt32(count * 2))
        for i in 0..<count {
            let t = Double(i % 7200) / 16000
            let wave = sin(2 * Double.pi * (i < 7200 ? 740 : 988) * t)
            add(Int16(wave * min(1, t * 200) * exp(-11 * t) * 12000))
        }
        return bytes
    }
}

enum ReplyVoices {
    static let key = "reply.voice"
    static func rank(language: String, quality: Int, preferred: Bool) -> Int {
        // Prefer Mandarin, then installed quality, with system default as tiebreaker.
        (language == "zh-CN" ? 100 : 0) + quality * 2 + (preferred ? 1 : 0)
    }
    static var installed: [AVSpeechSynthesisVoice] {
        let standard = AVSpeechSynthesisVoice(language: "zh-CN")?.identifier
        func score(_ voice: AVSpeechSynthesisVoice) -> Int {
            rank(language: voice.language, quality: Int(voice.quality.rawValue), preferred: voice.identifier == standard)
        }
        return AVSpeechSynthesisVoice.speechVoices().filter {
            $0.identifier.hasPrefix("com.apple.") && !$0.voiceTraits.contains(.isPersonalVoice)
                && $0.language.hasPrefix("zh-")
        }.sorted { score($0) > score($1) }
    }
    static func selected(_ id: String) -> AVSpeechSynthesisVoice? {
        let voices = installed
        return voices.first { $0.identifier == id } ?? voices.first
    }
    static func title(_ voice: AVSpeechSynthesisVoice) -> String {
        let grade = voice.quality == .premium ? " · 优质" : voice.quality == .enhanced ? " · 增强" : ""
        return voice.name + " · " + voice.language + grade
    }
}

#if os(macOS)
import CoreAudio
import AudioToolbox
import ScreenCaptureKit

// AVSpeechSynthesizer.write produces a burst, unlike the live microphone.
final class ReplyPCM: @unchecked Sendable {
    private let converter = VoiceFrames()
    private let lock = NSLock()
    private var bytes = Data()
    private var ended = false
    let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
    func accept(_ buffer: AVAudioBuffer) {
        lock.lock()
        defer { lock.unlock() }
        guard !ended else { return }
        if let pcm = buffer as? AVAudioPCMBuffer {
            if pcm.frameLength == 0 {
                if !bytes.isEmpty { result.continuation.yield(bytes) }
            } else if let chunk = converter.convert(pcm), bytes.count + chunk.count <= ToolPacket.speechLimit {
                bytes.append(chunk)
                return
            }
        }
        ended = true
        bytes.removeAll()
        result.continuation.finish()
    }
}

// A single Mac-initiated synthesis. Only the explicit voice selection and reply
// leave the app, via stdin. No shell arguments, command output logs or disk audio.
enum NaturalVoice: String, CaseIterable, Sendable {
    case xiaoxiao = "zh-CN-XiaoxiaoNeural"
    case xiaoyi = "zh-CN-XiaoyiNeural"
    var title: String { self == .xiaoxiao ? "晓晓" : "晓伊" }
    static let sample = "你好，我是你的通话助手。数字测试，一二三。"

    func render(_ text: String) async -> Data? {
        guard !Task.isCancelled, text.utf16.count <= 300, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let input = try? JSONEncoder().encode(["voice": rawValue, "text": text]),
              let resources = Bundle.main.resourceURL else { return nil }
        let job = SpeechJob()
        return await withTaskCancellationHandler(operation: {
            await withCheckedContinuation { result in
                DispatchQueue.global(qos: .userInitiated).async {
                    result.resume(returning: try? job.run(input, resources: resources.appendingPathComponent("Speech")))
                }
            }
        }, onCancel: { job.cancel() })
    }
}

private final class SpeechJob: @unchecked Sendable {
    private let process = Process()
    private let lock = NSLock()
    private var cancelled = false
    func cancel() {
        lock.withLock {
            cancelled = true
            if process.isRunning { process.terminate() }
        }
    }

    // Development builds use the project's isolated uv environment. Installed builds
    // may use the same locked environment prepared under Application Support.
    private func environment(_ resources: URL) -> URL? {
        let fm = FileManager.default
        var root = resources
        for _ in 0..<9 {
            if root.lastPathComponent == ".local",
               let owner = try? fm.attributesOfItem(atPath: root.path)[.ownerAccountID] as? NSNumber,
               owner.uint32Value == getuid(),
               fm.fileExists(atPath: root.deletingLastPathComponent().appendingPathComponent("speech/uv.lock").path) {
                let env = root.appendingPathComponent("speech-env")
                if fm.isExecutableFile(atPath: env.appendingPathComponent("bin/python").path) { return env }
            }
            root.deleteLastPathComponent()
        }
        guard let support = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        let env = support.appendingPathComponent("VideoCallYourPC/speech-env")
        return fm.isExecutableFile(atPath: env.appendingPathComponent("bin/python").path) ? env : nil
    }

    func run(_ request: Data, resources: URL) throws -> Data? {
        let fm = FileManager.default
        guard let uv = ["/opt/homebrew/bin/uv", "/usr/local/bin/uv", NSHomeDirectory() + "/.local/bin/uv"]
                .first(where: { fm.isExecutableFile(atPath: $0) }),
              let env = environment(resources), request.count <= 4096 else { return nil }
        let input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: uv)
        process.currentDirectoryURL = resources
        process.arguments = ["run", "--offline", "--no-sync", "--no-config", "--project", resources.path,
                             "python", "-I", "-B", resources.appendingPathComponent("render.py").path]
        process.environment = ["PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "HOME": NSHomeDirectory(),
                               "UV_PROJECT_ENVIRONMENT": env.path, "UV_PYTHON_DOWNLOADS": "never",
                               "UV_CACHE_DIR": env.deletingLastPathComponent().appendingPathComponent("uv-cache").path]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else { return nil }
        try lock.withLock {
            guard !cancelled else { throw CancellationError() }
            try process.run()
        }
        defer {
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 23) { [weak self] in self?.cancel() }
        try input.fileHandleForWriting.write(contentsOf: request)
        try input.fileHandleForWriting.close()
        var audio = Data()
        while let chunk = try output.fileHandleForReading.read(upToCount: 32768), !chunk.isEmpty {
            guard audio.count + chunk.count <= ToolPacket.mp3Limit else { return nil }
            audio.append(chunk)
        }
        process.waitUntilExit()
        guard !lock.withLock({ cancelled }), process.terminationStatus == 0,
              audio.count >= 2, audio[0] == 255, audio[1] & 0xe0 == 0xe0,
              let player = try? AVAudioPlayer(data: audio, fileTypeHint: AVFileType.mp3.rawValue),
              player.duration > 0, player.duration <= 120 else { return nil }
        return audio
    }
}

@MainActor final class LocalReplyVoice {
    private let synthesizer = AVSpeechSynthesizer()
    private var previewTask: Task<Void, Never>?
    private var player: AVAudioPlayer?
    func preview(_ id: String, failed: @escaping () -> Void) {
        stop()
        if let online = NaturalVoice(rawValue: id) {
            previewTask = Task { [weak self] in
                let bytes = await online.render(NaturalVoice.sample)
                guard let self, !Task.isCancelled else { return }
                guard let bytes, let sound = try? AVAudioPlayer(data: bytes), sound.play() else { failed(); return }
                self.player = sound
            }
            return
        }
        guard let voice = ReplyVoices.selected(id) else { return }
        let sample = AVSpeechUtterance(string: "你好，我是你的通话助手。数字测试，一二三。")
        sample.voice = voice
        synthesizer.speak(sample)
    }
    func stop() {
        previewTask?.cancel()
        previewTask = nil
        player?.stop()
        player = nil
        synthesizer.stopSpeaking(at: .immediate)
    }

    func render(_ text: String, voice: AVSpeechSynthesisVoice) async -> Data? {
        let speech = AVSpeechUtterance(string: text)
        speech.voice = voice
        let sink = ReplyPCM()
        let timeout = Task {
            do { try await Task.sleep(for: .seconds(18)) } catch { return }
            sink.result.continuation.finish()
        }
        defer {
            timeout.cancel()
            synthesizer.stopSpeaking(at: .immediate)
        }
        synthesizer.write(speech, toBufferCallback: Self.callback(sink))
        for await data in sink.result.stream { return data }
        return nil
    }
    nonisolated private static func callback(_ sink: ReplyPCM) -> @Sendable (AVAudioBuffer) -> Void {
        { buffer in sink.accept(buffer) }
    }
}

struct VoiceDevice: Identifiable, Equatable {
    let id: String
    let name: String
    let number: AudioDeviceID
    private static func property(_ selector: AudioObjectPropertySelector) -> AudioObjectPropertyAddress {
        AudioObjectPropertyAddress(mSelector: selector, mScope: kAudioObjectPropertyScopeGlobal,
                                    mElement: kAudioObjectPropertyElementMain)
    }
    private static func string(_ device: AudioDeviceID, _ selector: AudioObjectPropertySelector) -> String? {
        var key = property(selector)
        var value: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout.size(ofValue: value))
        guard AudioObjectGetPropertyData(device, &key, 0, nil, &size, &value) == noErr else { return nil }
        return value?.takeRetainedValue() as String?
    }
    var alive: Bool {
        var key = Self.property(kAudioDevicePropertyDeviceIsAlive)
        var value: UInt32 = 0, size: UInt32 = 4
        return AudioObjectGetPropertyData(number, &key, 0, nil, &size, &value) == noErr &&
            value != 0 && Self.string(number, kAudioDevicePropertyDeviceUID) == id
    }
    static func outputs() -> [VoiceDevice] {
        var key = property(kAudioHardwarePropertyDevices)
        let system = AudioObjectID(kAudioObjectSystemObject)
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(system, &key, 0, nil, &size) == noErr, size > 0 else { return [] }
        var ids = [AudioDeviceID](repeating: 0, count: Int(size)/4)
        guard AudioObjectGetPropertyData(system, &key, 0, nil, &size, &ids) == noErr else { return [] }
        return ids.compactMap { device in
            var streams = property(kAudioDevicePropertyStreams)
            streams.mScope = kAudioDevicePropertyScopeOutput
            var bytes: UInt32 = 0
            guard AudioObjectGetPropertyDataSize(device, &streams, 0, nil, &bytes) == noErr, bytes > 0,
                  let uid = string(device, kAudioDevicePropertyDeviceUID), !uid.isEmpty,
                  let name = string(device, kAudioObjectPropertyName) else { return nil }
            let output = VoiceDevice(id: uid, name: name, number: device)
            return output.alive ? output : nil
        }
    }
}

// Pin the queue before the first buffer is enqueued. No write to the system
// default input/output and no call that starts playback on an unspecified UID.
@MainActor final class PinnedSpeaker {
    private var queue: AudioQueueRef?
    private var free: [AudioQueueBufferRef] = []
    private let target: VoiceDevice
    private var started = false
    init?(_ target: VoiceDevice) {
        self.target = target
        var format = VoiceFrames.format.streamDescription.pointee
        var output: AudioQueueRef?
        guard target.alive, AudioQueueNewOutputWithDispatchQueue(&output, &format, 0, .main, { [weak self] q, buffer in
            guard let self, self.queue == q else { return }
            self.free.append(buffer)
        }) == noErr, let output else { return nil }
        queue = output
        let uid = target.id as CFString
        let status = withExtendedLifetime(uid) {
            var pointer = Unmanaged.passUnretained(uid)
            return AudioQueueSetProperty(output, kAudioQueueProperty_CurrentDevice, &pointer,
                                         UInt32(MemoryLayout.size(ofValue: pointer)))
        }
        guard status == noErr, current else { stop(); return nil }
        for _ in 0..<5 {
            var buffer: AudioQueueBufferRef?
            guard AudioQueueAllocateBuffer(output, 1280, &buffer) == noErr, let buffer else { stop(); return nil }
            free.append(buffer)
        }
    }
    var current: Bool {
        guard let queue, target.alive else { return false }
        var value: Unmanaged<CFString>?
        var count = UInt32(MemoryLayout.size(ofValue: value))
        guard AudioQueueGetProperty(queue, kAudioQueueProperty_CurrentDevice, &value, &count) == noErr,
              let value else { return false }
        return value.takeUnretainedValue() as String == target.id
    }
    func play(_ audio: Data) -> Bool {
        guard let queue, current, (2...1280).contains(audio.count) else { stop(); return false }
        guard let buffer = free.popLast() else { return true }
        audio.copyBytes(to: buffer.pointee.mAudioData.assumingMemoryBound(to: UInt8.self), count: audio.count)
        buffer.pointee.mAudioDataByteSize = UInt32(audio.count)
        guard AudioQueueEnqueueBuffer(queue, buffer, 0, nil) == noErr,
              started || AudioQueueStart(queue, nil) == noErr else { stop(); return false }
        started = true
        return true
    }
    func stop() {
        guard let old = queue else { return }
        queue = nil
        free.removeAll()
        AudioQueueStop(old, true)
        AudioQueueDispose(old, true)
    }
}

final class SourceSound: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    let audio = VoiceFrames()
    @MainActor private let lifetime = CaptureLifetime()
    private let queue = DispatchQueue(label: "vcpc.source.audio")
    @MainActor func start(_ filter: SCContentFilter) async throws {
        let config = SCStreamConfiguration()
        config.capturesAudio = true
        config.excludesCurrentProcessAudio = true
        config.sampleRate = 48000
        config.channelCount = 1
        let live = SCStream(filter: filter, configuration: config, delegate: self)
        try live.addStreamOutput(self, type: .audio, sampleHandlerQueue: queue)
        try await lifetime.start(live)
    }
    @discardableResult @MainActor func stop() -> Task<Bool,Never> {
        audio.finish()
        return lifetime.stop()
    }
    func stream(_ stream: SCStream, didStopWithError error: Error) { audio.finish() }
    func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .audio, sample.isValid, let desc = sample.formatDescription,
              let asbd = CMAudioFormatDescriptionGetStreamBasicDescription(desc),
              let format = AVAudioFormat(streamDescription: asbd), sample.numSamples > 0,
              sample.numSamples <= 32768,
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(sample.numSamples))
        else { return }
        buffer.frameLength = buffer.frameCapacity
        guard CMSampleBufferCopyPCMDataIntoAudioBufferList(sample, at: 0, frameCount: Int32(sample.numSamples),
                                                           into: buffer.mutableAudioBufferList) == noErr else { return }
        audio.consume(buffer)
    }
}
#endif
