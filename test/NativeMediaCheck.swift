import AVFoundation
import Foundation

@MainActor final class Delayed: ScreenConnection, ToolEndpoint {
    var blocked: CheckedContinuation<Void, Never>?
    var fail = false
    var sent = [Data]()
    var ended = 0
    func sendTool(_ bytes: Data, allowed: () -> Bool) async throws {
        await withCheckedContinuation { blocked = $0 }
        if fail { fail = false; throw ScreenStreamError.closed }
        if allowed() { sent.append(bytes) }
    }
    func proceed() async {
        for _ in 0..<1000 where blocked == nil { await Task.yield() }
        guard let current = blocked else { fatalError("No pending send") }
        blocked = nil
        current.resume()
        await Task.yield()
    }
    func begin(_ pipe: ToolPipe, peer: String?, automatic: Bool, window: Bool) {}
    func interrupted(_ paused: Bool) {}
    func receive(_ packet: ToolPacket) throws {}
    func end() { ended += 1 }
    func receive() async throws -> Data { fatalError() }
    func send(_ bytes: Data) async throws { fatalError() }
    func close() {}
}

@main @MainActor struct NativeMediaCheck {
    static func main() async throws {
        let config = ToolPacket.capabilityID()
        for side in VideoPreference.sides {
            for fps in VideoPreference.rates {
                let settings = VideoPreference(side: side, fps: fps)
                let packet = ToolPacket(.videoPreference, config, settings.bytes + Data([3]))
                precondition(VideoPreference(settings.bytes) == settings)
                precondition((try? ToolPacket(packet.bytes, fromPhone: true)) == packet)
                precondition((try? ToolPacket(packet.bytes, fromPhone: false)) == nil)
            }
        }
        for invalid: [UInt8] in [[1,15], [4,5,0], [2,60,0], [1,5,4], [1,5,1,1]] {
            let packet = ToolPacket(.videoPreference, config, Data(invalid))
            precondition((try? ToolPacket(packet.bytes, fromPhone: true)) == nil)
        }
        let old = ToolPacket(.videoPreference, UUID(), Data([1,5,3]))
        precondition((try? ToolPacket(old.bytes, fromPhone: true)) == nil)
        let mac = VideoPreference(side: 720, fps: 10)
        let initial = VideoPreference(side: 1280, fps: 10)
        let changed = VideoPreference(side: 1280, fps: 24)
        precondition(mac.applying(initial, fields: 0, previous: nil, defaults: mac) == initial)
        precondition(mac.applying(initial, fields: 0, previous: initial, defaults: mac) == mac)
        precondition(mac.applying(initial, fields: 3, previous: initial, defaults: mac) == initial)
        for fields: UInt8 in [0,2] {
            precondition(mac.applying(changed, fields: fields, previous: initial, defaults: mac) ==
                         VideoPreference(side: 720, fps: 24))
        }
        precondition(changed.applying(.init(), fields: 3, previous: changed, defaults: mac) == mac)
        let suite = "video-test-" + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        changed.save(defaults)
        precondition(VideoPreference.load(defaults) == changed)
        precondition(ReplyVoices.rank(language: "zh-CN", quality: 2, preferred: false) >
                     ReplyVoices.rank(language: "zh-CN", quality: 1, preferred: true))
        precondition(ReplyVoices.rank(language: "zh-CN", quality: 1, preferred: false) >
                     ReplyVoices.rank(language: "zh-TW", quality: 3, preferred: true))
        print("Video negotiation, settings priority, persistence and voice ranking passed")
        let id = UUID(), audio = ToolPacket(.mic, id, Data(repeating: 1, count: 1280))
        precondition((try? ToolPacket(audio.bytes, fromPhone: false)) == nil)
        for count in [0,1,1279,1281,1282] {
            let bad = ToolPacket(.mic, id, Data(repeating: 0, count: count))
            precondition((try? ToolPacket(bad.bytes, fromPhone: true)) == nil)
        }
        let shape = Data(repeating: 5, count: 60000)
        let chunks = try ToolPacket.drawing(shape, id: id)
        var drawing = ToolDrawing()
        let first = try drawing.append(chunks[0])
        precondition(first == nil)
        do { _ = try drawing.append(chunks[2]); fatalError() } catch ToolPacket.Fault.invalid {}
        var image: Data?
        for packet in chunks.dropFirst() { image = try drawing.append(packet) }
        precondition(image == shape)
        let link = Delayed()
        let pipe = ToolPipe(link, link: link, allowed: { true }, failure: { fatalError() })
        precondition(pipe.send(audio))
        while link.blocked == nil { await Task.yield() }
        pipe.mute()
        await link.proceed()
        precondition(pipe.send(ToolPacket(.press, id, Data([1]))))
        while link.blocked == nil { await Task.yield() }
        pipe.interrupt(true)
        precondition(!pipe.send(audio))
        pipe.interrupt(false)
        let fresh = ToolPacket(.refresh, id)
        precondition(pipe.send(fresh))
        link.fail = true
        await link.proceed()
        await link.proceed()
        precondition(pipe.send(audio))
        while link.blocked == nil { await Task.yield() }
        pipe.close()
        pipe.close()
        await link.proceed()
        precondition(link.ended == 1 && link.sent == [fresh.bytes] && !pipe.send(fresh))

        let replyID = ToolPacket.speechID()
        for invalid in [0, 1, 3, ToolPacket.speechLimit + 2] {
            precondition((try? ToolPacket.render(Data(count: invalid), id: replyID)) == nil)
        }
        precondition((try? ToolPacket.render(Data(count: 2), id: UUID())) == nil)
        precondition((try? ToolPacket(ToolPacket(.requestSpeech, UUID()).bytes, fromPhone: true)) == nil)
        let offline = ReplyPCM()
        let sample = AVAudioPCMBuffer(pcmFormat: VoiceFrames.format, frameCapacity: 4000)!
        sample.frameLength = 4000
        for index in 0..<4000 { sample.int16ChannelData![0][index] = 12 }
        offline.accept(sample)
        offline.accept(sample)
        sample.frameLength = 0
        offline.accept(sample)
        var response = Data()
        for await result in offline.result.stream { response.append(result) }
        precondition(response.count == 16000 && response.last == 0 && response[15998] == 12)
        let fragments = try ToolPacket.render(response, id: replyID)
        precondition(fragments.count == 2)
        let held = Delayed()
        let audioPipe = ToolPipe(held, link: held, allowed: { true }, failure: { fatalError() })
        precondition(audioPipe.send(fragments))
        while held.blocked == nil { await Task.yield() }
        audioPipe.cancelRenderedSpeech()
        await held.proceed()
        precondition(held.sent.isEmpty)

        precondition(ToolPacket.offersMP3(ToolPacket.backgroundConfigID()))
        precondition(!ToolPacket.offersMP3(config))
        let longest = Data(repeating: 42, count: ToolPacket.mp3Limit)
        let parts = try ToolPacket.mp3(longest, id: UUID())
        precondition(parts.count == 48)
        var music = ToolDrawing(kind: .mp3)
        precondition((try? music.append(parts[1])) == nil)
        music = ToolDrawing(kind: .mp3)
        var completed: Data?
        for packet in parts {
            precondition((try? ToolPacket(packet.bytes, fromPhone: true)) == nil)
            completed = try music.append(ToolPacket(packet.bytes, fromPhone: false))
        }
        precondition(completed == longest && music.id == nil)
        precondition((try? ToolPacket.mp3(longest + Data([0]), id: UUID())) == nil)
        precondition(audioPipe.send(Array(parts.prefix(2))))
        while held.blocked == nil { await Task.yield() }
        audioPipe.cancelRenderedSpeech()
        await held.proceed()
        precondition(held.sent.isEmpty)
        audioPipe.close()
        let frames = VoiceFrames()
        let format = AVAudioFormat(standardFormatWithSampleRate: 48000, channels: 1)!
        let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 16000)!
        buffer.frameLength = 16000
        for index in 0..<16000 { buffer.floatChannelData![0][index] = 0.125 }
        frames.consume(buffer)
        frames.finish()
        var received = 0
        for await pcm in frames.frames.stream {
            precondition(pcm.count == 1280 && pcm.contains { $0 != 0 })
            received += 1
        }
        let bell = VoiceFrames.chime()
        precondition(received == 3 && bell.count == 28844 && bell.prefix(4) == Data("RIFF".utf8))
        print("Synthetic PCM conversion, bounded buffering, chime, mute, interruption and close passed")

        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let storage = try PrivateFileTrustedPeerStorage(directory: root)
        let inbox = PhoneMailbox(storage: storage)
        _ = try inbox.update("one", id: id, text: "test")
        _ = try inbox.update("one", id: id)
        let copy = try PhoneMailbox(storage: storage).update("one", id: id, text: "test")
        let other = try inbox.read("two")
        precondition(copy.count == 1 && copy[0].read && other.isEmpty)
        precondition((try? inbox.update("one", id: id, text: "different")) == nil)
        for i in 0..<36 {
            _ = try inbox.update("one", id: UUID(), text: String(i) + String(repeating: "文", count: 1980))
        }
        let stored = try storage.load()!
        let recent = try inbox.read("one")
        precondition(stored.count <= 60 * 1024 && recent.first!.text.hasPrefix("35") && recent.count < 36)
        try inbox.retain([])
        let empty = try inbox.read("one")
        precondition(empty.isEmpty)
        print("Scoped inbox persistence, duplicate delivery, bounds and revocation passed")

        for outcome in [SkydiveVoice.State.listening, .busy, .uncertain, .failed] {
            var events = [Bool](), locks = 0, warnings = 0
            let mock = SkydiveVoice.Target(pid: 0, launch: Date())
            let sky = SkydiveVoice(open: { mock }, control: { target, start in
                precondition(target == mock)
                events.append(start)
                return start ? outcome : .off
            })
            sky.begin(id, listen: true, reserve: { locks += 1; return true }, release: { locks -= 1 },
                      allowed: { true }, status: { _ in }, uncertain: { warnings += 1 })
            await sky.waitForCleanup()
            precondition(sky.busy == (outcome == .listening))
            sky.end()
            await sky.waitForCleanup()
            precondition(events == (outcome == .listening ? [true,false] : [true]))
            precondition(locks == 0 && !sky.busy && warnings == (outcome == .uncertain ? 1 : 0))
        }
        var delayed: CheckedContinuation<SkydiveVoice.State, Never>?
        var stopped = false, uncertain = false
        let late = SkydiveVoice(open: { .init(pid: 0, launch: Date()) }, control: { _, start in
            if start { return await withCheckedContinuation { delayed = $0 } }
            stopped = true
            return .failed
        })
        late.begin(id, listen: true, reserve: { true }, release: {}, allowed: { true },
                   status: { _ in }, uncertain: { uncertain = true })
        while delayed == nil { await Task.yield() }
        late.end()
        delayed?.resume(returning: .listening)
        await late.waitForCleanup()
        precondition(stopped && uncertain && !late.busy)
        print("Mock Skydive ownership, busy, late start and uncertain cleanup passed")
    }
}
