import AVFoundation
import Foundation

// Explicit live sample only. No calls, microphone, device data or arbitrary input.
@main struct NaturalVoiceSample {
    static func main() async throws {
        guard CommandLine.arguments.count == 2, CommandLine.arguments[1] == "--fixed-sample" else { exit(2) }
        for voice in NaturalVoice.allCases {
            guard let data = await voice.render(NaturalVoice.sample),
                  let player = try? AVAudioPlayer(data: data), player.duration > 0, data.count >= 2,
                  data[0] == 255, data[1] & 0xe0 == 0xe0 else {
                print("Sample unavailable for", voice.rawValue)
                exit(1)
            }
            var assembly = ToolDrawing(kind: .mp3)
            var final: Data?
            for fragment in try ToolPacket.mp3(data, id: UUID()) {
                final = try assembly.append(ToolPacket(fragment.bytes, fromPhone: false))
            }
            guard final == data else { exit(3) }
            let file = voice == .xiaoxiao ? ".local/xiaoxiao.mp3" : ".local/xiaoyi.mp3"
            try data.write(to: URL(fileURLWithPath: file), options: .atomic)
            print(voice.rawValue, player.duration, "s. MP3 decode and fragment round trip passed")
        }
    }
}
