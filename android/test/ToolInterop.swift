import Foundation

// Only an anonymous pipe transports synthetic tool bytes, never logs or files.
@main enum ToolInterop {
    enum Failure: Error { case invalid }
    static func main() throws {
        let call = ToolPacket.backgroundConfigID(), ring = UUID(), speech = ToolPacket.speechID(), inbox = UUID(), drawing = UUID()
        let mp3 = UUID()
        let sound = Data((0..<1280).map { UInt8(truncatingIfNeeded: $0) })
        let xy = Array(repeating: "100,100", count: 2800).joined(separator: ",")
        let board = Data(##"[{"color":"#142d38","size":5,"tool":"pen","xy":[\##(xy)]}]"##.utf8)
        let parts = try ToolPacket.drawing(board, id: drawing)
        guard parts.count == 2 else { throw Failure.invalid }
        var stream = ToolDrawing()
        for part in parts {
            if let complete = try stream.append(part), complete != board { throw Failure.invalid }
        }
        var packets = [ToolPacket(.config,call,Data([7])), ToolPacket(.videoApplied,call,Data([3,24])), ToolPacket(.source,call,sound),
                       ToolPacket(.ring,ring), ToolPacket(.speech,speech,Data("合成语音☁️".utf8))]
        packets += try ToolPacket.render(Data(repeating: 11, count: 15002), id: speech)
        packets += try ToolPacket.mp3(Data(repeating: 42, count: 15001), id: mp3)
        packets += parts
        packets += [ToolPacket(.inbox,inbox,Data("合成收件箱".utf8)), ToolPacket(.stop,UUID())]
        let expected = [ToolPacket(.receipt, call, Data([1])), ToolPacket(.press,call,Data([1])), ToolPacket(.videoPreference,call,Data([2,15,3])), ToolPacket(.mic,call,sound),
                        ToolPacket(.press,call,Data([0])), ToolPacket(.receipt,ring,Data([2])),
                        ToolPacket(.receipt,ring,Data([3])), ToolPacket(.requestSpeech,speech), ToolPacket(.receipt,speech,Data([3])),
                        ToolPacket(.receipt,mp3,Data([3])), ToolPacket(.receipt,drawing,Data([1])), ToolPacket(.receipt,inbox,Data([1])),
                        ToolPacket(.refresh,call)]
        let child = Process()
        let toPhone = Pipe(), fromPhone = Pipe()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        child.arguments = ["java", "-Djdk.net.hosts.file=/dev/null", "-cp", CommandLine.arguments[1],
                           "com.lortzing.videocall.ToolInterop"]
        child.standardInput = toPhone
        child.standardOutput = fromPhone
        func word(_ value: Int) -> Data { withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) } }
        var bytes = word(packets.count)
        for packet in packets {
            guard try ToolPacket(packet.bytes, fromPhone: false) == packet else { throw Failure.invalid }
            bytes += word(packet.bytes.count) + packet.bytes
        }
        try child.run()
        try toPhone.fileHandleForWriting.write(contentsOf: bytes)
        try toPhone.fileHandleForWriting.close()
        let replies = fromPhone.fileHandleForReading.readDataToEndOfFile()
        child.waitUntilExit()
        guard child.terminationStatus == 0 else { throw Failure.invalid }
        var cursor = 0
        for wanted in expected {
            guard replies.count - cursor >= 4 else { throw Failure.invalid }
            let count = replies[cursor..<(cursor+4)].reduce(0) { ($0 << 8) + Int($1) }
            cursor += 4
            guard count <= replies.count - cursor,
                  try ToolPacket(replies.subdata(in: cursor..<(cursor+count)), fromPhone: true) == wanted
                else { throw Failure.invalid }
            cursor += count
        }
        guard cursor == replies.count else { throw Failure.invalid }
        print("Swift and Android tool messages passed both ways")
    }
}
