import Foundation

@main struct ScreenStreamCheck {
    static func reject(_ operation:() throws -> Void) {
        do { try operation(); fatalError("screen stream accepted invalid input") } catch {}
    }

    static func main() throws {
        var tx = ScreenStream(), rx = ScreenStream()
        for size in [1,16383,16384,16385,2097152] {
            let data = Data(repeating:UInt8(truncatingIfNeeded:size),count:size)
            try tx.begin(data)
            var assembled: Data?
            while tx.hasNext {
                let packet = try tx.next()
                precondition(packet.count <= 16397)
                let sliced = (Data([1,2]) + packet).dropFirst(2)
                assembled = try rx.receive(sliced)
                precondition((assembled == nil) == tx.hasNext)
            }
            precondition(assembled == data)
            try tx.acknowledge(rx.displayed())
        }
        var background = ScreenStream()
        for (index,kind) in [0x12,0x13,0x13,0x14,0x12].enumerated() {
            try background.begin(Data([4]))
            _ = try background.next()
            try background.acknowledge(Data([UInt8(kind),0,0,0,UInt8(index+1)]))
        }
        try background.begin(Data([4]))
        _ = try background.next()
        reject { try background.acknowledge(Data([0x13,0,0,0,5])) }
        var sample = ScreenStream()
        try sample.begin(Data(repeating:7,count:16385))
        let head = try sample.next()
        let tail = try sample.next()
        for index in [0,1,4,5,9,12] {
            var packet = head
            packet[index] ^= 1
            var receiver = ScreenStream()
            reject { _ = try receiver.receive(packet) }
            reject { _ = try receiver.receive(head) }
        }
        for packet in [Data(),head.dropLast(),head + Data([0]),tail] {
            var receiver = ScreenStream()
            reject { _ = try receiver.receive(packet) }
        }
        var changed = ScreenStream(), wrongLength = tail
        _ = try changed.receive(head)
        wrongLength[8] ^= 1
        reject { _ = try changed.receive(wrongLength) }
        var interrupted = ScreenStream()
        _ = try interrupted.receive(head)
        reject { _ = try interrupted.receive(head) }
        var pending = ScreenStream()
        _ = try pending.receive(head)
        _ = try pending.receive(tail)
        reject { _ = try pending.receive(head) }
        reject { _ = try pending.displayed() }
        reject { try sample.acknowledge(Data([0x12,0,0,0,2])) }
        reject { try sample.acknowledge(Data([0x12,0,0,0,1])) }
        var busy = ScreenStream()
        try busy.begin(Data([1]))
        _ = try busy.next()
        reject { try busy.begin(Data([1])) }
        var oversized = ScreenStream()
        reject { try oversized.begin(Data(count:2097153)) }
        reject { _ = try ScreenJPEG.decode(Data([0xff,0xd8,0xff,0xd9])) }
        print("Swift screen stream checks passed")
    }
}
