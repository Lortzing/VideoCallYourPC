import Foundation
import CryptoKit

@main struct SignedDescriptionCheck {
    static func reject<T>(_ operation: () throws -> T) {
        do { _ = try operation(); fatalError("unexpected acceptance") } catch {}
    }

    static func main() throws {
        let mac = P256.Signing.PrivateKey(), phone = P256.Signing.PrivateKey()
        let a = DeviceKeyPublic(x963:mac.publicKey.x963Representation)!
        let b = DeviceKeyPublic(x963:phone.publicKey.x963Representation)!
        let id = String(repeating:"a",count:64)
        let sdp = "v=0\r\na=x:\"test\"/\\\r\na=candidate:1 1 udp 123 192.0.2.1 9000 typ host\r\n"
        var clock: UInt64 = 1000
        func endpoint(_ role: SignalInput.Role, session:String? = nil, expiry:UInt64 = 31000,
                      signer:P256.Signing.PrivateKey? = nil) throws -> SignedDescription {
            let key = signer ?? (role == .mac ? mac : phone)
            return try SignedDescription(role:role,mac:a,phone:b,session:session ?? id,
                expiresAt:expiry,now:{clock},signer:{ try key.signature(for:$0).derRepresentation })
        }
        reject { try endpoint(.phone,expiry:31001) }
        reject { try endpoint(.phone,session:id.uppercased()) }
        let sender = try endpoint(.mac), receiver = try endpoint(.phone)
        reject { try receiver.send(sdp) }
        reject { try sender.send(sdp.replacingOccurrences(of:"host",with:"relay")) }
        reject { try endpoint(.mac,signer:phone).send(sdp) }
        let packet = try sender.send(sdp)
        reject { try sender.send(sdp) }
        reject { try endpoint(.phone,session:String(repeating:"b",count:64)).receive(packet) }
        reject { try endpoint(.phone,expiry:30999).receive(packet) }
        reject { try sender.receive(packet) }
        reject { try receiver.receive(.init(message:packet.message + Data([32]),signature:packet.signature)) }
        for body in [packet.message + Data([32]), Data("{\"seq\":1,".utf8) + packet.message.dropFirst(),
                     Data(String(decoding:packet.message,as:UTF8.self).replacingOccurrences(of:"host",with:"relay").utf8)] {
            let input = try SignalInput.encode(role:.mac,mac:a,phone:b,session:id,expiresAt:31000,message:body)
            let invalid = SignedDescription.Packet(message:body,signature:try mac.signature(for:input).derRepresentation)
            if String(decoding:body,as:UTF8.self).contains("typ relay") {
                let blocked = try endpoint(.phone)
                reject { try blocked.receive(invalid) }
                reject { try blocked.receive(packet) }
            } else {
                reject { try receiver.receive(invalid) }
            }
        }
        let accepted = try receiver.receive(packet)
        precondition(accepted == sdp)
        reject { try receiver.receive(packet) }
        let answer = try receiver.send(sdp)
        let verified = try sender.receive(answer)
        precondition(verified == sdp && packet.message == answer.message)
        let validator = Process(), source = Pipe()
        validator.executableURL = URL(fileURLWithPath:"/usr/bin/env")
        validator.arguments = ["node","test/verify-native-signal.js"]
        validator.standardInput = source
        try validator.run()
        let request = try JSONSerialization.data(withJSONObject:[
            "mac":a.x963.base64EncodedString(),"phone":b.x963.base64EncodedString(),
            "session":id,"expiresAt":31000,"message":packet.message.base64EncodedString(),
            "macSignature":packet.signature.base64EncodedString(),"phoneSignature":answer.signature.base64EncodedString()
        ])
        try source.fileHandleForWriting.write(contentsOf:request)
        source.fileHandleForWriting.closeFile()
        validator.waitUntilExit()
        precondition(validator.terminationStatus == 0)
        reject { try sender.receive(answer) }
        reject { try receiver.send(sdp) }
        let stale = try endpoint(.phone)
        clock = 999
        reject { try stale.receive(packet) }
        clock = 1000
        reject { try stale.receive(packet) }
        let boundary = try endpoint(.phone)
        clock = 31000
        reject { try boundary.receive(packet) }
        print("Swift signed SDP: ordering, binding, expiry, replay, canonical bytes and ICE checks passed")
    }
}
