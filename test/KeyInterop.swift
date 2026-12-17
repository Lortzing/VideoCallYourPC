import CryptoKit
import Foundation

// Only generated in-memory keys. Fixed-size fields and one-byte DER lengths.
@main struct KeyInterop {
    static func main() throws {
        let local = P256.Signing.PrivateKey()
        let pub = DeviceKeyPublic(x963:local.publicKey.x963Representation)!
        let java = Process(), input = Pipe(), output = Pipe()
        java.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        java.arguments = ["-cp",".local/key-interop","com.lortzing.videocall.AppleKeyCheck"]
        java.standardInput = input
        java.standardOutput = output
        try java.run()
        defer { if java.isRunning { java.terminate() } }
        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        writer.write(pub.x963 + pub.fingerprint)
        var challenges = [Data]()
        for _ in 0..<16 {
            let challenge = SymmetricKey(size:.bits256).withUnsafeBytes { Data($0) }
            let signature = try local.signature(for:challenge).derRepresentation
            writer.write(challenge + Data([UInt8(signature.count)]) + signature)
            challenges.append(challenge)
        }
        let session = "测试-session-1"
        let expiry: UInt64 = 1_900_000_000_000
        let message = try JSONSerialization.data(withJSONObject:[
            "session":session, "seq":1, "type":"description", "sdp":"v=0\r\n"
        ],options:[.sortedKeys])
        writer.write(withUnsafeBytes(of:UInt16(session.utf8.count).bigEndian) { Data($0) })
        writer.write(Data(session.utf8))
        writer.write(withUnsafeBytes(of:expiry.bigEndian) { Data($0) })
        writer.write(withUnsafeBytes(of:UInt32(message.count).bigEndian) { Data($0) })
        writer.write(message)
        writer.closeFile()
        guard let peer = DeviceKeyPublic(x963:reader.readData(ofLength:65)),
              peer.fingerprint == reader.readData(ofLength:32) else { throw DeviceKeyError.invalidPublicKey }
        for var challenge in challenges {
            guard let length = reader.readData(ofLength:1).first else { throw DeviceKeyError.invalidPublicKey }
            let signature = reader.readData(ofLength:Int(length))
            precondition(!peer.verify(signature,for:challenge))
            challenge[0] ^= 1
            precondition(peer.verify(signature,for:challenge))
        }
        guard let size = reader.readData(ofLength:1).first else { throw DeviceKeyError.invalidPublicKey }
        let androidSignature = reader.readData(ofLength:Int(size))
        let phoneInput = try SignalInput.encode(role:.phone,mac:pub,phone:peer,session:session,
                                                expiresAt:expiry,message:message)
        precondition(peer.verify(androidSignature,for:phoneInput))
        let macInput = try SignalInput.encode(role:.mac,mac:pub,phone:peer,session:session,
                                             expiresAt:expiry,message:message)
        let macSignature = try local.signature(for:macInput).derRepresentation
        let node = Process(), pipe = Pipe()
        node.executableURL = URL(fileURLWithPath:"/usr/bin/env")
        node.arguments = ["node","test/verify-native-signal.js"]
        node.standardInput = pipe
        try node.run()
        let body = try JSONSerialization.data(withJSONObject:[
            "mac":pub.x963.base64EncodedString(),"phone":peer.x963.base64EncodedString(),
            "session":session,"expiresAt":expiry,"message":message.base64EncodedString(),
            "macSignature":macSignature.base64EncodedString(),"phoneSignature":androidSignature.base64EncodedString()
        ])
        pipe.fileHandleForWriting.write(body)
        pipe.fileHandleForWriting.closeFile()
        node.waitUntilExit()
        precondition(node.terminationStatus == 0)
        java.waitUntilExit()
        precondition(java.terminationStatus == 0)
        print("Swift/JVM: fingerprints, 16 signed round trips and tamper rejection passed")
    }
}
