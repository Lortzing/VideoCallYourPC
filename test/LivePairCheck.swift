import Foundation
import CryptoKit

private struct TemporaryStore: DeviceKeyStore {
    let key: P256.Signing.PrivateKey
    func create(label:String) throws -> DeviceKeyPublic { throw DeviceKeyError.alreadyExists }
    func load(label:String) throws -> DeviceKeyPublic { DeviceKeyPublic(x963:key.publicKey.x963Representation)! }
    func sign(label:String,data:Data) throws -> Data { try key.signature(for:data).derRepresentation }
}

@main struct LivePairCheck {
    enum Failure: Error { case mismatch }
    static func main() throws {
        for reject in [true,false] {
            try run(reject:reject)
        }
        print("Swift/JVM pairing: refusal, crossed accepts, reload, mutual verification and revocation passed")
    }

    static func run(reject: Bool) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let directory = root.appendingPathComponent("apple")
        let store = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:directory))
        let key = P256.Signing.PrivateKey()
        let pub = DeviceKeyPublic(x963:key.publicKey.x963Representation)!
        let handshake = try PairingHandshake(role:.mac,key:pub,
            signer:{ try key.signature(for:$0).derRepresentation },pairingID:UUID().uuidString,now:{1000})
        let java = Process(), input = Pipe(), output = Pipe()
        java.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        java.arguments = ["-cp",".local/live-pair/classes","com.lortzing.videocall.LivePairCheck",
                          root.appendingPathComponent("java").path,reject ? "reject" : "confirm"]
        java.standardInput = input
        java.standardOutput = output
        try java.run()
        defer { if java.isRunning { java.terminate() } }
        func send(_ data:Data) throws {
            try input.fileHandleForWriting.write(contentsOf:PairingWire.field(data))
        }
        func read() throws -> Data {
            let pipe = output.fileHandleForReading
            let prefix = pipe.readData(ofLength:4)
            let size = prefix.reduce(0) { ($0 << 8) | Int($1) }
            guard prefix.count == 4, (1...1024).contains(size) else { throw Failure.mismatch }
            let bytes = pipe.readData(ofLength:size)
            guard bytes.count == size else { throw Failure.mismatch }
            return bytes
        }

        try send(handshake.invite())
        guard let answer = try handshake.receive(read()) else { throw Failure.mismatch }
        try send(answer)
        _ = try handshake.receive(read())
        let digits = try handshake.checkCode()
        guard try read() == Data(SHA256.hash(data:Data(digits.utf8))) else { throw Failure.mismatch }
        guard (try? store.register(handshake,name:"Premature")) == nil,
              try store.count() == 0 else { throw Failure.mismatch }
        if reject {
            _ = try handshake.receive(read())
            guard handshake.status().state == .rejected, try store.count() == 0,
                  (try? store.register(handshake,name:"Rejected")) == nil,
                  try store.count() == 0 else { throw Failure.mismatch }
        } else {
            try send(handshake.confirm(digits))
            _ = try handshake.receive(read())
            let registered = try store.register(handshake,name:"Phone")
            guard (try? handshake.take()) == nil else { throw Failure.mismatch }
            let id = registered.peerID
            let reopened = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:directory))
            guard let saved = try reopened.peer(peerID:id), reopened.isTrusted(peerID:id,key:registered.key)
            else { throw Failure.mismatch }
            let challenge = try read()
            guard challenge.count == 32 else { throw Failure.mismatch }
            try send(key.signature(for:challenge).derRepresentation)
            let own = SymmetricKey(size:.bits256).withUnsafeBytes { Data($0) }
            try send(own)
            guard saved.key.verify(try read(),for:own) else { throw Failure.mismatch }
            let local = try DeviceKey(label:"synthetic",store:TemporaryStore(key:key))
            let signer = PresenceSigner(role:.mac,localKey:pub,key:local,peers:reopened)
            let node = Process(), requests = Pipe(), replies = Pipe()
            node.executableURL = URL(fileURLWithPath:"/usr/bin/env")
            node.arguments = ["node","test/live-presence.js"]
            node.standardInput = replies
            node.standardOutput = requests
            try node.run()
            defer { if node.isRunning { node.terminate() } }
            let writer = replies.fileHandleForWriting
            try writer.write(contentsOf:pub.x963 + saved.key.x963)
            for op in [PresenceOperation.register,.lookup,.dial,.offline] {
                let token = requests.fileHandleForReading.readData(ofLength:64)
                guard token.count == 64 else { throw Failure.mismatch }
                let signature:Data, message:Data
                if op.isAllowed(for:.mac) {
                    let packet = try signer.sign(operation:op,peerID:id,peerFingerprint:saved.key.fingerprint,
                        pairedAtMs:saved.pairedAtMs,challenge:PresenceChallenge(
                            session:String(decoding:token,as:UTF8.self),expiresAtMs:16000),nowMs:1000)
                    signature = packet.signature
                    message = packet.message
                } else {
                    try send(token)
                    signature = try read()
                    message = try read()
                }
                guard signature.count <= 72, message.count < 128 else { throw Failure.mismatch }
                try writer.write(contentsOf:Data([UInt8(signature.count)]) + signature)
                try writer.write(contentsOf:Data([UInt8(message.count)]) + message)
            }
            writer.closeFile()
            node.waitUntilExit()
            guard node.terminationStatus == 0 else { throw Failure.mismatch }
            print("Swift/JVM/Node signed register, lookup, dial and offline passed")
            try reopened.revoke(peerID:id,atMs:2000)
            precondition(!store.isTrusted(peerID:id,key:registered.key))
        }
        input.fileHandleForWriting.closeFile()
        java.waitUntilExit()
        guard java.terminationStatus == 0 else { throw Failure.mismatch }
    }
}
