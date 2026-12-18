import Foundation
import Network
import CryptoKit

@main struct PairingSessionCheck {
    enum Failure: Error { case mismatch }
    static func main() async {
        for address in ["127.0.0.1","::1"] {
            do { try await apple(address) }
            catch {
                print("Swift/Swift VCP2 \(address) failed: \(type(of:error))")
                exit(1)
            }
            print("Swift/Swift VCP2 \(address) pair and repair passed")
            for mode in ["confirm","reject","wrong","mac-declines","phone-declines","late-reject"] {
                do { try await run(address,mode) }
                catch {
                    print("Swift/JVM VCP2 \(address) \(mode) failed: \(type(of:error))")
                    exit(1)
                }
                print("Swift/JVM VCP2 \(address) \(mode) passed")
            }
        }
    }
    static func apple(_ address:String) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let macStore = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:root.appendingPathComponent("mac")))
        let phoneStore = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:root.appendingPathComponent("phone")))
        let mac = P256.Signing.PrivateKey(), phone = P256.Signing.PrivateKey()
        let macPub = DeviceKeyPublic(x963:mac.publicKey.x963Representation)!
        let phonePub = DeviceKeyPublic(x963:phone.publicKey.x963Representation)!
        for repair in [false,true] {
            let invite = try PairingInvite(address:address)
            let server = PairingTransport(invite,role:.mac)
            let client = PairingTransport(try PairingInvite(text:invite.text),role:.phone)
            defer { server.close(); client.close() }
            let (ports,ready) = AsyncStream<NWEndpoint.Port>.makeStream()
            let (codes,compare) = AsyncStream<String>.makeStream()
            let host = Task {
                defer { ready.finish(); compare.finish() }
                try await server.listen(on:.any,timeout:6) { port in ready.yield(port) }
                return try await PairingSession.exchange(server,key:macPub,
                    signer:{ try mac.signature(for:$0).derRepresentation },store:macStore,
                    name:"Phone",repairing:repair ? phonePub : nil) { digits in
                    compare.yield(digits)
                    return digits
                }
            }
            defer { host.cancel() }
            var iterator = ports.makeAsyncIterator()
            guard let port = await iterator.next() else { throw Failure.mismatch }
            try client.connect(port:port)
            let computer = try await PairingSession.exchange(client,key:phonePub,
                signer:{ try phone.signature(for:$0).derRepresentation },store:phoneStore,
                name:"Mac",repairing:repair ? macPub : nil) { digits in
                var expected = codes.makeAsyncIterator()
                guard await expected.next() == digits else { throw Failure.mismatch }
                return digits
            }
            let mobile = try await host.value
            guard computer.key == macPub, mobile.key == phonePub,
                  try macStore.count() == 1, try phoneStore.count() == 1 else { throw Failure.mismatch }
            if !repair {
                let now = Int64(PairingHandshake.systemTime())
                try macStore.revoke(peerID:mobile.peerID,atMs:now)
                try phoneStore.revoke(peerID:computer.peerID,atMs:now)
                try await Task.sleep(nanoseconds:5_000_000)
            }
        }
    }
    static func run(_ address:String, _ mode:String) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let directory = root.appendingPathComponent("apple")
        let store = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:directory))
        let key = P256.Signing.PrivateKey()
        let pub = DeviceKeyPublic(x963:key.publicKey.x963Representation)!
        let invite = try PairingInvite(address:address)
        let channel = PairingTransport(invite,role:.mac)
        defer { channel.close() }
        let java = Process(), input = Pipe(), output = Pipe()
        java.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        java.arguments = ["-Djdk.net.hosts.file=/dev/null","-cp",".local/pair-session/classes","com.lortzing.videocall.PairingSessionCheck",
                          root.appendingPathComponent("java").path,mode]
        java.standardInput = input
        java.standardOutput = output
        try java.run()
        defer { if java.isRunning { java.terminate() } }
        try await channel.listen(on:.any,timeout:6) { port in
            let line = "\(port.rawValue)\n\(invite.text)\n"
            input.fileHandleForWriting.write(Data(line.utf8))
            input.fileHandleForWriting.closeFile()
        }
        var matched = false
        var promptStart: ContinuousClock.Instant?
        let success = mode == "confirm"
        do {
            _ = try await PairingSession.exchange(channel,key:pub,
                signer:{ try key.signature(for:$0).derRepresentation },store:store,name:"Phone") { code in
                // Out-of-band comparison only. No digest in the protocol.
                matched = output.fileHandleForReading.readData(ofLength:32) == Data(SHA256.hash(data:Data(code.utf8)))
                guard matched else { throw Failure.mismatch }
                promptStart = .now
                if mode == "mac-declines" { return nil }
                if mode == "phone-declines" {
                    try await Task.sleep(for:.seconds(5))
                    throw Failure.mismatch
                }
                if mode == "wrong" { return code == "000000" ? "000001" : "000000" }
                return code
            }
            if !success { throw Failure.mismatch }
        } catch {
            if success || !matched || error is Failure { throw error }
            if mode == "late-reject" {
                guard case PairingSession.Failure.refused = error else { throw Failure.mismatch }
            }
        }
        // Foundation 把进程退出的唤醒投递在启动线程的运行循环上，而异步任务恢复时可能已换到
        // 另一条协作线程，waitUntilExit() 会一直等在错误的运行循环上。改为轮询它自己维护的运行标志。
        let exitDeadline = ContinuousClock.now + .seconds(10)
        while java.isRunning {
            if ContinuousClock.now >= exitDeadline { throw Failure.mismatch }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        if mode.hasSuffix("-declines") || mode == "late-reject" {
            guard let promptStart, promptStart.duration(to:.now) < .seconds(2) else { throw Failure.mismatch }
        }
        let reopened = try TrustedPeerStore(storage:PrivateFileTrustedPeerStorage(directory:directory))
        guard matched, java.terminationStatus == 0, try reopened.count() == (success ? 1 : 0)
        else { throw Failure.mismatch }
    }
}
