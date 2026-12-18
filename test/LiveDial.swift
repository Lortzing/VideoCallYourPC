import Foundation
import CryptoKit

@main struct LiveDial {
    enum Failure: Error { case invalid }
    @MainActor static func main() async throws {
        let java = Process(), input = Pipe(), output = Pipe()
        java.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        java.arguments = ["-Djdk.net.hosts.file=/dev/null","-cp",CommandLine.arguments[1],
                          "com.lortzing.videocall.LiveDial"]
        java.standardInput = input
        java.standardOutput = output
        try java.run()
        defer { if java.isRunning { java.terminate() } }
        let reader = output.fileHandleForReading, writer = input.fileHandleForWriting
        func waitPeer() throws {
            guard reader.readData(ofLength:1) == Data([1]) else { throw Failure.invalid }
        }
        func ready() throws { try writer.write(contentsOf:Data([1])) }
        func utf(_ value:String) throws {
            let bytes = Data(value.utf8)
            guard bytes.count < 256 else { throw Failure.invalid }
            try writer.write(contentsOf:Data([0,UInt8(bytes.count)]) + bytes)
        }
        guard let phone = DeviceKeyPublic(x963:reader.readData(ofLength:65)) else { throw Failure.invalid }
        let host = try RendezvousClientCheck.makeSide(role:.mac,key:P256.Signing.PrivateKey(),peerID:"android",
            peerKey:phone,pairedAtMs:Int64(Date().timeIntervalSince1970*1000)-60000)
        let service = try RendezvousClientCheck.NodeService(mac:host.publicKey,phone:phone)
        defer { service.stop() }
        let client = try RendezvousClient(endpoint:service.url,routeID:service.routeID,signer:host.signer,
            target:host.target,nowMs:{Int64(Date().timeIntervalSince1970*1000)},testLoopbackPort:UInt16(service.url.port!))
        let flow = RendezvousFlow(client)
        guard try await flow.poll() == .available else { throw Failure.invalid }
        try writer.write(contentsOf:host.publicKey.x963)
        try utf(service.url.absoluteString)
        try utf(service.routeID)
        try waitPeer()
        let id = try await flow.waitForIncoming()
        guard try await flow.poll() == .waiting else { throw Failure.invalid }
        let sdp = RendezvousClientCheck.syntheticSDP(String(repeating:"11:",count:31)+"11",setup:"actpass",port:50001)
        try await flow.submit(sdp,for:id)
        try ready()
        try waitPeer()
        guard try await flow.waitForDescription(id) == sdp.replacingOccurrences(of:"setup:actpass",with:"setup:active")
        else { throw Failure.invalid }
        try await flow.claim(id)
        try ready()
        try waitPeer()
        flow.invalidate()
        guard try await flow.poll() == .available else { throw Failure.invalid }
        try ready()
        try waitPeer()
        guard case .incoming(let next) = try await flow.poll(), id != next else { throw Failure.invalid }
        try await flow.submit(sdp,for:next)
        try await flow.stop()
        try ready()
        try waitPeer()
        try await flow.withdraw()
        java.waitUntilExit()
        guard java.terminationStatus == 0 else { throw Failure.invalid }
        print("Swift Mac / JVM phone HTTP dial, signed SDP, both hangups and stale offer rejection passed")
    }
}
