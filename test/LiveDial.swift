import Foundation
import CryptoKit
import Network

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
        let key = try DeviceKey(label:RendezvousClientCheck.label,
            store:RendezvousClientCheck.MemoryKeyStore(P256.Signing.PrivateKey()))
        let local = try key.load()
        let peers = try TrustedPeerStore(storage:RendezvousClientCheck.MemoryStorage())
        let signer = PresenceSigner(role:.mac,localKey:local,key:key,peers:peers)
        let service = EnrollmentService()
        defer { _ = service.stop() }
        let url = try service.start(mac:local)
        let clock: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970*1000) }
        let target: @Sendable (TrustedPeer) -> RendezvousTarget = { peer in
            RendezvousTarget(peerID:peer.peerID,peerFingerprint:peer.fingerprint,pairedAtMs:peer.pairedAtMs)
        }
        let enrollment: @Sendable (TrustedPeer) throws -> EnrollmentClient = { peer in
            try EnrollmentClient(endpoint:url,signer:signer,target:target(peer),
                nowMs:clock,testLoopbackPort:UInt16(url.port!))
        }
        let slowProvider = CommandLine.arguments.contains("--slow-provider")
        let invite = try PairingInvite(address:CommandLine.arguments[2])
        let channel = PairingTransport(invite,role:.mac)
        defer { channel.close() }
        try utf(url.absoluteString)
        try utf(invite.text)
        try await channel.listen(on:.any,timeout:6) { port in
            writer.write(withUnsafeBytes(of:port.rawValue.bigEndian) { Data($0) })
        }
        let paired = try await PairingSession.runWithEnrollment(channel,key:key,store:peers,name:"Android",
            nowMs:clock,provider:{ peer in
                if slowProvider { try await Task.sleep(for:.milliseconds(5500)) }
                let enroll = try enrollment(peer)
                let ticket = try await enroll.challenge()
                guard try await !enroll.agree(ticket), try await enroll.poll(ticket) == .pending else {
                    throw Failure.invalid
                }
                return PairingSession.Ticket(session:ticket.session,expiresAtMs:ticket.expiresAtMs)
            }) { code in
                // Out-of-band synthetic comparison. Never part of a pairing or signaling frame.
                guard reader.readData(ofLength:32) == Data(SHA256.hash(data:Data(code.utf8))) else {
                    throw Failure.invalid
                }
                return code
            }
        guard let sent = paired.ticket else { throw Failure.invalid }
        let ticket = EnrollmentChallenge(session:sent.session,expiresAtMs:sent.expiresAtMs)
        let host = paired.peer
        let enroll = try enrollment(host)
        try waitPeer()
        guard case .route(let allocated) = try await enroll.poll(ticket) else { throw Failure.invalid }
        // A synthetic HTTPS origin names the store entry only. No DNS or HTTPS request.
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:directory) }
        let store = try PairedRouteStore(directory:directory,signer:signer)
        try store.save(peerID:host.peerID,peerFingerprint:host.fingerprint,pairedAtMs:host.pairedAtMs,
                       endpoint:URL(string:"https://Signal.test:443/v1")!,route:allocated)
        let reopened = try PairedRouteStore(directory:directory,signer:signer)
        guard let route = try reopened.route(peerID:host.peerID,peerFingerprint:host.fingerprint,
            pairedAtMs:host.pairedAtMs,endpoint:URL(string:"https://signal.test/v1")!), route == allocated
        else { throw Failure.invalid }
        let client = try RendezvousClient(endpoint:url,routeID:route,signer:signer,
            target:target(host),nowMs:clock,testLoopbackPort:UInt16(url.port!))
        let flow = RendezvousFlow(client)
        guard try await flow.poll() == .available else { throw Failure.invalid }
        try ready()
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
        let deadline = ContinuousClock.now + .seconds(5)
        while java.isRunning {
            guard ContinuousClock.now < deadline else { throw Failure.invalid }
            try await Task.sleep(for:.milliseconds(5))
        }
        guard java.terminationStatus == 0 else { throw Failure.invalid }
        print("Swift Mac / JVM phone VCP2 challenge handoff, dual-signed enrollment, route reload, HTTP dial, signed SDP, both hangups and stale offer rejection passed")
    }
}
