import Foundation
import WebRTC
import CryptoKit
import AppKit

private actor RetirementProbe {
    private var inflight = 0, peak = 0, total = 0
    func perform() async -> Bool {
        inflight += 1
        total += 1
        peak = max(peak,inflight)
        let deadline = ContinuousClock.now + .seconds(1)
        while total < 2 && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
        inflight -= 1
        return true
    }
    var bounded: Bool { total == 16 && (2...4).contains(peak) && inflight == 0 }
}

// Two SDK peers in a single sandboxed process. No media tracks, STUN or TURN.
// All descriptions stay in memory. Only loopback addresses may be exchanged.
private enum Failure: Error { case setup, timeout, description, address, data, stats }
private final class Peer: NSObject, RTCPeerConnectionDelegate, RTCDataChannelDelegate {
    let gate = DirectRTC()
    let signaling: DescriptionEndpoint
    let gathered = DispatchSemaphore(value:0)
    let opened = DispatchSemaphore(value:0)
    let received = DispatchSemaphore(value:0)
    var connection: RTCPeerConnection!
    var channel: RTCDataChannel?
    var payload: Data?
    var localCandidates = [String]()
    var remoteCandidates = [String]()
    let constraints = RTCMediaConstraints(mandatoryConstraints:nil,optionalConstraints:nil)

    init(_ factory: RTCPeerConnectionFactory, signaling: DescriptionEndpoint) throws {
        self.signaling = signaling
        super.init()
        let config = try DirectRTC.sdkConfiguration()
        config.tcpCandidatePolicy = .disabled
        connection = factory.peerConnection(with:config,constraints:constraints,delegate:self)
        guard connection != nil else { throw Failure.setup }
    }

    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCSignalingState) {}
    func peerConnection(_ pc: RTCPeerConnection, didAdd stream: RTCMediaStream) {}
    func peerConnection(_ pc: RTCPeerConnection, didRemove stream: RTCMediaStream) {}
    func peerConnectionShouldNegotiate(_ pc: RTCPeerConnection) {}
    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCIceConnectionState) {
        gate.state(sdk:state)
    }
    func peerConnection(_ pc: RTCPeerConnection, didChange state: RTCIceGatheringState) {
        if state == .complete { gathered.signal() }
    }
    func peerConnection(_ pc: RTCPeerConnection, didChangeLocalCandidate local: RTCIceCandidate,
                        remoteCandidate remote: RTCIceCandidate, lastReceivedMs: Int32, changeReason: String) {
        do { _ = try DirectICE.sdkPair(local:local.sdp,remote:remote.sdp) }
        catch { gate.close() }
    }
    func verify() throws {
        let done = DispatchSemaphore(value:0)
        var result = false
        gate.checkCurrent(connection,localCandidates:localCandidates,remoteCandidates:remoteCandidates) {
            result = $0
            done.signal()
        }
        try wait(done)
        guard result else { throw Failure.stats }
    }
    func peerConnection(_ pc: RTCPeerConnection, didGenerate candidate: RTCIceCandidate) {}
    func peerConnection(_ pc: RTCPeerConnection, didRemove candidates: [RTCIceCandidate]) {}
    func peerConnection(_ pc: RTCPeerConnection, didOpen channel: RTCDataChannel) {
        attach(channel)
    }
    func attach(_ dc: RTCDataChannel) {
        channel = dc
        dc.delegate = self
        dataChannelDidChangeState(dc)
    }
    func dataChannelDidChangeState(_ dc: RTCDataChannel) {
        if dc.readyState == .open { opened.signal() }
    }
    func dataChannel(_ dc: RTCDataChannel, didReceiveMessageWith buffer: RTCDataBuffer) {
        if buffer.isBinary { payload = buffer.data }
        received.signal()
    }
    func close() {
        channel?.close()
        connection.close()
        gate.close()
    }

    @MainActor func sendDescription(offer: Bool, to peer: Peer, service: RTCService?) async throws {
        let sdp = try await (offer ? connection.offer(for:constraints) : connection.answer(for:constraints))
        try await connection.setLocalDescription(sdp)
        try wait(gathered)
        guard let local = connection.localDescription else { throw Failure.description }
        let lines = local.sdp.components(separatedBy:"\r\n")
        guard lines.contains(where:{$0.hasPrefix("a=fingerprint:sha-256 ")}),
              lines.contains(where:{$0.hasPrefix("m=application ") && $0.contains("DTLS/SCTP")}),
              !lines.contains(where:{$0.hasPrefix("m=audio ") || $0.hasPrefix("m=video ")})
        else { throw Failure.description }
        guard let allowed = RTCDataLoop.filtered(local.sdp) else { throw Failure.address }
        localCandidates = allowed.components(separatedBy:"\r\n").filter {
            $0.hasPrefix("a=candidate:")
        }.map { String($0.dropFirst(2)) }
        let filtered = RTCSessionDescription(type:local.type,sdp:allowed)
        try gate.description(.local,sdk:filtered)
        let verified: String
        if let service { verified = try await service.exchange(filtered.sdp,offer:offer) }
        else { verified = try peer.signaling.receive(signaling.send(filtered.sdp)) }
        guard verified == filtered.sdp else { throw Failure.description }
        let incoming = RTCSessionDescription(type:offer ? .offer : .answer,sdp:verified)
        try peer.gate.description(.remote,sdk:incoming)
        peer.remoteCandidates = verified.components(separatedBy:"\r\n")
            .filter { $0.hasPrefix("a=candidate:") }.map { String($0.dropFirst(2)) }
        try await peer.connection.setRemoteDescription(incoming)
    }
    func send(_ data:Data, to peer:Peer) throws {
        guard channel?.sendData(RTCDataBuffer(data:data,isBinary:true)) == true else { throw Failure.data }
        try wait(peer.received)
        guard peer.payload == data else { throw Failure.data }
    }
    func wait(_ signal: DispatchSemaphore) throws {
        guard signal.wait(timeout:.now()+6) == .success else { throw Failure.timeout }
    }
}

#if RTC_PEER_LOOP
@MainActor private final class LoopTools: ToolEndpoint {
    var pipe: ToolPipe?
    var received: [ToolPacket] = []
    func begin(_ pipe: ToolPipe, peer: String?, automatic: Bool, window: Bool) {
        self.pipe = pipe
        interrupted(false)
    }
    func interrupted(_ paused: Bool) {
        if !paused { pipe?.send(ToolPacket(.config, ToolPacket.backgroundConfigID(), Data([1]))) }
    }
    func receive(_ packet: ToolPacket) throws { received.append(packet) }
    func end() { pipe = nil }
}
#endif

@main struct RTCDataLoop {
    static func filtered(_ sdp:String) -> String? {
        var lines = [String]()
        var found = false
        for line in sdp.components(separatedBy:"\r\n") {
            if line.hasPrefix("a=candidate:") {
                let fields = line.split(separator:" ")
                guard fields.count >= 8, fields[7] == "host" else { return nil }
                guard ["127.0.0.1","::1"].contains(fields[4]) else { continue }
                found = true
            }
            guard !line.hasPrefix("a=remote-candidates:") else { return nil }
            lines.append(line.hasPrefix("c=IN ") ? "c=IN IP4 0.0.0.0" : line)
        }
        return found ? lines.joined(separator:"\r\n") : nil
    }

    @MainActor static func main() async {
        do { try await run() }
        catch let failure as DirectPeerFailure {
            print("DirectPeer SDK failed: \(failure)")
            exit(1)
        }
        catch {
            print("RTC loop failed: \(error as? Failure ?? .setup)")
            exit(1)
        }
    }
    @MainActor static func run() async throws {
        #if RTC_PEER_LOOP
        let factory = PairedRTC.factory
        #else
        RTCSetMinDebugLogLevel(.none)
        RTCInitializeSSL()
        defer { RTCCleanupSSL() }
        let factory = RTCPeerConnectionFactory()
        #endif
        let options = RTCPeerConnectionFactoryOptions()
        options.ignoreLoopbackNetworkAdapter = false
        options.ignoreEthernetNetworkAdapter = true
        options.ignoreWiFiNetworkAdapter = true
        options.ignoreCellularNetworkAdapter = true
        options.ignoreVPNNetworkAdapter = true
        options.disableNetworkMonitor = true
        options.disableEncryption = false
        factory.setOptions(options)
        let mac = P256.Signing.PrivateKey(), phone = P256.Signing.PrivateKey()
        var session = SymmetricKey(size:.bits256).withUnsafeBytes { bytes in
            bytes.map { String(format:"%02x",$0) }.joined()
        }
        var deadline = UInt64(Date().timeIntervalSince1970 * 1000) + 30000
        let macPublic = DeviceKeyPublic(x963:mac.publicKey.x963Representation)!
        let argument = CommandLine.arguments.dropFirst().first
        #if RTC_PEER_LOOP
        if ["--paired", "--paired-screen", "--paired-auto", "--paired-repeat"].contains(argument) {
            try await paired(factory, simulateScreen: argument != "--paired",
                automatic: argument == "--paired-auto" || argument == "--paired-repeat",
                repeatStandby: argument == "--paired-repeat")
            return
        }
        if argument == "--peer" {
            let service = RTCService(mac,phone)
            _ = try await service.start()
            let (host, id) = try service.side(mac:true)
            let (caller, dialed) = try service.side(mac:false)
            guard id == dialed else { throw Failure.setup }
            let a = DirectPeer(flow:host, call:id, factory:factory)
            let b = DirectPeer(flow:caller, call:id, factory:factory)
            defer { a.cancel(); b.cancel() }
            let outgoing = Task { @MainActor in
                do { return try await a.connect() }
                catch let failure as DirectPeerFailure {
                    print("Mac SDK failed: \(failure)")
                    throw failure
                }
            }
            defer { outgoing.cancel() }
            let receiver = try await b.connect()
            let sender = try await outgoing.value
            guard service.stop() else { throw Failure.setup }
            try await checkFrames(sender,receiver)
            print("DirectPeer SDK handoff passed with signaling offline")
            return
        }
        #endif
        let service = argument == "--http" ? RTCService(mac,phone) : nil
        if let service { (session,deadline) = try await service.start() }
        let java = service == nil ? argument.map { SDPPartner(classes:$0) } : nil
        let phonePublic = try java?.start(mac:macPublic,session:session,deadline:deadline)
            ?? DeviceKeyPublic(x963:phone.publicKey.x963Representation)!
        func signer(_ role: SignalInput.Role, _ key: P256.Signing.PrivateKey) throws -> SignedDescription {
            try SignedDescription(role:role,mac:macPublic,phone:phonePublic,
                session:session,expiresAt:deadline,signer:{ try key.signature(for:$0).derRepresentation })
        }
        let a = try Peer(factory,signaling:signer(.mac,mac))
        let phoneSigner: DescriptionEndpoint
        if let java { phoneSigner = java } else { phoneSigner = try signer(.phone,phone) }
        let b = try Peer(factory,signaling:phoneSigner)
        defer { a.close(); b.close() }
        guard let channel = a.connection.dataChannel(forLabel:"synthetic",configuration:RTCDataChannelConfiguration())
        else { throw Failure.setup }
        a.attach(channel)
        try await a.sendDescription(offer:true,to:b,service:service)
        try await b.sendDescription(offer:false,to:a,service:service)
        try a.wait(a.opened)
        try b.wait(b.opened)
        try a.verify(); try b.verify()
        if service == nil {
            let bytes = Data((0..<16384).map { UInt8(truncatingIfNeeded:$0) })
            try a.send(bytes,to:b)
            try b.send(Data(bytes.reversed()),to:a)
            try a.verify(); try b.verify()
            print(java == nil ? "Swift signaling" : "Swift/JVM signaling")
            print("Two-way WebRTC loopback: 16 KiB each direction passed")
        }
        if let java {
            var frames = ScreenStream()
            for i in 1...3 {
                let jpeg = try syntheticJPEG(seed:i)
                try frames.begin(jpeg)
                while frames.hasNext {
                    try a.verify()
                    try a.send(frames.next(),to:b)
                    try b.verify()
                    guard let payload = b.payload else { throw Failure.data }
                    try java.fragment(payload)
                }
                let (digest,ack) = try java.decoded()
                guard digest == Data(SHA256.hash(data:jpeg)) else { throw Failure.data }
                try b.verify()
                try b.send(ack,to:a)
                try a.verify()
                guard let received = a.payload else { throw Failure.data }
                try frames.acknowledge(received)
            }
            try java.finish()
            print("JVM reassembled and decoded three WebRTC JPEG frames")
        }
        func screen(_ peer:Peer, mac:Bool) async throws -> ScreenChannel {
            guard let channel = peer.channel else { throw Failure.setup }
            if let service {
                let (flow,call) = try service.side(mac:mac)
                return try await ScreenChannel.claim(call,flow:flow,channel:channel,connection:peer.connection,
                    gate:peer.gate,local:peer.localCandidates,remote:peer.remoteCandidates)
            }
            return try ScreenChannel(mac:mac, channel:channel, connection:peer.connection, gate:peer.gate,
                 local:peer.localCandidates, remote:peer.remoteCandidates, valid:{ true })
        }
        let sender = try await screen(a,mac:true), receiver = try await screen(b,mac:false)
        if let service {
            guard service.stop() else { throw Failure.setup }
            print("Native Swift HTTP handoff passed, signal server stopped before data transfer")
        }
        try await checkFrames(sender,receiver)
    }

    #if RTC_PEER_LOOP
    // Only the signaling transport and device keys are substitutes. No accept(),
    // screen permission, real capture, external endpoint or system keychain.
    @MainActor static func paired(_ factory: RTCPeerConnectionFactory, simulateScreen: Bool, automatic: Bool,
                                  repeatStandby: Bool) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let rig = try TrustedRendezvousCheck.Rig(root: root)
        let phone = try rig.owner(rig.phone)
        var dependencies = PairingController.Dependencies(
            deviceKey: { rig.mac.key }, trustedStore: { try rig.peers(rig.mac) },
            identityMarker: { try PrivateFileTrustedPeerStorage(directory: rig.mac.directory,
                fileName: PairingController.markerFileName) },
            channel: { _, _ in fatalError("no pairing transport") },
            port: PairingTransport.port, limit: 120, sleep: PairingController.defaultSleep,
            signalEndpoint: { .text(TrustedRendezvousCheck.endpoint.absoluteString) },
            directory: { rig.mac.directory }, nowMs: { rig.clock.now }, enrollmentTransport: rig.service,
            routeStorage: { try PrivateFileTrustedPeerStorage(directory: rig.mac.directory,
                fileName: PairedRouteStore.defaultFileName) })
        let pairing = PairingController(dependencies: dependencies)
        dependencies.signalEndpoint = { .absent }
        let offline = PairingController(dependencies: dependencies)
        offline.refresh()
        let unsigned = offline.prepareRetirements(offline.peers)
        guard unsigned.count == 1 else { throw Failure.setup }
        await offline.retireBatch(unsigned)
        guard offline.status.contains("服务端撤销未确认") else { throw Failure.setup }
        let cap = RetirementProbe()
        let simulated: [PairingController.Retirement] = (0..<16).map { _ in { await cap.perform() } }
        await offline.retireBatch(simulated)
        await offline.retireBatch(simulated, until: .now)
        guard await cap.bounded else { throw Failure.setup }
        print("Offline route warning, bounded batch and expired request suppression passed")
        let connect: PairedCall.Connect = { round in
            let peer = DirectPeer(flow: round.flow, call: round.call, factory: factory, nowMs: { rig.clock.now })
            return try await peer.connect()
        }
        func wait(_ line: Int = #line, _ condition: () -> Bool) async throws {
            let deadline = ContinuousClock.now + .seconds(10)
            while !condition() {
                guard ContinuousClock.now < deadline else {
                    print("Paired call timed out at line \(line)")
                    throw Failure.timeout
                }
                try await Task.sleep(for: .milliseconds(10))
            }
        }
        func failed(_ line: Int = #line) -> Failure {
            print("Paired call check failed at line \(line)")
            return .setup
        }
        let call = Call()
        let tools = LoopTools()
        call.endpoint = tools
        guard Call.pairedCallUnavailable != nil else { throw failed() }
        guard !call.startPaired(peerID: rig.mac.peerID, pairing: pairing) else { throw failed() }
        pairing.refresh()
        guard let selected = pairing.peers.first, selected.id == rig.mac.peerID else { throw failed() }
        guard !call.startPaired(peerID: "unknown", pairing: pairing) else { throw failed() }
        // Cancel a real standby before dialing. A later round must be able to
        // register again without leaving the old waiter or an online lease.
        guard call.startPaired(peerID: selected.id, pairing: pairing),
              call.pairedPeerID == selected.id, !call.available,
              !call.startPaired(peerID: "unknown", pairing: pairing),
              call.pairedPeerID == selected.id else { throw failed() }
        try await wait { rig.service.isOnline(TrustedRendezvousCheck.route) }
        call.stop()
        guard !call.available, !call.startPaired(peerID: selected.id, pairing: pairing) else { throw failed() }
        try await wait { !call.releasing }
        guard call.available, !call.offlineUnconfirmed, rig.service.hangups == 0,
              !rig.service.isOnline(TrustedRendezvousCheck.route) else { throw failed() }
        for index in 0..<2 {
            let mobile = PairedCall(owner: phone, role: .phone, allowed: { true }, open: connect)
            if index == 0 {
                guard mobile.failureMessage(DirectPeerFailure.rejected("test")) == "直连路径未通过校验",
                      mobile.failureMessage(TrustedRendezvousError.signaling(.transport)) == "无法与信令服务通信"
                else { throw failed() }
                if automatic {
                    let (grant, binding) = try pairing.screenGrant(for: selected.id)
                    try grant.configure(binding, mode: repeatStandby ? .hour : .once, confirmed: true)
                }
                guard call.startPaired(peerID: rig.mac.peerID, pairing: pairing) else { throw failed() }
                try await wait { rig.service.isOnline(TrustedRendezvousCheck.route) }
                guard call.phase == .connecting, call.authorizedIncoming() == nil else { throw failed() }
                let remote = try await mobile.connect()
                try await wait { call.phase == (automatic ? .sharing : .ringing) }
                guard call.pairedPeerID == selected.id, call.automaticallyAnswered == automatic,
                      (call.authorizedIncoming() != nil) != automatic else { throw failed() }
                if automatic {
                    let (grant, binding) = try pairing.screenGrant(for: selected.id)
                    guard try grant.preference(binding)?.mode == (repeatStandby ? .hour : nil) else { throw failed() }
                    print("Synthetic automatic admission verified before first frame")
                }
                if simulateScreen {
                    guard let host = call.syntheticLink as? ScreenChannel else { throw failed() }
                    host.simulatePath(.disconnected)
                    try await wait { call.reconnecting }
                    guard call.authorizedIncoming() == nil else { throw failed() }
                    host.simulatePath(.connected)
                    try await wait { !call.reconnecting }
                    guard call.syntheticLink === host, automatic || call.authorizedIncoming() === host else { throw failed() }
                    print("Synthetic interruption, paired recheck and fresh SDK statistics passed")
                    let jpeg = try syntheticJPEG(seed: 9)
                    try await call.sendSyntheticFirstFrame(jpeg)
                    let bytes = try await remote.receive()
                    guard bytes == jpeg, let decoded = try? ScreenJPEG.decode(bytes),
                          !call.receivedFirstAck else { throw failed() }
                    let receipt = FrameReceipt()
                    var submitted = false
                    let render = Task {
                        try await receipt.wait(for: decoded) { submitted = true }
                        try await remote.send(Data([2]))
                    }
                    try await wait { submitted }
                    guard !call.receivedFirstAck, tools.pipe == nil, receipt.applied(decoded) else { throw failed() }
                    try await render.value
                    try await wait { call.receivedFirstAck }
                    guard call.diagnostics.first != nil, call.diagnostics.frames == 1,
                          call.diagnostics.bytes == jpeg.count,
                          pairing.peers.first?.lastConnectedAtMs == rig.clock.now else { throw failed() }
                    print("Selected device to synthetic first-frame receipt, diagnostics and recent success passed")
                    guard let pipe = tools.pipe else { throw failed() }
                    let hello = try ToolPacket(await remote.receive(), fromPhone: false)
                    guard hello.kind == .config, hello.value == 1 else { throw failed() }
                    let speech = ToolPacket(.speech, UUID(), Data("合成回环".utf8))
                    let samples = Data(repeating: 0, count: 1280)
                    let sent = [ToolPacket(.press, hello.id, Data([1])), ToolPacket(.mic, hello.id, samples),
                                ToolPacket(.press, hello.id, Data([0])), ToolPacket(.receipt, speech.id, Data([1]))]
                    guard pipe.send(speech) else { throw failed() }
                    let frameTask = Task { try await call.sendSyntheticFirstFrame(jpeg) }
                    for packet in sent { try await remote.sendTool(packet.bytes) { true } }
                    let left = try await remote.receive(), right = try await remote.receive()
                    guard (left == speech.bytes && right == jpeg) || (right == speech.bytes && left == jpeg)
                    else { throw failed() }
                    try await frameTask.value
                    try await remote.send(Data([2]))
                    try await wait { tools.received.count == sent.count }
                    guard tools.received == sent, ToolPacket.offersMP3(hello.id) else { throw failed() }
                    let support = ToolPacket(.receipt, hello.id, Data([1]))
                    try await remote.sendTool(support.bytes) { true }
                    try await wait { tools.received.last == support }
                    let sample = Data(repeating: 7, count: 31248)
                    let music = try ToolPacket.mp3(sample, id: UUID())
                    guard pipe.send(music) else { throw failed() }
                    var assembly = ToolDrawing(kind: .mp3)
                    var result: Data?
                    for expected in music {
                        let part = try ToolPacket(await remote.receive(), fromPhone: false)
                        guard part == expected else { throw failed() }
                        result = try assembly.append(part)
                    }
                    guard result == sample else { throw failed() }
                    print("M capability and synthetic audio fragment transport passed")
                    host.simulatePath(.disconnected)
                    try await wait { pipe.paused }
                    guard !pipe.send(speech) else { throw failed() }
                    host.simulatePath(.connected)
                    try await wait { !pipe.paused }
                    let refreshed = try ToolPacket(await remote.receive(), fromPhone: false)
                    guard refreshed.kind == .config, refreshed.id != hello.id else { throw failed() }
                    print("Full duplex synthetic PCM, independent tool and image receipts, fresh recovery scope passed")
                }
                if repeatStandby {
                    remote.close()
                    try await wait { call.phase == .connecting && rig.service.isOnline(TrustedRendezvousCheck.route) }
                    guard await mobile.release() else { throw failed() }
                    let next = PairedCall(owner: phone, role: .phone, allowed: { true }, open: connect)
                    let receiver = try await next.connect()
                    try await wait { call.phase == .sharing && call.automaticallyAnswered }
                    guard !call.receivedFirstAck else { throw failed() }
                    pairing.revokePhone(id: selected.id)
                    try await wait { call.available }
                    receiver.close()
                    _ = await next.release()
                    // The signer cannot act for a revoked pair. Its lease
                    // remains visible until expiry and must be reported as such.
                    guard call.offlineUnconfirmed, !call.automaticallyAnswered,
                          !call.startPaired(peerID: selected.id, pairing: pairing) else { throw failed() }
                    rig.clock.set(rig.clock.now + 120_000)
                    guard !rig.service.isOnline(TrustedRendezvousCheck.route) else { throw failed() }
                    print("Fresh standby, second authenticated automatic call and active revocation passed")
                    return
                }
                call.stop()
                try await wait { !call.releasing }
                remote.close()
                guard call.phase == .idle, !call.offlineUnconfirmed, rig.service.hangups == 1 else { throw failed() }
            } else {
                let mac = try rig.owner(rig.mac)
                let host = PairedCall(owner: mac, role: .mac, allowed: { true }, open: connect)
                let opening = Task { try await host.connect() }
                defer { opening.cancel() }
                try await wait { rig.service.isOnline(TrustedRendezvousCheck.route) }
                let receiver = try await mobile.connect(), sender = try await opening.value
                rig.clock.set(rig.clock.now + 31_000)
                try await host.validate()
                try await mobile.validate()
                try await checkFrames(sender, receiver)
                guard await host.release(), mac.state == .idle else { throw failed() }
            }
            guard await mobile.release(), phone.state == .idle,
                  !rig.service.isOnline(TrustedRendezvousCheck.route) else { throw failed() }
            if simulateScreen { return }
        }
        print("Paired SDK standby, manual ringing, hangup, redial and post-lease media passed")
    }
    #endif

    @MainActor static func checkFrames(_ sender:any ScreenConnection, _ receiver:any ScreenConnection) async throws {
        defer { sender.close(); receiver.close() }
        for i in 1...3 {
            let jpeg = try syntheticJPEG(seed:i)
            guard jpeg.count > ScreenStream.chunk else { throw Failure.data }
            try await sender.sendScreen(jpeg,allowed:{true})
            let bytes = try await receiver.receive()
            guard jpeg == bytes else { throw Failure.data }
            let decoded = try ScreenJPEG.decode(bytes)
            guard decoded.width == 640, decoded.height == 360 else { throw Failure.data }
            try await receiver.send(Data([2]))
            guard try await sender.receive() == Data([2]) else { throw Failure.data }
        }
        print("Three fragmented WebRTC JPEG frames decoded and acknowledged")
        var checks = 0
        do {
            try await sender.sendScreen(Data(count:ScreenStream.chunk + 1)) {
                checks += 1
                return checks == 1
            }
            throw Failure.data
        } catch ScreenStreamError.closed { guard checks == 2 else { throw Failure.data } }
        print("Revoked screen access stopped the second fragment")
    }

    static func syntheticJPEG(seed:Int) throws -> Data {
        let pixels = Data((0..<(640*360*4)).map { i in
            i % 4 == 3 ? UInt8(255) : UInt8(truncatingIfNeeded:(i &* 73) ^ (i >> 7) ^ seed)
        })
        guard let provider = CGDataProvider(data:pixels as CFData),
              let image = CGImage(width:640,height:360,bitsPerComponent:8,bitsPerPixel:32,bytesPerRow:640*4,
                    space:CGColorSpaceCreateDeviceRGB(),bitmapInfo:CGBitmapInfo(rawValue:CGImageAlphaInfo.noneSkipLast.rawValue),
                    provider:provider,decode:nil,shouldInterpolate:false,intent:.defaultIntent),
              let bytes = NSBitmapImageRep(cgImage:image).representation(using:.jpeg,properties:[.compressionFactor:0.65])
        else { throw Failure.data }
        return bytes
    }
}
