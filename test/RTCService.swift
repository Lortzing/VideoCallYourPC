import Foundation
import CryptoKit

// Only a synthetic Mac public key enters the server over the bootstrap pipe.
final class EnrollmentService {
    enum Failure: Error { case invalid }
    private let server = Process(), input = Pipe(), output = Pipe()
    deinit { stop() }
    @discardableResult
    func stop() -> Bool {
        if stopped { return true }
        stopped = true
        input.fileHandleForWriting.closeFile()
        guard server.processIdentifier > 0 else { return false }
        server.waitUntilExit()
        return server.terminationStatus == 0
    }
    private var stopped = false
    @MainActor func start(mac:DeviceKeyPublic) throws -> URL {
        server.executableURL = URL(fileURLWithPath:"/usr/bin/env")
        server.arguments = ["node","test/rtc-service.js","--enroll"]
        server.standardInput = input
        server.standardOutput = output
        try server.run()
        try input.fileHandleForWriting.write(contentsOf:mac.x963)
        let pipe = output.fileHandleForReading
        var data = Data()
        while data.count < 160 {
            guard let byte = pipe.readData(ofLength:1).first else { throw Failure.invalid }
            if byte == 10 { break }
            data.append(byte)
        }
        guard let url = URL(string:String(decoding:data,as:UTF8.self)),
              let port = url.port.flatMap(UInt16.init(exactly:)), url.scheme == "http",
              RendezvousClient.isValidEndpoint(url,testLoopbackPort:port) else { throw Failure.invalid }
        return url
    }
}

final class RTCService {
    enum Failure: Error { case invalid }
    typealias Key = P256.Signing.PrivateKey
    let mac: Key, phone: Key
    private let service = EnrollmentService()
    private var host: RendezvousFlow?
    private var caller: RendezvousFlow?
    private var call: RendezvousCall?
    init(_ mac:Key, _ phone:Key) { self.mac = mac; self.phone = phone }
    func stop() -> Bool { service.stop() }
    @MainActor func start() async throws -> (String,UInt64) {
        let endpoint = try service.start(mac:DeviceKeyPublic(x963:mac.publicKey.x963Representation)!)
        func side(_ role:PresenceRole, _ key:Key, _ remote:Key) throws -> RendezvousClientCheck.Side {
            guard let peer = DeviceKeyPublic(x963:remote.publicKey.x963Representation) else { throw Failure.invalid }
            return try RendezvousClientCheck.makeSide(role:role,key:key,peerID:"remote",peerKey:peer,
                pairedAtMs:Int64(Date().timeIntervalSince1970*1000)-60000)
        }
        let a = try side(.mac,mac,phone), b = try side(.phone,phone,mac)
        let clock: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970*1000) }
        func enroll(_ peer:RendezvousClientCheck.Side) throws -> EnrollmentClient {
            try EnrollmentClient(endpoint:endpoint,signer:peer.signer,target:peer.target,
                                 nowMs:clock,testLoopbackPort:UInt16(endpoint.port!))
        }
        let owner = try enroll(a), mobile = try enroll(b)
        let ticket = try await owner.challenge()
        guard try await mobile.agree(ticket) == false,
              try await mobile.poll(ticket) == .pending,
              try await owner.agree(ticket),
              case .route(let first) = try await owner.poll(ticket),
              case .route(let second) = try await mobile.poll(ticket), first == second else { throw Failure.invalid }
        func flow(_ peer:RendezvousClientCheck.Side, _ route:String) throws -> RendezvousFlow {
            try RendezvousFlow(RendezvousClient(endpoint:endpoint,routeID:route,signer:peer.signer,
                target:peer.target,nowMs:clock,testLoopbackPort:UInt16(endpoint.port!)))
        }
        let host = try flow(a,first), caller = try flow(b,second)
        self.host = host
        self.caller = caller
        guard try await host.poll() == .available else { throw Failure.invalid }
        let id = try await caller.dial()
        guard try await host.waitForIncoming() == id else { throw Failure.invalid }
        self.call = id
        return (id.session,UInt64(id.expiresAtMs))
    }
    @MainActor func exchange(_ sdp:String, offer:Bool) async throws -> String {
        guard let host, let caller, let call else { throw Failure.invalid }
        try await (offer ? host : caller).submit(sdp,for:call)
        return try await (offer ? caller : host).waitForDescription(call)
    }
    @MainActor func side(mac:Bool) throws -> (RendezvousFlow,RendezvousCall) {
        guard let call, let flow = mac ? host : caller else { throw Failure.invalid }
        return (flow,call)
    }
}
