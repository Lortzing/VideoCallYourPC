import Foundation
import CryptoKit

// In-process phone and Mac own separate signing keys. The child only gets
// public keys over a pipe. The descriptions themselves travel over HTTP.
final class RTCService {
    enum Failure: Error { case invalid }
    typealias Key = P256.Signing.PrivateKey
    let mac: Key, phone: Key
    private let server = Process(), input = Pipe(), output = Pipe()
    private var host: RendezvousFlow?
    private var caller: RendezvousFlow?
    private var call: RendezvousCall?
    init(_ mac:Key, _ phone:Key) { self.mac = mac; self.phone = phone }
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
    @MainActor func start() async throws -> (String,UInt64) {
        server.executableURL = URL(fileURLWithPath:"/usr/bin/env")
        server.arguments = ["node","test/rtc-service.js"]
        server.standardInput = input
        server.standardOutput = output
        try server.run()
        try input.fileHandleForWriting.write(contentsOf:mac.publicKey.x963Representation + phone.publicKey.x963Representation)
        let pipe = output.fileHandleForReading
        var data = Data()
        while data.count < 160 {
            guard let byte = pipe.readData(ofLength:1).first else { throw Failure.invalid }
            if byte == 10 { break }
            data.append(byte)
        }
        let parts = String(decoding:data,as:UTF8.self).split(separator:" ")
        guard parts.count == 2, let endpoint = URL(string:String(parts[0])),
              endpoint.scheme == "http", endpoint.host == "127.0.0.1" else { throw Failure.invalid }
        let route = String(parts[1])
        func flow(_ role:PresenceRole, _ key:Key, _ remote:Key) throws -> RendezvousFlow {
            guard let peer = DeviceKeyPublic(x963:remote.publicKey.x963Representation) else { throw Failure.invalid }
            let side = try RendezvousClientCheck.makeSide(role:role,key:key,peerID:"remote",peerKey:peer,
                pairedAtMs:Int64(Date().timeIntervalSince1970*1000)-60000)
            let client = try RendezvousClient(endpoint:endpoint,routeID:route,signer:side.signer,
                target:side.target,nowMs:{ Int64(Date().timeIntervalSince1970*1000) },
                testLoopbackPort:UInt16(endpoint.port!))
            return RendezvousFlow(client)
        }
        let host = try flow(.mac,mac,phone), caller = try flow(.phone,phone,mac)
        self.host = host
        self.caller = caller
        guard try await host.poll() == .available else { throw Failure.invalid }
        let id = try await caller.dial()
        guard try await host.poll() == .incoming(id) else { throw Failure.invalid }
        self.call = id
        return (id.session,UInt64(id.expiresAtMs))
    }
    @MainActor func exchange(_ sdp:String, offer:Bool) async throws -> String {
        guard let host, let caller, let call else { throw Failure.invalid }
        try await (offer ? host : caller).submit(sdp,for:call)
        guard case .verified(let id,let verified) = try await (offer ? caller : host).poll(),
              id == call else { throw Failure.invalid }
        return verified
    }
    @MainActor func side(mac:Bool) throws -> (RendezvousFlow,RendezvousCall) {
        guard let call, let flow = mac ? host : caller else { throw Failure.invalid }
        return (flow,call)
    }
}
