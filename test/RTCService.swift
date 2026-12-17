import Foundation
import CryptoKit

// In-process phone and Mac own separate signing keys. The child only gets
// public keys over a pipe. The descriptions themselves travel over HTTP.
final class RTCService {
    enum Failure: Error { case invalid }
    typealias Object = [String:Any]
    typealias Key = P256.Signing.PrivateKey
    let mac: Key, phone: Key
    private let server = Process(), input = Pipe(), output = Pipe()
    private let session = URLSession(configuration:.ephemeral)
    private var url: URL?
    private var id = ""
    private var call = Object()
    init(_ mac:Key, _ phone:Key) { self.mac = mac; self.phone = phone }
    deinit { stop() }
    @discardableResult
    func stop() -> Bool {
        if stopped { return true }
        stopped = true
        session.invalidateAndCancel()
        input.fileHandleForWriting.closeFile()
        guard server.processIdentifier > 0 else { return false }
        server.waitUntilExit()
        return server.terminationStatus == 0
    }
    private var stopped = false
    func start() throws -> (String,UInt64) {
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
        url = endpoint
        id = String(parts[1])
        _ = try poll("register")
        call = try poll("dial")
        let pending = try poll("register")["call"] as? Object
        guard let token = call["session"] as? String, let deadline = call["expiresAt"] as? UInt64,
              pending?["session"] as? String == token, pending?["expiresAt"] as? UInt64 == deadline
        else { throw Failure.invalid }
        return (token,deadline)
    }
    private final class Result: @unchecked Sendable {
        let ready = DispatchSemaphore(value:0)
        var data: Data?
    }
    private func post(_ action:String, _ body:Object) throws -> Object {
        guard let url else { throw Failure.invalid }
        var request = URLRequest(url:url,timeoutInterval:3)
        request.httpMethod = "POST"
        request.setValue("application/json",forHTTPHeaderField:"Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject:body.merging(["action":action,"id":id]){$1})
        let result = Result()
        session.dataTask(with:request) { data,response,error in
            if error == nil, (response as? HTTPURLResponse)?.statusCode == 200 { result.data = data }
            result.ready.signal()
        }.resume()
        guard result.ready.wait(timeout:.now()+4) == .success, let data = result.data,
              let obj = try JSONSerialization.jsonObject(with:data) as? Object else { throw Failure.invalid }
        return obj
    }
    private func poll(_ operation:String) throws -> Object {
        let challenge = try post("challenge",["operation":operation])
        let role:SignalInput.Role = operation == "register" ? .mac : .phone
        guard let token = challenge["session"] as? String, let expiry = challenge["expiresAt"] as? UInt64,
              let m = DeviceKeyPublic(x963:mac.publicKey.x963Representation),
              let p = DeviceKeyPublic(x963:phone.publicKey.x963Representation) else { throw Failure.invalid }
        let message = Data(("vcdirect-presence/1/"+operation).utf8)
        let raw = try SignalInput.encode(role:role,mac:m,phone:p,session:token,expiresAt:expiry,message:message)
        let sig = try (role == .mac ? mac : phone).signature(for:raw).derRepresentation
        return try post("presence",["packet":["protocol":"vcdirect/1","role":role.rawValue,"session":token,
            "expiresAt":expiry,"signature":sig.base64EncodedString(),"message":message.base64EncodedString()] as Object])
    }
    func exchange(_ packet:SignedDescription.Packet, offer:Bool) throws -> SignedDescription.Packet {
        var outgoing = call
        outgoing["protocol"] = "vcdirect/1"
        outgoing["role"] = offer ? "mac" : "phone"
        outgoing["message"] = packet.message.base64EncodedString()
        outgoing["signature"] = packet.signature.base64EncodedString()
        _ = try post("signal",["packet":outgoing])
        guard let active = try poll(offer ? "lookup" : "register")["call"] as? Object,
              let received = active["packet"] as? Object,
              let message = received["message"] as? String, let signature = received["signature"] as? String,
              let content = Data(base64Encoded:message), let sig = Data(base64Encoded:signature)
        else { throw Failure.invalid }
        return .init(message:content,signature:sig)
    }
}
