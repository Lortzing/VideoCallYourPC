import Foundation

// One serial owner, one complete offer and answer, no ICE restarts.
// The caller binds keys from current trust and session details from the dial.
final class SignedDescription {
    struct Packet {
        let message: Data
        let signature: Data
    }
    enum Failure: Error { case invalid, expired, wrongStep, authentication }
    private enum Step { case offer, answer, closed }
    private var step = Step.offer
    private let role: SignalInput.Role
    private let mac: DeviceKeyPublic
    private let phone: DeviceKeyPublic
    private let session: String
    private let expiresAt: UInt64
    private let now: () -> UInt64
    private let signer: (Data) throws -> Data
    private var last: UInt64 = 0

    init(role: SignalInput.Role, mac: DeviceKeyPublic, phone: DeviceKeyPublic,
         session: String, expiresAt: UInt64,
         now: @escaping () -> UInt64 = { UInt64(max(0,Date().timeIntervalSince1970 * 1000)) },
         signer: @escaping (Data) throws -> Data) throws {
        guard mac != phone, session.utf8.count == 64,
              session.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              expiresAt <= 9_007_199_254_740_991 else { throw Failure.invalid }
        self.role = role
        self.mac = mac
        self.phone = phone
        self.session = session
        self.expiresAt = expiresAt
        self.now = now
        self.signer = signer
        try live()
    }

    private func live() throws {
        let time = now()
        guard time >= last, time < expiresAt, expiresAt - time <= 30_000 else {
            step = .closed
            throw Failure.expired
        }
        last = time
        guard step != .closed else { throw Failure.wrongStep }
    }

    private func encode(_ sdp: String) throws -> Data {
        try DirectICE.assertDirectSDP(sdp)
        let data = try JSONSerialization.data(withJSONObject:[
            "sdp":sdp, "session":session, "seq":1, "type":"description"
        ],options:[.sortedKeys,.withoutEscapingSlashes])
        guard data.count <= 131072 else { throw Failure.invalid }
        return data
    }

    private func input(_ data: Data, from sender: SignalInput.Role) throws -> Data {
        try SignalInput.encode(role:sender,mac:mac,phone:phone,session:session,
                               expiresAt:expiresAt,message:data)
    }

    private func advance(_ expected: Step) throws {
        try live()
        guard step == expected else { throw Failure.wrongStep }
        step = expected == .offer ? .answer : .closed
    }

    func send(_ sdp: String) throws -> Packet {
        try live()
        let expected: Step = role == .mac ? .offer : .answer
        guard step == expected else { throw Failure.wrongStep }
        let body = try encode(sdp)
        let bytes = try input(body,from:role)
        let signature = try signer(bytes)
        guard (role == .mac ? mac : phone).verify(signature,for:bytes) else { throw Failure.authentication }
        try advance(expected)
        return Packet(message:body,signature:signature)
    }

    func receive(_ packet: Packet) throws -> String {
        try live()
        let expected: Step = role == .mac ? .answer : .offer
        guard step == expected else { throw Failure.wrongStep }
        guard (8...72).contains(packet.signature.count) else { throw Failure.authentication }
        let bytes = try input(packet.message,from:role == .mac ? .phone : .mac)
        guard (role == .mac ? phone : mac).verify(packet.signature,for:bytes) else { throw Failure.authentication }
        do {
            guard let object = try? JSONSerialization.jsonObject(with:packet.message) as? [String:Any],
                  let sdp = object["sdp"] as? String, try encode(sdp) == packet.message else { throw Failure.invalid }
            try advance(expected)
            return sdp
        } catch let error as DirectICEError {
            step = .closed
            throw error
        }
    }
}
