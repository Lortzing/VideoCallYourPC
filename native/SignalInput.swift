import Foundation

// Wire format defined in direct/signed-session.js. Sign the serialized
// message once and deliver those same bytes, without re-serializing JSON.
enum SignalInput {
    enum Role: String { case mac, phone }
    enum Failure: Error { case invalid }
    static func encode(role: Role, mac: DeviceKeyPublic, phone: DeviceKeyPublic,
                       session: String, expiresAt: UInt64, message: Data) throws -> Data {
        guard mac.fingerprint != phone.fingerprint, (1...128).contains(session.utf8.count),
              expiresAt <= 9_007_199_254_740_991, (1...131072).contains(message.count)
        else { throw Failure.invalid }
        var out = Data()
        func field(_ bytes: Data) {
            withUnsafeBytes(of:UInt32(bytes.count).bigEndian) { out.append(contentsOf:$0) }
            out.append(bytes)
        }
        field(Data("vcdirect-sig/1".utf8))
        field(Data("vcdirect/1".utf8))
        field(Data(role.rawValue.utf8))
        field(mac.fingerprint)
        field(phone.fingerprint)
        field(Data(session.utf8))
        withUnsafeBytes(of:expiresAt.bigEndian) { out.append(contentsOf:$0) }
        field(message)
        return out
    }
}
