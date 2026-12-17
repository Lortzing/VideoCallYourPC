import Foundation
import CryptoKit

private final class FaultStore: TrustedPeerStorage, @unchecked Sendable {
    let base: PrivateFileTrustedPeerStorage
    init(_ base: PrivateFileTrustedPeerStorage) { self.base = base }
    var gate: any TrustedPeerSerialGate { base.gate }
    var pendingRevocationScope: String { base.pendingRevocationScope }
    var fail = false
    func load() throws -> Data? { try base.load() }
    func save(_ data: Data) throws {
        if fail { throw TrustedPeerError.storageFailure(28) }
        try base.save(data)
    }
}

@main struct CheckAdmission {
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let storage = FaultStore(try PrivateFileTrustedPeerStorage(directory:root))
        let peers = try TrustedPeerStore(storage:storage)
        let other = try TrustedPeerStore(storage:storage)
        let host = try AutoAnswerGuard(directory:root)
        let key = DeviceKeyPublic(x963:P256.Signing.PrivateKey().publicKey.x963Representation)!
        let phone = DeviceIdentity(device:AccessDeviceID("test-phone")!,keyFingerprint:key.fingerprint)!
        let owner = AccessDeviceID("test-mac")!
        let policy = AccessPolicyEngine(owner:owner)
        let now = TimeSample(wall:Date(timeIntervalSince1970:1000))!
        try peers.trust(peerID:phone.device.rawValue,name:"Phone",key:key,pairedAtMs:100)
        precondition(policy.trust(phone))
        precondition(policy.setGrant(.longTerm(device:phone,startsAt:now.wall,locallyConfirmed:true)))
        func allowed(_ id:String, lock:ScreenLockState = .unlocked) -> Bool {
            let caller = AuthenticatedCaller(identity:phone,method:.pairedKey)
            let call = AccessRequest(callID:id,presented:phone,authenticated:caller,target:owner)!
            return host.admit(call,verifiedKey:key,grantPairedAtMs:100,policy:policy,at:now,
                              context:AccessContext(lock:lock))?.screen == true
        }
        precondition(!allowed("before"))
        try host.beginStandby(ledger:peers)
        precondition(!allowed("locked",lock:.locked))
        precondition(allowed("first") && !allowed("first"))
        let secondKey = DeviceKeyPublic(x963:P256.Signing.PrivateKey().publicKey.x963Representation)!
        try other.trust(peerID:"second",name:"Other",key:secondKey,pairedAtMs:100)
        storage.fail = true
        do { try other.revoke(peerID:"second",atMs:150); fatalError("write succeeded") }
        catch TrustedPeerError.revocationNotSaved {}
        precondition(!allowed("during-failure"))
        do { try host.endStandby(ledger:peers); fatalError("shutdown succeeded") }
        catch AutoAnswerGuardError.revocationNotFlushed {}
        let marker = try host.readMarker()
        precondition(marker != nil && !host.isArmed)
        storage.fail = false
        try host.endStandby(ledger:peers)
        try host.beginStandby(ledger:peers)
        precondition(allowed("after-flush"))
        try other.revoke(peerID:phone.device.rawValue,atMs:200)
        precondition(!allowed("after-revoke"))
        try other.repair(peerID:phone.device.rawValue,name:"Phone",key:key,pairedAtMs:300)
        precondition(!allowed("stale-grant"))
        try host.endStandby(ledger:peers)
        precondition(!allowed("stopped"))
        print("Auto admission lifecycle checks passed")
    }
}
