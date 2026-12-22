import Foundation
import CryptoKit

@main struct StandbyGrantCheck {
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let peers = try TrustedPeerStore(storage: PrivateFileTrustedPeerStorage(directory: root))
        let local = Data(repeating: 8, count: 32)
        let key = DeviceKeyPublic(x963: P256.Signing.PrivateKey().publicKey.x963Representation)!
        let id = "ephemeral"
        try peers.trust(peerID: id, name: "Test", key: key, pairedAtMs: 123)
        var date = Date(timeIntervalSince1970: 100000)
        var tick: Double = 30
        func open() throws -> StandbyGrant {
            try StandbyGrant(directory: root, peers: peers, wall: { date }, elapsed: { tick })
        }
        func refuse(_ op: () throws -> Void) {
            do { try op(); fatalError("expected rejection") } catch {}
        }
        let settings = try open()
        let pair = try settings.binding(id: id, local: local)
        try settings.arm(pair)
        precondition(settings.selected == nil)
        refuse { try settings.configure(pair, mode: .longTerm, confirmed: false) }
        try settings.configure(pair, mode: .once, confirmed: true)
        let other = try settings.binding(id: id, local: Data(repeating: 7, count: 32))
        let attempt = try open()
        try attempt.arm(other)
        precondition(attempt.selected == nil)
        for denied in [AccessContext(lock: .locked), .init(lock: .unknown), .init(screenCapture: .denied),
                       .init(screenCapture: .unknown), .init(autoAnswerEnabled: false), .init(clockSuspect: true)] {
            let g = try open()
            try g.arm(pair)
            precondition(!g.admit(pair, callID: "test", context: denied))
            precondition(!g.admit(pair, callID: "test", context: .init()))
            try g.close()
        }
        let swapped = try open()
        try swapped.arm(pair)
        precondition(!swapped.admit(other, callID: "test", context: .init()))
        try swapped.close()
        try attempt.arm(pair)
        refuse { try settings.configure(pair, mode: .longTerm, confirmed: true) }
        precondition(attempt.admit(pair, callID: "one", context: .init()))
        precondition(attempt.check() && !attempt.admit(pair, callID: "two", context: .init()))
        let saved = try open().preference(pair)
        precondition(saved == nil)
        tick += 900
        date.addTimeInterval(900)
        precondition(!attempt.check())
        try attempt.close()
        for mode in [StandbyGrant.Mode.quarter, .hour, .eightHours] {
            try settings.configure(pair, mode: mode, confirmed: true)
            for _ in 0..<2 {
                let g = try open()
                try g.arm(pair)
                precondition(g.admit(pair, callID: UUID().uuidString, context: .init()))
                try g.close()
            }
            let g = try open()
            try g.arm(pair)
            tick += 5
            precondition(!g.check())
            date.addTimeInterval(5)
            precondition(!g.check())
            try g.close()
        }
        try settings.configure(pair, mode: .longTerm, confirmed: true)
        let active = try open()
        try active.arm(pair)
        precondition(active.admit(pair, callID: "long", context: .init()))
        try peers.revoke(peerID: id, atMs: 200)
        precondition(!active.check())
        try active.close()
        try peers.repair(peerID: id, name: "Test", key: key, pairedAtMs: 300)
        refuse { try settings.configure(pair, mode: .longTerm, confirmed: true) }
        let fresh = try settings.binding(id: id, local: local)
        let old = try settings.preference(fresh)
        precondition(old == nil)
        try settings.configure(fresh, mode: .longTerm, confirmed: true)
        let expected = try settings.preference(fresh)!
        let reservation = try open()
        refuse { try reservation.activateReserved(fresh, expected: expected) }
        try reservation.reserve()
        precondition(reservation.selected == nil)
        refuse { try open().reserve() }
        refuse { try settings.arm(fresh) }
        refuse { try reservation.activateReserved(pair, expected: expected) }
        try reservation.activateReserved(fresh, expected: expected)
        refuse { try reservation.activateReserved(fresh, expected: expected) }
        precondition(reservation.admit(fresh, callID: "winner", context: .init()))
        try reservation.close()
        // Terminate before any caller wins, leaving a review marker.
        do { let orphan = try open(); try orphan.reserve() }
        refuse { try settings.arm(fresh) }
        let subject = try settings.reviewSubject()!
        refuse { try settings.resetAfterReview(.init(subject: subject, devicesReverified: false,
                                                     authorizationsReverified: true)) }
        try settings.resetAfterReview(.init(subject: subject, devicesReverified: true, authorizationsReverified: true))
        let reset = try open().preference(fresh)
        precondition(reset == nil)
        try settings.configure(fresh, mode: .longTerm, confirmed: true)
        try settings.configure(fresh, mode: .manual, confirmed: false)
        let manual = try open().preference(fresh)
        precondition(manual == nil)
        // Even if the trust ledger write never happens, reopening the old
        // trusted record after revocation cannot restore automatic answering.
        for inCall in [false, true] {
            try settings.configure(fresh, mode: .longTerm, confirmed: true)
            let incoming = try open()
            if inCall {
                try incoming.arm(fresh)
                precondition(incoming.admit(fresh, callID: "current", context: .init()))
            }
            let barrier = try open()
            try barrier.beforeRevocation(fresh)
            if inCall { precondition(!incoming.check()) }
            let reread = try open().preference(fresh)
            precondition(reread == nil)
            try incoming.close()
            try barrier.close()
        }
        print("Standby policy, consumption, expiry, revocation, generation and local review passed")
    }
}
