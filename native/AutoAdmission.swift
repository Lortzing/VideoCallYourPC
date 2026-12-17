#if os(macOS)
import Foundation

extension AutoAnswerGuard {
    // Called only after authenticating the handset's signed request.
    // Bind a grant to the pairing generation it was issued for. A nil result
    // must never fall through to a less restrictive automatic policy.
    func admit(_ request: AccessRequest, verifiedKey: DeviceKeyPublic, grantPairedAtMs: Int64,
               policy: AccessPolicyEngine, at time: TimeSample, context: AccessContext) -> AccessPermit? {
        guard let caller = request.authenticated, caller.method == .pairedKey,
              caller.identity == request.presented, request.invitation == nil,
              caller.identity.keyFingerprint == verifiedKey.fingerprint,
              context.autoAnswerEnabled, context.lock == .unlocked else { return nil }
        let result = withCurrentTrust(peerID: caller.identity.device.rawValue, key: verifiedKey,
                                      pairedAtMs: grantPairedAtMs) {
            policy.accept(request, at: time, context: context)
        }
        guard case .autoAnswer(let permit) = result else { return nil }
        return permit
    }
}
#endif
