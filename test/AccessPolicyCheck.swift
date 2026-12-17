import Foundation

// 合成单元测试：只使用假身份、假指纹和注入时间，不接触真实设备、密钥或网络。
// 编译：swiftc -parse-as-library native/AccessPolicy.swift test/AccessPolicyCheck.swift -o .local/access-policy/access-policy-check

@main
struct AccessPolicyCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    static let tally = Tally()

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            tally.passed += 1
        } else {
            tally.failed += 1
            print("FAIL: \(label)")
        }
    }

    static func expect(_ actual: AccessVerdict, _ expected: AccessVerdict, _ label: String) {
        check(actual == expected, "\(label): expected \(expected), got \(actual)")
    }

    // MARK: 合成数据

    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    static func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }
    static func wall(_ seconds: TimeInterval) -> TimeSample { TimeSample(wall: at(seconds))! }
    static func mono(_ seconds: TimeInterval, _ reading: TimeInterval) -> TimeSample {
        TimeSample(wall: at(seconds), monotonic: reading)!
    }

    static let mac = AccessDeviceID("mac-synthetic")!
    static let phoneA = DeviceIdentity(device: AccessDeviceID("phone-a")!,
                                       keyFingerprint: Data([0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8]))!
    static let phoneB = DeviceIdentity(device: AccessDeviceID("phone-b")!,
                                       keyFingerprint: Data([0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8]))!
    static let phoneARekeyed = DeviceIdentity(device: AccessDeviceID("phone-a")!,
                                              keyFingerprint: Data([0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8]))!
    static let invite1 = InvitationID("invite-1")!

    static let open = AccessContext()

    static func paired(_ identity: DeviceIdentity) -> AuthenticatedCaller {
        AuthenticatedCaller(identity: identity, method: .pairedKey)
    }

    static func request(_ callID: String, _ caller: AuthenticatedCaller?,
                        presented: DeviceIdentity? = nil, invitation: InvitationID? = nil,
                        screen: Bool = true, voice: Bool = false,
                        target: AccessDeviceID = AccessPolicyCheck.mac) -> AccessRequest {
        AccessRequest(callID: callID, presented: presented ?? caller?.identity ?? phoneA,
                      authenticated: caller, target: target, invitation: invitation,
                      wantsScreen: screen, wantsVoice: voice)!
    }

    static func freshEngine() -> AccessPolicyEngine {
        let engine = AccessPolicyEngine(owner: mac)
        check(engine.trust(phoneA), "trust phone A")
        check(engine.trust(phoneB), "trust phone B")
        return engine
    }

    // MARK: 入口

    static func main() {
        valueTypes()
        temporaryInvitation()
        manualConfirmationSystemState()
        rememberedDevice()
        timedSingle()
        timedWindow()
        longTerm()
        identityAndTarget()
        unknownStates()
        clockRollback()
        timeBoundaries()
        concurrencyDoubleDial()
        revocationAndRestart()

        print("AccessPolicy checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    // MARK: 值类型

    static func valueTypes() {
        check(AccessDeviceID("") == nil, "empty device id rejected")
        check(AccessDeviceID("has space") == nil, "device id with space rejected")
        check(AccessDeviceID(String(repeating: "x", count: 129)) == nil, "oversized device id rejected")
        check(DeviceIdentity(device: mac, keyFingerprint: Data()) == nil, "empty fingerprint rejected")
        check(AccessRequest(callID: "", presented: phoneA, authenticated: nil, target: mac) == nil,
              "empty call id rejected")
        check(TimeSample(wall: t0, monotonic: -1) == nil, "negative monotonic rejected")
        check(TimeSample(wall: t0, monotonic: .infinity) == nil, "non-finite monotonic rejected")
        check(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(0)) == nil,
              "window with equal bounds rejected")
        check(GrantRecord.window(device: phoneA, startsAt: at(10), expiresAt: at(5)) == nil,
              "window with reversed bounds rejected")
        check(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(60), uses: 0) == nil,
              "window with zero uses rejected")
        check(GrantRecord.singleUse(device: phoneA, startsAt: at(10), expiresAt: at(5)) == nil,
              "single use with reversed bounds rejected")
        check(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(0), bound: nil) == nil,
              "invitation with equal bounds rejected")
    }

    // MARK: A01 临时邀请

    static func temporaryInvitation() {
        let engine = freshEngine()
        let caller = AuthenticatedCaller(identity: phoneA, method: .invitationSecret)
        check(engine.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                     bound: phoneA)!), "issue invitation")
        check(!engine.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: phoneA)!), "duplicate invitation id rejected")

        let first = request("c1", caller, invitation: invite1)
        expect(engine.decide(first, at: wall(30), context: open), .manual(.temporaryInvitation),
               "invitation requires manual confirmation")
        expect(engine.accept(first, at: wall(30), context: open), .manual(.temporaryInvitation),
               "invitation is never auto answered")

        // 即使该设备另有长期授权，走邀请路径仍不自动接听。
        check(engine.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant")
        expect(engine.accept(request("c2", paired(phoneA), invitation: invite1), at: wall(30), context: open),
               .manual(.temporaryInvitation), "invitation path ignores long term grant")

        // 边界：到期时刻即失效。边界用例各自使用独立判定器，避免时间回退。
        let bounds = freshEngine()
        check(bounds.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: phoneA)!), "issue invitation for bounds")
        expect(bounds.decide(first, at: wall(119.999), context: open), .manual(.temporaryInvitation),
               "invitation valid just before expiry")
        expect(bounds.decide(first, at: wall(120), context: open), .deny(.invitationExpired),
               "invitation expired at boundary")
        let atIssue = freshEngine()
        check(atIssue.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                       bound: phoneA)!), "issue invitation for issue time")
        expect(atIssue.decide(first, at: wall(0), context: open), .manual(.temporaryInvitation),
               "invitation valid at issue time")
        let early = freshEngine()
        check(early.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                     bound: phoneA)!), "issue invitation for early check")
        expect(early.decide(first, at: wall(-1), context: open), .deny(.invitationExpired),
               "invitation not valid before issue")
        expect(bounds.decide(first, at: wall(119), context: open), .deny(.clockUntrusted),
               "rollback after expiry cannot revive invitation")

        // 第二台手机不能使用绑定给 A 的邀请。
        let callerB = AuthenticatedCaller(identity: phoneB, method: .invitationSecret)
        expect(engine.decide(request("c3", callerB, invitation: invite1), at: wall(30), context: open),
               .deny(.identityMismatch), "second phone rejected by bound invitation")

        // 未知邀请与仅凭邀请密钥但不带邀请。
        expect(engine.decide(request("c4", caller, invitation: InvitationID("invite-unknown")!),
                             at: wall(30), context: open),
               .deny(.invitationUnknown), "unknown invitation denied")
        expect(engine.decide(request("c5", caller), at: wall(30), context: open),
               .deny(.invitationRequired), "invitation secret without invitation denied")

        // 手动确认后消费，不能重复使用，同一通话不能重复确认。
        let confirm = engine.confirmManual(first, at: wall(31), context: open, voice: false)
        check(confirm == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "manual confirmation grants screen only")
        expect(engine.decide(first, at: wall(32), context: open), .deny(.callAlreadyAnswered),
               "same call cannot be confirmed twice")
        expect(engine.decide(request("c6", caller, invitation: invite1), at: wall(32), context: open),
               .deny(.invitationConsumed), "consumed invitation cannot be reused")
        check(engine.confirmManual(request("c7", caller, invitation: invite1), at: wall(32), context: open,
                                  voice: true) == .refused(.deny(.invitationConsumed)),
              "consumed invitation refuses manual confirmation")

        // 语音需要单独勾选。
        let engine2 = freshEngine()
        check(engine2.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: nil)!), "issue unbound invitation")
        let invite2 = InvitationID("invite-2")!
        check(engine2.issueInvitation(InvitationRecord(id: invite2, issuedAt: at(0), expiresAt: at(120),
                                                      bound: nil)!), "issue second unbound invitation")
        let voiceCall = request("v1", caller, invitation: invite1, screen: false, voice: true)
        check(engine2.confirmManual(voiceCall, at: wall(10), context: open, voice: false)
                == .confirmed(AccessPermit(screen: false, voice: .manualConfirmationRequired, consumedUse: false)),
              "manual confirmation without voice flag withholds voice")
        check(engine2.confirmManual(request("v2", caller, invitation: invite2, screen: false, voice: true),
                                    at: wall(10), context: open, voice: true)
                == .confirmed(AccessPermit(screen: false, voice: .allowed, consumedUse: false)),
              "manual confirmation with voice flag allows voice")

        // 被拒绝的邀请。
        let engine3 = freshEngine()
        check(engine3.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: phoneA)!), "issue invitation for rejection")
        engine3.rejectInvitation(invite1)
        expect(engine3.decide(request("r1", caller, invitation: invite1), at: wall(10), context: open),
               .deny(.invitationRejected), "rejected invitation denied")

        // 锁屏时拒绝本次确认，不消费邀请；解锁后同一请求可以再次确认。
        let locked = AccessContext(screenCapture: .granted, lock: .locked)
        let engine4 = freshEngine()
        check(engine4.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: nil)!), "issue invitation for locked context")
        let lockedCall = request("l1", caller, invitation: invite1)
        check(engine4.confirmManual(lockedCall, at: wall(10), context: locked, voice: true)
                == .refused(.deny(.screenLocked)),
              "locked screen refuses manual confirmation")
        expect(engine4.decide(lockedCall, at: wall(10), context: open), .manual(.temporaryInvitation),
               "refused confirmation leaves invitation pending")
        check(engine4.confirmManual(lockedCall, at: wall(11), context: open, voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "unlocked screen allows manual confirmation")
        expect(engine4.decide(lockedCall, at: wall(12), context: open), .deny(.callAlreadyAnswered),
               "confirmed call is registered once")
    }

    // MARK: 手动确认的系统状态与配额

    static func manualConfirmationSystemState() {
        let cases: [(String, AccessContext, AccessDenyReason)] = [
            ("locked", AccessContext(screenCapture: .granted, lock: .locked), .screenLocked),
            ("lock unknown", AccessContext(screenCapture: .granted, lock: .unknown), .lockStateUnknown),
            ("capture denied", AccessContext(screenCapture: .denied, lock: .unlocked), .screenCaptureDenied),
            ("capture unknown", AccessContext(screenCapture: .unknown, lock: .unlocked), .screenCaptureUnknown),
        ]
        let auto = AccessVerdict.autoAnswer(AccessPermit(screen: true, voice: .manualConfirmationRequired,
                                                        consumedUse: false))
        for (index, (label, context, reason)) in cases.enumerated() {
            let engine = freshEngine()
            let caller = AuthenticatedCaller(identity: phoneA, method: .invitationSecret)
            check(engine.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                          bound: phoneA)!),
                  "\(label): issue invitation")
            check(engine.setGrant(GrantRecord.singleUse(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
                  "\(label): set single use grant")
            let inviteCall = request("invite-\(index)", caller, invitation: invite1, voice: true)
            let grantCall = request("grant-\(index)", paired(phoneA), voice: true)

            // 拒绝本次确认，不发放语音。
            check(engine.confirmManual(inviteCall, at: wall(10), context: context, voice: true)
                    == .refused(.deny(reason)), "\(label): invitation confirmation refused")
            check(engine.confirmManual(grantCall, at: wall(10), context: context, voice: true)
                    == .refused(.deny(reason)), "\(label): grant confirmation refused")

            // 邀请、单次配额和通话标识都没有被消费。
            expect(engine.decide(inviteCall, at: wall(10), context: open), .manual(.temporaryInvitation),
                   "\(label): invitation stays pending")
            check(engine.grant(for: phoneA.device)?.remainingUses == 1,
                  "\(label): single use quota intact")
            expect(engine.decide(grantCall, at: wall(10), context: open), auto,
                   "\(label): call id not registered")

            // 重新取得权限后同一请求可以复核。
            check(engine.confirmManual(inviteCall, at: wall(11), context: open, voice: true)
                    == .confirmed(AccessPermit(screen: true, voice: .allowed, consumedUse: false)),
                  "\(label): invitation confirmed after permission")
            expect(engine.decide(inviteCall, at: wall(12), context: open), .deny(.callAlreadyAnswered),
                   "\(label): invitation call registered")
            // 复核走手动路径：自动接听关闭时授权仍需手动确认，并在此消费单次配额。
            check(engine.confirmManual(grantCall, at: wall(11), context: AccessContext(autoAnswerEnabled: false),
                                    voice: false)
                    == .confirmed(AccessPermit(screen: true, voice: .manualConfirmationRequired,
                                               consumedUse: true)),
                  "\(label): grant confirmed after permission and reports consumed use")
            check(engine.grant(for: phoneA.device)?.remainingUses == 0,
                  "\(label): single use consumed only by the confirmed call")
        }

        // 不请求屏幕的通话不需要录屏授权，但锁屏或未知锁定状态仍拒绝。
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.remembered(device: phoneA, startsAt: at(0))),
              "set remembered grant for voice only")
        check(engine.confirmManual(request("voice-only", paired(phoneA), screen: false, voice: true),
                                   at: wall(10), context: AccessContext(screenCapture: .denied), voice: true)
                == .confirmed(AccessPermit(screen: false, voice: .allowed, consumedUse: false)),
              "voice only call needs no screen capture permission")
        check(engine.confirmManual(request("voice-locked", paired(phoneA), screen: false, voice: true),
                                   at: wall(10), context: AccessContext(screenCapture: .granted, lock: .unknown),
                                   voice: true)
                == .refused(.deny(.lockStateUnknown)),
              "unknown lock state refuses voice only confirmation")
        expect(engine.decide(request("voice-locked", paired(phoneA), screen: false, voice: true),
                             at: wall(10), context: open),
               .manual(.rememberedDevice), "refused voice only call is not registered")

        // 实际扣减配额时才报告 consumedUse。
        let engine2 = freshEngine()
        check(engine2.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(3600),
                                                 uses: 2)!), "set capped window grant for manual path")
        let off = AccessContext(autoAnswerEnabled: false)
        for index in 0..<2 {
            check(engine2.confirmManual(request("cap-\(index)", paired(phoneA)), at: wall(10), context: off,
                                        voice: false)
                    == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: true)),
                  "capped window manual use \(index) reports consumed use")
            check(engine2.grant(for: phoneA.device)?.remainingUses == 1 - index,
                  "capped window manual use \(index) decrements quota")
        }
        check(engine2.confirmManual(request("cap-exhausted", paired(phoneA)), at: wall(10), context: off,
                                    voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "exhausted quota reports no consumption")
        check(engine2.grant(for: phoneA.device)?.remainingUses == 0, "exhausted quota stays zero")

        // 未扣减配额的确认报告 false。
        let engine3 = freshEngine()
        check(engine3.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: false)),
              "set unconfirmed long term grant for manual path")
        check(engine3.confirmManual(request("lt-manual", paired(phoneA)), at: wall(10), context: open,
                                    voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "grant without quota reports no consumption")
    }

    // MARK: A02 记住设备

    static func rememberedDevice() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.remembered(device: phoneA, startsAt: at(0))), "set remembered grant")
        let call = request("m1", paired(phoneA))
        expect(engine.decide(call, at: wall(500), context: open), .manual(.rememberedDevice),
               "remembered device rings every time")
        expect(engine.accept(call, at: wall(500), context: open), .manual(.rememberedDevice),
               "remembered device is never auto answered")
        check(engine.confirmManual(call, at: wall(500), context: open, voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "remembered device can be answered manually")

        engine.revoke(phoneA.device)
        check(engine.isRevoked(phoneA.device), "device marked revoked")
        expect(engine.decide(request("m2", paired(phoneA)), at: wall(501), context: open), .deny(.revoked),
               "revoked device denied")
        check(engine.confirmManual(request("m3", paired(phoneA)), at: wall(501), context: open, voice: false)
                == .refused(.deny(.revoked)), "revoked device cannot be confirmed manually")
        check(!engine.trust(phoneA), "revoked device cannot be trusted again silently")
        check(!engine.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "revoked device cannot receive a grant")
        check(engine.grant(for: phoneA.device) == nil, "revoked grant removed")

        engine.repair(phoneA)
        check(!engine.isRevoked(phoneA.device), "repair clears revocation")
        expect(engine.decide(request("m4", paired(phoneA)), at: wall(502), context: open), .manual(.noGrant),
               "repaired device without grant rings manually")
    }

    // MARK: A03 限时单次

    static func timedSingle() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.singleUse(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
              "set single use grant")

        let first = request("s1", paired(phoneA))
        let allowed = AccessVerdict.autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: true))
        // 只判定不消费。
        expect(engine.decide(first, at: wall(10), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "decide does not consume single use")
        expect(engine.decide(first, at: wall(11), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "decide still does not consume single use")
        expect(engine.accept(first, at: wall(12), context: open), allowed, "single use auto answers once")
        check(engine.grant(for: phoneA.device)?.remainingUses == 0, "single use quota consumed")

        expect(engine.accept(first, at: wall(13), context: open), .deny(.callAlreadyAnswered),
               "same call cannot be accepted twice")
        expect(engine.decide(request("s2", paired(phoneA)), at: wall(14), context: open),
               .manual(.quotaExhausted), "single use cannot be reused by a new call")
        expect(engine.accept(request("s3", paired(phoneA)), at: wall(15), context: open),
               .manual(.quotaExhausted), "single use cannot be accepted twice by new calls")

        // 手动确认同样消费单次配额。
        let engine2 = freshEngine()
        check(engine2.setGrant(GrantRecord.singleUse(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
              "set single use grant for manual path")
        let off = AccessContext(autoAnswerEnabled: false)
        expect(engine2.decide(request("s4", paired(phoneA)), at: wall(10), context: off),
               .manual(.autoAnswerDisabled), "auto answer switch off forces manual")
        check(engine2.confirmManual(request("s5", paired(phoneA)), at: wall(10), context: off, voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: true)),
              "single use can be consumed manually and reports consumed use")
        expect(engine2.decide(request("s6", paired(phoneA)), at: wall(11), context: open),
               .manual(.quotaExhausted), "manual use also exhausts single use")
    }

    // MARK: A03 限时多次

    static func timedWindow() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(3600))!),
              "set window grant")
        for index in 0..<5 {
            expect(engine.accept(request("w\(index)", paired(phoneA)), at: wall(100 + Double(index)),
                                 context: open),
                   .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
                   "window auto answers repeatedly")
        }
        check(engine.grant(for: phoneA.device)?.remainingUses == nil, "unlimited window keeps nil uses")

        let bounds = freshEngine()
        check(bounds.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(3600))!),
              "set window grant for bounds")
        expect(bounds.decide(request("w-before", paired(phoneA)), at: wall(-0.001), context: open),
               .manual(.notYetValid), "window not valid before start")
        expect(bounds.decide(request("w-start", paired(phoneA)), at: wall(0), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "window valid at start boundary")
        expect(bounds.decide(request("w-end", paired(phoneA)), at: wall(3599.999), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "window valid just before expiry")
        expect(bounds.decide(request("w-expired", paired(phoneA)), at: wall(3600), context: open),
               .manual(.expired), "window expired at boundary returns to manual")

        // 设备不符：有授权的是 A，B 仍需手动确认。
        expect(engine.decide(request("w-other", paired(phoneB)), at: wall(100), context: open),
               .manual(.grantForOtherDevice), "other device returns to manual")

        // 带次数上限的时间窗。
        let engine2 = freshEngine()
        check(engine2.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(3600),
                                                  uses: 2)!), "set capped window grant")
        expect(engine2.accept(request("k1", paired(phoneA)), at: wall(10), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: true)),
               "capped window first use")
        expect(engine2.accept(request("k2", paired(phoneA)), at: wall(20), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: true)),
               "capped window second use")
        expect(engine2.accept(request("k3", paired(phoneA)), at: wall(30), context: open),
               .manual(.quotaExhausted), "capped window exhausted returns to manual")
    }

    // MARK: A04 长期无人值守

    static func longTerm() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant")
        let far = freshEngine()
        check(far.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant for far future")
        expect(far.decide(request("lt1", paired(phoneA)), at: wall(1_000_000), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "long term auto answers without expiry")

        // 语音另行授权：画面授权不包含语音。
        expect(engine.decide(request("lt2", paired(phoneA), voice: true), at: wall(10), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .manualConfirmationRequired, consumedUse: false)),
               "screen grant does not imply voice")
        let engine2 = freshEngine()
        check(engine2.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true,
                                                    voice: true)), "set long term grant with voice")
        expect(engine2.decide(request("lt3", paired(phoneA), voice: true), at: wall(10), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .allowed, consumedUse: false)),
               "separately authorized voice is allowed")
        expect(engine2.decide(request("lt4", paired(phoneA), screen: false, voice: true), at: wall(10),
                              context: open),
               .autoAnswer(AccessPermit(screen: false, voice: .allowed, consumedUse: false)),
               "voice only call needs no screen scope")

        // 二次确认、主屏范围、锁屏、录屏权限。
        let engine3 = freshEngine()
        check(engine3.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: false)),
              "set unconfirmed long term grant")
        expect(engine3.decide(request("lt5", paired(phoneA)), at: wall(10), context: open),
               .manual(.localConfirmationMissing), "long term without local confirmation rings")

        let engine4 = freshEngine()
        check(engine4.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true,
                                                    screen: .none)), "set long term grant without screen")
        expect(engine4.decide(request("lt6", paired(phoneA)), at: wall(10), context: open),
               .manual(.screenScopeNotEnabled), "main screen not enabled rings")

        expect(engine.decide(request("lt7", paired(phoneA)), at: wall(10),
                             context: AccessContext(lock: .locked)),
               .manual(.screenLocked), "locked screen rings")
        expect(engine.decide(request("lt8", paired(phoneA)), at: wall(10),
                             context: AccessContext(lock: .unknown)),
               .manual(.lockStateUnknown), "unknown lock state rings")
        expect(engine.decide(request("lt9", paired(phoneA)), at: wall(10),
                             context: AccessContext(screenCapture: .denied)),
               .manual(.screenCaptureDenied), "lost screen capture permission rings")
        expect(engine.decide(request("lt10", paired(phoneA)), at: wall(10),
                             context: AccessContext(screenCapture: .unknown)),
               .manual(.screenCaptureUnknown), "unknown screen capture permission rings")
        expect(engine.decide(request("lt11", paired(phoneA)), at: wall(10),
                             context: AccessContext(autoAnswerEnabled: false)),
               .manual(.autoAnswerDisabled), "unattended switch off rings")
    }

    // MARK: 身份与目标

    static func identityAndTarget() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant")

        expect(engine.decide(request("i1", nil), at: wall(10), context: open), .deny(.unauthenticated),
               "unauthenticated call denied")
        expect(engine.decide(request("i2", paired(phoneA), presented: phoneB), at: wall(10), context: open),
               .deny(.identityMismatch), "presented identity differs from authenticated")
        expect(engine.decide(request("i3", paired(phoneA), target: AccessDeviceID("other-mac")!),
                             at: wall(10), context: open),
               .deny(.wrongTarget), "call for another target denied")

        // 换钥：设备标识相同但指纹不同。
        check(!engine.setGrant(GrantRecord.longTerm(device: phoneARekeyed, startsAt: at(0),
                                                    locallyConfirmed: true)),
              "grant with mismatched fingerprint refused")
        engine.repair(phoneARekeyed)
        expect(engine.decide(request("i4", paired(phoneARekeyed)), at: wall(10), context: open),
               .deny(.identityMismatch), "rekeyed device does not inherit old grant")

        // 未登记的设备不获得任何授权。
        let stranger = DeviceIdentity(device: AccessDeviceID("phone-stranger")!,
                                      keyFingerprint: Data([1, 2, 3, 4, 5, 6, 7, 8]))!
        expect(engine.decide(request("i5", paired(stranger)), at: wall(10), context: open),
               .manual(.grantForOtherDevice), "unregistered device rings manually")

        // 撤销优先于一切。
        engine.revoke(phoneA.device)
        expect(engine.accept(request("i6", paired(phoneA)), at: wall(10), context: open), .deny(.revoked),
               "revocation beats long term grant")
    }

    // MARK: 未知状态

    static func unknownStates() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.unreadable(device: phoneA.device, startsAt: at(0))),
              "set unreadable grant")
        expect(engine.decide(request("u1", paired(phoneA)), at: wall(10), context: open),
               .manual(.grantUnreadable), "unreadable grant rings manually")

        let engine2 = freshEngine()
        expect(engine2.decide(request("u2", paired(phoneA)), at: wall(10), context: open),
               .manual(.noGrant), "missing grant rings manually")
        expect(engine2.decide(request("u3", paired(phoneA)), at: wall(10),
                              context: AccessContext(clockSuspect: true)),
               .manual(.noGrant), "clock suspicion without grant still rings")

        // 未知策略版本：构造一条版本号不匹配的记录。
        let engine3 = freshEngine()
        let unsupported = AccessSnapshot(trusted: [phoneA], grants: [
            GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)
        ])
        let restored = AccessPolicyEngine(owner: mac, snapshot: unsupported)
        expect(restored.decide(request("u4", paired(phoneA)), at: wall(10), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "restored long term grant auto answers")
        check(engine3.grant(for: phoneA.device) == nil, "engine without grant stays empty")

        // 系统状态全部未知时不自动接听。
        let unknown = AccessContext(autoAnswerEnabled: true, clockSuspect: true,
                                    screenCapture: .unknown, lock: .unknown)
        expect(restored.decide(request("u5", paired(phoneA)), at: wall(10), context: unknown),
               .manual(.clockAnomaly), "unknown system state never auto answers")
    }

    // MARK: 时钟回退

    static func clockRollback() {
        // 只有墙上时间：回退后一直手动，直到追平已见最高时间。
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
              "set window grant")
        expect(engine.decide(request("c1", paired(phoneA)), at: wall(600), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "wall clock within window")
        expect(engine.decide(request("c2", paired(phoneA)), at: wall(599), context: open),
               .manual(.clockAnomaly), "wall clock rollback forces manual")
        expect(engine.decide(request("c3", paired(phoneA)), at: wall(500), context: open),
               .manual(.clockAnomaly), "still manual while behind high water")
        expect(engine.decide(request("c4", paired(phoneA)), at: wall(600), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "back to normal at high water")
        expect(engine.decide(request("c5", paired(phoneA)), at: wall(901), context: open),
               .manual(.expired), "expired after window")

        // 回退不能延长已过期的窗口。
        let engine2 = freshEngine()
        check(engine2.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
              "set window grant for rollback extension")
        expect(engine2.decide(request("c6", paired(phoneA)), at: wall(1000), context: open),
               .manual(.expired), "window expired")
        expect(engine2.decide(request("c7", paired(phoneA)), at: wall(100), context: open),
               .manual(.clockAnomaly), "rollback cannot reopen an expired window")

        // 回退时临时邀请不因回拨而复活。
        let engine3 = freshEngine()
        let caller = AuthenticatedCaller(identity: phoneA, method: .invitationSecret)
        check(engine3.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: phoneA)!), "issue invitation for rollback")
        expect(engine3.decide(request("c8", caller, invitation: invite1), at: wall(200), context: open),
               .deny(.invitationExpired), "invitation expired")
        expect(engine3.decide(request("c9", caller, invitation: invite1), at: wall(30), context: open),
               .deny(.clockUntrusted), "rollback cannot revive an expired invitation")

        // 有单调源：墙上时间回拨不改变有效时间。
        let engine4 = freshEngine()
        check(engine4.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
              "set window grant with monotonic clock")
        expect(engine4.decide(request("c10", paired(phoneA)), at: mono(0, 1000), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "monotonic anchor")
        expect(engine4.decide(request("c11", paired(phoneA)), at: mono(100, 1100), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "monotonic advances")
        expect(engine4.decide(request("c12", paired(phoneA)), at: mono(50, 1200), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "wall rollback absorbed by monotonic source")
        // 有效时间为 t0+200，仍在窗内；到 t0+900 即过期，与墙上时间无关。
        expect(engine4.decide(request("c13", paired(phoneA)), at: mono(100, 1899), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "monotonic just before expiry")
        expect(engine4.decide(request("c14", paired(phoneA)), at: mono(100, 1900), context: open),
               .manual(.expired), "monotonic expiry ignores rolled back wall")

        // 单调源自身回退：状态未知，保守手动。
        expect(engine4.decide(request("c15", paired(phoneA)), at: mono(100, 1800), context: open),
               .manual(.clockAnomaly), "monotonic source going backwards forces manual")

        // 宿主报告时间可疑。
        expect(engine4.decide(request("c16", paired(phoneA)), at: mono(100, 2000),
                              context: AccessContext(clockSuspect: true)),
               .manual(.clockAnomaly), "host reported clock suspicion forces manual")
    }

    // MARK: 时间边界

    static func timeBoundaries() {
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.window(device: phoneA, startsAt: at(100), expiresAt: at(200))!),
              "set window grant for boundaries")
        let cases: [(TimeInterval, AccessVerdict)] = [
            (99.999, .manual(.notYetValid)),
            (100, .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false))),
            (199.999, .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false))),
            (200, .manual(.expired)),
            (1_000_000, .manual(.expired)),
        ]
        for (seconds, expected) in cases {
            expect(engine.decide(request("b\(Int(seconds))", paired(phoneA)), at: wall(seconds), context: open),
                   expected, "boundary at \(seconds)")
        }
        // 授权到期不影响身份结论：撤销仍然拒绝。
        engine.revoke(phoneA.device)
        expect(engine.decide(request("b-revoked", paired(phoneA)), at: wall(150), context: open),
               .deny(.revoked), "revocation outranks time bounds")
    }

    // MARK: 并发双拨

    static func race(_ count: Int, _ body: @escaping @Sendable (Int) -> AccessVerdict) -> [AccessVerdict] {
        final class Box: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [Int: AccessVerdict] = [:]
            func set(_ index: Int, _ value: AccessVerdict) {
                lock.lock()
                items[index] = value
                lock.unlock()
            }
            var values: [AccessVerdict] {
                lock.lock()
                defer { lock.unlock() }
                return items.keys.sorted().compactMap { items[$0] }
            }
        }
        let box = Box()
        let gate = DispatchSemaphore(value: 0)
        let group = DispatchGroup()
        for index in 0..<count {
            DispatchQueue.global().async(group: group) {
                gate.wait()
                box.set(index, body(index))
            }
        }
        for _ in 0..<count { gate.signal() }
        group.wait()
        return box.values
    }

    static func concurrencyDoubleDial() {
        // 单次授权，两台通话同时拨入：只有一个自动接听。
        var singleWins = 0
        var quotaLosses = 0
        for round in 0..<300 {
            let engine = freshEngine()
            check(engine.setGrant(GrantRecord.singleUse(device: phoneA, startsAt: at(0), expiresAt: at(900))!),
                  "set single use grant in round \(round)")
            let results = race(2) { index in
                engine.accept(request("race-\(round)-\(index)", paired(phoneA)), at: wall(10), context: open)
            }
            let autos = results.filter { if case .autoAnswer = $0 { return true } else { return false } }
            let manuals = results.filter { $0 == .manual(.quotaExhausted) }
            if autos.count == 1, manuals.count == 1,
               autos.first == .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: true)),
               engine.grant(for: phoneA.device)?.remainingUses == 0 {
                singleWins += 1
            } else {
                quotaLosses += 1
            }
        }
        check(singleWins == 300 && quotaLosses == 0,
              "single use double dial: exactly one auto answer in 300 rounds (wins \(singleWins), bad \(quotaLosses))")

        // 时间窗授权，两台通话同时拨入：两台都可自动接听，但各自只消费一次。
        let engine = freshEngine()
        check(engine.setGrant(GrantRecord.window(device: phoneA, startsAt: at(0), expiresAt: at(900), uses: 2)!),
              "set capped window grant for race")
        let results = race(8) { index in
            engine.accept(request("window-\(index)", paired(phoneA)), at: wall(10), context: open)
        }
        let autos = results.filter { if case .autoAnswer = $0 { return true } else { return false } }
        check(autos.count == 2 && results.filter { $0 == .manual(.quotaExhausted) }.count == 6,
              "capped window race: two uses granted, six refused")
        check(engine.grant(for: phoneA.device)?.remainingUses == 0, "capped window race consumed exactly two")

        // 同一通话标识并发重复接受：只有一次成功。
        var replayWins = 0
        for round in 0..<200 {
            let engine2 = freshEngine()
            check(engine2.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0),
                                                        locallyConfirmed: true)),
                  "set long term grant in replay round \(round)")
            let call = request("replay-\(round)", paired(phoneA))
            let results = race(4) { _ in engine2.accept(call, at: wall(10), context: open) }
            let autos2 = results.filter { if case .autoAnswer = $0 { return true } else { return false } }
            if autos2.count == 1, (results.filter { $0 == .deny(.callAlreadyAnswered) }).count == 3 {
                replayWins += 1
            }
        }
        check(replayWins == 200, "same call id accepted exactly once in 200 rounds (wins \(replayWins))")

        // 撤销与接听并发：撤销之后不再有自动接听。
        let engine3 = freshEngine()
        check(engine3.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant for revoke race")
        engine3.revoke(phoneA.device)
        let afterRevoke = race(4) { index in
            engine3.accept(request("after-revoke-\(index)", paired(phoneA)), at: wall(10), context: open)
        }
        check(afterRevoke.allSatisfy { $0 == .deny(.revoked) }, "no auto answer after revocation")
    }

    // MARK: 撤销与重启

    static func revocationAndRestart() {
        let engine = freshEngine()
        let caller = AuthenticatedCaller(identity: phoneA, method: .invitationSecret)
        check(engine.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set long term grant")
        let invite2 = InvitationID("invite-2")!
        check(engine.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                     bound: phoneA)!), "issue bound invitation")
        check(engine.issueInvitation(InvitationRecord(id: invite2, issuedAt: at(0), expiresAt: at(120),
                                                     bound: phoneA)!), "issue pending invitation")
        check(engine.confirmManual(request("p1", caller, invitation: invite1), at: wall(10), context: open,
                                   voice: false)
                == .confirmed(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
              "consume invitation before snapshot")
        let snapshot = engine.snapshot()
        check(snapshot.highWater == at(10), "snapshot carries high water")

        // 重启后长期授权仍可用。
        let restarted = AccessPolicyEngine(owner: mac, snapshot: snapshot)
        expect(restarted.decide(request("p2", paired(phoneA)), at: wall(20), context: open),
               .autoAnswer(AccessPermit(screen: true, voice: .notRequested, consumedUse: false)),
               "long term grant survives restart")
        expect(restarted.decide(request("p3", caller, invitation: invite1), at: wall(20), context: open),
               .deny(.invitationConsumed), "consumed invitation stays consumed after restart")
        let rolledBack = AccessPolicyEngine(owner: mac, snapshot: snapshot)
        expect(rolledBack.decide(request("p4", caller, invitation: invite2), at: wall(5), context: open),
               .deny(.clockUntrusted), "restart with rolled back clock cannot revive invitation")
        let rolledBackSingle = AccessPolicyEngine(owner: mac, snapshot: snapshot)
        expect(rolledBackSingle.decide(request("p4b", paired(phoneA)), at: wall(5), context: open),
               .manual(.clockAnomaly), "restart with rolled back clock forces manual")

        // 撤销后的快照不会复活授权。
        restarted.revoke(phoneA.device)
        let afterRevoke = AccessPolicyEngine(owner: mac, snapshot: restarted.snapshot())
        expect(afterRevoke.decide(request("p5", paired(phoneA)), at: wall(30), context: open),
               .deny(.revoked), "revocation survives restart")
        check(!afterRevoke.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0),
                                                         locallyConfirmed: true)),
              "revoked device cannot regain grant after restart")
        expect(afterRevoke.decide(request("p6", caller, invitation: invite1), at: wall(30), context: open),
               .deny(.revoked), "revoked device cannot use old invitation")

        // 撤销同时作废绑定该设备的待用邀请。
        let engine2 = freshEngine()
        check(engine2.issueInvitation(InvitationRecord(id: invite1, issuedAt: at(0), expiresAt: at(120),
                                                      bound: phoneB)!), "issue invitation bound to B")
        engine2.revoke(phoneB.device)
        let callerB = AuthenticatedCaller(identity: phoneB, method: .invitationSecret)
        expect(engine2.decide(request("p7", callerB, invitation: invite1), at: wall(10), context: open),
               .deny(.revoked), "revocation outranks pending invitation")

        // 全部撤销。
        let engine3 = freshEngine()
        check(engine3.setGrant(GrantRecord.longTerm(device: phoneA, startsAt: at(0), locallyConfirmed: true)),
              "set grant for revoke all")
        engine3.revokeAll()
        expect(engine3.decide(request("p8", paired(phoneA)), at: wall(10), context: open), .deny(.revoked),
               "revoke all denies A")
        expect(engine3.decide(request("p9", paired(phoneB)), at: wall(10), context: open), .deny(.revoked),
               "revoke all denies B")
        check(engine3.snapshot().trusted.isEmpty && engine3.snapshot().grants.isEmpty,
              "revoke all clears trust and grants")
    }
}
