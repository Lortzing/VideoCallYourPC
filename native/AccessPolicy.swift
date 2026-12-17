import Foundation

// 纯授权判定器：无界面、无持久化、无网络、无密钥材料。
// 所有时间、身份、权限、撤销和系统状态都由调用方显式注入。
// 仅依赖 Foundation；判定逻辑与 native/ 其他文件互不引用。

// MARK: - 标识与身份

public struct AccessDeviceID: Hashable, Sendable {
    public let rawValue: String

    public init?(_ rawValue: String) {
        guard AccessPolicyEngine.isToken(rawValue) else { return nil }
        self.rawValue = rawValue
    }
}

public struct DeviceIdentity: Hashable, Sendable {
    public let device: AccessDeviceID
    public let keyFingerprint: Data

    public init?(device: AccessDeviceID, keyFingerprint: Data) {
        guard !keyFingerprint.isEmpty, keyFingerprint.count <= 128 else { return nil }
        self.device = device
        self.keyFingerprint = keyFingerprint
    }
}

public struct AuthenticatedCaller: Hashable, Sendable {
    public enum Method: String, Sendable {
        case pairedKey        // 长期配对密钥验证通过
        case invitationSecret // 仅凭临时邀请密钥验证通过
    }

    public let identity: DeviceIdentity
    public let method: Method

    public init(identity: DeviceIdentity, method: Method) {
        self.identity = identity
        self.method = method
    }
}

// MARK: - 时间

public struct TimeSample: Sendable, Equatable {
    public let wall: Date
    public let monotonic: TimeInterval?

    /// monotonic 须来自休眠期间也前进的单调源；没有可信单调源时传 nil。
    public init?(wall: Date, monotonic: TimeInterval? = nil) {
        if let monotonic, !monotonic.isFinite || monotonic < 0 { return nil }
        self.wall = wall
        self.monotonic = monotonic
    }
}

// MARK: - 临时邀请

public struct InvitationID: Hashable, Sendable {
    public let rawValue: String

    public init?(_ rawValue: String) {
        guard AccessPolicyEngine.isToken(rawValue) else { return nil }
        self.rawValue = rawValue
    }
}

public enum InvitationState: String, Sendable {
    case pending
    case consumed
    case rejected
}

public struct InvitationRecord: Sendable, Equatable {
    public let id: InvitationID
    public let issuedAt: Date
    public let expiresAt: Date
    public let bound: DeviceIdentity?
    public let state: InvitationState

    public init?(id: InvitationID, issuedAt: Date, expiresAt: Date, bound: DeviceIdentity?,
                 state: InvitationState = .pending) {
        guard expiresAt > issuedAt else { return nil }
        self.id = id
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.bound = bound
        self.state = state
    }

    fileprivate var consumed: InvitationRecord {
        InvitationRecord(id: id, issuedAt: issuedAt, expiresAt: expiresAt, bound: bound, state: .consumed)!
    }

    fileprivate var rejected: InvitationRecord {
        InvitationRecord(id: id, issuedAt: issuedAt, expiresAt: expiresAt, bound: bound, state: .rejected)!
    }
}

// MARK: - 授权记录

public enum GrantMode: String, Sendable, CaseIterable {
    case manual      // A02 记住设备：每次响铃
    case timedSingle // A03 限时一次
    case timedWindow // A03 限时多次
    case longTerm    // A04 长期无人值守
}

public enum ScreenScope: String, Sendable {
    case none
    case mainScreen
}

public struct GrantRecord: Sendable, Equatable {
    public static let currentPolicyVersion = 1

    public let device: AccessDeviceID
    public let keyFingerprint: Data? // nil 表示记录读取失败
    public let mode: GrantMode
    public let startsAt: Date
    public let expiresAt: Date?
    public let remainingUses: Int?
    public let screenScope: ScreenScope
    public let voiceAuthorized: Bool
    public let locallyConfirmed: Bool
    public let policyVersion: Int

    private init(device: AccessDeviceID, keyFingerprint: Data?, mode: GrantMode, startsAt: Date,
                 expiresAt: Date?, remainingUses: Int?, screenScope: ScreenScope,
                 voiceAuthorized: Bool, locallyConfirmed: Bool, policyVersion: Int) {
        self.device = device
        self.keyFingerprint = keyFingerprint
        self.mode = mode
        self.startsAt = startsAt
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.screenScope = screenScope
        self.voiceAuthorized = voiceAuthorized
        self.locallyConfirmed = locallyConfirmed
        self.policyVersion = policyVersion
    }

    public static func remembered(device: DeviceIdentity, startsAt: Date) -> GrantRecord {
        GrantRecord(device: device.device, keyFingerprint: device.keyFingerprint, mode: .manual,
                    startsAt: startsAt, expiresAt: nil, remainingUses: nil, screenScope: .none,
                    voiceAuthorized: false, locallyConfirmed: false,
                    policyVersion: currentPolicyVersion)
    }

    public static func singleUse(device: DeviceIdentity, startsAt: Date, expiresAt: Date,
                                 screen: ScreenScope = .mainScreen, voice: Bool = false) -> GrantRecord? {
        guard expiresAt > startsAt else { return nil }
        return GrantRecord(device: device.device, keyFingerprint: device.keyFingerprint,
                           mode: .timedSingle, startsAt: startsAt, expiresAt: expiresAt,
                           remainingUses: 1, screenScope: screen, voiceAuthorized: voice,
                           locallyConfirmed: false, policyVersion: currentPolicyVersion)
    }

    /// uses 为 nil 表示时间窗内不限次数。
    public static func window(device: DeviceIdentity, startsAt: Date, expiresAt: Date,
                              uses: Int? = nil, screen: ScreenScope = .mainScreen,
                              voice: Bool = false) -> GrantRecord? {
        guard expiresAt > startsAt, uses == nil || uses! > 0 else { return nil }
        return GrantRecord(device: device.device, keyFingerprint: device.keyFingerprint,
                           mode: .timedWindow, startsAt: startsAt, expiresAt: expiresAt,
                           remainingUses: uses, screenScope: screen, voiceAuthorized: voice,
                           locallyConfirmed: false, policyVersion: currentPolicyVersion)
    }

    public static func longTerm(device: DeviceIdentity, startsAt: Date, locallyConfirmed: Bool,
                                screen: ScreenScope = .mainScreen, voice: Bool = false) -> GrantRecord {
        GrantRecord(device: device.device, keyFingerprint: device.keyFingerprint, mode: .longTerm,
                    startsAt: startsAt, expiresAt: nil, remainingUses: nil, screenScope: screen,
                    voiceAuthorized: voice, locallyConfirmed: locallyConfirmed,
                    policyVersion: currentPolicyVersion)
    }

    /// 读取失败的占位记录：只允许手动确认。
    public static func unreadable(device: AccessDeviceID, startsAt: Date) -> GrantRecord {
        GrantRecord(device: device, keyFingerprint: nil, mode: .manual, startsAt: startsAt,
                    expiresAt: nil, remainingUses: nil, screenScope: .none, voiceAuthorized: false,
                    locallyConfirmed: false, policyVersion: currentPolicyVersion)
    }

    fileprivate var consumingOneUse: GrantRecord? {
        guard let remainingUses, remainingUses > 0 else { return nil }
        return GrantRecord(device: device, keyFingerprint: keyFingerprint, mode: mode,
                           startsAt: startsAt, expiresAt: expiresAt,
                           remainingUses: remainingUses - 1, screenScope: screenScope,
                           voiceAuthorized: voiceAuthorized, locallyConfirmed: locallyConfirmed,
                           policyVersion: policyVersion)
    }
}

// MARK: - 系统状态

public enum ScreenCaptureState: String, Sendable {
    case granted
    case denied
    case unknown
}

public enum ScreenLockState: String, Sendable {
    case unlocked
    case locked
    case unknown
}

public struct AccessContext: Sendable, Equatable {
    public var autoAnswerEnabled: Bool
    public var clockSuspect: Bool
    public var screenCapture: ScreenCaptureState
    public var lock: ScreenLockState

    public init(autoAnswerEnabled: Bool = true, clockSuspect: Bool = false,
                screenCapture: ScreenCaptureState = .granted, lock: ScreenLockState = .unlocked) {
        self.autoAnswerEnabled = autoAnswerEnabled
        self.clockSuspect = clockSuspect
        self.screenCapture = screenCapture
        self.lock = lock
    }
}

// MARK: - 请求与结论

public struct AccessRequest: Sendable, Equatable {
    public let callID: String
    public let presented: DeviceIdentity
    public let authenticated: AuthenticatedCaller?
    public let target: AccessDeviceID
    public let invitation: InvitationID?
    public let wantsScreen: Bool
    public let wantsVoice: Bool

    public init?(callID: String, presented: DeviceIdentity, authenticated: AuthenticatedCaller?,
                 target: AccessDeviceID, invitation: InvitationID? = nil,
                 wantsScreen: Bool = true, wantsVoice: Bool = false) {
        guard AccessPolicyEngine.isToken(callID) else { return nil }
        self.callID = callID
        self.presented = presented
        self.authenticated = authenticated
        self.target = target
        self.invitation = invitation
        self.wantsScreen = wantsScreen
        self.wantsVoice = wantsVoice
    }
}

public enum VoicePermit: String, Sendable {
    case notRequested
    case allowed
    case manualConfirmationRequired
}

public struct AccessPermit: Sendable, Equatable {
    public let screen: Bool
    public let voice: VoicePermit
    public let consumedUse: Bool
}

public enum AccessDenyReason: String, Sendable {
    case wrongTarget
    case unauthenticated
    case identityMismatch
    case revoked
    case invitationRequired
    case invitationUnknown
    case invitationExpired
    case invitationConsumed
    case invitationRejected
    case clockUntrusted
    case callAlreadyAnswered
    case screenLocked
    case lockStateUnknown
    case screenCaptureDenied
    case screenCaptureUnknown
}

public enum AccessManualReason: String, Sendable {
    case temporaryInvitation
    case noGrant
    case grantForOtherDevice
    case grantUnreadable
    case unsupportedPolicyVersion
    case rememberedDevice
    case autoAnswerDisabled
    case clockAnomaly
    case notYetValid
    case expired
    case quotaExhausted
    case screenLocked
    case lockStateUnknown
    case screenCaptureDenied
    case screenCaptureUnknown
    case screenScopeNotEnabled
    case localConfirmationMissing
}

public enum AccessVerdict: Sendable, Equatable {
    case deny(AccessDenyReason)
    case manual(AccessManualReason)
    case autoAnswer(AccessPermit)
}

public enum ManualConfirmation: Sendable, Equatable {
    case confirmed(AccessPermit)
    case refused(AccessVerdict)
}

public struct AccessSnapshot: Sendable, Equatable {
    public var trusted: [DeviceIdentity]
    public var revoked: [AccessDeviceID]
    public var grants: [GrantRecord]
    public var invitations: [InvitationRecord]
    public var highWater: Date?

    public init(trusted: [DeviceIdentity] = [], revoked: [AccessDeviceID] = [],
                grants: [GrantRecord] = [], invitations: [InvitationRecord] = [],
                highWater: Date? = nil) {
        self.trusted = trusted
        self.revoked = revoked
        self.grants = grants
        self.invitations = invitations
        self.highWater = highWater
    }
}

// MARK: - 判定器

/// 状态保存在内存中，全部读写在同一把锁内完成。
/// 单次配额在接受时与判定一起原子消费，并发双拨只有一个得到自动接听。
public final class AccessPolicyEngine: @unchecked Sendable {
    public let owner: AccessDeviceID

    private let lock = NSLock()
    private var trusted: [AccessDeviceID: Data] = [:]
    private var revoked: Set<AccessDeviceID> = []
    private var grants: [AccessDeviceID: GrantRecord] = [:]
    private var invitations: [InvitationID: InvitationRecord] = [:]
    private var acceptedCalls: Set<String> = []
    private var highWater: Date?
    private var anchorWall: Date?
    private var anchorMonotonic: TimeInterval?

    public init(owner: AccessDeviceID, snapshot: AccessSnapshot? = nil) {
        self.owner = owner
        guard let snapshot else { return }
        self.revoked = Set(snapshot.revoked)
        for identity in snapshot.trusted where !self.revoked.contains(identity.device) {
            self.trusted[identity.device] = identity.keyFingerprint
        }
        for grant in snapshot.grants where !self.revoked.contains(grant.device) {
            self.grants[grant.device] = grant
        }
        for invitation in snapshot.invitations {
            self.invitations[invitation.id] = invitation
        }
        self.highWater = snapshot.highWater
    }

    public func snapshot() -> AccessSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return AccessSnapshot(
            trusted: trusted.map { DeviceIdentity(device: $0.key, keyFingerprint: $0.value)! },
            revoked: Array(revoked),
            grants: Array(grants.values),
            invitations: Array(invitations.values),
            highWater: highWater)
    }

    // MARK: 登记与撤销

    /// 显式配对成功后登记；已撤销的设备必须走 repair。
    @discardableResult
    public func trust(_ identity: DeviceIdentity) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !revoked.contains(identity.device) else { return false }
        trusted[identity.device] = identity.keyFingerprint
        return true
    }

    /// 重新配对：清除撤销标记并登记。
    public func repair(_ identity: DeviceIdentity) {
        lock.lock()
        defer { lock.unlock() }
        revoked.remove(identity.device)
        trusted[identity.device] = identity.keyFingerprint
    }

    public func isRevoked(_ device: AccessDeviceID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return revoked.contains(device)
    }

    public func revoke(_ device: AccessDeviceID) {
        lock.lock()
        defer { lock.unlock() }
        revokeLocked(device)
    }

    public func revokeAll() {
        lock.lock()
        defer { lock.unlock() }
        for device in trusted.keys { revokeLocked(device) }
    }

    private func revokeLocked(_ device: AccessDeviceID) {
        revoked.insert(device)
        trusted.removeValue(forKey: device)
        grants.removeValue(forKey: device)
        for (id, invitation) in invitations
        where invitation.state == .pending && invitation.bound?.device == device {
            invitations[id] = invitation.rejected
        }
    }

    /// 只能给已登记且未撤销的设备设置授权；密钥指纹必须与登记一致。
    @discardableResult
    public func setGrant(_ grant: GrantRecord) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !revoked.contains(grant.device), let fingerprint = trusted[grant.device] else { return false }
        // 读取失败的占位记录没有指纹，只允许登记，不允许自动接听。
        guard grant.keyFingerprint == nil || grant.keyFingerprint == fingerprint else { return false }
        grants[grant.device] = grant
        return true
    }

    public func grant(for device: AccessDeviceID) -> GrantRecord? {
        lock.lock()
        defer { lock.unlock() }
        return grants[device]
    }

    @discardableResult
    public func issueInvitation(_ record: InvitationRecord) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard invitations[record.id] == nil else { return false }
        invitations[record.id] = record
        return true
    }

    public func rejectInvitation(_ id: InvitationID) {
        lock.lock()
        defer { lock.unlock() }
        if let invitation = invitations[id], invitation.state == .pending {
            invitations[id] = invitation.rejected
        }
    }

    // MARK: 判定

    /// 只判定，不消费配额。
    public func decide(_ request: AccessRequest, at time: TimeSample,
                       context: AccessContext) -> AccessVerdict {
        lock.lock()
        defer { lock.unlock() }
        return evaluateLocked(request, time: time, context: context).verdict
    }

    /// 判定并在自动接听时原子消费单次配额、登记通话标识。
    public func accept(_ request: AccessRequest, at time: TimeSample,
                       context: AccessContext) -> AccessVerdict {
        lock.lock()
        defer { lock.unlock() }
        let result = evaluateLocked(request, time: time, context: context)
        guard case .autoAnswer(let permit) = result.verdict, let grant = result.grant else {
            return result.verdict
        }
        var consumed = false
        if grant.remainingUses != nil, let next = grant.consumingOneUse {
            grants[grant.device] = next
            consumed = true
        }
        acceptedCalls.insert(request.callID)
        return .autoAnswer(AccessPermit(screen: permit.screen, voice: permit.voice, consumedUse: consumed))
    }

    /// 手动确认：邀请在此消费；限时单次授权在此消费。
    public func confirmManual(_ request: AccessRequest, at time: TimeSample,
                              context: AccessContext, voice: Bool) -> ManualConfirmation {
        lock.lock()
        defer { lock.unlock() }
        let result = evaluateLocked(request, time: time, context: context)
        guard case .manual = result.verdict else { return .refused(result.verdict) }
        // 系统状态不满足时拒绝本次确认，不消费邀请、单次配额或通话标识，也不发放语音；
        // 重新取得权限后可用同一请求再次确认。
        switch context.lock {
        case .unlocked: break
        case .locked: return .refused(.deny(.screenLocked))
        case .unknown: return .refused(.deny(.lockStateUnknown))
        }
        if request.wantsScreen, context.screenCapture != .granted {
            return .refused(.deny(context.screenCapture == .denied
                                  ? .screenCaptureDenied : .screenCaptureUnknown))
        }
        if let id = request.invitation, let invitation = invitations[id] {
            invitations[id] = invitation.consumed
        }
        var consumed = false
        if let grant = result.grant, grant.remainingUses != nil, let next = grant.consumingOneUse {
            grants[grant.device] = next
            consumed = true
        }
        acceptedCalls.insert(request.callID)
        let voicePermit: VoicePermit
        if !request.wantsVoice {
            voicePermit = .notRequested
        } else {
            voicePermit = voice ? .allowed : .manualConfirmationRequired
        }
        return .confirmed(AccessPermit(screen: request.wantsScreen, voice: voicePermit,
                                       consumedUse: consumed))
    }

    // MARK: 内部

    private struct Evaluation {
        let verdict: AccessVerdict
        let grant: GrantRecord?
    }

    private struct ResolvedClock {
        let now: Date
        let anomaly: Bool
    }

    /// 有可信单调源时以单调源为准，墙上时间回拨不延长任何期限。
    /// 没有单调源时，墙上时间低于已见最高值即视为异常。
    private func resolveLocked(_ sample: TimeSample) -> ResolvedClock {
        let wall = sample.wall
        guard let monotonic = sample.monotonic else {
            if let mark = highWater, wall < mark { return ResolvedClock(now: wall, anomaly: true) }
            highWater = wall
            return ResolvedClock(now: wall, anomaly: false)
        }
        if let anchorMonotonic, monotonic < anchorMonotonic {
            return ResolvedClock(now: wall, anomaly: true)
        }
        let effective: Date
        if let anchorWall, let anchorMonotonic {
            effective = anchorWall.addingTimeInterval(monotonic - anchorMonotonic)
        } else if let mark = highWater {
            effective = max(wall, mark)
        } else {
            effective = wall
        }
        anchorWall = effective
        anchorMonotonic = monotonic
        highWater = highWater.map { max($0, effective) } ?? effective
        return ResolvedClock(now: effective, anomaly: false)
    }

    private func evaluateLocked(_ request: AccessRequest, time: TimeSample,
                                context: AccessContext) -> Evaluation {
        guard !acceptedCalls.contains(request.callID) else {
            return Evaluation(verdict: .deny(.callAlreadyAnswered), grant: nil)
        }
        guard request.target == owner else { return Evaluation(verdict: .deny(.wrongTarget), grant: nil) }
        guard let caller = request.authenticated else {
            return Evaluation(verdict: .deny(.unauthenticated), grant: nil)
        }
        guard caller.identity == request.presented else {
            return Evaluation(verdict: .deny(.identityMismatch), grant: nil)
        }
        let device = caller.identity.device
        guard !revoked.contains(device) else { return Evaluation(verdict: .deny(.revoked), grant: nil) }

        let clock = resolveLocked(time)
        let manual = { (reason: AccessManualReason) in
            Evaluation(verdict: .manual(reason), grant: nil)
        }

        // 临时邀请路径：永不自动接听。
        if caller.method == .invitationSecret, request.invitation == nil {
            return Evaluation(verdict: .deny(.invitationRequired), grant: nil)
        }
        if let id = request.invitation {
            guard let invitation = invitations[id] else {
                return Evaluation(verdict: .deny(.invitationUnknown), grant: nil)
            }
            switch invitation.state {
            case .consumed: return Evaluation(verdict: .deny(.invitationConsumed), grant: nil)
            case .rejected: return Evaluation(verdict: .deny(.invitationRejected), grant: nil)
            case .pending: break
            }
            if let bound = invitation.bound, bound != caller.identity {
                return Evaluation(verdict: .deny(.identityMismatch), grant: nil)
            }
            if clock.anomaly || context.clockSuspect {
                return Evaluation(verdict: .deny(.clockUntrusted), grant: nil)
            }
            if clock.now < invitation.issuedAt || clock.now >= invitation.expiresAt {
                return Evaluation(verdict: .deny(.invitationExpired), grant: nil)
            }
            return manual(.temporaryInvitation)
        }

        guard let grant = grants[device] else {
            let others = grants.values.contains { $0.mode != .manual && $0.device != device }
            return manual(others ? .grantForOtherDevice : .noGrant)
        }
        // 以下手动结论都带有授权记录，手动确认时同样消费单次配额。
        let manualWithGrant = { (reason: AccessManualReason) in
            Evaluation(verdict: .manual(reason), grant: grant)
        }
        guard let fingerprint = grant.keyFingerprint else { return manualWithGrant(.grantUnreadable) }
        guard fingerprint == caller.identity.keyFingerprint else {
            return Evaluation(verdict: .deny(.identityMismatch), grant: nil)
        }
        guard grant.policyVersion == GrantRecord.currentPolicyVersion else {
            return manualWithGrant(.unsupportedPolicyVersion)
        }
        guard grant.mode != .manual else { return manualWithGrant(.rememberedDevice) }
        guard context.autoAnswerEnabled else { return manualWithGrant(.autoAnswerDisabled) }
        guard !clock.anomaly, !context.clockSuspect else { return manualWithGrant(.clockAnomaly) }
        guard clock.now >= grant.startsAt else { return manualWithGrant(.notYetValid) }
        if let expiresAt = grant.expiresAt, clock.now >= expiresAt { return manualWithGrant(.expired) }
        if let remainingUses = grant.remainingUses, remainingUses <= 0 {
            return manualWithGrant(.quotaExhausted)
        }
        guard context.lock == .unlocked else {
            return manualWithGrant(context.lock == .locked ? .screenLocked : .lockStateUnknown)
        }
        if request.wantsScreen {
            guard context.screenCapture == .granted else {
                return manualWithGrant(context.screenCapture == .denied
                                       ? .screenCaptureDenied : .screenCaptureUnknown)
            }
            guard grant.screenScope == .mainScreen else { return manualWithGrant(.screenScopeNotEnabled) }
        }
        if grant.mode == .longTerm, !grant.locallyConfirmed {
            return manualWithGrant(.localConfirmationMissing)
        }

        let voice: VoicePermit
        if !request.wantsVoice {
            voice = .notRequested
        } else {
            voice = grant.voiceAuthorized ? .allowed : .manualConfirmationRequired
        }
        let permit = AccessPermit(screen: request.wantsScreen, voice: voice, consumedUse: false)
        return Evaluation(verdict: .autoAnswer(permit), grant: grant)
    }

    fileprivate static func isToken(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 128 else { return false }
        return value.unicodeScalars.allSatisfy {
            !CharacterSet.whitespacesAndNewlines.contains($0) && !CharacterSet.controlCharacters.contains($0)
        }
    }
}
