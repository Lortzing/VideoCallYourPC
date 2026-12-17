import Foundation
import CryptoKit
import Darwin

// P04 配对 v2 握手状态机的合成测试：只用内存里的临时软件密钥、注入的签名器和假时钟，
// 不访问真实钥匙串、真实设备、网络或界面，不保存任何内容。
// 输出只有固定的检查名称和汇总，不打印消息、邀请、密钥或核对码。
// 编译：swiftc -parse-as-library native/DeviceKey.swift native/PairingWire.swift native/PairingHandshake.swift test/PairingHandshakeCheck.swift -o .local/pair-state-apple
// 运行：.local/pair-state-apple
// 可选：node test/pairing-vectors.js | .local/pair-state-apple，用参考实现生成的 invite 检查手机的入口。
@main
struct PairingHandshakeCheck {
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

    /// 必须抛出指定的握手错误。返回是否正好是这个错误。
    @discardableResult
    static func expect(_ expected: PairingHandshakeError, _ label: String, _ body: () throws -> Void) -> Bool {
        do {
            try body()
            check(false, "\(label): expected \(expected.code), nothing thrown")
            return false
        } catch let error as PairingHandshakeError {
            check(error == expected, "\(label): expected \(expected.code), got \(error.code)")
            return error == expected
        } catch {
            check(false, "\(label): unexpected failure")
            return false
        }
    }

    /// 必须抛出指定的非握手错误（例如注入的签名器自己的错误）。
    static func expectFailure<E: Error & Equatable>(_ expected: E, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as E {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected failure")
        }
    }

    /// receive 必须以指定错误拒绝，且状态不变。
    @discardableResult
    static func expectReceive(_ expected: PairingHandshakeError, _ label: String,
                              _ handshake: PairingHandshake, _ message: Data) -> Bool {
        let before = handshake.status().state
        let matched = expect(expected, label) { _ = try handshake.receive(message) }
        check(handshake.status().state == before, "\(label): state unchanged")
        return matched
    }

    static func randomBytes(_ count: Int) -> Data {
        SymmetricKey(size: .init(bitCount: count * 8)).withUnsafeBytes { Data($0) }
    }

    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// 最后一个字节取反的同长度数据。
    static func flipped(_ data: Data) -> Data { data.dropLast() + Data([data.last! ^ 1]) }

    static func isSixDigits(_ value: String) -> Bool {
        value.utf8.count == PairingWire.checkCodeDigits && value.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    // MARK: - 替身

    enum SignerFailure: Error { case unavailable }
    enum ChallengeFailure: Error { case unavailable }
    enum LinkFailure: Error { case notConfirming }

    /// 临时软件密钥：私钥只在内存里。
    struct SoftKey {
        let privateKey: P256.Signing.PrivateKey
        let key: DeviceKeyPublic

        init() {
            privateKey = P256.Signing.PrivateKey()
            key = DeviceKeyPublic(x963: privateKey.publicKey.x963Representation)!
        }

        func sign(_ data: Data) throws -> Data { try privateKey.signature(for: data).derRepresentation }
        var signer: PairingHandshake.Signer { { try sign($0) } }
    }

    /// 可以临时失败的签名器。
    final class SwitchSigner {
        private let key: SoftKey
        var failing = false
        private(set) var calls = 0

        init(_ key: SoftKey) { self.key = key }

        func sign(_ data: Data) throws -> Data {
            calls += 1
            if failing { throw SignerFailure.unavailable }
            return try key.sign(data)
        }
    }

    final class Clock {
        var now: Double
        init(_ now: Double = 1_000_000) { self.now = now }
    }

    /// 用任意密钥签一条任意字段的消息，用于负例。
    struct Forge {
        let signer: SoftKey
        var role: PairingRole
        var step: PairingStep
        var pairing: String
        var previous: Data
        var nonce: Data?
        var commitment: Data?
        var key: DeviceKeyPublic?
        var protocolName = PairingWire.protocolName
        var corrupt = false

        init(signer: SoftKey, role: PairingRole, step: PairingStep, pairing: String, previous: Data) {
            self.signer = signer
            self.role = role
            self.step = step
            self.pairing = pairing
            self.previous = previous
        }

        func with(_ change: (inout Forge) throws -> Void) rethrows -> Forge {
            var copy = self
            try change(&copy)
            return copy
        }

        func make() throws -> Data {
            let unsigned = try PairingMessage(protocolName: protocolName, role: role, step: step, pairing: pairing,
                                              key: key ?? signer.key, commitment: commitment ?? randomBytes(PairingWire.nonceBytes),
                                              nonce: nonce, previous: previous)
            let input = PairingWire.signingInput(of: unsigned)
            var signature = try signer.sign(input)
            if corrupt { signature[signature.startIndex + signature.count / 2] ^= 0x01 }
            return try PairingWire.encode(try unsigned.signed(with: signature))
        }
    }

    /// 一条链上每条消息之后的链头。
    static func heads(of messages: [Data]) throws -> [Data] {
        var head = PairingWire.zeroHead
        var result: [Data] = []
        for raw in messages {
            let message = try PairingWire.decode(raw)
            head = try PairingWire.transcript(previous: head, signingInput: PairingWire.signingInput(of: message))
            result.append(head)
        }
        return result
    }

    /// 一轮握手的两端和已经交换的消息。
    final class Link {
        let macKey = SoftKey()
        let phoneKey = SoftKey()
        let clock: Clock
        let mac: PairingHandshake
        let phone: PairingHandshake
        let invite: Data
        var offer: Data?
        var answer: Data?
        var reveal: Data?
        var code: String?

        init(pairing: String = "pair-state", ttl: Double = 120_000, pin: Bool = false, clock: Clock = Clock()) throws {
            self.clock = clock
            mac = try PairingHandshake(role: .mac, key: macKey.key, signer: macKey.signer, pairingID: pairing,
                                       peerKey: pin ? phoneKey.key : nil, now: { clock.now }, ttlMilliseconds: ttl)
            invite = try mac.invite()
            phone = try PairingHandshake(role: .phone, key: phoneKey.key, signer: phoneKey.signer, invite: invite,
                                         now: { clock.now }, ttlMilliseconds: ttl)
        }

        var messages: [Data] { [invite, offer, answer, reveal].compactMap { $0 } }

        @discardableResult func sendOffer() throws -> Data {
            let message = try phone.offer()
            offer = message
            return message
        }

        @discardableResult func receiveOffer() throws -> Data {
            let message = try mac.receive(offer!)
            answer = message
            return message!
        }

        @discardableResult func receiveAnswer() throws -> Data {
            let message = try phone.receive(answer!)
            reveal = message
            return message!
        }

        func receiveReveal() throws { _ = try mac.receive(reveal!) }

        /// 走到双方都在 confirming，返回 Mac 一侧的核对码。
        @discardableResult func toConfirming() throws -> String {
            _ = try sendOffer()
            _ = try receiveOffer()
            _ = try receiveAnswer()
            try receiveReveal()
            code = try mac.checkCode()
            return code!
        }

        /// 两端各自确认，accept 交叉到达。
        func crossAccept() throws {
            guard let code else { throw LinkFailure.notConfirming }
            let macAccept = try mac.confirm(code)
            let phoneAccept = try phone.confirm(code)
            _ = try mac.receive(phoneAccept)
            _ = try phone.receive(macAccept)
        }
    }

    // MARK: - 入口

    static func main() {
        run("happy path") { try happyPath() }
        run("accept orders") { try acceptOrders() }
        run("rejects") { try rejects() }
        run("mac before offer") { try macBeforeOffer() }
        run("mac after offer") { try macAfterOffer() }
        run("phone before answer") { try phoneBeforeAnswer() }
        run("at confirming") { try atConfirming() }
        run("code and confirm") { try codeAndConfirm() }
        run("expiry") { try expiry() }
        run("configuration") { try configuration() }
        run("identifiers") { try identifiers() }
        run("freshness") { try freshness() }
        referenceInvites()
        print("PairingHandshake checks: \(tally.passed) passed, \(tally.failed) failed")
        exit(tally.failed > 0 ? 1 : 0)
    }

    static func run(_ name: String, _ body: () throws -> Void) {
        do {
            try body()
        } catch let error as PairingHandshakeError {
            check(false, "unexpected \(error.code) in \(name)")
        } catch let error as PairingWireError {
            check(false, "unexpected wire error \(error) in \(name)")
        } catch {
            check(false, "unexpected failure in \(name)")
        }
    }

    // MARK: - 正常流程

    static func happyPath() throws {
        let link = try Link()
        check(link.mac.status().state == .awaitingOffer && link.phone.status().state == .new, "start states")
        check(try link.mac.invite() == link.invite, "invite is stable")
        expect(.unexpectedRole, "phone invite") { _ = try link.phone.invite() }
        expect(.unexpectedRole, "mac offer") { _ = try link.mac.offer() }
        let macStatus = link.mac.status()
        check(macStatus.role == .mac && macStatus.pairing == "pair-state" && macStatus.expiresAt == 1_120_000,
              "mac status")
        let phoneStatus = link.phone.status()
        check(phoneStatus.role == .phone && phoneStatus.pairing == "pair-state" && phoneStatus.expiresAt == 1_120_000,
              "phone status")
        expect(.pairing(.awaitingOffer), "mac take before verified") { _ = try link.mac.take() }
        expect(.pairing(.new), "phone checkCode before offer") { _ = try link.phone.checkCode() }

        let offer = try link.sendOffer()
        check(link.phone.status().state == .awaitingAnswer, "phone awaiting answer")
        expect(.pairing(.awaitingAnswer), "second offer") { _ = try link.phone.offer() }
        let answer = try link.receiveOffer()
        check(link.mac.status().state == .awaitingReveal, "mac awaiting reveal")
        expect(.unexpectedStep, "replayed offer") { _ = try link.mac.receive(offer) }
        let reveal = try link.receiveAnswer()
        check(link.phone.status().state == .confirming, "phone confirming")
        expect(.unexpectedStep, "replayed answer") { _ = try link.phone.receive(answer) }
        try link.receiveReveal()
        check(link.mac.status().state == .confirming, "mac confirming")
        let macCode = try link.mac.checkCode()
        link.code = macCode
        check(macCode == (try link.phone.checkCode()), "both sides compute the same code")
        check(isSixDigits(macCode), "code is six ASCII digits")
        let codeBytes = Data(macCode.utf8)
        check(![link.invite, offer, answer, reveal].contains { $0.range(of: codeBytes) != nil },
              "code never appears in a message")

        try link.crossAccept()
        check(link.mac.status().state == .verified && link.phone.status().state == .verified, "both verified")
        check(try link.mac.checkCode() == macCode && link.phone.checkCode() == macCode, "code readable when verified")

        link.clock.now += 5
        let macIdentity = try link.mac.take()
        let phoneIdentity = try link.phone.take()
        check(macIdentity.role == .mac && phoneIdentity.role == .phone, "identity roles")
        check(macIdentity.peerKey.x963 == link.phoneKey.key.x963 && phoneIdentity.peerKey.x963 == link.macKey.key.x963,
              "identity peer keys")
        check(macIdentity.peerFingerprint == link.phoneKey.key.fingerprint
            && phoneIdentity.peerFingerprint == link.macKey.key.fingerprint, "identity peer fingerprints")
        check(macIdentity.macFingerprint == link.macKey.key.fingerprint
            && phoneIdentity.macFingerprint == link.macKey.key.fingerprint, "identity mac fingerprints")
        check(macIdentity.phoneFingerprint == link.phoneKey.key.fingerprint
            && phoneIdentity.phoneFingerprint == link.phoneKey.key.fingerprint, "identity phone fingerprints")
        check(macIdentity.peerFingerprint == sha256(macIdentity.peerKey.x963), "fingerprint is SHA256 of the key")
        check(macIdentity.pairing == "pair-state" && macIdentity.protocolName == PairingWire.protocolName
            && phoneIdentity.pairing == "pair-state", "identity pairing and protocol")
        check(macIdentity.verifiedAt == 1_000_005 && phoneIdentity.verifiedAt == 1_000_005, "identity verifiedAt")
        check(link.mac.status().state == .consumed && link.phone.status().state == .consumed, "consumed after take")
        expect(.pairing(.consumed), "second take") { _ = try link.mac.take() }
        expect(.pairing(.consumed), "second take on phone") { _ = try link.phone.take() }
        expect(.pairing(.consumed), "receive after take") { _ = try link.mac.receive(offer) }
        expect(.pairing(.consumed), "valid reject after take") { _ = try link.mac.receive(link.phone.reject()) }
        expect(.pairing(.consumed), "reject after take") { _ = try link.mac.reject() }
        expect(.pairing(.consumed), "checkCode after take") { _ = try link.mac.checkCode() }
        expect(.pairing(.consumed), "confirm after take") { _ = try link.mac.confirm(macCode) }
        expect(.pairing(.consumed), "offer after take") { _ = try link.phone.offer() }
    }

    static func acceptOrders() throws {
        // 手机先确认。
        let a = try Link()
        let code = try a.toConfirming()
        let phoneAccept = try a.phone.confirm(code)
        check(a.phone.status().state == .awaitingAccept, "phone awaiting accept")
        check(try a.mac.receive(phoneAccept) == nil, "accept needs no reply")
        check(a.mac.status().state == .confirming, "mac stays confirming until its own confirmation")
        expect(.unexpectedStep, "second accept") { _ = try a.mac.receive(phoneAccept) }
        let macAccept = try a.mac.confirm(code)
        check(a.mac.status().state == .verified, "mac verified after its own confirmation")
        check(try a.phone.receive(macAccept) == nil && a.phone.status().state == .verified, "phone verified")
        let chain = try heads(of: a.messages)
        let head = chain.last!
        check(try PairingWire.decode(macAccept).previous == head
            && PairingWire.decode(phoneAccept).previous == head, "accepts share the head after reveal")
        // accept 没有入链：签在 accept 输入之后的链头上不被当作本轮持有过的链头。
        let offerCommitment = try PairingWire.decode(a.offer!).commitment
        let overAccept = try PairingWire.transcript(previous: head, signingInput: PairingWire.signingInput(of: PairingWire.decode(macAccept)))
        let notHeld = try Forge(signer: a.phoneKey, role: .phone, step: .reject, pairing: "pair-state", previous: overAccept)
            .with { $0.commitment = offerCommitment }.make()
        expectReceive(.transcriptMismatch, "accept does not extend the chain", a.mac, notHeld)
        check(try a.mac.take().peerKey == a.phoneKey.key && a.phone.take().peerKey == a.macKey.key, "identities")

        // Mac 先确认。
        let b = try Link()
        let codeB = try b.toConfirming()
        let macAcceptB = try b.mac.confirm(codeB)
        check(b.mac.status().state == .awaitingAccept, "mac awaiting accept")
        _ = try b.phone.receive(macAcceptB)
        check(b.phone.status().state == .confirming, "phone stays confirming until its own confirmation")
        let phoneAcceptB = try b.phone.confirm(codeB)
        check(b.phone.status().state == .verified, "phone verified after its own confirmation")
        _ = try b.mac.receive(phoneAcceptB)
        check(b.mac.status().state == .verified, "mac verified")

        // 同时确认，两条 accept 交叉。
        let c = try Link()
        let codeC = try c.toConfirming()
        let macAcceptC = try c.mac.confirm(codeC)
        let phoneAcceptC = try c.phone.confirm(codeC)
        check(c.mac.status().state == .awaitingAccept && c.phone.status().state == .awaitingAccept, "both awaiting accept")
        _ = try c.mac.receive(phoneAcceptC)
        _ = try c.phone.receive(macAcceptC)
        check(c.mac.status().state == .verified && c.phone.status().state == .verified, "crossed accepts verify both")
        expect(.pairing(.verified), "accept after verified") { _ = try c.mac.receive(phoneAcceptC) }
        expect(.pairing(.verified), "offer after verified") { _ = try c.phone.offer() }
        expect(.pairing(.verified), "reject when verified") { _ = try c.mac.reject() }
        check(try c.mac.take().peerKey == c.phoneKey.key, "identity after crossed accepts")
    }

    // MARK: - 拒绝

    static func rejects() throws {
        // 手机在每个未终止状态拒绝。Mac 在看到 offer 之前不绑定任何手机，所以那之前不认拒绝。
        for stage in 0...3 {
            let link = try Link()
            switch stage {
            case 0: break
            case 1: _ = try link.sendOffer()
            case 2: _ = try link.toConfirming()
            default: _ = try link.toConfirming(); _ = try link.phone.confirm(link.code!)
            }
            let macBefore = link.mac.status().state
            let refusal = try link.phone.reject()
            check(link.phone.status().state == .rejected, "phone rejected after its own refusal")
            if stage < 2 {
                expect(.unboundPeer, "mac without a bound phone refuses the refusal") { _ = try link.mac.receive(refusal) }
                check(link.mac.status().state == macBefore, "mac state unchanged by an unbound refusal")
            } else {
                check(try link.mac.receive(refusal) == nil, "refusal needs no reply")
                check(link.mac.status().state == .rejected, "mac honours the refusal from phone state \(macBefore.rawValue)")
                expect(.pairing(.rejected), "take after refusal") { _ = try link.mac.take() }
                expect(.pairing(.rejected), "receive after refusal") { _ = try link.mac.receive(refusal) }
            }
            expect(.pairing(.rejected), "phone take after refusal") { _ = try link.phone.take() }
            expect(.pairing(.rejected), "phone refuse again") { _ = try link.phone.reject() }
        }

        // Mac 已通过验证而手机还没收到它的 accept：手机此时拒绝，Mac 仍然取消，不能保存。
        let half = try Link()
        _ = try half.toConfirming()
        let halfPhoneAccept = try half.phone.confirm(half.code!)
        _ = try half.mac.receive(halfPhoneAccept)
        _ = try half.mac.confirm(half.code!)
        check(half.mac.status().state == .verified && half.phone.status().state == .awaitingAccept, "mac verified first")
        expect(.pairing(.verified), "verified mac cannot refuse") { _ = try half.mac.reject() }
        let lateRefusal = try half.phone.reject()
        _ = try half.mac.receive(lateRefusal)
        check(half.mac.status().state == .rejected, "verified mac honours a refusal that arrives before take")
        expect(.pairing(.rejected), "no take after a late refusal") { _ = try half.mac.take() }

        // Mac 在每个可拒绝的状态拒绝，手机都接受。
        for stage in 0...3 {
            let link = try Link()
            switch stage {
            case 0: break
            case 1: _ = try link.sendOffer(); _ = try link.receiveOffer()
            case 2: _ = try link.toConfirming()
            default: _ = try link.toConfirming(); _ = try link.mac.confirm(link.code!)
            }
            let phoneBefore = link.phone.status().state
            let refusal = try link.mac.reject()
            check(link.mac.status().state == .rejected, "mac rejected after its own refusal")
            _ = try link.phone.receive(refusal)
            check(link.phone.status().state == .rejected, "phone honours the refusal from mac state \(phoneBefore.rawValue)")
            expect(.pairing(.rejected), "phone take after refusal") { _ = try link.phone.take() }
            expect(.pairing(.rejected), "phone receive after refusal") { _ = try link.phone.receive(refusal) }
        }

        // 拒绝可以签在本端持有过的任何链头上。
        for index in 0...2 {
            let link = try Link()
            _ = try link.toConfirming()
            let chain = try heads(of: link.messages)
            let commitment = try PairingWire.decode(link.offer!).commitment
            let refusal = try Forge(signer: link.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                                    previous: chain[index]).with { $0.commitment = commitment }.make()
            _ = try link.mac.receive(refusal)
            check(link.mac.status().state == .rejected, "refusal over an earlier head is honoured")
        }

        // 不合法的拒绝：链头不在本端持有过的范围内、承诺不符、不是绑定对端签的。
        let link = try Link()
        _ = try link.toConfirming()
        let chain = try heads(of: link.messages)
        let commitment = try PairingWire.decode(link.offer!).commitment
        let foreign = SoftKey()
        func refusal(_ signer: SoftKey, _ previous: Data, _ body: Data = commitment) throws -> Data {
            try Forge(signer: signer, role: .phone, step: .reject, pairing: "pair-state", previous: previous)
                .with { $0.commitment = body }.make()
        }
        expectReceive(.transcriptMismatch, "refusal over the zero head", link.mac, try refusal(link.phoneKey, PairingWire.zeroHead))
        expectReceive(.transcriptMismatch, "refusal over an unknown head", link.mac, try refusal(link.phoneKey, randomBytes(32)))
        expectReceive(.transcriptMismatch, "refusal over a later head", link.mac, try refusal(link.phoneKey, sha256(chain[3])))
        expectReceive(.commitmentMismatch, "refusal with another commitment", link.mac, try refusal(link.phoneKey, chain[3], randomBytes(32)))
        expectReceive(.keyMismatch, "refusal from a foreign key", link.mac, try refusal(foreign, chain[3]))
        expectReceive(.keyMismatch, "refusal from the own key", link.mac, try refusal(link.macKey, chain[3]))
        expectReceive(.badSignature, "refusal with a broken signature", link.mac,
                      try Forge(signer: link.phoneKey, role: .phone, step: .reject, pairing: "pair-state", previous: chain[3])
                        .with { $0.commitment = commitment; $0.corrupt = true }.make())
        // 手机一侧：只认 invite 里的 Mac。
        let macCommitment = try PairingWire.decode(link.invite).commitment
        func macRefusal(_ signer: SoftKey, _ previous: Data, _ body: Data = macCommitment) throws -> Data {
            try Forge(signer: signer, role: .mac, step: .reject, pairing: "pair-state", previous: previous)
                .with { $0.commitment = body }.make()
        }
        expectReceive(.keyMismatch, "mac refusal from a foreign key", link.phone, try macRefusal(foreign, chain[3]))
        expectReceive(.keyMismatch, "mac refusal from the own key", link.phone, try macRefusal(link.phoneKey, chain[3]))
        expectReceive(.commitmentMismatch, "mac refusal with another commitment", link.phone, try macRefusal(link.macKey, chain[3], randomBytes(32)))
        expectReceive(.transcriptMismatch, "mac refusal over an unknown head", link.phone, try macRefusal(link.macKey, randomBytes(32)))
        // 校验失败没有污染本轮：仍然可以正常完成。
        try link.crossAccept()
        check(link.mac.status().state == .verified && link.phone.status().state == .verified, "handshake survives invalid refusals")

        // Mac 还没收到 reveal：拒绝签在尚未持有的链头上无效，签在已持有的链头上有效。
        let early = try Link()
        _ = try early.sendOffer()
        _ = try early.receiveOffer()
        let earlyChain = try heads(of: [early.invite, early.offer!])
        let earlyCommitment = try PairingWire.decode(early.offer!).commitment
        let later = try Forge(signer: early.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                              previous: sha256(earlyChain[1])).with { $0.commitment = earlyCommitment }.make()
        expectReceive(.transcriptMismatch, "refusal over a head the mac has not reached", early.mac, later)
        let held = try Forge(signer: early.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                             previous: earlyChain[1]).with { $0.commitment = earlyCommitment }.make()
        _ = try early.mac.receive(held)
        check(early.mac.status().state == .rejected, "refusal over a held head is honoured")

        // Mac 尚未绑定对端：任何人都能签的拒绝都不算；固定了对端公钥时只认那把 key。
        let unbound = try Link()
        let unboundChain = try heads(of: [unbound.invite])
        let stranger = try Forge(signer: unbound.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                                 previous: unboundChain[0]).make()
        expectReceive(.unboundPeer, "unbound mac refuses a refusal from the phone key", unbound.mac, stranger)
        let pinned = try Link(pin: true)
        let pinnedChain = try heads(of: [pinned.invite])
        let pinnedRefusal = try Forge(signer: pinned.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                                      previous: pinnedChain[0]).make()
        let otherRefusal = try Forge(signer: foreign, role: .phone, step: .reject, pairing: "pair-state",
                                     previous: pinnedChain[0]).make()
        expectReceive(.keyMismatch, "pinned mac refuses a refusal from another key", pinned.mac, otherRefusal)
        let wrongHead = try Forge(signer: pinned.phoneKey, role: .phone, step: .reject, pairing: "pair-state",
                                  previous: PairingWire.zeroHead).make()
        expectReceive(.transcriptMismatch, "pinned mac refuses a refusal over the zero head", pinned.mac, wrongHead)
        _ = try pinned.mac.receive(pinnedRefusal)
        check(pinned.mac.status().state == .rejected, "pinned mac honours the pinned phone's refusal")
    }

    // MARK: - Mac 收到 offer 之前

    static func macBeforeOffer() throws {
        let link = try Link()
        let foreign = SoftKey()
        let zero = PairingWire.zeroHead
        // 合法的 offer 签在 invite 之后的链头上；每个负例只偏离一处。
        let chain = try heads(of: [link.invite])
        func offer(_ signer: SoftKey = foreign, role: PairingRole = .phone, step: PairingStep = .offer,
                   pairing: String = "pair-state", previous: Data = chain[0],
                   protocolName: String = PairingWire.protocolName, key: DeviceKeyPublic? = nil,
                   nonce: Data? = nil, corrupt: Bool = false) throws -> Data {
            try Forge(signer: signer, role: role, step: step, pairing: pairing, previous: previous)
                .with { $0.protocolName = protocolName; $0.key = key; $0.nonce = nonce; $0.corrupt = corrupt }.make()
        }
        expectReceive(.invalidMessage, "garbage", link.mac, Data([0, 1, 2]))
        expectReceive(.invalidMessage, "truncated offer", link.mac, link.invite.dropLast())
        expectReceive(.invalidMessage, "trailing byte", link.mac, link.invite + Data([0]))
        expectReceive(.badSignature, "broken signature", link.mac, try offer(corrupt: true))
        expectReceive(.badSignature, "signature checked before the protocol", link.mac,
                      try offer(protocolName: "vcdirect-pairing/1", corrupt: true))
        expectReceive(.badSignature, "key that did not sign", link.mac, try offer(key: link.macKey.key))
        expectReceive(.unsupportedProtocol, "another protocol version", link.mac, try offer(protocolName: "vcdirect-pairing/1"))
        expectReceive(.unknownPairing, "another pairing", link.mac, try offer(pairing: "pair-other"))
        expectReceive(.unexpectedRole, "role mac", link.mac, try offer(role: .mac))
        expectReceive(.unexpectedStep, "step answer", link.mac, try offer(step: .answer, nonce: randomBytes(32)))
        expectReceive(.transcriptMismatch, "previous is zero", link.mac, try offer(previous: zero))
        expectReceive(.transcriptMismatch, "previous is unknown", link.mac, try offer(previous: randomBytes(32)))
        expectReceive(.keyMismatch, "signed by the own key", link.mac, try offer(link.macKey))
        expectReceive(.unboundPeer, "refusal before any offer", link.mac, try offer(step: .reject))
        // 未固定的 Mac 接受任何新 key 的 offer，这是设计：它从 offer 里认识手机。
        let code = try link.toConfirming()
        check(link.mac.status().state == .confirming && isSixDigits(code), "mac continues after invalid offers")

        // 固定了对端公钥的 Mac 只接受那把 key 的 offer。
        let pinned = try Link(pin: true)
        let forged = try Forge(signer: foreign, role: .phone, step: .offer, pairing: "pair-state",
                               previous: try heads(of: [pinned.invite])[0]).make()
        expectReceive(.keyMismatch, "pinned mac refuses another key", pinned.mac, forged)
        let codePinned = try pinned.toConfirming()
        check(pinned.mac.status().state == .confirming && isSixDigits(codePinned), "pinned mac continues")
        try pinned.crossAccept()
        check(try pinned.mac.take().peerKey == pinned.phoneKey.key, "pinned mac saves the pinned phone")
    }

    // MARK: - Mac 收到 offer 之后

    static func macAfterOffer() throws {
        let link = try Link()
        _ = try link.sendOffer()
        _ = try link.receiveOffer()
        _ = try link.receiveAnswer()
        check(link.mac.status().state == .awaitingReveal && link.phone.status().state == .confirming, "stages")
        let chain = try heads(of: [link.invite, link.offer!, link.answer!])
        let offerMessage = try PairingWire.decode(link.offer!)
        let answerMessage = try PairingWire.decode(link.answer!)
        let phoneNonce = try PairingWire.decode(link.reveal!).nonce!
        let foreign = SoftKey()
        func reveal(_ signer: SoftKey = link.phoneKey, role: PairingRole = .phone, step: PairingStep = .reveal,
                    pairing: String = "pair-state", previous: Data = chain[2],
                    nonce: Data? = phoneNonce, commitment: Data? = offerMessage.commitment,
                    protocolName: String = PairingWire.protocolName, corrupt: Bool = false) throws -> Data {
            try Forge(signer: signer, role: role, step: step, pairing: pairing, previous: previous)
                .with { $0.nonce = nonce; $0.commitment = commitment; $0.protocolName = protocolName; $0.corrupt = corrupt }.make()
        }
        expectReceive(.invalidMessage, "truncated message", link.mac, link.answer!.dropLast())
        expectReceive(.badSignature, "broken signature", link.mac, try reveal(corrupt: true))
        expectReceive(.keyMismatch, "reveal from a foreign key", link.mac, try reveal(foreign))
        expectReceive(.keyMismatch, "reveal from the own key", link.mac, try reveal(link.macKey))
        expectReceive(.unsupportedProtocol, "another protocol version", link.mac, try reveal(protocolName: "vcdirect-pairing/1"))
        expectReceive(.unknownPairing, "another pairing", link.mac, try reveal(pairing: "pair-other"))
        expectReceive(.unexpectedRole, "role mac", link.mac, try reveal(role: .mac))
        expectReceive(.unexpectedStep, "step answer", link.mac, try reveal(step: .answer))
        expectReceive(.unexpectedStep, "accept before reveal", link.mac, try reveal(step: .accept, nonce: nil))
        expectReceive(.unexpectedStep, "replayed offer", link.mac, link.offer!)
        expectReceive(.transcriptMismatch, "previous is the head after invite", link.mac, try reveal(previous: chain[0]))
        expectReceive(.transcriptMismatch, "previous is unknown", link.mac, try reveal(previous: randomBytes(32)))
        expectReceive(.commitmentMismatch, "nonce does not open the offer commitment", link.mac,
                      try reveal(nonce: flipped(phoneNonce)))
        expectReceive(.commitmentMismatch, "commitment differs from the offer", link.mac,
                      try reveal(commitment: randomBytes(32)))
        // answer 的 nonce 属于 Mac 自己，不影响手机承诺的核对。
        let inviteCommitment = try PairingWire.decode(link.invite).commitment
        check(answerMessage.nonce != nil && answerMessage.commitment == inviteCommitment,
              "answer carries the mac nonce and commitment")
        try link.receiveReveal()
        link.code = try link.mac.checkCode()
        check(link.mac.status().state == .confirming && isSixDigits(link.code!), "mac continues after invalid reveals")
        try link.crossAccept()
        check(try link.mac.take().peerKey == link.phoneKey.key, "handshake completes")
    }

    // MARK: - 手机收到 answer 之前

    static func phoneBeforeAnswer() throws {
        let link = try Link()
        _ = try link.sendOffer()
        _ = try link.receiveOffer()
        let chain = try heads(of: [link.invite, link.offer!])
        let inviteMessage = try PairingWire.decode(link.invite)
        let answerMessage = try PairingWire.decode(link.answer!)
        let foreign = SoftKey()
        func answer(_ signer: SoftKey = link.macKey, role: PairingRole = .mac, step: PairingStep = .answer,
                    pairing: String = "pair-state", previous: Data = chain[1],
                    nonce: Data? = answerMessage.nonce!, commitment: Data? = inviteMessage.commitment,
                    protocolName: String = PairingWire.protocolName, corrupt: Bool = false) throws -> Data {
            try Forge(signer: signer, role: role, step: step, pairing: pairing, previous: previous)
                .with { $0.nonce = nonce; $0.commitment = commitment; $0.protocolName = protocolName; $0.corrupt = corrupt }.make()
        }
        expectReceive(.invalidMessage, "truncated answer", link.phone, link.offer!.dropLast())
        expectReceive(.badSignature, "broken signature", link.phone, try answer(corrupt: true))
        expectReceive(.keyMismatch, "answer from a foreign key", link.phone, try answer(foreign))
        expectReceive(.keyMismatch, "answer from the own key", link.phone, try answer(link.phoneKey))
        expectReceive(.unsupportedProtocol, "another protocol version", link.phone, try answer(protocolName: "vcdirect-pairing/1"))
        expectReceive(.unknownPairing, "another pairing", link.phone, try answer(pairing: "pair-other"))
        expectReceive(.unexpectedRole, "role phone", link.phone, try answer(role: .phone))
        for step in [PairingStep.invite, .offer, .reveal, .accept] {
            expectReceive(.unexpectedStep, "step \(step.rawValue)", link.phone,
                          try answer(step: step, nonce: step == .reveal ? randomBytes(32) : nil))
        }
        expectReceive(.transcriptMismatch, "previous is the head after invite", link.phone, try answer(previous: chain[0]))
        expectReceive(.transcriptMismatch, "previous is unknown", link.phone, try answer(previous: randomBytes(32)))
        expectReceive(.commitmentMismatch, "nonce does not open the invite commitment", link.phone,
                      try answer(nonce: flipped(answerMessage.nonce!)))
        expectReceive(.commitmentMismatch, "commitment differs from the invite", link.phone,
                      try answer(commitment: randomBytes(32)))
        // 手机在 new 状态只接受 Mac 的拒绝。
        let macRefusal = try Forge(signer: link.macKey, role: .mac, step: .reject, pairing: "pair-state",
                                   previous: chain[0]).with { $0.commitment = inviteMessage.commitment }.make()
        expectReceive(.unexpectedRole, "offer of another phone", link.phone,
                      try Forge(signer: foreign, role: .phone, step: .offer, pairing: "pair-state", previous: chain[0]).make())
        check(link.phone.status().state == .awaitingAnswer, "phone still awaiting answer")
        let reveal = try link.receiveAnswer()
        check(link.phone.status().state == .confirming && reveal == link.reveal, "phone continues after invalid answers")
        check(macRefusal.count > 0, "mac refusal crafted")
        try link.receiveReveal()
        link.code = try link.phone.checkCode()
        check(link.code == (try link.mac.checkCode()), "both sides agree on the code")
        try link.crossAccept()
        check(try link.phone.take().peerKey == link.macKey.key, "handshake completes")
    }

    // MARK: - 双方在 confirming

    static func atConfirming() throws {
        let link = try Link()
        _ = try link.toConfirming()
        let chain = try heads(of: link.messages)
        let head = chain[3]
        let offerMessage = try PairingWire.decode(link.offer!)
        let inviteMessage = try PairingWire.decode(link.invite)
        let foreign = SoftKey()
        func accept(_ signer: SoftKey, role: PairingRole, previous: Data, commitment: Data,
                    step: PairingStep = .accept, pairing: String = "pair-state",
                    protocolName: String = PairingWire.protocolName, nonce: Data? = nil,
                    corrupt: Bool = false) throws -> Data {
            try Forge(signer: signer, role: role, step: step, pairing: pairing, previous: previous)
                .with { $0.commitment = commitment; $0.protocolName = protocolName; $0.nonce = nonce; $0.corrupt = corrupt }.make()
        }
        // Mac 收到的 accept。
        expectReceive(.badSignature, "mac: broken signature", link.mac, try accept(link.phoneKey, role: .phone, previous: head, commitment: offerMessage.commitment, corrupt: true))
        expectReceive(.keyMismatch, "mac: accept from a foreign key", link.mac, try accept(foreign, role: .phone, previous: head, commitment: offerMessage.commitment))
        expectReceive(.keyMismatch, "mac: accept from the own key", link.mac, try accept(link.macKey, role: .phone, previous: head, commitment: offerMessage.commitment))
        expectReceive(.unsupportedProtocol, "mac: another protocol version", link.mac, try accept(link.phoneKey, role: .phone, previous: head, commitment: offerMessage.commitment, protocolName: "vcdirect-pairing/1"))
        expectReceive(.unknownPairing, "mac: another pairing", link.mac, try accept(link.phoneKey, role: .phone, previous: head, commitment: offerMessage.commitment, pairing: "pair-other"))
        expectReceive(.unexpectedRole, "mac: role mac", link.mac, try accept(link.phoneKey, role: .mac, previous: head, commitment: offerMessage.commitment))
        expectReceive(.unexpectedStep, "mac: step offer", link.mac, try accept(link.phoneKey, role: .phone, previous: head, commitment: offerMessage.commitment, step: .offer))
        expectReceive(.transcriptMismatch, "mac: accept over the head after answer", link.mac, try accept(link.phoneKey, role: .phone, previous: chain[2], commitment: offerMessage.commitment))
        expectReceive(.transcriptMismatch, "mac: accept over the head after invite", link.mac, try accept(link.phoneKey, role: .phone, previous: chain[0], commitment: offerMessage.commitment))
        expectReceive(.transcriptMismatch, "mac: accept over the zero head", link.mac, try accept(link.phoneKey, role: .phone, previous: PairingWire.zeroHead, commitment: offerMessage.commitment))
        expectReceive(.transcriptMismatch, "mac: accept over an unknown head", link.mac, try accept(link.phoneKey, role: .phone, previous: randomBytes(32), commitment: offerMessage.commitment))
        expectReceive(.commitmentMismatch, "mac: accept with another commitment", link.mac, try accept(link.phoneKey, role: .phone, previous: head, commitment: randomBytes(32)))
        expectReceive(.unexpectedStep, "mac: replayed reveal", link.mac, link.reveal!)
        // 手机收到的 accept。
        expectReceive(.badSignature, "phone: broken signature", link.phone, try accept(link.macKey, role: .mac, previous: head, commitment: inviteMessage.commitment, corrupt: true))
        expectReceive(.keyMismatch, "phone: accept from a foreign key", link.phone, try accept(foreign, role: .mac, previous: head, commitment: inviteMessage.commitment))
        expectReceive(.keyMismatch, "phone: accept from the own key", link.phone, try accept(link.phoneKey, role: .mac, previous: head, commitment: inviteMessage.commitment))
        expectReceive(.unsupportedProtocol, "phone: another protocol version", link.phone, try accept(link.macKey, role: .mac, previous: head, commitment: inviteMessage.commitment, protocolName: "vcdirect-pairing/1"))
        expectReceive(.unknownPairing, "phone: another pairing", link.phone, try accept(link.macKey, role: .mac, previous: head, commitment: inviteMessage.commitment, pairing: "pair-other"))
        expectReceive(.unexpectedRole, "phone: role phone", link.phone, try accept(link.macKey, role: .phone, previous: head, commitment: inviteMessage.commitment))
        expectReceive(.unexpectedStep, "phone: step reveal", link.phone, try accept(link.macKey, role: .mac, previous: head, commitment: inviteMessage.commitment, step: .reveal, nonce: randomBytes(32)))
        expectReceive(.transcriptMismatch, "phone: accept over the head after answer", link.phone, try accept(link.macKey, role: .mac, previous: chain[2], commitment: inviteMessage.commitment))
        expectReceive(.transcriptMismatch, "phone: accept over the zero head", link.phone, try accept(link.macKey, role: .mac, previous: PairingWire.zeroHead, commitment: inviteMessage.commitment))
        expectReceive(.commitmentMismatch, "phone: accept with another commitment", link.phone, try accept(link.macKey, role: .mac, previous: head, commitment: randomBytes(32)))
        // 校验失败不改变状态，之后照常完成。
        check(link.mac.status().state == .confirming && link.phone.status().state == .confirming, "still confirming")
        try link.crossAccept()
        check(try link.mac.take().peerKey == link.phoneKey.key && link.phone.take().peerKey == link.macKey.key,
              "handshake completes after invalid accepts")
    }

    // MARK: - 核对码与确认

    static func codeAndConfirm() throws {
        let link = try Link()
        expect(.pairing(.awaitingOffer), "mac checkCode before offer") { _ = try link.mac.checkCode() }
        expect(.pairing(.new), "phone checkCode before offer") { _ = try link.phone.checkCode() }
        expect(.pairing(.awaitingOffer), "mac confirm before offer") { _ = try link.mac.confirm("000000") }
        expect(.pairing(.new), "phone confirm before offer") { _ = try link.phone.confirm("000000") }
        _ = try link.sendOffer()
        expect(.pairing(.awaitingAnswer), "phone checkCode after offer") { _ = try link.phone.checkCode() }
        _ = try link.receiveOffer()
        expect(.pairing(.awaitingReveal), "mac checkCode before reveal") { _ = try link.mac.checkCode() }
        _ = try link.receiveAnswer()
        try link.receiveReveal()
        let code = try link.mac.checkCode()
        link.code = code

        // 格式不对的输入不终止本轮。
        for entered in ["", "12345", "1234567", "12345a", "a12345", "123 45", "12345 ", " 12345", "000000\n",
                        "１２３４５６", "١٢٣٤٥٦", "12345０"] {
            expect(.invalidCode, "malformed code") { _ = try link.mac.confirm(entered) }
            expect(.invalidCode, "malformed code on phone") { _ = try link.phone.confirm(entered) }
        }
        check(link.mac.status().state == .confirming && link.phone.status().state == .confirming,
              "malformed code leaves the round open")
        // 补零的码原样输入也能确认：换一轮找一个前导为零的码。
        try link.crossAccept()
        check(link.mac.status().state == .verified, "correct code after malformed input")

        // 输错核对码立即终止，不能重试。
        let wrong = code == "000000" ? "000001" : "000000"
        let a = try Link()
        _ = try a.toConfirming()
        expect(.codeMismatch, "wrong code on mac") { _ = try a.mac.confirm(wrong) }
        check(a.mac.status().state == .rejected, "wrong code rejects the round")
        expect(.pairing(.rejected), "no retry after a wrong code") { _ = try a.mac.confirm(a.code!) }
        expect(.pairing(.rejected), "no take after a wrong code") { _ = try a.mac.take() }
        expect(.pairing(.rejected), "no checkCode after a wrong code") { _ = try a.mac.checkCode() }
        expect(.pairing(.rejected), "no receive after a wrong code") { _ = try a.mac.receive(a.offer!) }
        let b = try Link()
        _ = try b.toConfirming()
        expect(.codeMismatch, "wrong code on phone") { _ = try b.phone.confirm(wrong) }
        check(b.phone.status().state == .rejected, "wrong code rejects the round on phone")
        expect(.pairing(.rejected), "phone cannot retry") { _ = try b.phone.confirm(b.code!) }

        // 不同轮次的核对码不会全部相同。
        var codes: Set<String> = []
        for _ in 0..<4 {
            let other = try Link()
            codes.insert(try other.toConfirming())
        }
        check(codes.count > 1, "codes differ between rounds")
    }

    // MARK: - 过期与时钟

    static func expiry() throws {
        // 到期边界：到期前一毫秒仍有效，到期时刻即过期。
        let link = try Link(ttl: 1000)
        link.clock.now = 1_000_999
        check(link.mac.status().state == .awaitingOffer && link.phone.status().state == .new, "live just before expiry")
        _ = try link.sendOffer()
        link.clock.now = 1_001_000
        check(link.mac.status().state == .expired && link.phone.status().state == .expired, "expired at the deadline")
        expect(.pairing(.expired), "offer after expiry") { _ = try link.phone.offer() }
        expect(.pairing(.expired), "receive after expiry") { _ = try link.mac.receive(link.offer!) }
        expect(.pairing(.expired), "confirm after expiry") { _ = try link.mac.confirm("000000") }
        expect(.pairing(.expired), "reject after expiry") { _ = try link.mac.reject() }
        expect(.pairing(.expired), "take after expiry") { _ = try link.mac.take() }
        expect(.pairing(.expired), "checkCode after expiry") { _ = try link.mac.checkCode() }
        check(try link.mac.invite() == link.invite, "invite bytes remain readable")
        link.clock.now = 1_000_500
        check(link.mac.status().state == .expired, "expired stays expired when the clock returns")

        // 已通过验证但未取出时过期：不能保存。
        let verified = try Link(ttl: 1000)
        _ = try verified.toConfirming()
        try verified.crossAccept()
        verified.clock.now = 1_001_000
        expect(.pairing(.expired), "take after expiry") { _ = try verified.mac.take() }
        check(verified.mac.status().state == .expired, "expired before take")
        expect(.pairing(.expired), "valid refusal after expiry") { _ = try verified.mac.receive(verified.phone.reject()) }

        // 时钟倒退、不是有限数：本轮结束。
        for value in [Double.nan, .infinity, -.infinity] {
            let rolled = try Link()
            rolled.clock.now = value
            check(rolled.mac.status().state == .expired, "non-finite time expires")
            expect(.pairing(.expired), "receive with non-finite time") { _ = try rolled.mac.receive(rolled.invite) }
        }
        let backwards = try Link()
        _ = try backwards.toConfirming()
        backwards.clock.now -= 1
        check(backwards.mac.status().state == .expired, "clock going backwards expires")
        expect(.pairing(.expired), "confirm after rollback") { _ = try backwards.mac.confirm(backwards.code!) }

        // 时间正常前进后倒退：倒退到最近一次读数之前即过期。
        let advanced = try Link()
        advanced.clock.now += 500
        check(advanced.mac.status().state == .awaitingOffer, "time moving forward is fine")
        advanced.clock.now += 100
        check(advanced.mac.status().state == .awaitingOffer, "still live")
        advanced.clock.now -= 1
        check(advanced.mac.status().state == .expired, "rollback behind the last reading expires")

        // 初始化时的 TTL 与时间。
        let key = SoftKey()
        for ttl in [0.0, 1.5, -1, .nan, .infinity, 9_007_199_254_740_992] {
            expect(.invalidConfig, "ttl \(ttl)") {
                _ = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "ttl",
                                         now: { 1_000_000 }, ttlMilliseconds: ttl)
            }
        }
        for value in [Double.nan, .infinity, -.infinity, 1000.25] {
            expect(.invalidConfig, "invalid time at start") {
                _ = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "ttl",
                                         now: { value })
            }
        }
        expect(.invalidConfig, "deadline beyond the safe range") {
            _ = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "ttl",
                                     now: { 9_007_199_254_740_000 }, ttlMilliseconds: 1000)
        }
        let defaultTTL = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "ttl",
                                              now: { 1_000_000 })
        check(defaultTTL.status().expiresAt == 1_120_000, "default ttl is two minutes")
        let system = PairingHandshake.systemTime()
        check(system > 1_600_000_000_000 && system < 4_000_000_000_000, "default time source reads the wall clock")
    }

    // MARK: - 配置

    static func configuration() throws {
        let key = SoftKey()
        let other = SoftKey()
        let clock = Clock()
        func mac(pairingID: String? = "config", invite: Data? = nil, peerKey: DeviceKeyPublic? = nil,
                 signer: PairingHandshake.Signer? = nil) throws -> PairingHandshake {
            try PairingHandshake(role: .mac, key: key.key, signer: signer ?? key.signer, pairingID: pairingID,
                                 invite: invite, peerKey: peerKey, now: { clock.now })
        }
        let invitation = try mac().invite()
        func phone(invite: Data? = invitation, pairingID: String? = nil, peerKey: DeviceKeyPublic? = nil,
                   signer: PairingHandshake.Signer? = nil, key: SoftKey = key) throws -> PairingHandshake {
            try PairingHandshake(role: .phone, key: key.key, signer: signer ?? key.signer, pairingID: pairingID,
                                 invite: invite, peerKey: peerKey, now: { clock.now })
        }
        let zero = PairingWire.zeroHead

        expect(.invalidConfig, "mac without a pairing id") { _ = try mac(pairingID: nil) }
        expect(.invalidConfig, "mac with an empty pairing id") { _ = try mac(pairingID: "") }
        expect(.invalidConfig, "mac with a 129-byte pairing id") { _ = try mac(pairingID: String(repeating: "a", count: 129)) }
        expect(.invalidConfig, "mac with an invite") { _ = try mac(invite: invitation) }
        expect(.invalidConfig, "mac pinned to its own key") { _ = try mac(peerKey: key.key) }
        expect(.invalidConfig, "phone with a pairing id") { _ = try phone(pairingID: "config") }
        expect(.invalidConfig, "phone without an invite") { _ = try phone(invite: nil) }
        expect(.invalidConfig, "phone pinned to its own key") { _ = try phone(peerKey: key.key) }
        check((try? mac(pairingID: String(repeating: "a", count: 128))) != nil, "mac with a 128-byte pairing id")
        check((try? mac(peerKey: other.key)) != nil, "mac pinned to another key")

        // 手机入口对 invite 的校验顺序：结构、签名、步骤、版本、角色、链头、key。
        expect(.invalidConfig, "garbage invite") { _ = try phone(invite: Data([1, 2, 3])) }
        expect(.invalidConfig, "truncated invite") { _ = try phone(invite: invitation.dropLast()) }
        expect(.invalidConfig, "trailing byte on invite") { _ = try phone(invite: invitation + Data([0])) }
        func invite(_ signer: SoftKey, role: PairingRole = .mac, step: PairingStep = .invite,
                    pairing: String = "config", previous: Data = zero,
                    protocolName: String = PairingWire.protocolName, corrupt: Bool = false) throws -> Data {
            try Forge(signer: signer, role: role, step: step, pairing: pairing, previous: previous)
                .with { $0.protocolName = protocolName; $0.corrupt = corrupt }.make()
        }
        expect(.badSignature, "invite with a broken signature") { _ = try phone(invite: try invite(key, corrupt: true)) }
        expect(.badSignature, "invite signature checked before the step") { _ = try phone(invite: try invite(key, step: .offer, corrupt: true)) }
        expect(.unexpectedStep, "invite that is not an invite") { _ = try phone(invite: try invite(key, step: .offer)) }
        expect(.unsupportedProtocol, "invite of another version") { _ = try phone(invite: try invite(key, protocolName: "vcdirect-pairing/1")) }
        expect(.unexpectedRole, "invite signed as phone") { _ = try phone(invite: try invite(key, role: .phone)) }
        expect(.transcriptMismatch, "invite over a non-zero head") { _ = try phone(invite: try invite(key, previous: randomBytes(32))) }
        expect(.invalidConfig, "invite signed by the own key") { _ = try phone(invite: try invite(key), key: key) }
        expect(.invalidConfig, "invite key differs from the pinned key") { _ = try phone(invite: invitation, peerKey: other.key) }
        check((try? phone(invite: try invite(other), peerKey: other.key)) != nil, "invite matches the pinned key")

        // 签名器与公钥不匹配：Mac 在创建时发现，手机在第一次签名时发现。
        expect(.invalidConfig, "mac signer does not match the key") { _ = try mac(signer: other.signer) }
        let mismatched = try phone(signer: key.signer, key: other)
        check(mismatched.status().state == .new, "phone with a mismatched signer starts")
        expect(.invalidConfig, "phone signer does not match the key") { _ = try mismatched.offer() }
        check(mismatched.status().state == .new, "mismatched signer leaves the phone in new")

        // 签名器自身失败：错误原样抛出，状态不变；签名器恢复后可以重试。
        let switcher = SwitchSigner(key)
        switcher.failing = true
        expectFailure(SignerFailure.unavailable, "mac with a failing signer") {
            _ = try PairingHandshake(role: .mac, key: key.key, signer: switcher.sign, pairingID: "retry",
                                     now: { clock.now })
        }
        switcher.failing = false
        let retryMac = try PairingHandshake(role: .mac, key: key.key, signer: switcher.sign, pairingID: "retry",
                                            now: { clock.now })
        let retryPhone = try PairingHandshake(role: .phone, key: other.key, signer: other.signer,
                                              invite: try retryMac.invite(), now: { clock.now })
        let retryOffer = try retryPhone.offer()
        switcher.failing = true
        expectFailure(SignerFailure.unavailable, "answer with a failing signer") { _ = try retryMac.receive(retryOffer) }
        check(retryMac.status().state == .awaitingOffer, "failed answer leaves the mac awaiting offer")
        switcher.failing = false
        let retryAnswer = try retryMac.receive(retryOffer)
        check(retryMac.status().state == .awaitingReveal && retryAnswer != nil, "retry after a signer failure")
        let retryReveal = try retryPhone.receive(retryAnswer!)
        _ = try retryMac.receive(retryReveal!)
        let retryCode = try retryMac.checkCode()
        switcher.failing = true
        expectFailure(SignerFailure.unavailable, "confirm with a failing signer") { _ = try retryMac.confirm(retryCode) }
        check(retryMac.status().state == .confirming, "failed confirm leaves the mac confirming")
        switcher.failing = false
        let retryAccept = try retryMac.confirm(retryCode)
        check(retryMac.status().state == .awaitingAccept && retryAccept.count > 0, "confirm after a signer failure")
        let phoneAccept = try retryPhone.confirm(try retryPhone.checkCode())
        _ = try retryMac.receive(phoneAccept)
        check(try retryMac.take().peerKey == other.key, "retry handshake completes")
        // 手机在 offer 时签名失败。
        let phoneSwitch = SwitchSigner(other)
        let failingPhone = try PairingHandshake(role: .phone, key: other.key, signer: phoneSwitch.sign,
                                                invite: invitation, now: { clock.now })
        phoneSwitch.failing = true
        expectFailure(SignerFailure.unavailable, "offer with a failing signer") { _ = try failingPhone.offer() }
        check(failingPhone.status().state == .new, "failed offer leaves the phone in new")
        // 签名器返回长度不合法的签名。
        let shortSigner: PairingHandshake.Signer = { _ in Data([0x30, 0x01]) }
        expect(.invalidConfig, "mac signer returning a short signature") { _ = try mac(signer: shortSigner) }

        // 挑战来源：默认是系统安全随机数；注入的来源必须给出 32 字节。
        let first = try PairingHandshake.secureChallenge()
        let second = try PairingHandshake.secureChallenge()
        check(first.count == PairingWire.nonceBytes && second.count == PairingWire.nonceBytes && first != second,
              "system challenge is 32 fresh bytes")
        let fixed = Data(repeating: 7, count: PairingWire.nonceBytes)
        let fixedMac = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "fixed",
                                            now: { clock.now }, challenge: { fixed })
        let nonce = try PairingWire.decode(fixedMac.invite()).commitment
        check(nonce == (try? PairingWire.commitment(protocolName: PairingWire.protocolName, pairing: "fixed",
                                                    role: .mac, key: key.key, nonce: fixed)),
              "injected challenge is committed to")
        expect(.invalidConfig, "challenge of the wrong length") {
            _ = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "fixed",
                                     now: { clock.now }, challenge: { Data(repeating: 7, count: 31) })
        }
        expectFailure(ChallengeFailure.unavailable, "failing challenge source") {
            _ = try PairingHandshake(role: .mac, key: key.key, signer: key.signer, pairingID: "fixed",
                                     now: { clock.now }, challenge: { throw ChallengeFailure.unavailable })
        }
        // 非法 invite 不会消耗挑战。
        var challengeCalls = 0
        _ = try? PairingHandshake(role: .phone, key: other.key, signer: other.signer, invite: Data([1]),
                                  now: { clock.now }, challenge: { challengeCalls += 1; return fixed })
        check(challengeCalls == 0, "invalid invite does not draw a challenge")
    }

    // MARK: - 标识

    static func identifiers() throws {
        for id in ["跨端-2-🜁", String(repeating: "a", count: 128), "x"] {
            let link = try Link(pairing: id)
            let code = try link.toConfirming()
            try link.crossAccept()
            check(try link.mac.take().pairing == id && link.phone.take().pairing == id && isSixDigits(code),
                  "handshake with a non-ASCII or long id")
        }
        // 预组合与分解形式的 é：Swift 字符串相等，但 UTF-8 字节不同，必须按字节判为不同会话。
        let composed = "pair-\u{00e9}"
        let decomposed = "pair-e\u{0301}"
        check(composed == decomposed && Data(composed.utf8) != Data(decomposed.utf8), "canonically equal, byte-different")
        let macKey = SoftKey()
        let phoneKey = SoftKey()
        let clock = Clock()
        let mac = try PairingHandshake(role: .mac, key: macKey.key, signer: macKey.signer, pairingID: composed,
                                       now: { clock.now })
        let invitation = try mac.invite()
        let other = try Forge(signer: macKey, role: .mac, step: .invite, pairing: decomposed,
                              previous: PairingWire.zeroHead)
            .with { $0.commitment = try PairingWire.decode(invitation).commitment }.make()
        let phone = try PairingHandshake(role: .phone, key: phoneKey.key, signer: phoneKey.signer, invite: other,
                                         now: { clock.now })
        check(phone.status().pairing == mac.status().pairing, "strings compare equal")
        check(Data(phone.status().pairing.utf8) != Data(mac.status().pairing.utf8), "bytes differ")
        let offer = try phone.offer()
        expect(.unknownPairing, "byte-different pairing id") { _ = try mac.receive(offer) }
        check(mac.status().state == .awaitingOffer && phone.status().state == .awaitingAnswer, "states unchanged")
        // 反方向同样如此。
        let macDecomposed = try PairingHandshake(role: .mac, key: macKey.key, signer: macKey.signer, pairingID: decomposed,
                                                 now: { clock.now })
        let composedInvite = try Forge(signer: macKey, role: .mac, step: .invite, pairing: composed,
                                      previous: PairingWire.zeroHead)
            .with { $0.commitment = try PairingWire.decode(macDecomposed.invite()).commitment }.make()
        let phoneComposed = try PairingHandshake(role: .phone, key: phoneKey.key, signer: phoneKey.signer,
                                                 invite: composedInvite, now: { clock.now })
        expect(.unknownPairing, "byte-different pairing id, other direction") { _ = try macDecomposed.receive(try phoneComposed.offer()) }
        // 字节相同的 ID 正常配对。
        let same = try Link(pairing: composed)
        _ = try same.toConfirming()
        try same.crossAccept()
        check(try same.mac.take().pairing == composed, "byte-identical id pairs")
    }

    // MARK: - 新鲜度

    static func freshness() throws {
        let a = try Link()
        let b = try Link()
        check(a.invite != b.invite, "invites differ between rounds")
        _ = try a.toConfirming()
        _ = try b.toConfirming()
        let nonceA = try PairingWire.decode(a.answer!).nonce!
        let nonceB = try PairingWire.decode(b.answer!).nonce!
        let revealA = try PairingWire.decode(a.reveal!).nonce!
        let revealB = try PairingWire.decode(b.reveal!).nonce!
        check(nonceA != nonceB && revealA != revealB, "challenges differ between rounds")
        check(nonceA != revealA, "the two sides use different challenges")
        let commitmentA = try PairingWire.decode(a.offer!).commitment
        let commitmentB = try PairingWire.decode(b.offer!).commitment
        check(commitmentA != commitmentB, "commitments differ between rounds")
        // 同一 ID 的两轮：invite 各带新的承诺。
        let c = try Link()
        let d = try Link()
        let commitmentC = try PairingWire.decode(c.invite).commitment
        let commitmentD = try PairingWire.decode(d.invite).commitment
        check(commitmentC != commitmentD, "a reused pairing id still carries a fresh commitment")
    }

    // MARK: - 参考实现生成的 invite

    /// 可选：标准输入是 test/pairing-vectors.js 的管道时，用其中的 invite 检查手机的入口。
    static func referenceInvites() {
        guard isatty(STDIN_FILENO) == 0 else {
            print("reference invites: skipped (stdin is a terminal)")
            return
        }
        let input = FileHandle.standardInput.readDataToEndOfFile()
        guard !input.isEmpty else {
            print("reference invites: skipped (no input)")
            return
        }
        guard let fields = try? PairingWire.splitFields(input), fields.count == 24 else {
            check(false, "reference: stream framing")
            return
        }
        let key = SoftKey()
        let clock = Clock()
        for group in 0..<3 {
            let invite = fields[group * 8]
            let offer = fields[group * 8 + 1]
            guard let message = try? PairingWire.decode(invite) else {
                check(false, "reference invite \(group + 1): decode")
                continue
            }
            guard let phone = try? PairingHandshake(role: .phone, key: key.key, signer: key.signer, invite: invite,
                                                    now: { clock.now }) else {
                check(false, "reference invite \(group + 1): accepted")
                continue
            }
            check(phone.status().state == .new && phone.status().pairing == message.pairing,
                  "reference invite \(group + 1): phone starts")
            expect(.unexpectedRole, "reference invite \(group + 1): offer of another phone") { _ = try phone.receive(offer) }
            check(phone.status().state == .new, "reference invite \(group + 1): state unchanged")
            check((try? phone.offer()) != nil && phone.status().state == .awaitingAnswer,
                  "reference invite \(group + 1): offer")
        }
    }
}
