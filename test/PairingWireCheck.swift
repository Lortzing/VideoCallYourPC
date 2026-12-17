import Foundation
import CryptoKit

// P04 配对 v2 字节层的合成测试：只用内存里的临时密钥和 Node 管道送来的临时向量，
// 不访问真实钥匙串、网络或界面，不打印、不落盘任何向量、邀请或核对码。
// 编译：swiftc -parse-as-library native/DeviceKey.swift native/PairingWire.swift test/PairingWireCheck.swift -o .local/pair-wire-apple
// 运行：node test/pairing-vectors.js | .local/pair-wire-apple
// 向量流每组八个字段：invite、offer、answer、reveal、Mac accept、手机 accept 的完整原生消息，
// 然后是最终链头和六位 ASCII 核对码。
@main
struct PairingWireCheck {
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

    static func expectError(_ expected: PairingWireError, _ label: String, _ body: () throws -> Void) {
        do {
            try body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as PairingWireError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected failure")
        }
    }

    /// 必须以 invalidMessage 拒绝。
    static func rejects(_ label: String, _ body: () throws -> Void) {
        expectError(.invalidMessage, label, body)
    }

    /// 必须以 invalidInput 拒绝。
    static func rejectsInput(_ label: String, _ body: () throws -> Void) {
        expectError(.invalidInput, label, body)
    }

    static func randomBytes(_ count: Int) -> Data {
        SymmetricKey(size: .init(bitCount: count * 8)).withUnsafeBytes { Data($0) }
    }

    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    // MARK: - 临时一方

    struct Side {
        let privateKey: P256.Signing.PrivateKey
        let key: DeviceKeyPublic
        let role: PairingRole
        let pairing: String
        let nonce: Data
        let commitment: Data

        init(role: PairingRole, pairing: String, protocolName: String = PairingWire.protocolName) throws {
            privateKey = P256.Signing.PrivateKey()
            key = DeviceKeyPublic(x963: privateKey.publicKey.x963Representation)!
            self.role = role
            self.pairing = pairing
            nonce = randomBytes(PairingWire.nonceBytes)
            commitment = try PairingWire.commitment(protocolName: protocolName, pairing: pairing,
                                                     role: role, key: key, nonce: nonce)
        }

        func unsigned(step: PairingStep, previous: Data, nonce: Data? = nil,
                      protocolName: String = PairingWire.protocolName,
                      pairing: String? = nil, role: PairingRole? = nil) throws -> PairingMessage {
            try PairingMessage(protocolName: protocolName, role: role ?? self.role, step: step,
                               pairing: pairing ?? self.pairing, key: key, commitment: commitment,
                               nonce: nonce, previous: previous)
        }

        func sign(_ message: PairingMessage) throws -> PairingMessage {
            try PairingWire.sign(message) { try privateKey.signature(for: $0).derRepresentation }
        }
    }

    /// 一轮本地握手：六条消息按参考顺序排列，accept 之后链头不再推进。
    struct Fixture {
        let mac: Side
        let phone: Side
        let pairing: String
        let messages: [PairingMessage]
        let reject: PairingMessage
        let head: Data
        let code: String
        var raw: [Data] { messages.map { try! PairingWire.encode($0) } }
    }

    static func fixture(pairing: String) throws -> Fixture {
        let mac = try Side(role: .mac, pairing: pairing)
        let phone = try Side(role: .phone, pairing: pairing)
        let zero = PairingWire.zeroHead
        let invite = try mac.sign(mac.unsigned(step: .invite, previous: zero))
        let head1 = try PairingWire.transcript(previous: zero, signingInput: PairingWire.signingInput(of: invite))
        let offer = try phone.sign(phone.unsigned(step: .offer, previous: head1))
        let head2 = try PairingWire.transcript(previous: head1, signingInput: PairingWire.signingInput(of: offer))
        let answer = try mac.sign(mac.unsigned(step: .answer, previous: head2, nonce: mac.nonce))
        let head3 = try PairingWire.transcript(previous: head2, signingInput: PairingWire.signingInput(of: answer))
        let reveal = try phone.sign(phone.unsigned(step: .reveal, previous: head3, nonce: phone.nonce))
        let head4 = try PairingWire.transcript(previous: head3, signingInput: PairingWire.signingInput(of: reveal))
        let macAccept = try mac.sign(mac.unsigned(step: .accept, previous: head4))
        let phoneAccept = try phone.sign(phone.unsigned(step: .accept, previous: head4))
        let reject = try phone.sign(phone.unsigned(step: .reject, previous: head2))
        let code = try PairingWire.checkCode(protocolName: PairingWire.protocolName, pairing: pairing,
                                             macKey: mac.key, phoneKey: phone.key,
                                             macCommitment: mac.commitment, phoneCommitment: phone.commitment,
                                             macNonce: mac.nonce, phoneNonce: phone.nonce, transcript: head4)
        return Fixture(mac: mac, phone: phone, pairing: pairing,
                       messages: [invite, offer, answer, reveal, macAccept, phoneAccept],
                       reject: reject, head: head4, code: code)
    }

    // MARK: - 入口

    static func main() {
        let input = FileHandle.standardInput.readDataToEndOfFile()
        var vectorMessages: [PairingMessage] = []
        do {
            vectorMessages = try vectors(input)
            let fixture = try fixture(pairing: "pair-utf8")
            roundTrip(fixture)
            truncation(fixture)
            trailing(fixture)
            tampering(fixture, vectorMessages)
            roles(fixture)
            steps(fixture)
            lengths(fixture)
            utf8(fixture)
            stream(fixture)
            derivations(fixture)
            protocolVersion(fixture)
            unsigned(fixture)
        } catch {
            check(false, "unexpected failure")
        }
        print("PairingWire checks: \(tally.passed) passed, \(tally.failed) failed")
        exit(tally.failed > 0 ? 1 : 0)
    }

    // MARK: - Node 向量

    /// 独立解码、验签、重编码并逐字节核对，再重算承诺、链头和核对码。返回第一组的消息。
    static func vectors(_ input: Data) throws -> [PairingMessage] {
        guard let fields = try? PairingWire.splitFields(input) else {
            check(false, "vectors: stream framing")
            return []
        }
        guard fields.count == 24 else {
            check(false, "vectors: expected three groups of eight fields")
            return []
        }
        var firsts: [PairingMessage] = []
        var firstGroup: [PairingMessage] = []
        for group in 0..<3 {
            let tag = "vector \(group + 1)"
            let base = group * 8
            var messages: [PairingMessage] = []
            var complete = true
            for index in 0..<6 {
                let raw = fields[base + index]
                guard let message = try? PairingWire.decode(raw) else {
                    check(false, "\(tag) message \(index): decode")
                    complete = false
                    continue
                }
                check(PairingWire.verify(message), "\(tag) message \(index): signature")
                check((try? PairingWire.encode(message)) == raw, "\(tag) message \(index): re-encode")
                check((try? PairingWire.unwrap(PairingWire.wrap(message))) == raw,
                      "\(tag) message \(index): outer field")
                messages.append(message)
            }
            guard complete, messages.count == 6 else { continue }
            firsts.append(messages[0])
            if group == 0 { firstGroup = messages }

            let steps: [PairingStep] = [.invite, .offer, .answer, .reveal, .accept, .accept]
            let roles: [PairingRole] = [.mac, .phone, .mac, .phone, .mac, .phone]
            for index in 0..<6 {
                check(messages[index].step == steps[index], "\(tag) message \(index): step")
                check(messages[index].role == roles[index], "\(tag) message \(index): role")
                check(messages[index].protocolName == PairingWire.protocolName, "\(tag) message \(index): protocol")
                check(messages[index].pairing == messages[0].pairing, "\(tag) message \(index): pairing")
                check(messages[index].pairing == messages[0].pairing, "\(tag) message \(index): pairing")
            }
            let macKey = messages[0].key
            let phoneKey = messages[1].key
            check(macKey.x963 != phoneKey.x963, "\(tag): distinct keys")
            for index in [0, 2, 4] {
                check(messages[index].key == macKey, "\(tag) message \(index): mac key")
                check(messages[index].commitment == messages[0].commitment, "\(tag) message \(index): mac commitment")
            }
            for index in [1, 3, 5] {
                check(messages[index].key == phoneKey, "\(tag) message \(index): phone key")
                check(messages[index].commitment == messages[1].commitment, "\(tag) message \(index): phone commitment")
            }
            check(macKey.fingerprint == sha256(macKey.x963), "\(tag): mac fingerprint")
            check(phoneKey.fingerprint == sha256(phoneKey.x963), "\(tag): phone fingerprint")

            // 链头：头 0 为零，invite、offer、answer、reveal 依次推进，accept 不推进。
            var head = PairingWire.zeroHead
            var chained = true
            for message in messages {
                guard message.previous == head else { chained = false; break }
                if message.step != .accept {
                    head = try PairingWire.transcript(previous: head, signingInput: PairingWire.signingInput(of: message))
                }
            }
            check(chained, "\(tag): previous follows the chain")
            check(fields[base + 6] == head, "\(tag): final head")
            check(messages[4].previous == head && messages[5].previous == head, "\(tag): accepts share the head")

            // 承诺：揭示的 nonce 必须打开此前提交的承诺。
            guard let macNonce = messages[2].nonce, let phoneNonce = messages[3].nonce else {
                check(false, "\(tag): nonces present")
                continue
            }
            let macOpen = try PairingWire.commitment(protocolName: PairingWire.protocolName,
                                                     pairing: messages[0].pairing, role: .mac,
                                                     key: macKey, nonce: macNonce)
            let phoneOpen = try PairingWire.commitment(protocolName: PairingWire.protocolName,
                                                       pairing: messages[0].pairing, role: .phone,
                                                       key: phoneKey, nonce: phoneNonce)
            check(macOpen == messages[0].commitment, "\(tag): mac commitment opens")
            check(phoneOpen == messages[1].commitment, "\(tag): phone commitment opens")

            let code = try PairingWire.checkCode(protocolName: PairingWire.protocolName,
                                                 pairing: messages[0].pairing,
                                                 macKey: macKey, phoneKey: phoneKey,
                                                 macCommitment: messages[0].commitment,
                                                 phoneCommitment: messages[1].commitment,
                                                 macNonce: macNonce, phoneNonce: phoneNonce,
                                                 transcript: head)
            let expected = fields[base + 7]
            check(expected.count == PairingWire.checkCodeDigits, "\(tag): code length")
            check(code.utf8.count == PairingWire.checkCodeDigits
                && code.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }, "\(tag): code is six ASCII digits")
            check(Data(code.utf8) == expected, "\(tag): check code")
        }
        // 三组 ID 覆盖 ASCII、非 ASCII 和 128 字节上限。
        if firsts.count == 3 {
            check(firsts[0].pairing.utf8.allSatisfy { $0 < 0x80 }, "vector 1: ASCII pairing id")
            check(firsts[1].pairing.utf8.contains { $0 >= 0x80 }, "vector 2: non-ASCII pairing id")
            check(firsts[2].pairing.utf8.count == PairingWire.maxPairingIDBytes, "vector 3: 128-byte pairing id")
            check(Set(firsts.map { $0.pairing }).count == 3, "vectors: distinct pairing ids")
            check(Set(firsts.map { $0.key.x963 }).count == 3, "vectors: distinct mac keys")
        }
        return firstGroup
    }

    // MARK: - 往返

    static func roundTrip(_ fixture: Fixture) {
        let all = fixture.messages + [fixture.reject]
        for message in all {
            let raw = try! PairingWire.encode(message)
            guard let decoded = try? PairingWire.decode(raw) else {
                check(false, "round trip: decode")
                continue
            }
            check(decoded == message, "round trip: equal message")
            check((try? PairingWire.encode(decoded)) == raw, "round trip: equal bytes")
            check(PairingWire.verify(decoded), "round trip: signature")
            check(decoded.nonce?.count == (message.step.carriesNonce ? PairingWire.nonceBytes : nil),
                  "round trip: nonce presence")
            // 带偏移下标的切片与原数据得到同一条消息。
            let shifted = (Data([0, 0, 0]) + raw).dropFirst(3)
            check((try? PairingWire.decode(shifted)) == message, "round trip: slice with offset indices")
        }
        check(fixture.messages.map(\.step) == [.invite, .offer, .answer, .reveal, .accept, .accept],
              "round trip: step order")
        check(fixture.messages.map(\.role) == [.mac, .phone, .mac, .phone, .mac, .phone],
              "round trip: role order")
        check(fixture.code.utf8.count == PairingWire.checkCodeDigits
            && fixture.code.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }, "round trip: code is six ASCII digits")

        // 非 ASCII 和 128 字节上限的 ID 在本端也能往返。
        for id in ["跨端-2-🜁", String(repeating: "a", count: 128), "x"] {
            guard let other = try? Self.fixture(pairing: id), let raw = try? PairingWire.encode(other.messages[0]),
                  let decoded = try? PairingWire.decode(raw) else {
                check(false, "round trip: id variant")
                continue
            }
            check(decoded.pairing == id, "round trip: id preserved")
            check(PairingWire.verify(decoded), "round trip: id signature")
        }
    }

    // MARK: - 截断

    static func truncation(_ fixture: Fixture) {
        for raw in fixture.raw {
            var accepted = 0
            for length in 0..<raw.count {
                if let message = try? PairingWire.decode(raw.subdata(in: 0..<length)),
                   PairingWire.verify(message) {
                    accepted += 1
                }
            }
            check(accepted == 0, "truncation: every proper prefix refused")
        }
        rejects("truncation: empty message") { _ = try PairingWire.decode(Data()) }
        // 外层字段截断。
        let wrapped = try! PairingWire.wrap(fixture.messages[0])
        var accepted = 0
        for length in 0..<wrapped.count {
            if let inner = try? PairingWire.unwrap(wrapped.subdata(in: 0..<length)),
               let message = try? PairingWire.decode(inner), PairingWire.verify(message) {
                accepted += 1
            }
        }
        check(accepted == 0, "truncation: every proper outer prefix refused")
    }

    // MARK: - 尾随

    static func trailing(_ fixture: Fixture) {
        let raw = fixture.raw[2]
        let extras: [Data] = [
            Data([0]),
            Data([0, 0, 0, 0]),
            Data([0, 0, 0, 1, 0x41]),
            PairingWire.field(Data()),
            PairingWire.field(raw),
            raw,
            Data(repeating: 0, count: PairingWire.maxMessageBytes - raw.count),
            Data(repeating: 0, count: PairingWire.maxMessageBytes + 1 - raw.count),
        ]
        for extra in extras {
            rejects("trailing: bytes after the signature") { _ = try PairingWire.decode(raw + extra) }
        }
        rejects("trailing: outer bytes after the field") { _ = try PairingWire.unwrap(PairingWire.field(raw) + Data([0]))
        }
        // 把 signature 字段的长度前缀加一而字节不变：多出一个尾随字节。
        let fields = try! PairingWire.splitFields(raw)
        var stretched = raw
        stretched[raw.count - 4 - fields.last!.count + 3] += 1
        rejects("trailing: signature length one byte too long") { _ = try PairingWire.decode(stretched) }
        // signature 字段本身多一个字节：仍在 8–72 范围内时结构合法、验签失败；原本已是 72 字节时拒绝。
        let longer = fields.dropLast().reduce(into: Data()) { $0 += PairingWire.field($1) }
            + PairingWire.field(fields.last! + Data([0]))
        if fields.last!.count < PairingWire.maxSignatureBytes {
            check((try? PairingWire.decode(longer)).map { !PairingWire.verify($0) } == true,
                  "trailing: longer signature field does not verify")
        } else {
            rejects("trailing: 72-byte signature plus one more byte") { _ = try PairingWire.decode(longer) }
        }
        // 重复字段：多出的 nonce 字段。
        let withExtraNonce = fields.reduce(into: Data()) { $0 += PairingWire.field($1) }
            + PairingWire.field(PairingWire.zeroHead)
        rejects("trailing: extra field after the signature") { _ = try PairingWire.decode(withExtraNonce) }
    }

    // MARK: - 篡改

    /// 任意单字节改动都必须导致解码失败或验签失败。
    static func tamperAll(_ raw: Data, _ label: String) {
        var bytes = [UInt8](raw)
        var accepted = 0
        for index in bytes.indices {
            for mask: UInt8 in [0x01, 0x80, 0xff] {
                let original = bytes[index]
                bytes[index] = original ^ mask
                let mutated = Data(bytes)
                bytes[index] = original
                if let message = try? PairingWire.decode(mutated), PairingWire.verify(message) {
                    accepted += 1
                }
            }
        }
        check(accepted == 0, "\(label): single-byte mutations accepted")
    }

    static func tampering(_ fixture: Fixture, _ vectorMessages: [PairingMessage]) {
        for raw in fixture.raw { tamperAll(raw, "tamper") }
        tamperAll(try! PairingWire.encode(fixture.reject), "tamper reject")
        for message in vectorMessages {
            guard let raw = try? PairingWire.encode(message) else { continue }
            tamperAll(raw, "tamper vector")
        }
        // 交换两条 accept：签名各自有效，但 previous 之外的内容仍由签名保护。
        let swapped = try! PairingWire.encode(fixture.messages[5])
        check(PairingWire.verify(fixture.messages[5]), "tamper: accept still authentic on its own")
        check(fixture.messages[5].previous == fixture.head, "tamper: accept bound to the head after reveal")
        check(swapped != fixture.raw[4], "tamper: accepts differ")
        // 换一条链头后重签：单条消息仍可通过验签，链头必须由状态机比对。
        let otherHead = try! PairingWire.transcript(previous: fixture.head,
                                                    signingInput: Data("other".utf8))
        let reSigned = try! fixture.mac.sign(fixture.mac.unsigned(step: .accept, previous: otherHead))
        check(PairingWire.verify(reSigned) && reSigned.previous != fixture.head,
              "tamper: re-signed accept is authentic over another head")
    }

    // MARK: - 角色

    static func roles(_ fixture: Fixture) {
        // 改写角色而保留原签名：结构合法，但签名覆盖 role，验签必须失败。
        for message in fixture.messages {
            let relabelled = try! PairingMessage(protocolName: message.protocolName,
                                                 role: message.role == .mac ? .phone : .mac,
                                                 step: message.step, pairing: message.pairing, key: message.key,
                                                 commitment: message.commitment, nonce: message.nonce,
                                                 previous: message.previous, signature: message.signature)
            check((try? PairingWire.decode(try! PairingWire.encode(relabelled))) != nil, "role: relabelled decodes")
            check(!PairingWire.verify(relabelled), "role: relabelled signature refused")
        }
        // 用 Mac 的 key 签一条自称 phone 的消息：字节层只证明"这个 key 签了这条消息"，
        // 角色是否为对端要由状态机比较。
        let wrongRole = try! fixture.mac.sign(fixture.mac.unsigned(step: .offer, previous: fixture.head, role: .phone))
        check(PairingWire.verify(wrongRole), "role: self-signed wrong role is authentic under its own key")
        check(wrongRole.role == .phone && wrongRole.key == fixture.mac.key, "role: wrong role reported as signed")
        check(wrongRole.key != fixture.phone.key, "role: wrong role is not the phone key")

        let raw = fixture.raw[0]
        for text in ["Mac", "mac ", "MAC", "phone\n", "macphone", "", "mac\u{0}"] {
            let mutated = replacingField(raw, 3, with: Data(text.utf8))
            rejects("role: unknown role text") { _ = try PairingWire.decode(mutated) }
        }
        // 角色字段声明的长度比实际短或长。
        let fields = try! PairingWire.splitFields(raw)
        let shorter = fields.enumerated().reduce(into: Data()) {
            $0 += $1.offset == 3 ? PairingWire.field(fields[3].dropLast()) : PairingWire.field($1.element)
        }
        rejects("role: truncated role field") { _ = try PairingWire.decode(shorter) }
    }

    // MARK: - 步骤与字段组合

    static func steps(_ fixture: Fixture) {
        let invite = fixture.raw[0]
        let answer = fixture.raw[2]
        for text in ["confirm", "INVITE", "invite ", "invite\u{0}", "", "invitation"] {
            rejects("step: unknown step text") { _ = try PairingWire.decode(replacingField(invite, 4, with: Data(text.utf8))) }
        }
        rejects("step: label of another protocol") { _ = try PairingWire.decode(replacingField(invite, 0, with: Data("vcdirect-pair/1".utf8)))
        }
        rejects("step: empty label") { _ = try PairingWire.decode(replacingField(invite, 0, with: Data())) }

        // answer 和 reveal 必须带 nonce；其余步骤带 nonce 即不合法组合。
        for raw in [answer, fixture.raw[3]] {
            rejects("step: reveal step without nonce") { _ = try PairingWire.decode(removingField(raw, 7)) }
        }
        for raw in [invite, fixture.raw[1], fixture.raw[4], fixture.raw[5], try! PairingWire.encode(fixture.reject)] {
            let fields = try! PairingWire.splitFields(raw)
            let withNonce = fields.prefix(7).reduce(into: Data()) { $0 += PairingWire.field($1) }
                + PairingWire.field(PairingWire.zeroHead)
                + fields.dropFirst(7).reduce(into: Data()) { $0 += PairingWire.field($1) }
            rejects("step: nonce in a step that carries none") { _ = try PairingWire.decode(withNonce) }
        }
        // 把 invite 的 previous 换成 nonce 长度以外的值不会让它变成 reveal：步骤由字段内容决定。
        check(fixture.messages[0].nonce == nil && fixture.messages[2].nonce != nil, "step: nonce presence by step")
    }

    // MARK: - 长度边界

    static func lengths(_ fixture: Fixture) {
        let raw = fixture.raw[2] // answer：带 nonce，字段下标 0 label、1 protocol、2 pairing、3 role、4 step、
        // 5 key、6 commitment、7 nonce、8 previous、9 signature
        func decodeField(_ index: Int, _ bytes: Data) throws -> PairingMessage {
            try PairingWire.decode(replacingField(raw, index, with: bytes))
        }

        // pairing：1 字节和 128 字节可解码（签名当然不再匹配），空和 129 字节拒绝。
        for size in [1, PairingWire.maxPairingIDBytes] {
            guard let message = try? decodeField(2, Data(repeating: 0x61, count: size)) else {
                check(false, "length: pairing \(size) bytes accepted")
                continue
            }
            check(message.pairing.utf8.count == size && !PairingWire.verify(message),
                  "length: pairing \(size) bytes decodes but does not verify")
        }
        rejects("length: empty pairing") { _ = try decodeField(2, Data()) }
        rejects("length: pairing 129 bytes") { _ = try decodeField(2, Data(repeating: 0x61, count: 129)) }

        // protocol：64 字节可解码但版本不对，65 字节和空拒绝。
        guard let other = try? decodeField(1, Data(repeating: 0x70, count: PairingWire.maxProtocolBytes)) else {
            check(false, "length: 64-byte protocol accepted")
            return
        }
        check(!PairingWire.verify(other), "length: 64-byte protocol does not verify")
        expectError(.unsupportedProtocol, "length: 64-byte protocol is another version") {
            try PairingWire.requireProtocol(other)
        }
        rejects("length: protocol 65 bytes") { _ = try decodeField(1, Data(repeating: 0x70, count: 65)) }
        rejects("length: empty protocol") { _ = try decodeField(1, Data()) }

        // key：必须是 65 字节、0x04 开头、曲线上的点。
        let key = fixture.mac.key.x963
        rejects("length: key 64 bytes") { _ = try decodeField(5, key.dropLast()) }
        rejects("length: key 66 bytes") { _ = try decodeField(5, key + Data([0])) }
        rejects("length: key 65 bytes with 0x02 prefix") { _ = try decodeField(5, Data([0x02]) + key.dropFirst())
        }
        rejects("length: key 65 bytes with 0x00 prefix") { _ = try decodeField(5, Data([0x00]) + key.dropFirst())
        }
        rejects("length: key off the curve") { _ = try decodeField(5, Data([0x04]) + Data(repeating: 0, count: 64)) }
        rejects("length: key all 0xff") { _ = try decodeField(5, Data(repeating: 0xff, count: 65)) }
        rejects("length: empty key") { _ = try decodeField(5, Data()) }
        let otherKey = P256.Signing.PrivateKey().publicKey.x963Representation
        guard let swapped = try? decodeField(5, otherKey) else {
            check(false, "length: another valid key decodes")
            return
        }
        check(swapped.key.x963 == otherKey && !PairingWire.verify(swapped), "length: another valid key does not verify")

        // commitment、nonce、previous：正好 32 字节。
        for index in [6, 7, 8] {
            rejects("length: 32-byte field with 31 bytes") { _ = try decodeField(index, Data(repeating: 1, count: 31)) }
            rejects("length: 32-byte field with 33 bytes") { _ = try decodeField(index, Data(repeating: 1, count: 33)) }
            rejects("length: 32-byte field empty") { _ = try decodeField(index, Data()) }
        }

        // signature：8–72 字节。7 和 73 拒绝；边界内的垃圾字节可解码但验签失败。
        for size in [PairingWire.minSignatureBytes, PairingWire.maxSignatureBytes] {
            guard let message = try? decodeField(9, Data(repeating: 0x30, count: size)) else {
                check(false, "length: signature \(size) bytes accepted")
                continue
            }
            check(!PairingWire.verify(message), "length: signature \(size) bytes does not verify")
        }
        rejects("length: signature 7 bytes") { _ = try decodeField(9, Data(repeating: 0x30, count: 7)) }
        rejects("length: signature 73 bytes") { _ = try decodeField(9, Data(repeating: 0x30, count: 73)) }
        rejects("length: empty signature") { _ = try decodeField(9, Data()) }

        // 总长上限 1024：合法字段最长约 449 字节，超限只能来自尾随，已在 trailing 检查。
        let maxLegal = PairingWire.field(Data(PairingWire.signLabel.utf8)).count
            + PairingWire.field(Data(PairingWire.protocolName.utf8)).count
            + PairingWire.field(Data(repeating: 0x61, count: PairingWire.maxPairingIDBytes)).count
            + PairingWire.field(Data("phone".utf8)).count
            + PairingWire.field(Data("reveal".utf8)).count
            + PairingWire.field(key).count
            + 3 * PairingWire.field(PairingWire.zeroHead).count
            + PairingWire.field(Data(repeating: 0x30, count: PairingWire.maxSignatureBytes)).count
        check(maxLegal < PairingWire.maxMessageBytes, "length: longest legal message is under the cap")
        rejects("length: 1025 bytes") { _ = try PairingWire.decode(raw + Data(repeating: 0, count: PairingWire.maxMessageBytes + 1 - raw.count))
        }
    }

    // MARK: - UTF-8

    static func utf8(_ fixture: Fixture) {
        let raw = fixture.raw[0]
        let original = Data(fixture.pairing.utf8)
        // 合法但不同的 UTF-8：可解码、重编码逐字节一致、签名不匹配。
        for text in ["pair-utfé", "pair-utf中", "pair-utf🜁", "p\u{00e9}ir-utf8"] {
            let bytes = Data(text.utf8)
            guard bytes != original, let message = try? PairingWire.decode(replacingField(raw, 2, with: bytes)) else {
                check(false, "utf8: well-formed text accepted")
                continue
            }
            check(message.pairing == text, "utf8: text preserved")
            check((try? PairingWire.encode(message)) == replacingField(raw, 2, with: bytes), "utf8: canonical bytes")
            check(!PairingWire.verify(message), "utf8: changed pairing does not verify")
        }
        // 非法 UTF-8：过长编码、代理区、超过 U+10FFFF、截断的多字节序列、非法字节。
        let invalid: [[UInt8]] = [
            [0xc0, 0x80], [0xc1, 0xbf], [0xe0, 0x80, 0x80], [0xed, 0xa0, 0x80], [0xed, 0xbf, 0xbf],
            [0xf4, 0x90, 0x80, 0x80], [0xf5, 0x80, 0x80, 0x80], [0xe4, 0xb8], [0xf0, 0x9f], [0x80],
            [0xff], [0xfe], [0xc3], [0x61, 0x80, 0x62],
        ]
        for bytes in invalid {
            rejects("utf8: ill-formed pairing") { _ = try PairingWire.decode(replacingField(raw, 2, with: Data(bytes))) }
            rejects("utf8: ill-formed protocol") { _ = try PairingWire.decode(replacingField(raw, 1, with: Data(bytes))) }
            rejects("utf8: ill-formed role") { _ = try PairingWire.decode(replacingField(raw, 3, with: Data(bytes))) }
            rejects("utf8: ill-formed step") { _ = try PairingWire.decode(replacingField(raw, 4, with: Data(bytes))) }
            rejects("utf8: ill-formed label") { _ = try PairingWire.decode(replacingField(raw, 0, with: Data(bytes))) }
        }
        // 128 字节上限按字节计：126 个 ASCII 加一个两字节字符正好 128，127 个加两字节是 129。
        let fits = Data(repeating: 0x61, count: 126) + Data("é".utf8)
        let over = Data(repeating: 0x61, count: 127) + Data("é".utf8)
        check(fits.count == PairingWire.maxPairingIDBytes && over.count == PairingWire.maxPairingIDBytes + 1,
              "utf8: byte limits")
        check((try? PairingWire.decode(replacingField(raw, 2, with: fits))) != nil, "utf8: 128 bytes with multibyte")
        rejects("utf8: 129 bytes with multibyte") { _ = try PairingWire.decode(replacingField(raw, 2, with: over)) }
        // 把多字节字符从中间截开。
        let cut = Data(repeating: 0x61, count: 127) + Data([0xc3])
        rejects("utf8: 128 bytes ending mid-character") { _ = try PairingWire.decode(replacingField(raw, 2, with: cut)) }
    }

    // MARK: - 外层字段流

    static func stream(_ fixture: Fixture) {
        let a = fixture.raw[0]
        let b = fixture.raw[1]
        check((try? PairingWire.splitFields(Data()))?.isEmpty == true, "stream: empty input")
        check((try? PairingWire.splitFields(PairingWire.field(a) + PairingWire.field(b))) == [a, b],
              "stream: consecutive fields")
        rejects("stream: one byte") { _ = try PairingWire.splitFields(Data([0])) }
        rejects("stream: three header bytes") { _ = try PairingWire.splitFields(Data([0, 0, 1])) }
        rejects("stream: declared length beyond the input") { _ = try PairingWire.splitFields(Data([0, 0, 0, 5]) + Data([1, 2, 3, 4])) }
        rejects("stream: declared length 0xffffffff") { _ = try PairingWire.splitFields(Data([0xff, 0xff, 0xff, 0xff])) }
        rejects("stream: one byte after a field") { _ = try PairingWire.splitFields(PairingWire.field(a) + Data([0])) }
        rejects("stream: second field truncated") { _ = try PairingWire.splitFields(PairingWire.field(a) + Data([0, 0, 0, 9]) + Data([1, 2]))
        }
        rejects("stream: unwrap two fields") { _ = try PairingWire.unwrap(PairingWire.field(a) + PairingWire.field(b)) }
        rejects("stream: unwrap empty") { _ = try PairingWire.unwrap(Data()) }
        check((try? PairingWire.unwrap(PairingWire.field(Data()))) == Data(), "stream: unwrap zero-length field")
        rejects("stream: decode zero-length message") {
            _ = try PairingWire.decode(PairingWire.unwrap(PairingWire.field(Data())))
        }
        check((try? PairingWire.unwrap(PairingWire.field(a))) == a, "stream: unwrap one field")
        // 字段长度前缀的大端字节序。
        let wrapped = PairingWire.field(Data(repeating: 0, count: 258))
        check([UInt8](wrapped.prefix(4)) == [0, 0, 1, 2], "stream: big-endian length")
        check(PairingWire.field(Data()).count == 4, "stream: empty field is the prefix only")
    }

    // MARK: - 承诺、链头、核对码

    static func derivations(_ fixture: Fixture) {
        let mac = fixture.mac
        let phone = fixture.phone
        let pairing = fixture.pairing
        let p = PairingWire.protocolName
        let zero = PairingWire.zeroHead
        let input = PairingWire.signingInput(of: fixture.messages[0])

        // 链头：previous 和 signingInput 都必须是规定长度。
        let head = try! PairingWire.transcript(previous: zero, signingInput: input)
        check(head.count == PairingWire.nonceBytes, "transcript: 32 bytes")
        check(head == (try? PairingWire.transcript(previous: zero, signingInput: input)), "transcript: deterministic")
        check(head != (try? PairingWire.transcript(previous: zero, signingInput: input.dropLast())),
              "transcript: depends on the input")
        check(head != (try? PairingWire.transcript(previous: head, signingInput: input)),
              "transcript: depends on the previous head")
        check((try? PairingWire.transcript(previous: zero, signingInput: Data([0]))) != nil, "transcript: one byte")
        check((try? PairingWire.transcript(previous: zero, signingInput: Data(repeating: 0, count: PairingWire.maxTranscriptInputBytes))) != nil,
              "transcript: 1 MiB")
        rejectsInput("transcript: empty input") { _ = try PairingWire.transcript(previous: zero, signingInput: Data()) }
        rejectsInput("transcript: input over 1 MiB") { _ = try PairingWire.transcript(previous: zero, signingInput: Data(repeating: 0, count: PairingWire.maxTranscriptInputBytes + 1))
        }
        rejectsInput("transcript: previous 31 bytes") { _ = try PairingWire.transcript(previous: zero.dropLast(), signingInput: input) }
        rejectsInput("transcript: previous 33 bytes") { _ = try PairingWire.transcript(previous: zero + Data([0]), signingInput: input) }
        // 链头覆盖 signingInput，不覆盖签名：同内容重签得到同一个头。
        let again = try! mac.sign(mac.unsigned(step: .invite, previous: zero))
        check(again.signature != fixture.messages[0].signature, "transcript: signatures are randomized")
        check(PairingWire.signingInput(of: again) == input, "transcript: same signing input")
        check((try? PairingWire.transcript(previous: zero, signingInput: PairingWire.signingInput(of: again))) == head,
              "transcript: independent of the signature bytes")

        // 承诺：绑定协议、ID、角色、key 和 nonce。
        let commitment = mac.commitment
        func open(protocolName: String = p, id: String = pairing, role: PairingRole = .mac,
                  key: DeviceKeyPublic = mac.key, nonce: Data = mac.nonce) throws -> Data {
            try PairingWire.commitment(protocolName: protocolName, pairing: id, role: role, key: key, nonce: nonce)
        }
        check(commitment.count == PairingWire.nonceBytes, "commitment: 32 bytes")
        check(commitment == (try? open()), "commitment: deterministic")
        check(commitment != (try? open(role: .mac, key: phone.key, nonce: phone.nonce)), "commitment: key and nonce")
        check(commitment != (try? open(role: .phone)), "commitment: bound to the role")
        check(commitment != (try? open(id: pairing + "x")), "commitment: bound to the pairing id")
        check(commitment != (try? open(protocolName: "vcdirect-pairing/1")), "commitment: bound to the protocol")
        check(commitment != (try? open(nonce: mac.nonce.dropLast() + Data([mac.nonce.last! ^ 1]))), "commitment: bound to the nonce")
        check(commitment != phone.commitment, "commitment: sides differ")
        rejectsInput("commitment: nonce 31 bytes") { _ = try open(nonce: mac.nonce.dropLast()) }
        rejectsInput("commitment: nonce 33 bytes") { _ = try open(nonce: mac.nonce + Data([0])) }
        rejectsInput("commitment: empty pairing") { _ = try open(id: "") }
        rejectsInput("commitment: pairing 129 bytes") { _ = try open(id: String(repeating: "a", count: 129)) }
        rejectsInput("commitment: protocol 65 bytes") { _ = try open(protocolName: String(repeating: "p", count: 65)) }
        rejectsInput("commitment: empty protocol") { _ = try open(protocolName: "") }

        // 核对码：六位、补零、随每个输入变化。
        func code(protocolName: String = p, id: String = pairing, macKey: DeviceKeyPublic = mac.key,
                  phoneKey: DeviceKeyPublic = phone.key, macCommitment: Data = mac.commitment,
                  phoneCommitment: Data = phone.commitment, macNonce: Data = mac.nonce,
                  phoneNonce: Data = phone.nonce, transcript: Data = fixture.head) throws -> String {
            try PairingWire.checkCode(protocolName: protocolName, pairing: id, macKey: macKey, phoneKey: phoneKey,
                                      macCommitment: macCommitment, phoneCommitment: phoneCommitment,
                                      macNonce: macNonce, phoneNonce: phoneNonce, transcript: transcript)
        }
        func isSixDigits(_ value: String) -> Bool {
            value.utf8.count == PairingWire.checkCodeDigits && value.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
        }
        let base = try! code()
        check(base == fixture.code, "check code: matches the fixture")
        check(isSixDigits(base), "check code: six digits")
        check((try? code()) == base, "check code: deterministic")
        check((try? code(id: pairing + "x")) != base, "check code: bound to the pairing id")
        check((try? code(protocolName: "vcdirect-pairing/1")) != base, "check code: bound to the protocol")
        check((try? code(macKey: phone.key, phoneKey: mac.key)) != base, "check code: bound to the key order")
        check((try? code(macCommitment: phone.commitment)) != base, "check code: bound to the mac commitment")
        check((try? code(phoneCommitment: mac.commitment)) != base, "check code: bound to the phone commitment")
        check((try? code(macNonce: phone.nonce)) != base, "check code: bound to the mac nonce")
        check((try? code(phoneNonce: mac.nonce)) != base, "check code: bound to the phone nonce")
        check((try? code(transcript: head)) != base, "check code: bound to the transcript")
        rejectsInput("check code: same key on both sides") { _ = try code(macKey: mac.key, phoneKey: mac.key) }
        rejectsInput("check code: mac commitment 31 bytes") { _ = try code(macCommitment: mac.commitment.dropLast()) }
        rejectsInput("check code: phone commitment 33 bytes") { _ = try code(phoneCommitment: phone.commitment + Data([0])) }
        rejectsInput("check code: mac nonce 31 bytes") { _ = try code(macNonce: mac.nonce.dropLast()) }
        rejectsInput("check code: phone nonce 31 bytes") { _ = try code(phoneNonce: phone.nonce.dropLast()) }
        rejectsInput("check code: transcript 31 bytes") { _ = try code(transcript: fixture.head.dropLast()) }
        rejectsInput("check code: empty pairing") { _ = try code(id: "") }
        // 小于 100000 的值必须补零到六位：找一个前导为零的结果。
        var padded: String?
        for counter in 0..<4096 {
            let nonce = Data(SHA256.hash(data: Data("pad-\(counter)".utf8)))
            let value = try! code(macNonce: nonce)
            if value.hasPrefix("0") { padded = value; break }
        }
        check(padded != nil && isSixDigits(padded ?? ""), "check code: zero padded")
    }

    // MARK: - 协议版本

    static func protocolVersion(_ fixture: Fixture) {
        for other in ["vcdirect-pairing/1", "vcdirect-pairing/2 ", "vcdirect-pairing/3", "VCDIRECT-PAIRING/2", "vcdirect-pairing/20"] {
            let message = try! fixture.mac.sign(fixture.mac.unsigned(step: .invite, previous: PairingWire.zeroHead,
                                                                     protocolName: other))
            let raw = try! PairingWire.encode(message)
            guard let decoded = try? PairingWire.decode(raw) else {
                check(false, "protocol: other version decodes")
                continue
            }
            check(PairingWire.verify(decoded), "protocol: other version is authentic")
            expectError(.unsupportedProtocol, "protocol: other version refused") { try PairingWire.requireProtocol(decoded) }
        }
        do {
            try PairingWire.requireProtocol(fixture.messages[0])
            check(true, "protocol: version 2 accepted")
        } catch {
            check(false, "protocol: version 2 accepted")
        }
    }

    // MARK: - 待签名消息

    static func unsigned(_ fixture: Fixture) {
        let message = try! fixture.mac.unsigned(step: .invite, previous: PairingWire.zeroHead)
        check(message.signature.isEmpty, "unsigned: no signature")
        rejects("unsigned: encode") { _ = try PairingWire.encode(message) }
        rejects("unsigned: wrap") { _ = try PairingWire.wrap(message) }
        check(!PairingWire.verify(message), "unsigned: does not verify")
        check(PairingWire.signingInput(of: message) == PairingWire.signingInput(of: fixture.messages[0]),
              "unsigned: same signing input as the signed message")
        rejects("unsigned: signature 7 bytes") { _ = try message.signed(with: Data(repeating: 0x30, count: 7)) }
        rejects("unsigned: nonce in invite") { _ = try PairingMessage(protocolName: PairingWire.protocolName, role: .mac, step: .invite, pairing: fixture.pairing,
                               key: fixture.mac.key, commitment: fixture.mac.commitment, nonce: fixture.mac.nonce,
                               previous: PairingWire.zeroHead)
        }
        rejects("unsigned: answer without nonce") { _ = try PairingMessage(protocolName: PairingWire.protocolName, role: .mac, step: .answer, pairing: fixture.pairing,
                               key: fixture.mac.key, commitment: fixture.mac.commitment, previous: PairingWire.zeroHead)
        }
        rejects("unsigned: previous 31 bytes") { _ = try PairingMessage(protocolName: PairingWire.protocolName, role: .mac, step: .invite, pairing: fixture.pairing,
                               key: fixture.mac.key, commitment: fixture.mac.commitment, previous: PairingWire.zeroHead.dropLast())
        }
        rejects("unsigned: pairing 129 bytes") { _ = try PairingMessage(protocolName: PairingWire.protocolName, role: .mac, step: .invite,
                               pairing: String(repeating: "a", count: 129), key: fixture.mac.key,
                               commitment: fixture.mac.commitment, previous: PairingWire.zeroHead)
        }
        rejects("unsigned: empty pairing") { _ = try PairingMessage(protocolName: PairingWire.protocolName, role: .mac, step: .invite, pairing: "",
                               key: fixture.mac.key, commitment: fixture.mac.commitment, previous: PairingWire.zeroHead)
        }
    }

    // MARK: - 字段替换

    /// 把第 index 个字段换成 bytes，其余字段原样重拼。
    static func replacingField(_ raw: Data, _ index: Int, with bytes: Data) -> Data {
        let fields = try! PairingWire.splitFields(raw)
        var out = Data()
        for (offset, field) in fields.enumerated() {
            out += PairingWire.field(offset == index ? bytes : field)
        }
        return out
    }

    /// 去掉第 index 个字段，其余字段原样重拼。
    static func removingField(_ raw: Data, _ index: Int) -> Data {
        let fields = try! PairingWire.splitFields(raw)
        var out = Data()
        for (offset, field) in fields.enumerated() where offset != index {
            out += PairingWire.field(field)
        }
        return out
    }
}
