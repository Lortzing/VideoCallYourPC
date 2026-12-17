import Foundation
import CryptoKit

// P04 原生配对 v2 的字节层：消息编解码、签名输入、验签、承诺、链头和六位核对码。
// 规范实现是 direct/pairing.js，字节契约见 PAIRING.md；这里只做字节层，不含握手状态机，
// 不保存、不联网、不访问钥匙串，也不生成随机数。状态机下一步按 receive() 的顺序调用这里的函数。
//
// 编码：field(v) = uint32be(byteLength(v)) || v，字段按固定顺序拼接，没有分隔符。
// signingInput = field("vcdirect-pair/2") || field(protocol) || field(pairing) || field(role)
//             || field(step) || field(key) || field(commitment) || [field(nonce)] || field(previous)
// 原生消息 = signingInput || field(signature)，总长上限 1024 字节。
// 承诺     = SHA256(field("vcdirect-pair-commit/2") || field(protocol) || field(pairing)
//                   || field(role) || field(key) || field(nonce))
// 链头     = SHA256(field(旧头) || field(signingInput))，头 0 为 32 个零字节；不包含签名字节。
// 核对码   = SHA256(field("vcdirect-pair-check/2") || field(protocol) || field(pairing)
//                   || field("mac") || field(macKey) || field("phone") || field(phoneKey)
//                   || field(macCommitment) || field(phoneCommitment)
//                   || field(macNonce) || field(phoneNonce) || field(reveal 之后的链头))
//            前四字节按 uint32be 读出，模 1000000，补零到六位十进制。
//
// 错误是固定枚举，不携带任何输入内容。读取时先核对长度与剩余字节数，再拒绝尾随、截断和不合法组合。
// 只依赖 Foundation、CryptoKit 和 native/DeviceKey.swift 的 DeviceKeyPublic。

// MARK: - 错误

public enum PairingWireError: Error, Equatable, Sendable {
    /// 结构、长度、字段组合、编码、尾随或截断不合法。
    case invalidMessage
    /// 承诺、链头或核对码的入参不合法。
    case invalidInput
    /// 消息协议不是 vcdirect-pairing/2。参考实现先验签再判协议，调用方应先调用 verify。
    case unsupportedProtocol
}

// MARK: - 角色与步骤

public enum PairingRole: String, Sendable, Equatable, CaseIterable {
    case mac
    case phone
}

public enum PairingStep: String, Sendable, Equatable, CaseIterable {
    case invite
    case offer
    case answer
    case reveal
    case accept
    case reject

    /// 只有 answer（Mac 揭示）和 reveal（手机揭示）带 nonce。
    public var carriesNonce: Bool { self == .answer || self == .reveal }
}

// MARK: - 消息

/// 一条配对消息。字节字段在构造时复制，调用方之后改动原数据不会影响消息。
/// 不带 signature 构造的是待签名消息：可以取 signingInput，不能编码或通过验签。
public struct PairingMessage: Sendable, Equatable {
    public let protocolName: String
    public let role: PairingRole
    public let step: PairingStep
    public let pairing: String
    public let key: DeviceKeyPublic
    public let commitment: Data
    public let nonce: Data?
    public let previous: Data
    public let signature: Data

    /// 待签名消息。
    public init(protocolName: String, role: PairingRole, step: PairingStep, pairing: String,
                key: DeviceKeyPublic, commitment: Data, nonce: Data? = nil, previous: Data) throws {
        try Self.validate(protocolName: protocolName, step: step, pairing: pairing,
                          commitment: commitment, nonce: nonce, previous: previous)
        self.protocolName = protocolName
        self.role = role
        self.step = step
        self.pairing = pairing
        self.key = key
        self.commitment = Data(commitment)
        self.nonce = nonce.map { Data($0) }
        self.previous = Data(previous)
        self.signature = Data()
    }

    /// 带签名的消息；signature 为 SHA256withECDSA 的 DER 编码，8–72 字节。
    public init(protocolName: String, role: PairingRole, step: PairingStep, pairing: String,
                key: DeviceKeyPublic, commitment: Data, nonce: Data? = nil, previous: Data,
                signature: Data) throws {
        try Self.validate(protocolName: protocolName, step: step, pairing: pairing,
                          commitment: commitment, nonce: nonce, previous: previous)
        guard (PairingWire.minSignatureBytes...PairingWire.maxSignatureBytes).contains(signature.count)
        else { throw PairingWireError.invalidMessage }
        self.protocolName = protocolName
        self.role = role
        self.step = step
        self.pairing = pairing
        self.key = key
        self.commitment = Data(commitment)
        self.nonce = nonce.map { Data($0) }
        self.previous = Data(previous)
        self.signature = Data(signature)
    }

    /// 返回换上签名的同内容消息。
    public func signed(with signature: Data) throws -> PairingMessage {
        try PairingMessage(protocolName: protocolName, role: role, step: step, pairing: pairing,
                           key: key, commitment: commitment, nonce: nonce, previous: previous,
                           signature: signature)
    }

    private static func validate(protocolName: String, step: PairingStep, pairing: String,
                                 commitment: Data, nonce: Data?, previous: Data) throws {
        guard PairingWire.isValidID(protocolName, maxBytes: PairingWire.maxProtocolBytes),
              PairingWire.isValidID(pairing, maxBytes: PairingWire.maxPairingIDBytes),
              commitment.count == PairingWire.nonceBytes,
              previous.count == PairingWire.nonceBytes,
              step.carriesNonce ? nonce?.count == PairingWire.nonceBytes : nonce == nil
        else { throw PairingWireError.invalidMessage }
    }
}

// MARK: - 字节层

public enum PairingWire {
    public static let protocolName = "vcdirect-pairing/2"
    public static let signLabel = "vcdirect-pair/2"
    public static let commitLabel = "vcdirect-pair-commit/2"
    public static let checkLabel = "vcdirect-pair-check/2"

    public static let maxPairingIDBytes = 128
    public static let maxProtocolBytes = 64
    public static let nonceBytes = 32
    public static let minSignatureBytes = 8
    public static let maxSignatureBytes = 72
    public static let maxMessageBytes = 1024
    public static let maxTranscriptInputBytes = 1 << 20
    public static let checkCodeDigits = 6

    /// 链头 0：32 个零字节。
    public static let zeroHead = Data(repeating: 0, count: nonceBytes)

    // MARK: 字段

    /// field(v)：四字节无符号大端字节数后跟原始字节。
    public static func field(_ bytes: Data) -> Data {
        var out = Data()
        out.reserveCapacity(4 + bytes.count)
        let length = UInt32(truncatingIfNeeded: bytes.count)
        out.append(UInt8(truncatingIfNeeded: length >> 24))
        out.append(UInt8(truncatingIfNeeded: length >> 16))
        out.append(UInt8(truncatingIfNeeded: length >> 8))
        out.append(UInt8(truncatingIfNeeded: length))
        out.append(bytes)
        return out
    }

    /// ID 与协议：非空、UTF-8 严格合法、字节数不超过上限。
    /// 字符串按严格 UTF-8 解码后再编码回同样的字节，保证编码是一一对应的。
    public static func isValidID(_ value: String, maxBytes: Int) -> Bool {
        let bytes = Data(value.utf8)
        return !bytes.isEmpty && bytes.count <= maxBytes
    }

    // MARK: 编码与解码

    /// 消息的规范字节，不含签名。链头只覆盖这一段。
    public static func signingInput(of message: PairingMessage) -> Data {
        var out = Data()
        out.reserveCapacity(maxMessageBytes)
        out.append(field(Data(signLabel.utf8)))
        out.append(field(Data(message.protocolName.utf8)))
        out.append(field(Data(message.pairing.utf8)))
        out.append(field(Data(message.role.rawValue.utf8)))
        out.append(field(Data(message.step.rawValue.utf8)))
        out.append(field(message.key.x963))
        out.append(field(message.commitment))
        if let nonce = message.nonce { out.append(field(nonce)) }
        out.append(field(message.previous))
        return out
    }

    /// 完整原生消息：signingInput 后接 field(signature)。
    public static func encode(_ message: PairingMessage) throws -> Data {
        let signature = field(message.signature)
        let input = signingInput(of: message)
        guard !message.signature.isEmpty, input.count + signature.count <= maxMessageBytes
        else { throw PairingWireError.invalidMessage }
        return input + signature
    }

    /// 严格解码一条完整原生消息。先看总长，再逐字段核对剩余字节数，最后要求没有尾随字节。
    public static func decode(_ data: Data) throws -> PairingMessage {
        guard data.count <= maxMessageBytes else { throw PairingWireError.invalidMessage }
        var cursor = FieldCursor(data)
        guard try cursor.field() == Data(signLabel.utf8) else { throw PairingWireError.invalidMessage }
        let protocolName = try text(cursor.field(), maxBytes: maxProtocolBytes)
        let pairing = try text(cursor.field(), maxBytes: maxPairingIDBytes)
        let role = try role(cursor.field())
        let step = try step(cursor.field())
        let keyBytes = try cursor.field()
        guard let key = DeviceKeyPublic(x963: keyBytes) else { throw PairingWireError.invalidMessage }
        let commitment = try fixed(cursor.field())
        let nonce = step.carriesNonce ? try fixed(cursor.field()) : nil
        let previous = try fixed(cursor.field())
        let signature = try cursor.field()
        guard (minSignatureBytes...maxSignatureBytes).contains(signature.count),
              cursor.atEnd else { throw PairingWireError.invalidMessage }
        return try PairingMessage(protocolName: protocolName, role: role, step: step, pairing: pairing,
                                  key: key, commitment: commitment, nonce: nonce, previous: previous,
                                  signature: signature)
    }

    /// 传输或测试流的外层：field(完整原生消息)。
    public static func wrap(_ message: PairingMessage) throws -> Data {
        field(try encode(message))
    }

    /// 取出唯一的外层字段，拒绝截断和尾随。
    public static func unwrap(_ data: Data) throws -> Data {
        var cursor = FieldCursor(data)
        let inner = try cursor.field()
        guard cursor.atEnd else { throw PairingWireError.invalidMessage }
        return inner
    }

    /// 把一段字节拆成连续的字段；截断或尾随都拒绝，空输入得到空数组。
    public static func splitFields(_ data: Data) throws -> [Data] {
        var cursor = FieldCursor(data)
        var fields: [Data] = []
        while !cursor.atEnd { fields.append(try cursor.field()) }
        return fields
    }

    // MARK: 验签

    /// 用消息里声明的公钥验证消息自己的签名。签名覆盖 role，所以角色不能被改写。
    /// 这只是"这条消息由这个 key 签署"；key 是否为已绑定的对端由状态机判断。
    public static func verify(_ message: PairingMessage) -> Bool {
        message.key.verify(message.signature, for: signingInput(of: message))
    }

    /// 协议版本必须正好是 vcdirect-pairing/2，不允许回退。
    public static func requireProtocol(_ message: PairingMessage) throws {
        guard message.protocolName == protocolName else { throw PairingWireError.unsupportedProtocol }
    }

    // MARK: 派生

    /// 一方的挑战承诺，绑定到所属的握手。
    public static func commitment(protocolName: String, pairing: String, role: PairingRole,
                                  key: DeviceKeyPublic, nonce: Data) throws -> Data {
        guard isValidID(protocolName, maxBytes: maxProtocolBytes),
              isValidID(pairing, maxBytes: maxPairingIDBytes),
              nonce.count == nonceBytes else { throw PairingWireError.invalidInput }
        var preimage = Data()
        preimage.reserveCapacity(256)
        preimage.append(field(Data(commitLabel.utf8)))
        preimage.append(field(Data(protocolName.utf8)))
        preimage.append(field(Data(pairing.utf8)))
        preimage.append(field(Data(role.rawValue.utf8)))
        preimage.append(field(key.x963))
        preimage.append(field(nonce))
        return Data(SHA256.hash(data: preimage))
    }

    /// 一条消息之后的链头，只覆盖它的 signingInput。
    public static func transcript(previous: Data, signingInput: Data) throws -> Data {
        guard previous.count == nonceBytes,
              (1...maxTranscriptInputBytes).contains(signingInput.count)
        else { throw PairingWireError.invalidInput }
        return Data(SHA256.hash(data: field(previous) + field(signingInput)))
    }

    /// 完整握手内容的六位核对码。只是用于显示和比对的令牌，不是密钥。
    public static func checkCode(protocolName: String, pairing: String,
                                 macKey: DeviceKeyPublic, phoneKey: DeviceKeyPublic,
                                 macCommitment: Data, phoneCommitment: Data,
                                 macNonce: Data, phoneNonce: Data, transcript: Data) throws -> String {
        guard isValidID(protocolName, maxBytes: maxProtocolBytes),
              isValidID(pairing, maxBytes: maxPairingIDBytes),
              macKey.x963 != phoneKey.x963,
              macCommitment.count == nonceBytes, phoneCommitment.count == nonceBytes,
              macNonce.count == nonceBytes, phoneNonce.count == nonceBytes,
              transcript.count == nonceBytes else { throw PairingWireError.invalidInput }
        var preimage = Data()
        preimage.reserveCapacity(512)
        preimage.append(field(Data(checkLabel.utf8)))
        preimage.append(field(Data(protocolName.utf8)))
        preimage.append(field(Data(pairing.utf8)))
        preimage.append(field(Data(PairingRole.mac.rawValue.utf8)))
        preimage.append(field(macKey.x963))
        preimage.append(field(Data(PairingRole.phone.rawValue.utf8)))
        preimage.append(field(phoneKey.x963))
        preimage.append(field(macCommitment))
        preimage.append(field(phoneCommitment))
        preimage.append(field(macNonce))
        preimage.append(field(phoneNonce))
        preimage.append(field(transcript))
        let digest = Array(SHA256.hash(data: preimage))
        let value = (UInt32(digest[0]) << 24 | UInt32(digest[1]) << 16
            | UInt32(digest[2]) << 8 | UInt32(digest[3])) % 1_000_000
        let digits = String(value)
        return String(repeating: "0", count: checkCodeDigits - digits.count) + digits
    }

    /// 取 signingInput 交给签名方（钥匙串里的私钥），返回带上签名的消息。
    public static func sign(_ message: PairingMessage, by signer: (Data) throws -> Data) throws -> PairingMessage {
        try message.signed(with: try signer(signingInput(of: message)))
    }

    // MARK: 读取辅助

    private static func text(_ bytes: Data, maxBytes: Int) throws -> String {
        guard !bytes.isEmpty, bytes.count <= maxBytes,
              let value = String(data: bytes, encoding: .utf8),
              Data(value.utf8) == bytes else { throw PairingWireError.invalidMessage }
        return value
    }

    private static func role(_ bytes: Data) throws -> PairingRole {
        guard let value = String(data: bytes, encoding: .utf8), let role = PairingRole(rawValue: value)
        else { throw PairingWireError.invalidMessage }
        return role
    }

    private static func step(_ bytes: Data) throws -> PairingStep {
        guard let value = String(data: bytes, encoding: .utf8), let step = PairingStep(rawValue: value)
        else { throw PairingWireError.invalidMessage }
        return step
    }

    private static func fixed(_ bytes: Data) throws -> Data {
        guard bytes.count == nonceBytes else { throw PairingWireError.invalidMessage }
        return bytes
    }
}

// MARK: - 字段游标

/// 逐字段读取。每次先核对剩余字节数，再切片，不按声明的长度分配内存。
private struct FieldCursor {
    private let data: Data
    private var index: Int

    init(_ data: Data) {
        self.data = data
        self.index = data.startIndex
    }

    var atEnd: Bool { index == data.endIndex }

    mutating func field() throws -> Data {
        let remaining = data.endIndex - index
        guard remaining >= 4 else { throw PairingWireError.invalidMessage }
        let start = index
        let length = Int(data[start]) << 24 | Int(data[start + 1]) << 16
            | Int(data[start + 2]) << 8 | Int(data[start + 3])
        guard length <= remaining - 4 else { throw PairingWireError.invalidMessage }
        index = start + 4 + length
        return data.subdata(in: (start + 4)..<index)
    }
}
