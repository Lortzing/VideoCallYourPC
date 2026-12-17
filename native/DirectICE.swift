import Foundation

// N04 直连 ICE 策略：原生纯逻辑，与 direct/ice-policy.js、test/ice-policy.js 等价。
// 只接受 host、srflx、prflx 候选，任何 TURN relay 候选一律拒绝。
// 每种失败都是固定错误，错误里不含输入，可以安全写进脱敏诊断。
// 纯逻辑：无 WebRTC、无网络、无 DNS、无持久化、无界面，不读任何文件。
// 仅依赖 Foundation，macOS 与 iOS 共用。

// MARK: - 固定错误

/// 失败原因。错误码与 direct/ice-policy.js 相同；没有关联值，所以不可能带上输入。
public enum DirectICEError: String, Error, Equatable, Sendable, CaseIterable {
    case invalidInput = "invalid-input"
    case tooLarge = "too-large"
    case lineBreak = "line-break"
    case invalidCharacter = "invalid-character"
    case invalidStructure = "invalid-structure"
    case relayNotAllowed = "relay-not-allowed"
    case typeNotAllowed = "type-not-allowed"
    case invalidField = "invalid-field"
    case duplicateAttribute = "duplicate-attribute"
    case unknownAttribute = "unknown-attribute"
    case invalidRemoteCandidates = "invalid-remote-candidates"
    case sdpTooLarge = "sdp-too-large"
    case tooManyCandidates = "too-many-candidates"
    case missingPairType = "missing-pair-type"
}

extension DirectICEError: CustomStringConvertible {
    public var code: String { rawValue }
    public var message: String { "ice-policy: " + rawValue }
    public var description: String { message }
}

// MARK: - 策略

public enum DirectICE {
    /// 已核验为直连的选中对：本地和远端候选的类型。
    public struct Pair: Equatable, Sendable {
        public let localType: String
        public let remoteType: String

        public init(localType: String, remoteType: String) {
            self.localType = localType
            self.remoteType = remoteType
        }
    }

    /// 单条候选全文的字节上限。
    public static let maxCandidateBytes = 1024
    /// 整份 SDP 的字节上限。
    public static let maxSDPBytes = 65536
    /// 一份 SDP 里候选的总数上限，与 public/connection.js 的 candidateLimit 相同。
    public static let maxSDPCandidates = 64
    /// 允许的候选类型；只有这三种，不含 relay。
    public static let directTypes: Set<String> = ["host", "srflx", "prflx"]

    private static let tcpTypes: Set<String> = ["active", "passive", "so"]
    private static let candidatePrefix = Array("candidate:".utf8)
    private static let sdpCandidatePrefix = Array("a=candidate:".utf8)
    private static let sdpRemoteCandidatesPrefix = Array("a=remote-candidates:".utf8)
    private static let candidateName = Array("candidate".utf8)
    private static let remoteCandidatesName = Array("remote-candidates".utf8)

    // MARK: 对外接口

    /// 严格检查一条候选全文。通过时返回候选类型，失败时抛出固定错误。
    @discardableResult
    public static func assertDirectCandidate(_ text: String?) throws -> String {
        try checkCandidate(text)
    }

    /// 严格检查整份 SDP：每条候选行和 remote-candidates 行都要合规，总数不超过上限。
    @discardableResult
    public static func assertDirectSDP(_ sdp: String?) throws -> Bool {
        _ = try countDirectSDP(sdp)
        return true
    }

    /// 检查连接最终选中对的本地和远端类型，先查本地。类型缺失、relay、未知类型都拒绝。
    @discardableResult
    public static func assertDirectPair(localType: String?, remoteType: String?) throws -> Bool {
        try checkSelectedType(localType)
        try checkSelectedType(remoteType)
        return true
    }

    /// 用本地和远端两条完整候选全文核验选中对，先查本地。
    /// 任一条不满足严格候选规则就按该规则拒绝，所以类型缺失、未知或 relay 一律拒绝。
    @discardableResult
    public static func assertDirectCandidatePair(local: String?, remote: String?) throws -> Pair {
        let localType = try checkCandidate(local)
        let remoteType = try checkCandidate(remote)
        try checkSelectedType(localType)
        try checkSelectedType(remoteType)
        return Pair(localType: localType, remoteType: remoteType)
    }

    // MARK: 候选

    // Only the local WebRTC engine can report a peer-reflexive path before
    // learning its base. Never use this for SDP or trickle from the network.
    static func sdkPair(local: String?, remote: String?) throws -> Pair {
        try Pair(localType:checkCandidate(local,fromSDK:true),
                 remoteType:checkCandidate(remote,fromSDK:true))
    }

    private static func checkCandidate(_ text: String?, fromSDK: Bool = false) throws -> String {
        guard let text, !text.isEmpty else { throw DirectICEError.invalidInput }
        let bytes = Array(text.utf8)
        guard bytes.count <= maxCandidateBytes else { throw DirectICEError.tooLarge }
        for scalar in text.unicodeScalars where isLineBreak(scalar.value) {
            throw DirectICEError.lineBreak
        }
        guard bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }) else { throw DirectICEError.invalidCharacter }

        let body = bytes.starts(with: candidatePrefix) ? bytes.dropFirst(candidatePrefix.count) : bytes[...]
        let tokens = body.split(separator: 0x20, omittingEmptySubsequences: false)
            .map { String(decoding: $0, as: UTF8.self) }
        guard tokens.count >= 8, (tokens.count - 6) % 2 == 0, !tokens.contains("") else {
            throw DirectICEError.invalidStructure
        }
        guard tokens[6] == "typ" else { throw DirectICEError.invalidStructure }

        let type = tokens[7]
        if equalsIgnoringASCIICase(type, "relay") { throw DirectICEError.relayNotAllowed }
        guard directTypes.contains(type) else { throw DirectICEError.typeNotAllowed }

        let foundation = tokens[0]
        let component = tokens[1]
        let transport = tokens[2]
        let priority = tokens[3]
        let address = tokens[4]
        let port = tokens[5]
        guard isICECharacter(foundation), foundation.utf8.count <= 32,
              isPositive(component, 256),
              transport == "udp" || transport == "tcp",
              isPositive(priority, 2_147_483_647),
              isAddress(address),
              isPositive(port, 65535) else {
            throw DirectICEError.invalidField
        }

        var seen: Set<String> = ["typ"]
        var index = 8
        while index < tokens.count {
            let key = tokens[index]
            let value = tokens[index + 1]
            if seen.contains(key) { throw DirectICEError.duplicateAttribute }
            seen.insert(key)
            switch key {
            case "raddr":
                guard isAddress(value) else { throw DirectICEError.invalidField }
            case "rport":
                guard isUnsigned(value, 65535) else { throw DirectICEError.invalidField }
            case "tcptype":
                guard tcpTypes.contains(value) else { throw DirectICEError.invalidField }
            case "generation":
                guard isUnsigned(value, 4_294_967_295) else { throw DirectICEError.invalidField }
            case "ufrag":
                guard isICECharacter(value), value.utf8.count >= 4, value.utf8.count <= 256 else {
                    throw DirectICEError.invalidField
                }
            case "network-id", "network-cost":
                guard isCanonicalDigits(value), value.utf8.count <= 16 else { throw DirectICEError.invalidField }
            default:
                throw DirectICEError.unknownAttribute
            }
            index += 2
        }

        // host 不带映射基址；srflx 和 prflx 必须同时带 raddr 和 rport。
        let hasBase = seen.contains("raddr")
        let hasBasePort = seen.contains("rport")
        if type == "host" {
            if hasBase || hasBasePort { throw DirectICEError.invalidField }
        } else if !(hasBase && hasBasePort) && !(fromSDK && type == "prflx" && !hasBase && !hasBasePort) {
            throw DirectICEError.invalidField
        }
        if seen.contains("tcptype"), transport != "tcp" { throw DirectICEError.invalidField }
        return type
    }

    // MARK: SDP

    /// 返回 SDP 里的候选总数（含 remote-candidates 的组数）；其他规则与 assertDirectSDP 相同。
    public static func countDirectSDP(_ sdp: String?) throws -> Int {
        guard let sdp, !sdp.isEmpty else { throw DirectICEError.invalidInput }
        let bytes = Array(sdp.utf8)
        guard bytes.count <= maxSDPBytes else { throw DirectICEError.sdpTooLarge }
        guard bytes.allSatisfy({ ($0 >= 0x20 && $0 <= 0x7e) || $0 == 0x0d || $0 == 0x0a }) else {
            throw DirectICEError.invalidCharacter
        }

        var total = 0
        for line in splitLines(bytes) {
            if matchesAttributeLine(line, name: candidateName) {
                guard line.starts(with: sdpCandidatePrefix) else { throw DirectICEError.invalidStructure }
                total += 1
                if total > maxSDPCandidates { throw DirectICEError.tooManyCandidates }
                _ = try checkCandidate(String(decoding: line.dropFirst(2), as: UTF8.self))
            } else if matchesAttributeLine(line, name: remoteCandidatesName) {
                guard line.starts(with: sdpRemoteCandidatesPrefix) else { throw DirectICEError.invalidStructure }
                total += try checkRemoteCandidates(String(decoding: line.dropFirst(sdpRemoteCandidatesPrefix.count), as: UTF8.self))
                if total > maxSDPCandidates { throw DirectICEError.tooManyCandidates }
            }
        }
        return total
    }

    /// 返回 remote-candidates 行里的候选组数。
    private static func checkRemoteCandidates(_ body: String) throws -> Int {
        let tokens = body.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        guard tokens.count % 3 == 0, !tokens.contains("") else {
            throw DirectICEError.invalidRemoteCandidates
        }
        var index = 0
        while index < tokens.count {
            guard isPositive(tokens[index], 256),
                  isAddress(tokens[index + 1]),
                  isPositive(tokens[index + 2], 65535) else {
                throw DirectICEError.invalidRemoteCandidates
            }
            index += 3
        }
        return tokens.count / 3
    }

    /// 宽松解析器可能当成候选行的写法：`^ *(?:a\s*=\s*)?<name>\s*:`，不分大小写。
    /// 行内只可能是可打印 ASCII，所以 `\s` 只剩空格。
    private static func matchesAttributeLine(_ line: [UInt8], name: [UInt8]) -> Bool {
        var index = 0
        while index < line.count, line[index] == 0x20 { index += 1 }
        if index < line.count, lowerASCII(line[index]) == 0x61 {
            var next = index + 1
            while next < line.count, line[next] == 0x20 { next += 1 }
            if next < line.count, line[next] == 0x3d {
                next += 1
                while next < line.count, line[next] == 0x20 { next += 1 }
                index = next
            }
        }
        guard line.count - index > name.count else { return false }
        for offset in 0..<name.count where lowerASCII(line[index + offset]) != name[offset] {
            return false
        }
        index += name.count
        while index < line.count, line[index] == 0x20 { index += 1 }
        return index < line.count && line[index] == 0x3a
    }

    /// 按 \r\n、\n、\r 切行；末尾的分隔符会多出一个空行，与 JS 的 split 相同。
    private static func splitLines(_ bytes: [UInt8]) -> [[UInt8]] {
        var lines: [[UInt8]] = []
        var current: [UInt8] = []
        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            if byte == 0x0d || byte == 0x0a {
                lines.append(current)
                current = []
                if byte == 0x0d, index + 1 < bytes.count, bytes[index + 1] == 0x0a { index += 1 }
            } else {
                current.append(byte)
            }
            index += 1
        }
        lines.append(current)
        return lines
    }

    // MARK: 选中对

    private static func checkSelectedType(_ type: String?) throws {
        guard let type, !type.isEmpty else { throw DirectICEError.missingPairType }
        if equalsIgnoringASCIICase(type, "relay") { throw DirectICEError.relayNotAllowed }
        guard directTypes.contains(type) else { throw DirectICEError.typeNotAllowed }
    }

    // MARK: 字符与数值

    private static func isLineBreak(_ scalar: UInt32) -> Bool {
        scalar == 0x0a || scalar == 0x0d || scalar == 0x0b || scalar == 0x0c
            || scalar == 0x85 || scalar == 0x2028 || scalar == 0x2029
    }

    private static func isDigit(_ byte: UInt8) -> Bool { byte >= 0x30 && byte <= 0x39 }

    private static func isAlphaNumeric(_ byte: UInt8) -> Bool {
        isDigit(byte) || (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a)
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        isDigit(byte) || (byte >= 0x41 && byte <= 0x46) || (byte >= 0x61 && byte <= 0x66)
    }

    private static func lowerASCII(_ byte: UInt8) -> UInt8 {
        (byte >= 0x41 && byte <= 0x5a) ? byte + 0x20 : byte
    }

    private static func equalsIgnoringASCIICase(_ value: String, _ lowercased: String) -> Bool {
        let bytes = Array(value.utf8)
        let expected = Array(lowercased.utf8)
        guard bytes.count == expected.count else { return false }
        for index in 0..<bytes.count where lowerASCII(bytes[index]) != expected[index] {
            return false
        }
        return true
    }

    /// 只含 ASCII 数字，无前导零（单独的 "0" 除外）。
    private static func isCanonicalDigits(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, bytes.allSatisfy(isDigit) else { return false }
        return bytes.count == 1 || bytes[0] != 0x30
    }

    /// 规范十进制，位数不超过上限的位数且数值不超过上限。
    private static func isUnsigned(_ value: String, _ max: UInt64) -> Bool {
        let bytes = Array(value.utf8)
        guard isCanonicalDigits(value), bytes.count <= String(max).utf8.count else { return false }
        var number: UInt64 = 0
        for byte in bytes { number = number * 10 + UInt64(byte - 0x30) }
        return number <= max
    }

    private static func isPositive(_ value: String, _ max: UInt64) -> Bool {
        value != "0" && isUnsigned(value, max)
    }

    private static func isICECharacter(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty else { return false }
        return bytes.allSatisfy { isAlphaNumeric($0) || $0 == 0x2b || $0 == 0x2f }
    }

    // MARK: 地址

    /// IPv4、IPv6（不带 zone id）或全限定域名。只看起来像 IP 的写法一律拒绝，不会退回去当域名。
    private static func isAddress(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        if bytes.count > 253 { return false }
        if bytes.contains(0x3a) {
            return !bytes.contains(0x25) && isIPv6(bytes)
        }
        let labels = bytes.split(separator: 0x2e, omittingEmptySubsequences: false).map(Array.init)
        if labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy(isDigit) }) {
            return isIPv4(bytes)
        }
        guard labels.count > 1, let last = labels.last, !(!last.isEmpty && last.allSatisfy(isDigit)) else {
            return false
        }
        return labels.allSatisfy(isLabel)
    }

    /// `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?`
    private static func isLabel(_ bytes: [UInt8]) -> Bool {
        guard !bytes.isEmpty, bytes.count <= 63,
              isAlphaNumeric(bytes[0]), isAlphaNumeric(bytes[bytes.count - 1]) else { return false }
        return bytes.dropFirst().dropLast().allSatisfy { isAlphaNumeric($0) || $0 == 0x2d }
    }

    /// 四段十进制，每段 1 到 3 位、无前导零、不超过 255。
    private static func isIPv4(_ bytes: [UInt8]) -> Bool {
        let parts = bytes.split(separator: 0x2e, omittingEmptySubsequences: false).map(Array.init)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard !part.isEmpty, part.count <= 3, part.allSatisfy(isDigit) else { return false }
            if part.count > 1, part[0] == 0x30 { return false }
            var number = 0
            for byte in part { number = number * 10 + Int(byte - 0x30) }
            return number <= 255
        }
    }

    /// 严格 IPv6 文本形式：恰好 8 组，或含一个 `::` 且其余各组不足 8 组；
    /// 末尾可以带一段 IPv4，十六进制不分大小写。
    private static func isIPv6(_ bytes: [UInt8]) -> Bool {
        let parts = bytes.split(separator: 0x3a, omittingEmptySubsequences: false).map(Array.init)
        var firstEmpty = -1
        var lastEmpty = -1
        var empties = 0
        var groups = 0
        for (index, part) in parts.enumerated() {
            if part.isEmpty {
                if firstEmpty < 0 { firstEmpty = index }
                lastEmpty = index
                empties += 1
                continue
            }
            if part.contains(0x2e) {
                guard index == parts.count - 1, isIPv4(part) else { return false }
                groups += 2
            } else {
                guard part.count <= 4, part.allSatisfy(isHexDigit) else { return false }
                groups += 1
            }
        }
        if empties == 0 { return groups == 8 }
        // 空段只能连成一段。
        guard lastEmpty - firstEmpty + 1 == empties else { return false }
        let atStart = firstEmpty == 0
        let atEnd = lastEmpty == parts.count - 1
        if atStart && atEnd { return empties == 3 && groups == 0 }
        if atStart || atEnd {
            guard empties == 2 else { return false }
        } else {
            guard empties == 1 else { return false }
        }
        return groups < 8
    }
}
