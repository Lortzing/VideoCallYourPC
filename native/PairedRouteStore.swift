import Foundation
import CryptoKit
import Network

// 已登记路由的私有本地记录。与 TrustedPeers 分文件：这里只记"哪个对端、在哪个端点上、登记到了哪条路由"，
// 不保存挑战、凭据、签名或原始地址。每条记录同时绑定本机公钥指纹、对端指纹、精确配对时间、端点和路由。
//
// - 保存和读取都重新加载本机身份并核对已固定公钥，再在可信记录里重新核对对端（未撤销、指纹一致、配对时间一致）。
//   换钥、重配、撤销、忘记都会在这一步失败，不会返回旧路由。
// - 端点按规范化后的 HTTPS /v1 文本比较；读取时传入的端点与记录不同就不返回。
//   主机只做小写：保留末尾点，IPv6 去掉 Foundation 给出的方括号后原样加回一对、保留原分组，不改写地址。
//   歧义写法和含百分号的主机拒绝：不带方括号的 IPv6、不是点分四段的纯数字主机、非 ASCII。
//   整段端点限可打印 ASCII，最长 2048 字节。保存前回读核对，不会写入读不回来的文本。
// - 文件损坏一律拒绝读取和保存，只有显式的全部清除可以清空它。
//   端点不是规范形式的记录（早期版本可能写入的无效端点）保留在文件里，但永远不会与任何读取请求匹配，也不影响同文件的其他记录。
// - 编码长度在写盘前校验：超过文件上限或字段宽度就拒绝，旧文件不变。
// - 每次写入都在存储门内先读最新文件再改再写，实例不保留内存状态，旧实例不会覆盖别的实例写下的新记录。
// - 写入由私有目录文件后端原子完成；写完复读，不一致则报并发修改。
// - 错误是固定枚举，不携带路由、端点、指纹或记录内容。
// 仅依赖 Foundation、CryptoKit、DeviceKey.swift、TrustedPeers.swift、Presence.swift、RendezvousClient.swift。

/// 固定失败原因。
enum PairedRouteError: Error, Equatable, Sendable {
    /// 路由、对端 id、指纹或配对时间不合规。
    case invalidInput
    /// 端点不是 HTTPS /v1。
    case invalidEndpoint
    /// 本机身份或可信记录核对失败。
    case identity(PresenceError)
    /// 目录、文件、损坏或并发修改。
    case storage(TrustedPeerError)
    /// 编码后的记录超过文件上限或字段宽度。写盘之前拒绝，旧文件不变。
    case tooLarge
}

/// 一条已登记路由。
struct PairedRoute: Sendable, Equatable {
    /// 本机公钥指纹。
    let localFingerprint: Data
    /// 对端在可信记录里的 id。
    let peerID: String
    /// 对端公钥指纹。
    let peerFingerprint: Data
    /// 可信记录里的精确配对时间。
    let pairedAtMs: Int64
    /// 规范化后的 HTTPS /v1 端点。
    let endpoint: String
    /// 64 个小写十六进制字符。
    let route: String
}

final class PairedRouteStore: @unchecked Sendable {
    static let defaultFileName = "paired-routes.bin"
    /// 规范化端点的最长字节数。
    static let maxEndpointBytes = 2048
    /// 一个对端一条记录，总数不超过可信记录本身的设备上限。
    static let maxRecords = TrustedPeerStore.maxPeers

    private let storage: any TrustedPeerStorage
    private let signer: PresenceSigner
    private let nowMs: @Sendable () -> Int64

    /// - Parameters:
    ///   - storage: 私有目录文件后端；与可信记录用不同的文件名。
    ///   - signer: 现有 PresenceSigner。已固定的本机公钥和可信记录都来自它。
    ///   - nowMs: 注入的当前时间，毫秒。
    init(storage: any TrustedPeerStorage, signer: PresenceSigner,
         nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.storage = storage
        self.signer = signer
        self.nowMs = nowMs
    }

    convenience init(directory: URL, fileName: String = PairedRouteStore.defaultFileName,
                     signer: PresenceSigner,
                     nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) throws {
        self.init(storage: try PrivateFileTrustedPeerStorage(directory: directory, fileName: fileName),
                  signer: signer, nowMs: nowMs)
    }

    // MARK: 操作

    /// 记下这条路由。同一对端只保留一条：新记录覆盖旧记录，包括换钥、重配或换端点之后。
    @discardableResult
    func save(peerID: String, peerFingerprint: Data, pairedAtMs: Int64, endpoint: URL, route: String) throws
        -> PairedRoute {
        let request = try Self.request(peerID: peerID, peerFingerprint: peerFingerprint,
                                       pairedAtMs: pairedAtMs, endpoint: endpoint)
        guard PresenceRules.isValidSession(route) else { throw PairedRouteError.invalidInput }
        let record = PairedRoute(localFingerprint: try identity(request), peerID: request.peerID,
                                 peerFingerprint: request.peerFingerprint, pairedAtMs: request.pairedAtMs,
                                 endpoint: request.endpoint, route: route)
        return try update { records in
            var next = records
            if let index = next.firstIndex(where: { $0.peerID == record.peerID }) {
                next[index] = record
            } else {
                guard next.count < Self.maxRecords else {
                    throw PairedRouteError.storage(.peerLimitReached)
                }
                next.append(record)
            }
            return (next, record)
        }
    }

    /// 取出这个对端在当前配对代次和当前端点上的路由；没有就返回 nil。
    /// 本机身份、可信记录或文件有任何问题都抛错，不会退回旧路由。
    func route(peerID: String, peerFingerprint: Data, pairedAtMs: Int64, endpoint: URL) throws -> String? {
        let request = try Self.request(peerID: peerID, peerFingerprint: peerFingerprint,
                                       pairedAtMs: pairedAtMs, endpoint: endpoint)
        let local = try identity(request)
        return try update { records in
            guard let record = records.first(where: { $0.peerID == request.peerID }),
                  record.localFingerprint == local, record.peerFingerprint == request.peerFingerprint,
                  record.pairedAtMs == request.pairedAtMs, record.endpoint == request.endpoint
            else { return (records, nil) }
            return (records, record.route)
        }
    }

    /// 按对端清除。返回是否确有记录被清除。文件损坏时拒绝。
    @discardableResult
    func clear(peerID: String) throws -> Bool {
        guard TrustedPeerRules.isValidPeerID(peerID) else { throw PairedRouteError.invalidInput }
        return try update { records in
            let next = records.filter { $0.peerID != peerID }
            return (next, next.count != records.count)
        }
    }

    /// 全部清除。没有记录时不动文件；文件损坏时也清空成合法的空记录。
    func clearAll() throws {
        try storage.gate.withLock {
            let current = try loaded()
            guard let current else { return }
            if let records = try? PairedRouteCodec.decode(current), records.isEmpty { return }
            try write(PairedRouteCodec.encode([]))
        }
    }

    // MARK: 内部

    private struct Request {
        let peerID: String
        let peerFingerprint: Data
        let pairedAtMs: Int64
        let endpoint: String
    }

    private static func request(peerID: String, peerFingerprint: Data, pairedAtMs: Int64,
                                endpoint: URL) throws -> Request {
        guard TrustedPeerRules.isValidPeerID(peerID),
              peerFingerprint.count == DeviceKeyPublic.fingerprintLength,
              TrustedPeerRules.isValidTimeMs(pairedAtMs)
        else { throw PairedRouteError.invalidInput }
        return Request(peerID: peerID, peerFingerprint: peerFingerprint, pairedAtMs: pairedAtMs,
                       endpoint: try canonicalEndpoint(endpoint))
    }

    /// 规范化端点：HTTPS、主机小写、默认端口省略、路径固定 /v1。读取和保存用同一个结果比较。
    /// 规范化后的文本必须能被同一规则原样读回，否则拒绝，保证不会保存读不回来的端点。
    static func canonicalEndpoint(_ endpoint: URL) throws -> String {
        guard RendezvousClient.isValidEndpoint(endpoint, testLoopbackPort: nil),
              let components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)
        else { throw PairedRouteError.invalidEndpoint }
        let text = try canonicalText(components, absolute: endpoint.absoluteString)
        guard let url = URL(string: text), let again = URLComponents(url: url, resolvingAgainstBaseURL: false),
              (try? canonicalText(again, absolute: text)) == text
        else { throw PairedRouteError.invalidEndpoint }
        return text
    }

    private static func canonicalText(_ components: URLComponents, absolute: String) throws -> String {
        // 端口写成一个冒号却没有数字：歧义，拒绝。
        guard components.scheme?.lowercased() == "https",
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.percentEncodedPath == RendezvousRules.path,
              let encodedHost = components.percentEncodedHost, let host = components.host, !host.isEmpty,
              !encodedHost.contains("%"), !host.contains("%"),
              let name = canonicalHost(host),
              components.port.map({ (1...65535).contains($0) }) ?? true,
              let authority = absolute.components(separatedBy: "://").dropFirst().first?
                  .components(separatedBy: "/").first,
              !authority.hasSuffix(":")
        else { throw PairedRouteError.invalidEndpoint }
        let text: String
        if let port = components.port, port != 443 {
            text = "https://\(name):\(port)/v1"
        } else {
            text = "https://\(name)/v1"
        }
        let bytes = text.utf8
        guard bytes.count <= maxEndpointBytes, bytes.allSatisfy({ (0x21...0x7e).contains($0) }) else {
            throw PairedRouteError.invalidEndpoint
        }
        return text
    }

    /// 主机只做小写，其余保留原文。Foundation 给出的 IPv6 主机带方括号：去掉后原样加回一对，分组不变。
    /// 拒绝：含百分号、非 ASCII 或不可打印字符、不带方括号的 IPv6、不是点分四段的纯数字主机。
    private static func canonicalHost(_ host: String) -> String? {
        let lower = host.lowercased()
        guard !lower.isEmpty, lower.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }), !lower.contains("%") else {
            return nil
        }
        if lower.hasPrefix("[") || lower.hasSuffix("]") {
            guard lower.hasPrefix("["), lower.hasSuffix("]") else { return nil }
            let inner = String(lower.dropFirst().dropLast())
            guard !inner.contains("["), !inner.contains("]"), IPv6Address(inner) != nil else { return nil }
            return "[" + inner + "]"
        }
        guard !lower.contains(":") else { return nil }
        let labels = lower.split(separator: ".", omittingEmptySubsequences: false)
        if labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ $0.isASCII && $0.isNumber }) }) {
            // 只认点分四段的规范写法：系统解析器接受的 127.1、2130706433 之类在这里拒绝。
            guard labels.count == 4, let address = IPv4Address(lower),
                  address.rawValue.map(String.init).joined(separator: ".") == lower
            else { return nil }
        }
        return lower
    }

    /// 重新加载本机身份、核对已固定公钥，并在可信记录里重新核对对端。返回已固定的本机指纹。
    private func identity(_ request: Request) throws -> Data {
        let now = nowMs()
        guard TrustedPeerRules.isValidTimeMs(now) else { throw PairedRouteError.identity(.clockAnomaly) }
        do {
            _ = try signer.checkedPair(peerID: request.peerID, fingerprint: request.peerFingerprint,
                                       pairedAtMs: request.pairedAtMs, nowMs: now)
        } catch let error as PresenceError {
            throw PairedRouteError.identity(error)
        }
        return signer.localKey.fingerprint
    }

    private func loaded() throws -> Data? {
        do { return try storage.load() }
        catch let error as TrustedPeerError { throw PairedRouteError.storage(error) }
        catch { throw PairedRouteError.storage(.corruptStore) }
    }

    /// 存储门内：读最新记录，交给 body 修改；有变化才原子写入并复读确认。
    private func update<T>(_ body: ([PairedRoute]) throws -> ([PairedRoute], T)) throws -> T {
        try storage.gate.withLock {
            let current = try loaded()
            let records: [PairedRoute]
            do {
                records = try current.map { try PairedRouteCodec.decode($0) } ?? []
            } catch let error as TrustedPeerError {
                throw PairedRouteError.storage(error)
            } catch {
                throw PairedRouteError.storage(.corruptStore)
            }
            let (next, result) = try body(records)
            guard next != records else { return result }
            try write(PairedRouteCodec.encode(next))
            return result
        }
    }

    private func write(_ data: Data) throws {
        do {
            try storage.save(data)
            guard try storage.load() == data else {
                throw PairedRouteError.storage(.concurrentModification)
            }
        } catch let error as PairedRouteError {
            throw error
        } catch let error as TrustedPeerError {
            // 写入失败时旧文件保持原样。
            throw PairedRouteError.storage(error)
        } catch {
            throw PairedRouteError.storage(.storageFailure(0))
        }
    }
}

// MARK: - 记录文件

/// 记录文件的编码。魔数、版本、条数、记录、整体 SHA-256；任何多余、缺失或不合法都算损坏。
enum PairedRouteCodec {
    static let magic = Array("vcypc-routes/1".utf8)
    /// 文件上限与存储后端的读取上限相同（64 KiB）。64 条常规记录放得下；
    /// 放不下时 encode 抛 tooLarge，写盘之前就被拒绝，旧文件不变。
    static let maxBytes = TrustedPeerCodec.maxBytes
    static let fingerprintBytes = DeviceKeyPublic.fingerprintLength
    static let routeBytes = PresenceRules.sessionLength
    static let maxRecords = PairedRouteStore.maxRecords

    /// 字段放不进它的宽度，或整份文件超过上限，都在这里拒绝；调用方在写盘之前拿到错误。
    static func encode(_ records: [PairedRoute]) throws -> Data {
        guard records.count <= maxRecords else { throw PairedRouteError.tooLarge }
        var body = Data(magic)
        body.append(be(UInt64(records.count), 4))
        for record in records.sorted(by: { $0.peerID < $1.peerID }) {
            let peerID = Data(record.peerID.utf8)
            let endpoint = Data(record.endpoint.utf8)
            let route = Data(record.route.utf8)
            guard record.localFingerprint.count == fingerprintBytes,
                  record.peerFingerprint.count == fingerprintBytes,
                  peerID.count <= 0xffff, endpoint.count <= 0xffff, route.count <= 0xff
            else { throw PairedRouteError.tooLarge }
            body.append(record.localFingerprint)
            body.append(record.peerFingerprint)
            body.append(be(UInt64(bitPattern: record.pairedAtMs), 8))
            body.append(be(UInt64(peerID.count), 2))
            body.append(peerID)
            body.append(be(UInt64(endpoint.count), 2))
            body.append(endpoint)
            body.append(be(UInt64(route.count), 1))
            body.append(route)
        }
        guard body.count + 32 <= maxBytes else { throw PairedRouteError.tooLarge }
        var out = body
        out.append(Data(SHA256.hash(data: body)))
        return out
    }

    static func decode(_ data: Data) throws -> [PairedRoute] {
        let bytes = Array(data)
        guard bytes.count <= maxBytes, bytes.count >= magic.count + 4 + 32,
              bytes.prefix(magic.count).elementsEqual(magic),
              Data(bytes.suffix(32)) == Data(SHA256.hash(data: Data(bytes.prefix(bytes.count - 32))))
        else { throw TrustedPeerError.corruptStore }

        var reader = Reader(bytes: bytes, index: magic.count, end: bytes.count - 32)
        let count = try reader.number(4)
        guard count <= maxRecords else { throw TrustedPeerError.corruptStore }
        var records: [PairedRoute] = []
        var seen = Set<String>()
        for _ in 0..<count {
            let local = Data(try reader.take(fingerprintBytes))
            let peer = Data(try reader.take(fingerprintBytes))
            let pairedAt = try reader.number(8)
            let peerID = try reader.text(2)
            let endpoint = try reader.text(2)
            let route = try reader.text(1)
            guard pairedAt <= UInt64(Int64.max),
                  TrustedPeerRules.isValidTimeMs(Int64(bitPattern: pairedAt)),
                  TrustedPeerRules.isValidPeerID(peerID), seen.insert(peerID).inserted,
                  endpoint.utf8.count <= PairedRouteStore.maxEndpointBytes,
                  endpoint.utf8.allSatisfy({ (0x21...0x7e).contains($0) }),
                  PresenceRules.isValidSession(route)
            else { throw TrustedPeerError.corruptStore }
            records.append(PairedRoute(localFingerprint: local, peerID: peerID, peerFingerprint: peer,
                                       pairedAtMs: Int64(bitPattern: pairedAt), endpoint: endpoint, route: route))
        }
        guard reader.index == reader.end else { throw TrustedPeerError.corruptStore }
        return records
    }

    private static func be(_ value: UInt64, _ width: Int) -> Data {
        Data((0..<width).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) })
    }

    private struct Reader {
        let bytes: [UInt8]
        var index: Int
        let end: Int

        mutating func take(_ count: Int) throws -> ArraySlice<UInt8> {
            guard count >= 0, index + count <= end else { throw TrustedPeerError.corruptStore }
            defer { index += count }
            return bytes[index..<(index + count)]
        }

        mutating func number(_ width: Int) throws -> UInt64 {
            let slice = try take(width)
            return slice.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        }

        mutating func text(_ width: Int) throws -> String {
            let length = try number(width)
            guard length <= PairedRouteStore.maxEndpointBytes else { throw TrustedPeerError.corruptStore }
            let slice = try take(Int(length))
            guard let text = String(bytes: slice, encoding: .utf8) else { throw TrustedPeerError.corruptStore }
            return text
        }
    }
}
