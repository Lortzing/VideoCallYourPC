import Foundation
import Network
import CryptoKit

enum LinkError: Error { case invalid }
struct Invite {
    let address: String
    let host: NWEndpoint.Host
    let secret: Data
    var text: String { "VC1|" + address + "|" + secret.base64EncodedString() }
    init(_ input: String, create: Bool) throws {
        let parts = input.trimmingCharacters(in:.whitespacesAndNewlines).components(separatedBy:"|")
        guard create ? parts.count == 1 : (parts.count == 3 && parts[0] == "VC1") else { throw LinkError.invalid }
        address = parts[create ? 0 : 1]
        #if os(macOS) && !LOOPBACK
        if create && !LocalAddress.eligible(address) { throw LinkError.invalid }
        #endif
        host = try LinkAddress.host(address)
        if create {
            secret = SymmetricKey(size:.bits256).withUnsafeBytes { Data($0) }
        } else {
            guard let bytes = Data(base64Encoded:parts[2]), bytes.count == 32 else { throw LinkError.invalid }
            secret = bytes
        }
    }
}

// Literal unicast address only: no host names, zones, unspecified, multicast or IPv4-mapped.
enum LinkAddress {
    static func host(_ address: String) throws -> NWEndpoint.Host {
        guard !address.contains("%"), !address.contains("\0") else { throw LinkError.invalid }
        if let ip = IPv4Address(address), ip.rawValue.first != 0, ip.rawValue.first! < 224 {
            return .ipv4(ip)
        } else if let ip = IPv6Address(address), ip != .any, !ip.isMulticast, !ip.isIPv4Mapped {
            return .ipv6(ip)
        }
        throw LinkError.invalid
    }

    // Private or global unicast: the rule LocalAddress.eligible applies to a listening Mac.
    // Kept here so the pairing transport can apply the same rule on both platforms.
    static func isEligible(_ value: String) -> Bool {
        guard !value.contains("%") else { return false }
        if let ip = IPv4Address(value) {
            let b = Array(ip.rawValue)
            return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254)
        }
        guard let ip = IPv6Address(value), let first = ip.rawValue.first else { return false }
        return first & 0xe0 == 0x20 || first & 0xfe == 0xfc
    }
}

// Shared by the VC1 call link and the pairing transport. Every frame is AES-GCM with
// direction and sequence bound into the authenticated data, behind a four-byte
// big-endian ciphertext length header. The sequence never resets, not even across a
// key change, so a replayed, reordered or cross-direction frame cannot be opened.
struct FrameCipher {
    static let overhead = 28 // 12-byte nonce + 16-byte tag
    var key: SymmetricKey
    let mac: Bool
    private(set) var sent: UInt64 = 0
    private(set) var received: UInt64 = 0
    init(key: SymmetricKey, mac: Bool) {
        self.key = key
        self.mac = mac
    }
    func header(_ direction: Bool, _ n: UInt64) -> Data {
        Data([1, direction ? 1 : 0]) + withUnsafeBytes(of:n.bigEndian) { Data($0) }
    }
    mutating func seal(_ data: Data) throws -> Data {
        let box = try AES.GCM.seal(data, using:key, authenticating:header(mac,sent))
        sent += 1
        guard let packet = box.combined else { throw LinkError.invalid }
        return packet
    }
    mutating func open(_ data: Data) throws -> Data {
        let plain = try AES.GCM.open(.init(combined:data), using:key, authenticating:header(!mac,received))
        received += 1
        return plain
    }
}

enum Frame {
    static func wrap(_ packet: Data) -> Data {
        withUnsafeBytes(of:UInt32(packet.count).bigEndian) { Data($0) } + packet
    }
    static func length(_ header: Data) -> Int? {
        guard header.count == 4 else { return nil }
        return header.reduce(0) { ($0 << 8) | Int($1) }
    }
}

// Each call gets a fresh secret: the VC1 cipher keys itself from the invitation.
struct Cipher {
    private var frame: FrameCipher
    var key: SymmetricKey {
        get { frame.key }
        set { frame.key = newValue }
    }
    let mac: Bool
    init(_ invite: Invite, mac: Bool) {
        self.mac = mac
        frame = FrameCipher(key: SymmetricKey(data:invite.secret), mac: mac)
    }
    mutating func seal(_ data: Data) throws -> Data { try frame.seal(data) }
    mutating func open(_ data: Data) throws -> Data { try frame.open(data) }
}

@MainActor final class Link {
    private var listener: NWListener?
    private var socket: NWConnection?
    private var cipher: Cipher
    private let host: NWEndpoint.Host
    private var closed = false
    private var events: AsyncThrowingStream<NWConnection?,Error>.Continuation?
    nonisolated static let port: NWEndpoint.Port = 18944

    init(_ invite: Invite, mac: Bool) {
        host = invite.host
        cipher = Cipher(invite,mac:mac)
    }

    func listen(on port: NWEndpoint.Port = Link.port, ready: (NWEndpoint.Port) -> Void) async throws {
        guard !closed else { throw LinkError.invalid }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host:host,port:port)
        let server = try NWListener(using:params)
        listener = server
        defer { server.cancel(); listener = nil; events?.finish(); events = nil }
        let (stream, queue) = AsyncThrowingStream<NWConnection?,Error>.makeStream()
        events = queue
        server.stateUpdateHandler = { state in
            switch state {
            case .ready: queue.yield(nil)
            case .failed(let error): queue.finish(throwing:error)
            case .cancelled: queue.finish()
            default: break
            }
        }
        server.newConnectionHandler = { client in
            queue.yield(client)
            queue.finish()
        }
        server.start(queue:.main)
        for try await client in stream {
            guard !closed else { throw LinkError.invalid }
            if let client {
                socket = client
                client.start(queue:.main)
                return
            }
            guard let bound = server.port else { throw LinkError.invalid }
            ready(bound)
        }
        throw LinkError.invalid
    }

    func connect(port: NWEndpoint.Port = Link.port) {
        guard !closed else { return }
        let client = NWConnection(host:host,port:port,using:.tcp)
        socket = client
        client.start(queue:.main)
    }

    func send(_ bytes: Data) async throws {
        guard let socket, !closed else { throw LinkError.invalid }
        let data = Frame.wrap(try cipher.seal(bytes))
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void,Error>) in
            socket.send(content:data, completion:.contentProcessed { error in
                if let error { done.resume(throwing:error) } else { done.resume() }
            })
        }
    }

    private func read(_ count: Int) async throws -> Data {
        guard let socket, !closed else { throw LinkError.invalid }
        return try await withCheckedThrowingContinuation { done in
            socket.receive(minimumIncompleteLength:count,maximumLength:count) { data,_,_,_ in
                guard let data, data.count == count else { done.resume(throwing:LinkError.invalid); return }
                done.resume(returning:data)
            }
        }
    }

    func receive() async throws -> Data {
        guard let length = Frame.length(try await read(4)),
              length >= FrameCipher.overhead,
              length <= (cipher.mac ? 1298 : 2097152) + FrameCipher.overhead else { throw LinkError.invalid }
        let bytes = try await read(length)
        return try cipher.open(bytes)
    }
    // Challenge both peers before presenting an incoming call.
    func authenticate() async throws {
        let nonce = SymmetricKey(size:.bits256).withUnsafeBytes { Data($0) }
        let transcript: Data
        if cipher.mac {
            try await send(nonce)
            let answer = try await receive()
            guard answer.count == 64, answer.prefix(32) == nonce else { throw LinkError.invalid }
            transcript = answer
            try await send(Data(answer.suffix(32)))
        } else {
            let challenge = try await receive()
            guard challenge.count == 32 else { throw LinkError.invalid }
            transcript = challenge + nonce
            try await send(transcript)
            guard try await receive() == nonce else { throw LinkError.invalid }
        }
        cipher.key = HKDF<SHA256>.deriveKey(inputKeyMaterial:cipher.key,salt:transcript,
            info:Data("VideoCallYourPC/1".utf8),outputByteCount:32)
    }
    func close() {
        closed = true
        events?.finish()
        listener?.cancel()
        socket?.cancel()
    }
}
