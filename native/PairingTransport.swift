import Foundation
import Network
import CryptoKit

// 独立配对加密传输（PAIRING.md「直连传输试验」）：VCP2 邀请、TCP、沿用 VC1 已验证的加密分帧和随机挑战。
// - 邀请 VCP2|地址|Base64(32 字节随机一次性传输密钥)。密钥只用于进入首次配对通道，
//   不授予设备信任、自动接听或访问屏幕；VC1 邀请一律拒绝。
// - 只在宿主显式调用 listen 时监听；首个连接后停止监听，默认两分钟超时。
// - 从首帧起使用隔离密钥：HKDF-SHA256(传输密钥, salt=32 字节全零, info="VideoCallYourPC/pair/2/bootstrap")，
//   挑战成功后 HKDF-SHA256(引导密钥, salt=挑战拼接, info="VideoCallYourPC/pair/2/session")；序号连续不重置。
// - 每条加密帧的明文恰为一条完整消息（1...1024 字节），只有密文长度头；认证前不收发。
// - 通道只提供收发握手，没有媒体接口；上层负责 PairingWire 握手、核对码和确认。
// - 等待、认证和每条消息都有时间上限；任何失败都会关闭监听和连接，之后重拨另建新会话。
// 共用分帧见 Link.swift 的 FrameCipher / Frame / LinkAddress；不引用 VC1 的 Link、Invite 或 Cipher。

enum PairingTransportError: Error, Equatable {
    case invalidInvite
    case unsupportedVersion       // VC1 邀请不能进入配对通道
    case invalidAddress
    case invalidRole
    case notConnected
    case closed
    case busy
    case alreadyAuthenticated
    case notAuthenticated
    case invalidMessageLength
    case invalidFrame
    case timedOut
    case authenticationFailed
    case transportFailure(Int32)  // POSIX 错误码，其他网络错误为 0
}

extension PairingTransportError: CustomStringConvertible {
    /// 固定文案，不含地址、密钥或消息内容。
    var description: String {
        switch self {
        case .invalidInvite: return "invalid invite"
        case .unsupportedVersion: return "unsupported version"
        case .invalidAddress: return "invalid address"
        case .invalidRole: return "invalid role"
        case .notConnected: return "not connected"
        case .closed: return "closed"
        case .busy: return "busy"
        case .alreadyAuthenticated: return "already authenticated"
        case .notAuthenticated: return "not authenticated"
        case .invalidMessageLength: return "invalid message length"
        case .invalidFrame: return "invalid frame"
        case .timedOut: return "timed out"
        case .authenticationFailed: return "authentication failed"
        case .transportFailure(let code): return "transport failure \(code)"
        }
    }
}

// MARK: - 邀请

struct PairingInvite {
    static let version = "VCP2"
    static let keyBytes = 32

    let address: String
    let host: NWEndpoint.Host
    let key: Data
    var text: String { "\(Self.version)|" + address + "|" + key.base64EncodedString() }

    /// 创建：地址必须是字面单播 IP；正式构建还必须是私网或全局单播（回环和链路本地拒绝）。
    init(address: String) throws {
        try Self.validate(address)
        self.address = address
        host = try Self.host(address)
        key = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    /// 解析：只接受 VCP2；VC1 明确拒绝。
    init(text: String) throws {
        let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "|")
        guard parts.count == 3 else { throw PairingTransportError.invalidInvite }
        guard parts[0] == Self.version else {
            throw parts[0] == "VC1" ? PairingTransportError.unsupportedVersion : PairingTransportError.invalidInvite
        }
        try Self.validate(parts[1])
        address = parts[1]
        host = try Self.host(parts[1])
        guard let bytes = Data(base64Encoded: parts[2]), bytes.count == Self.keyBytes else {
            throw PairingTransportError.invalidInvite
        }
        key = bytes
    }

    private static func validate(_ address: String) throws {
        #if !LOOPBACK
        guard LinkAddress.isEligible(address) else { throw PairingTransportError.invalidAddress }
        #endif
    }

    private static func host(_ address: String) throws -> NWEndpoint.Host {
        do {
            return try LinkAddress.host(address)
        } catch {
            throw PairingTransportError.invalidAddress
        }
    }
}

// MARK: - 传输

final class PairingTransport: @unchecked Sendable {
    enum Role {
        case mac    // 创建邀请并监听，先发消息
        case phone  // 凭邀请连接
    }

    static let port: NWEndpoint.Port = NWEndpoint.Port(rawValue: 18945)!
    /// 等待首个连接的上限；到期停止监听。
    static let listenTimeout: TimeInterval = 120
    /// 连接建立加挑战认证的上限。
    static let authenticateTimeout: TimeInterval = 10
    /// 认证后单条消息的等待上限。
    static let messageTimeout: TimeInterval = 120
    static let maxMessageBytes = 1024
    static let minFrameBytes = FrameCipher.overhead + 1
    static let maxFrameBytes = FrameCipher.overhead + maxMessageBytes
    static let challengeBytes = 32
    static let bootstrapInfo = Data("VideoCallYourPC/pair/2/bootstrap".utf8)
    static let sessionInfo = Data("VideoCallYourPC/pair/2/session".utf8)

    let invite: PairingInvite
    let role: Role
    private let bootstrap: SymmetricKey
    private let queue = DispatchQueue(label: "vcypc.pairing.transport")
    private let lock = NSLock()
    private var frame: FrameCipher
    private var listener: NWListener?
    private var connection: NWConnection?
    private var ready: Latch<Result<Void, PairingTransportError>>?
    private var authenticated = false
    private var closed = false
    private var sending = false
    private var receiving = false

    init(_ invite: PairingInvite, role: Role) {
        self.invite = invite
        self.role = role
        bootstrap = Self.bootstrapKey(for: invite.key)
        frame = FrameCipher(key: bootstrap, mac: role == .mac)
    }

    /// 实例释放只取消监听和连接，不属于正常关闭；宿主应显式调用 close()。
    deinit {
        cancelNetwork()
    }

    // MARK: 密钥派生

    static func bootstrapKey(for key: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key),
                               salt: Data(repeating: 0, count: 32),
                               info: bootstrapInfo, outputByteCount: 32)
    }

    static func sessionKey(bootstrap: SymmetricKey, transcript: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: bootstrap, salt: transcript, info: sessionInfo, outputByteCount: 32)
    }

    static func isValidFrameLength(_ length: Int) -> Bool { (minFrameBytes...maxFrameBytes).contains(length) }

    // MARK: 监听与连接

    /// 只由 Mac 角色调用。绑定邀请地址和端口（`.any` 为随机端口），回调实际端口，
    /// 首个连接到达后立即停止监听；到期仍无连接则关闭并抛 timedOut。
    /// ready 在传输队列上回调，宿主需要主线程时自行切换。
    func listen(on port: NWEndpoint.Port = PairingTransport.port,
                timeout: TimeInterval = PairingTransport.listenTimeout,
                ready: @escaping @Sendable (NWEndpoint.Port) -> Void) async throws {
        try checkOpen()
        guard role == .mac else { throw PairingTransportError.invalidRole }
        guard withLock({ connection == nil && listener == nil }) else { throw PairingTransportError.busy }
        let deadline = Date().addingTimeInterval(timeout)
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: invite.host, port: port)
        let server: NWListener
        do {
            server = try NWListener(using: params)
        } catch {
            throw PairingTransportError.transportFailure(0)
        }
        withLock { listener = server }
        // 两个回调在 start 之前一次装好，启动后不再改 handler：
        // 连接可能在 ready 回调之后立刻到达，晚绑定会漏掉它。
        let readyLatch = Latch<Result<NWEndpoint.Port, PairingTransportError>>()
        let clientLatch = Latch<Result<NWConnection, PairingTransportError>>()
        server.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if let bound = server.port {
                    readyLatch.fire(.success(bound))
                } else {
                    readyLatch.fire(.failure(PairingTransportError.transportFailure(0)))
                }
            case .failed(let error):
                readyLatch.fire(.failure(Self.failure(error)))
                clientLatch.fire(.failure(Self.failure(error)))
            case .cancelled:
                readyLatch.fire(.failure(PairingTransportError.closed))
                clientLatch.fire(.failure(PairingTransportError.closed))
            default: break
            }
        }
        server.newConnectionHandler = { client in
            clientLatch.fire(.success(client))
            server.cancel() // 首个连接后停止监听
        }
        server.start(queue: queue)
        do {
            let bound = try await wait(readyLatch, deadline: deadline)
            ready(bound)
            let client = try await wait(clientLatch, deadline: deadline)
            withLock { listener = nil }
            try await wait(attach(client), deadline: deadline)
        } catch {
            server.cancel()
            close()
            throw error
        }
    }

    /// 只由手机角色调用。发起连接但不等待；连接结果由 authenticate 在限定时间内确认。
    func connect(port: NWEndpoint.Port = PairingTransport.port) throws {
        try checkOpen()
        guard role == .phone else { throw PairingTransportError.invalidRole }
        guard withLock({ connection == nil }) else { throw PairingTransportError.busy }
        attach(NWConnection(host: invite.host, port: port, using: .tcp))
    }

    // MARK: 认证

    /// 双方互相挑战：Mac 先发 32 字节随机数，手机回 Mac 随机数拼接自己的随机数，Mac 再回手机随机数。
    /// 挑战帧用引导密钥保护；成功后切换到会话密钥，序号不重置。失败或超时都会关闭传输。
    func authenticate(timeout: TimeInterval = PairingTransport.authenticateTimeout) async throws {
        try checkOpen()
        guard !withLock({ authenticated }) else { throw PairingTransportError.alreadyAuthenticated }
        guard let latch = withLock({ ready }) else { throw PairingTransportError.notConnected }
        let deadline = Date().addingTimeInterval(timeout)
        do {
            try await wait(latch, deadline: deadline)
            let nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            let transcript: Data
            if role == .mac {
                try await sendFrame(nonce, deadline: deadline)
                let answer = try await receiveFrame(deadline: deadline)
                guard answer.count == 2 * Self.challengeBytes, answer.prefix(Self.challengeBytes) == nonce else {
                    throw PairingTransportError.authenticationFailed
                }
                transcript = answer
                try await sendFrame(Data(answer.suffix(Self.challengeBytes)), deadline: deadline)
            } else {
                let challenge = try await receiveFrame(deadline: deadline)
                guard challenge.count == Self.challengeBytes else {
                    throw PairingTransportError.authenticationFailed
                }
                transcript = challenge + nonce
                try await sendFrame(transcript, deadline: deadline)
                guard try await receiveFrame(deadline: deadline) == nonce else {
                    throw PairingTransportError.authenticationFailed
                }
            }
            let session = Self.sessionKey(bootstrap: bootstrap, transcript: transcript)
            withLock {
                frame.key = session
                authenticated = true
            }
        } catch {
            close()
            throw error
        }
    }

    // MARK: 消息

    /// 认证后发送一条完整消息（1...1024 字节）。长度不合法不关闭传输；发送失败会关闭。
    func send(_ message: Data) async throws {
        try checkOpen()
        try requireConnected()
        guard withLock({ authenticated }) else { throw PairingTransportError.notAuthenticated }
        guard (1...Self.maxMessageBytes).contains(message.count) else {
            throw PairingTransportError.invalidMessageLength
        }
        try begin(sending: true)
        defer { withLock { sending = false } }
        do {
            try await sendFrame(message, deadline: Date().addingTimeInterval(Self.messageTimeout))
        } catch {
            close()
            throw error
        }
    }

    /// 认证后接收一条完整消息（1...1024 字节）。超时、帧不合法、解密失败或对端关闭都会关闭传输。
    func receive(timeout: TimeInterval = PairingTransport.messageTimeout) async throws -> Data {
        try checkOpen()
        try requireConnected()
        try begin(sending: false)
        defer { withLock { receiving = false } }
        do {
            return try await receiveFrame(deadline: Date().addingTimeInterval(timeout))
        } catch {
            close()
            throw error
        }
    }

    /// 关闭监听和连接。关闭后的传输不能再用；重拨另建新会话。
    func close() {
        withLock {
            closed = true
            authenticated = false
        }
        cancelNetwork()
    }

    // MARK: 内部

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private func checkOpen() throws {
        guard !withLock({ closed }) else { throw PairingTransportError.closed }
    }

    private func requireConnected() throws {
        guard withLock({ connection != nil }) else { throw PairingTransportError.notConnected }
    }

    private func begin(sending: Bool) throws {
        let problem: PairingTransportError? = withLock {
            guard authenticated else { return PairingTransportError.notAuthenticated }
            if sending {
                guard !self.sending else { return PairingTransportError.busy }
                self.sending = true
            } else {
                guard !receiving else { return PairingTransportError.busy }
                receiving = true
            }
            return nil
        }
        if let problem { throw problem }
    }

    @discardableResult
    private func attach(_ client: NWConnection) -> Latch<Result<Void, PairingTransportError>> {
        let latch = Latch<Result<Void, PairingTransportError>>()
        withLock {
            connection = client
            ready = latch
        }
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready: latch.fire(.success(()))
            case .failed(let error), .waiting(let error):
                // 连接被拒绝或暂时不可达时 Network 框架会进入 waiting 并自动重试；
                // 配对通道失败即明确结束，不等重试。
                latch.fire(.failure(Self.failure(error)))
                self?.close()
            case .cancelled: latch.fire(.failure(PairingTransportError.closed))
            default: break
            }
        }
        client.start(queue: queue)
        return latch
    }

    private func wait<T>(_ latch: Latch<Result<T, PairingTransportError>>, deadline: Date) async throws -> T {
        let result: Result<T, PairingTransportError> = try await withDeadline(deadline) { done in
            Task { done(.success(await latch.value())) }
        }
        return try result.get()
    }

    private func sendFrame(_ plaintext: Data, deadline: Date) async throws {
        guard let client = withLock({ connection }) else { throw PairingTransportError.notConnected }
        let packet: Data
        do {
            packet = try withLock { try frame.seal(plaintext) }
        } catch {
            throw PairingTransportError.authenticationFailed
        }
        try await withDeadline(deadline) { (done: @escaping @Sendable (Result<Void, Error>) -> Void) in
            client.send(content: Frame.wrap(packet), completion: .contentProcessed { error in
                done(error.map { .failure(Self.failure($0)) } ?? .success(()))
            })
        }
    }

    private func receiveFrame(deadline: Date) async throws -> Data {
        guard let client = withLock({ connection }) else { throw PairingTransportError.notConnected }
        let header = try await read(client, count: 4, deadline: deadline)
        guard let length = Frame.length(header), Self.isValidFrameLength(length) else {
            throw PairingTransportError.invalidFrame
        }
        let packet = try await read(client, count: length, deadline: deadline)
        do {
            return try withLock { try frame.open(packet) }
        } catch {
            throw PairingTransportError.authenticationFailed
        }
    }

    private func read(_ client: NWConnection, count: Int, deadline: Date) async throws -> Data {
        try await withDeadline(deadline) { (done: @escaping @Sendable (Result<Data, Error>) -> Void) in
            client.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, isComplete, error in
                if let error {
                    done(.failure(Self.failure(error)))
                } else if let data, data.count == count {
                    done(.success(data))
                } else {
                    done(.failure(isComplete ? PairingTransportError.closed : PairingTransportError.invalidFrame))
                }
            }
        }
    }

    private func cancelNetwork() {
        let objects: (NWListener?, NWConnection?) = withLock {
            let objects = (listener, connection)
            listener = nil
            connection = nil
            return objects
        }
        objects.0?.cancel()
        objects.1?.cancel()
    }

    private static func failure(_ error: NWError) -> PairingTransportError {
        if case .posix(let code) = error { return .transportFailure(code.rawValue) }
        return .transportFailure(0)
    }

    /// 在限定时间内完成；到期以 timedOut 结束，后到的结果被丢弃。
    private func withDeadline<T>(_ deadline: Date,
                                 _ body: (@escaping @Sendable (Result<T, Error>) -> Void) -> Void) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let once = Once<Result<T, Error>> { continuation.resume(with: $0) }
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else {
                once.fire(.failure(PairingTransportError.timedOut))
                return
            }
            queue.asyncAfter(deadline: .now() + remaining) {
                once.fire(.failure(PairingTransportError.timedOut))
            }
            body { once.fire($0) }
        }
    }
}

// MARK: - 一次性结果与等待门

private final class Once<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    private var handler: ((Value) -> Void)?

    init(_ handler: @escaping (Value) -> Void) {
        self.handler = handler
    }

    func fire(_ value: Value) {
        lock.lock()
        guard !fired else {
            lock.unlock()
            return
        }
        fired = true
        let handler = self.handler
        self.handler = nil
        lock.unlock()
        handler?(value)
    }
}

private final class Latch<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?
    private var waiters: [(Value) -> Void] = []

    func fire(_ value: Value) {
        lock.lock()
        if stored == nil { stored = value }
        let pending = waiters
        waiters = []
        lock.unlock()
        for waiter in pending { waiter(value) }
    }

    func value() async -> Value {
        await withCheckedContinuation { continuation in
            lock.lock()
            if let stored {
                lock.unlock()
                continuation.resume(returning: stored)
            } else {
                waiters.append { continuation.resume(returning: $0) }
                lock.unlock()
            }
        }
    }
}
