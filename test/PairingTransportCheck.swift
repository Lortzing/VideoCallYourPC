import Foundation
import Network
import CryptoKit

// 合成单元测试：只用回环地址、内存密钥和临时目录，不接触真实设备、外部网络、UI 或真实应用数据。
// 回环：swiftc -DLOOPBACK -parse-as-library native/Link.swift native/InvitationUI.swift native/PairingTransport.swift test/PairingTransportCheck.swift -o .local/transport-apple/check
// 地址：swiftc -parse-as-library native/Link.swift native/InvitationUI.swift native/PairingTransport.swift test/PairingTransportCheck.swift -o .local/transport-apple/check-address
// 原始对端 RawPeer 不经 PairingTransport，用来独立核对首帧密钥、密钥派生和帧长度限制。

@main
struct PairingTransportCheck {
    final class Tally: @unchecked Sendable {
        var passed = 0
        var failed = 0
    }

    final class Box<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value

        init(_ value: Value) { stored = value }

        var value: Value {
            get {
                lock.lock()
                defer { lock.unlock() }
                return stored
            }
            set {
                lock.lock()
                stored = newValue
                lock.unlock()
            }
        }
    }

    enum RawError: Error { case closed, timeout }

    static let tally = Tally()

    static func check(_ condition: Bool, _ label: String) {
        if condition {
            tally.passed += 1
        } else {
            tally.failed += 1
            print("FAIL: \(label)")
        }
    }

    static func run(_ label: String, _ body: () async throws -> Void) async {
        do {
            try await body()
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    static func expectError(_ expected: PairingTransportError, _ label: String,
                            _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected \(expected), nothing thrown")
        } catch let error as PairingTransportError {
            check(error == expected, "\(label): expected \(expected), got \(error)")
        } catch {
            check(false, "\(label): unexpected \(error)")
        }
    }

    static func expectFailure(_ label: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            check(false, "\(label): expected a failure, nothing thrown")
        } catch {
            check(true, label)
        }
    }

    static func waitFor(_ condition: () -> Bool, seconds: TimeInterval = 5) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while !condition(), Date() < deadline { usleep(2000) }
        return condition()
    }

    static func main() async {
        let watchdog = Thread {
            Thread.sleep(forTimeInterval: 180)
            print("FAIL: watchdog timeout")
            exit(2)
        }
        watchdog.start()
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("vcypc-pairing-transport-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        #if LOOPBACK
        await run("invite") { invite() }
        await run("keySchedule") { keySchedule() }
        await run("framing") { framing() }
        await run("loopback") { try await loopback() }
        await run("failures") { try await failures() }
        await run("isolation") { try await isolation() }
        await run("timeouts") { try await timeouts() }
        #else
        addressOnly()
        #endif

        try? FileManager.default.removeItem(at: root)
        check(!FileManager.default.fileExists(atPath: root.path), "temporary root removed after cleanup")

        print("PairingTransport checks: \(tally.passed) passed, \(tally.failed) failed")
        if tally.failed > 0 { exit(1) }
    }

    // MARK: 邀请

    static func invite() {
        let first = try? PairingInvite(address: "127.0.0.1")
        check(first?.text.hasPrefix("VCP2|127.0.0.1|") == true, "invite layout")
        check(first?.key.count == 32, "transport key is 32 bytes")
        guard let first else { return }
        let parsed = try? PairingInvite(text: "  " + first.text + "\n")
        check(parsed?.address == first.address && parsed?.key == first.key, "invite round trip")
        check((try? PairingInvite(address: "127.0.0.1").key) != first.key, "each invite gets a fresh key")
        check(PairingTransport.port.rawValue == 18945, "default port")
        check(PairingTransport.listenTimeout == 120 && PairingTransport.authenticateTimeout == 10,
              "documented time limits")
        check(PairingTransport.maxMessageBytes == 1024, "message limit")

        let secret = Data(repeating: 7, count: 32).base64EncodedString()
        let vc1 = "VC1|127.0.0.1|" + secret
        do {
            _ = try PairingInvite(text: vc1)
            check(false, "VC1 invite: expected unsupported version, nothing thrown")
        } catch let error as PairingTransportError {
            check(error == .unsupportedVersion, "VC1 invite is refused as an unsupported version")
        } catch {
            check(false, "VC1 invite: unexpected \(error)")
        }

        let short = Data(repeating: 1, count: 31).base64EncodedString()
        let long = Data(repeating: 1, count: 33).base64EncodedString()
        let bad: [(String, PairingTransportError)] = [
            ("", .invalidInvite),
            ("VCP2", .invalidInvite),
            ("VCP2|127.0.0.1", .invalidInvite),
            ("VCP3|127.0.0.1|\(secret)", .invalidInvite),
            ("vCP2|127.0.0.1|\(secret)", .invalidInvite),
            ("VCP2|127.0.0.1|", .invalidInvite),
            ("VCP2|127.0.0.1|!!!", .invalidInvite),
            ("VCP2|127.0.0.1|\(short)", .invalidInvite),
            ("VCP2|127.0.0.1|\(long)", .invalidInvite),
            ("VCP2|127.0.0.1|\(secret)|x", .invalidInvite),
            ("VCP2||\(secret)", .invalidAddress),
            ("VCP2|0.0.0.0|\(secret)", .invalidAddress),
            ("VCP2|::|\(secret)", .invalidAddress),
            ("VCP2|example.com|\(secret)", .invalidAddress),
            ("VCP2|224.0.0.1|\(secret)", .invalidAddress),
            ("VCP2|ff02::1|\(secret)", .invalidAddress),
            ("VCP2|::ffff:127.0.0.1|\(secret)", .invalidAddress),
            ("VCP2|fe80::1%en0|\(secret)", .invalidAddress),
            ("VCP2|127.0.0.1\0|\(secret)", .invalidAddress),
        ]
        for (text, expected) in bad {
            do {
                _ = try PairingInvite(text: text)
                check(false, "malformed invite: expected \(expected), nothing thrown")
            } catch let error as PairingTransportError {
                check(error == expected, "malformed invite: expected \(expected), got \(error)")
            } catch {
                check(false, "malformed invite: unexpected \(error)")
            }
        }
        for address in ["0.0.0.0", "::", "example.com", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "fe80::1%en0"] {
            do {
                _ = try PairingInvite(address: address)
                check(false, "created invite: expected an invalid address, nothing thrown")
            } catch let error as PairingTransportError {
                check(error == .invalidAddress, "created invite rejects \(address)")
            } catch {
                check(false, "created invite: unexpected \(error)")
            }
        }
        check((try? PairingInvite(address: "::1")) != nil, "IPv6 loopback invite")
    }

    // MARK: 密钥派生

    /// RFC 5869 的提取加一步扩展，独立于 CryptoKit 的 HKDF。
    static func referenceHKDF(key: Data, salt: Data, info: Data) -> Data {
        let prk = HMAC<SHA256>.authenticationCode(for: key, using: SymmetricKey(data: salt))
        var block = info
        block.append(0x01)
        return Data(HMAC<SHA256>.authenticationCode(for: block, using: SymmetricKey(data: Data(prk))))
    }

    static func keySchedule() {
        let key = Data((0..<32).map { UInt8($0) })
        let zeros = Data(repeating: 0, count: 32)
        let expectedBootstrap = referenceHKDF(key: key, salt: zeros,
                                             info: Data("VideoCallYourPC/pair/2/bootstrap".utf8))
        let bootstrap = PairingTransport.bootstrapKey(for: key).withUnsafeBytes { Data($0) }
        check(bootstrap == expectedBootstrap, "bootstrap key follows the documented HKDF")
        check(bootstrap.count == 32 && bootstrap != key, "bootstrap key is derived, not the transport key")
        check(PairingTransport.bootstrapKey(for: Data(repeating: 9, count: 32)).withUnsafeBytes { Data($0) } != bootstrap,
              "different transport keys give different bootstrap keys")

        let transcript = Data((0..<64).map { UInt8(255 - $0) })
        let expectedSession = referenceHKDF(key: bootstrap, salt: transcript,
                                            info: Data("VideoCallYourPC/pair/2/session".utf8))
        let session = PairingTransport.sessionKey(bootstrap: SymmetricKey(data: bootstrap), transcript: transcript)
            .withUnsafeBytes { Data($0) }
        check(session == expectedSession, "session key follows the documented HKDF")
        check(session.count == 32 && session != bootstrap, "session key differs from the bootstrap key")
        let reversed = PairingTransport.sessionKey(bootstrap: SymmetricKey(data: bootstrap),
                                                   transcript: Data(transcript.reversed()))
            .withUnsafeBytes { Data($0) }
        check(reversed != session, "challenge order is bound into the session key")
    }

    // MARK: 共用分帧

    static func framing() {
        check(Frame.length(Data([0, 0, 4, 28])) == 1052, "length header is big endian")
        check(Frame.length(Data([1, 0, 0, 0])) == 16_777_216, "length header of four bytes")
        check(Frame.length(Data([0, 0, 4])) == nil, "short header rejected")
        check(Frame.wrap(Data([1, 2, 3])) == Data([0, 0, 0, 3, 1, 2, 3]), "frame layout")
        check(!PairingTransport.isValidFrameLength(0) && !PairingTransport.isValidFrameLength(28),
              "empty plaintext frame rejected")
        check(PairingTransport.isValidFrameLength(29) && PairingTransport.isValidFrameLength(1052),
              "one byte and 1024 byte frames accepted")
        check(!PairingTransport.isValidFrameLength(1053) && !PairingTransport.isValidFrameLength(Int.max),
              "oversized frame rejected")

        let firstKey = SymmetricKey(data: Data(repeating: 1, count: 32))
        let secondKey = SymmetricKey(data: Data(repeating: 2, count: 32))
        var mac = FrameCipher(key: firstKey, mac: true)
        var phone = FrameCipher(key: firstKey, mac: false)
        guard let first = try? mac.seal(Data([1])), let opened = try? phone.open(first), opened == Data([1]) else {
            check(false, "frame round trip")
            return
        }
        check(true, "frame round trip")
        mac.key = secondKey
        phone.key = secondKey // 换钥不重置序号
        guard let second = try? mac.seal(Data([2])), let reopened = try? phone.open(second), reopened == Data([2]) else {
            check(false, "sequence continues across a key change")
            return
        }
        check(true, "sequence continues across a key change")
        check((try? phone.open(second)) == nil, "replayed frame rejected")
        check((try? mac.open(second)) == nil, "frame from the wrong direction rejected")
        check((try? phone.open(second + Data([0]))) == nil, "trailing byte rejected")
    }

    // MARK: 回环配对

    static func loopback() async throws {
        for address in ["127.0.0.1", "::1"] {
            let invite = try PairingInvite(address: address)
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { port in try? phone.connect(port: port) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept
            check(true, "\(address): authenticated on a random loopback port")

            // Mac 先发邀请，手机收到后开始握手。
            let inviteMessage = Data((0..<300).map { UInt8($0 % 251) })
            async let incoming = phone.receive(timeout: 5)
            try await mac.send(inviteMessage)
            check(try await incoming == inviteMessage, "\(address): invite message arrives intact")

            let full = Data(repeating: 0xAB, count: 1024)
            async let fullIncoming = mac.receive(timeout: 5)
            try await phone.send(full)
            check(try await fullIncoming == full, "\(address): 1024 byte message arrives intact")

            let one = Data([0x01])
            async let oneIncoming = phone.receive(timeout: 5)
            try await mac.send(one)
            check(try await oneIncoming == one, "\(address): one byte message arrives intact")

            for index in 0..<8 {
                try await mac.send(Data([UInt8(index)]))
                check(try await phone.receive(timeout: 5) == Data([UInt8(index)]), "\(address): message \(index)")
            }

            mac.close()
            phone.close()
            await expectError(.closed, "\(address): send after close") { try await mac.send(one) }
            await expectError(.closed, "\(address): receive after close") { _ = try await phone.receive(timeout: 1) }
            await expectError(.closed, "\(address): authenticate after close") { try await mac.authenticate(timeout: 1) }
        }
    }

    // MARK: 失败与清理

    static func failures() async throws {
        // 认证前不收发；被拒绝后通道仍可用。
        do {
            let invite = try PairingInvite(address: "127.0.0.1")
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { port in try? phone.connect(port: port) }
            await expectError(.notAuthenticated, "send before authentication") { try await phone.send(Data([1])) }
            await expectError(.notAuthenticated, "receive before authentication") { _ = try await mac.receive(timeout: 1) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept
            await expectError(.alreadyAuthenticated, "second authentication") { try await phone.authenticate(timeout: 1) }
            await expectError(.invalidMessageLength, "empty message") { try await mac.send(Data()) }
            await expectError(.invalidMessageLength, "1025 byte message") {
                try await mac.send(Data(repeating: 0, count: 1025))
            }
            try await mac.send(Data([7]))
            check(try await phone.receive(timeout: 5) == Data([7]), "channel survives rejected lengths")
            mac.close()
            phone.close()
        }

        // 错误的传输密钥：双方认证失败并清理，不挂起。
        do {
            let invite = try PairingInvite(address: "127.0.0.1")
            let mac = PairingTransport(invite, role: .mac)
            let stranger = PairingTransport(try PairingInvite(address: "127.0.0.1"), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { port in try? stranger.connect(port: port) }
            let attempt = Task { try await mac.authenticate(timeout: 5) }
            await expectFailure("stranger with another key fails authentication") {
                try await stranger.authenticate(timeout: 5)
            }
            await expectFailure("mac rejects the stranger") { try await attempt.value }
            await expectError(.closed, "stranger is closed after the failure") { try await stranger.send(Data([1])) }
            await expectError(.closed, "mac is closed after the failure") { _ = try await mac.receive(timeout: 1) }

            // 重拨另建新会话。
            let redial = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await redial.listen(on: .any, timeout: 5) { port in try? phone.connect(port: port) }
            async let accept: Void = redial.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept
            try await phone.send(Data([3]))
            check(try await redial.receive(timeout: 5) == Data([3]), "redial with a new session works")
            redial.close()
            phone.close()
        }

        // 角色、未连接、重复监听或重复连接。
        do {
            let invite = try PairingInvite(address: "127.0.0.1")
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            await expectError(.invalidRole, "mac cannot connect") { try mac.connect(port: .any) }
            await expectError(.invalidRole, "phone cannot listen") {
                try await phone.listen(on: .any, timeout: 1) { _ in }
            }
            await expectError(.notConnected, "authenticate before connecting") { try await mac.authenticate(timeout: 1) }
            await expectError(.notConnected, "send before connecting") { try await phone.send(Data([1])) }

            try await mac.listen(on: .any, timeout: 5) { port in try? phone.connect(port: port) }
            await expectError(.busy, "second listen on the same transport") {
                try await mac.listen(on: .any, timeout: 1) { _ in }
            }
            await expectError(.busy, "second connect on the same transport") { try phone.connect(port: .any) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept

            // 同时接收两条消息：第二条被拒绝，通道不受影响。
            let pending = Task { try await phone.receive(timeout: 5) }
            _ = waitFor({ false }, seconds: 0.05)
            await expectError(.busy, "second receive while one is pending") { _ = try await phone.receive(timeout: 1) }
            try await mac.send(Data([9]))
            check(try await pending.value == Data([9]), "pending receive completes")
            try await mac.send(Data([10]))
            check(try await phone.receive(timeout: 5) == Data([10]), "channel survives a rejected receive")

            // 对端在等待期间关闭。
            let waiting = Task { try await mac.receive(timeout: 5) }
            _ = waitFor({ false }, seconds: 0.05)
            phone.close()
            await expectFailure("receive fails when the peer closes") { _ = try await waiting.value }
            await expectError(.closed, "mac is closed after the peer left") { try await mac.send(Data([1])) }
        }
    }

    // MARK: 密钥隔离与帧限制

    /// 不经 PairingTransport 的原始对端。
    final class RawPeer {
        private let connection: NWConnection
        private let queue = DispatchQueue(label: "vcypc.pairing.raw")

        init(host: NWEndpoint.Host, port: NWEndpoint.Port) {
            connection = NWConnection(host: host, port: port, using: .tcp)
            connection.start(queue: queue)
        }

        func read(_ count: Int) throws -> Data {
            let box = Box<Result<Data, Error>?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                if let error {
                    box.value = .failure(error)
                } else if let data, data.count == count {
                    box.value = .success(data)
                } else {
                    box.value = .failure(RawError.closed)
                }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 10) == .success, let result = box.value else { throw RawError.timeout }
            return try result.get()
        }

        func write(_ data: Data) throws {
            let box = Box<Error?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            connection.send(content: data, completion: .contentProcessed { error in
                box.value = error
                semaphore.signal()
            })
            guard semaphore.wait(timeout: .now() + 10) == .success else { throw RawError.timeout }
            if let error = box.value { throw error }
        }

        /// 读取一条完整帧的密文：长度头之后跟密文，没有明文长度头。
        func readPacket() throws -> Data {
            guard let length = Frame.length(try read(4)), length >= FrameCipher.overhead, length <= 4096 else {
                throw RawError.closed
            }
            return try read(length)
        }

        func writePacket(_ packet: Data) throws { try write(Frame.wrap(packet)) }

        func close() { connection.cancel() }
    }

    static func connectRaw(_ invite: PairingInvite) async throws -> (PairingTransport, RawPeer) {
        let mac = PairingTransport(invite, role: .mac)
        let bound = Box<NWEndpoint.Port?>(nil)
        let listening = Task { try await mac.listen(on: .any, timeout: 5) { bound.value = $0 } }
        guard waitFor({ bound.value != nil }), let port = bound.value else {
            listening.cancel()
            throw RawError.timeout
        }
        let raw = RawPeer(host: invite.host, port: port)
        try await listening.value
        return (mac, raw)
    }

    /// 原始对端按文档完成手机侧挑战，返回会话密码器。
    static func rawSession() async throws -> (PairingTransport, RawPeer, FrameCipher) {
        let invite = try PairingInvite(address: "127.0.0.1")
        let (mac, raw) = try await connectRaw(invite)
        let bootstrap = PairingTransport.bootstrapKey(for: invite.key)
        var cipher = FrameCipher(key: bootstrap, mac: false)
        let auth = Task { try await mac.authenticate(timeout: 5) }
        let challenge = try cipher.open(raw.readPacket())
        guard challenge.count == PairingTransport.challengeBytes else { throw RawError.closed }
        let nonce = Data((0..<32).map { UInt8(0xA0 + $0) })
        try raw.writePacket(cipher.seal(challenge + nonce))
        guard try cipher.open(raw.readPacket()) == nonce else { throw RawError.closed }
        try await auth.value
        cipher.key = PairingTransport.sessionKey(bootstrap: bootstrap, transcript: challenge + nonce)
        return (mac, raw, cipher)
    }

    static func isolation() async throws {
        // 首帧就用引导密钥保护：传输密钥本身打不开。
        do {
            let invite = try PairingInvite(address: "127.0.0.1")
            let (mac, raw) = try await connectRaw(invite)
            let auth = Task { try await mac.authenticate(timeout: 5) }
            let packet = try raw.readPacket()
            var wrong = FrameCipher(key: SymmetricKey(data: invite.key), mac: false)
            check((try? wrong.open(packet)) == nil, "first frame is not protected by the raw transport key")
            var right = FrameCipher(key: PairingTransport.bootstrapKey(for: invite.key), mac: false)
            check((try? right.open(packet))?.count == PairingTransport.challengeBytes,
                  "first frame opens with the bootstrap key")
            check(packet.count == FrameCipher.overhead + PairingTransport.challengeBytes,
                  "frame carries only the ciphertext length header")
            raw.close()
            await expectFailure("mac authentication fails when the raw peer leaves") { try await auth.value }
            await expectError(.closed, "mac is closed after the failure") { _ = try await mac.receive(timeout: 1) }
        }

        // 按文档派生会话密钥的原始对端可以收发；序号从挑战帧连续下来。
        do {
            var (mac, raw, cipher) = try await rawSession()
            let message = Data(repeating: 0x5C, count: 1024)
            try raw.writePacket(cipher.seal(message))
            check(try await mac.receive(timeout: 5) == message, "session key schedule matches the documented derivation")
            mac.close()
            raw.close()
        }

        // 错误的会话密钥：解密失败并清理。
        do {
            let (mac, raw, cipher) = try await rawSession()
            var wrong = cipher
            wrong.key = SymmetricKey(data: Data(repeating: 0x11, count: 32))
            try raw.writePacket(wrong.seal(Data([1])))
            await expectError(.authenticationFailed, "frame under another session key") { _ = try await mac.receive(timeout: 5) }
            await expectError(.closed, "mac is closed after a decryption failure") { try await mac.send(Data([1])) }
            raw.close()
        }

        // 重放同一帧：序号不重置，第二条打不开。
        do {
            var (mac, raw, cipher) = try await rawSession()
            let packet = try cipher.seal(Data([2]))
            try raw.writePacket(packet)
            check(try await mac.receive(timeout: 5) == Data([2]), "first copy of a frame opens")
            try raw.writePacket(packet)
            await expectError(.authenticationFailed, "replayed frame") { _ = try await mac.receive(timeout: 5) }
            raw.close()
        }

        // 帧长度越界：拒绝并清理。
        for (label, length) in [("oversized frame", PairingTransport.maxFrameBytes + 1),
                                ("empty plaintext frame", FrameCipher.overhead),
                                ("zero length frame", 0)] {
            let (mac, raw, _) = try await rawSession()
            try raw.write(Frame.wrap(Data(repeating: 0, count: length)))
            await expectError(.invalidFrame, label) { _ = try await mac.receive(timeout: 5) }
            await expectError(.closed, "\(label): mac is closed") { try await mac.send(Data([1])) }
            raw.close()
        }

        // 首个连接后停止监听：第二个连接得不到服务。
        do {
            let invite = try PairingInvite(address: "127.0.0.1")
            let mac = PairingTransport(invite, role: .mac)
            let first = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            let second = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { port in
                try? first.connect(port: port)
                try? second.connect(port: port)
            }
            await expectFailure("second connection is not served") { try await second.authenticate(timeout: 2) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await first.authenticate(timeout: 5)
            try await accept
            try await first.send(Data([4]))
            check(try await mac.receive(timeout: 5) == Data([4]), "first connection is unaffected")
            mac.close()
            first.close()
            second.close()
        }
    }

    // MARK: 时间上限

    static func timeouts() async throws {
        let invite = try PairingInvite(address: "127.0.0.1")

        // 等待首个连接超时：停止监听并释放端口。
        let bound = Box<NWEndpoint.Port?>(nil)
        do {
            let mac = PairingTransport(invite, role: .mac)
            let started = Date()
            await expectError(.timedOut, "listen without a connection") {
                try await mac.listen(on: .any, timeout: 0.3) { bound.value = $0 }
            }
            check(Date().timeIntervalSince(started) < 5, "listen timeout is bounded")
            check(bound.value != nil, "port was reported before the timeout")
            await expectError(.closed, "timed out listener is closed") { try await mac.send(Data([1])) }
        }
        guard let port = bound.value else { return }

        // 同一端口可以重新监听。
        do {
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: port, timeout: 5) { bound in try? phone.connect(port: bound) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept
            try await mac.send(Data([5]))
            check(try await phone.receive(timeout: 5) == Data([5]), "port was released after the timeout")
            mac.close()
            phone.close()
        }

        // 认证超时：手机关闭，Mac 随后认证失败并清理。
        do {
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { bound in try? phone.connect(port: bound) }
            let started = Date()
            await expectError(.timedOut, "authentication timeout") { try await phone.authenticate(timeout: 0.3) }
            check(Date().timeIntervalSince(started) < 5, "authentication timeout is bounded")
            await expectError(.closed, "phone is closed after the timeout") { try await phone.send(Data([1])) }
            await expectFailure("mac authentication fails after the phone left") { try await mac.authenticate(timeout: 2) }
            await expectError(.closed, "mac is closed") { try await mac.send(Data([1])) }
        }

        // 连接被拒绝：立即失败，不等到超时。
        do {
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try phone.connect(port: port)
            let started = Date()
            do {
                try await phone.authenticate(timeout: 5)
                check(false, "connection refused: expected a failure, nothing thrown")
            } catch PairingTransportError.transportFailure(let code) {
                // 回环拒绝连接时 Network 框架报告 ECONNREFUSED(61) 或 ECONNRESET(54)。
                check(code == 61 || code == 54, "connection refused reports a POSIX error (\(code))")
            } catch {
                check(false, "connection refused: unexpected \(error)")
            }
            check(Date().timeIntervalSince(started) < 4, "refused connection fails without waiting for the timeout")
            await expectError(.closed, "phone is closed after a refused connection") { try await phone.send(Data([1])) }
        }

        // 认证后等待消息超时：关闭传输。
        do {
            let mac = PairingTransport(invite, role: .mac)
            let phone = PairingTransport(try PairingInvite(text: invite.text), role: .phone)
            try await mac.listen(on: .any, timeout: 5) { bound in try? phone.connect(port: bound) }
            async let accept: Void = mac.authenticate(timeout: 5)
            try await phone.authenticate(timeout: 5)
            try await accept
            await expectError(.timedOut, "message timeout") { _ = try await mac.receive(timeout: 0.3) }
            await expectError(.closed, "mac is closed after a message timeout") { try await mac.send(Data([1])) }
            phone.close()
        }
    }

    // MARK: 正式构建的地址筛选（无网络）

    static func addressOnly() {
        let secret = Data(repeating: 7, count: 32).base64EncodedString()
        for invalid in ["127.0.0.1", "::1", "169.254.1.1", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
                        "example.com", "fe80::1%en0", "::ffff:127.0.0.1"] {
            do {
                _ = try PairingInvite(address: invalid)
                check(false, "created invite: expected an invalid address, nothing thrown")
            } catch let error as PairingTransportError {
                check(error == .invalidAddress, "created invite rejects \(invalid)")
            } catch {
                check(false, "created invite: unexpected \(error)")
            }
            do {
                _ = try PairingInvite(text: "VCP2|\(invalid)|\(secret)")
                check(false, "parsed invite: expected an invalid address, nothing thrown")
            } catch let error as PairingTransportError {
                check(error == .invalidAddress, "parsed invite rejects \(invalid)")
            } catch {
                check(false, "parsed invite: unexpected \(error)")
            }
            #if os(macOS)
            check(!LocalAddress.eligible(invalid) && !LinkAddress.isEligible(invalid),
                  "shared eligibility rule agrees for \(invalid)")
            #endif
        }
        for valid in ["192.168.0.1", "10.1.2.3", "172.16.0.1", "100.64.0.1", "203.0.113.5", "fd00::2", "2001:db8::1"] {
            check((try? PairingInvite(address: valid)) != nil, "created invite accepts \(valid)")
            check((try? PairingInvite(text: "VCP2|\(valid)|\(secret)")) != nil, "parsed invite accepts \(valid)")
            #if os(macOS)
            check(LocalAddress.eligible(valid) && LinkAddress.isEligible(valid),
                  "shared eligibility rule agrees for \(valid)")
            #endif
        }
        do {
            _ = try PairingInvite(text: "VC1|192.168.0.1|\(secret)")
            check(false, "VC1 invite: expected unsupported version, nothing thrown")
        } catch let error as PairingTransportError {
            check(error == .unsupportedVersion, "VC1 invite is refused as an unsupported version")
        } catch {
            check(false, "VC1 invite: unexpected \(error)")
        }
    }
}
