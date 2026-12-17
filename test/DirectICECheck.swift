import Foundation

// 合成单元测试：只用文档保留地址和 example.test 域名，不调用 WebRTC、网络、DNS、真实服务、真机或 UI，不读任何文件。
// 编译：swiftc -parse-as-library native/DirectICE.swift test/DirectICECheck.swift -o .local/plan-pair2/ice-apple/ice-check
// 运行：直接运行做单元测试；加 --pipe 时每行读入 `kind 空格 base64(UTF8) [空格 base64(UTF8)]`，
// kind 为 candidate、sdp 或 pair（pair 依次是本地和远端两条候选全文），每行只输出 ok 或 reject。

@main
struct DirectICECheck {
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

    /// 断言抛出指定的固定错误。只打印用例编号，不打印输入。
    @discardableResult
    static func rejects(_ expected: DirectICEError, _ label: String, _ body: () throws -> Void) -> Bool {
        do {
            try body()
            check(false, "\(label): expected \(expected.code), nothing thrown")
            return false
        } catch let error as DirectICEError {
            let matches = error == expected && error.message == "ice-policy: " + expected.code
            check(matches, "\(label): expected \(expected.code), got \(error.code)")
            return matches
        } catch {
            check(false, "\(label): unexpected error")
            return false
        }
    }

    static func acceptsCandidate(_ text: String, _ label: String) {
        do {
            let type = try DirectICE.assertDirectCandidate(text)
            check(type == typeToken(text), "\(label): returned type")
        } catch {
            check(false, "\(label): unexpected \((error as? DirectICEError)?.code ?? "error")")
        }
    }

    static func typeToken(_ text: String) -> String {
        let tokens = text.split(separator: " ")
        guard let index = tokens.firstIndex(of: "typ"), index + 1 < tokens.count else { return "" }
        return String(tokens[index + 1])
    }

    // MARK: 合成样本

    static let host = "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host"
    static let srflx = "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 54321"
    static let prflx = "candidate:3 1 udp 1845501695 203.0.113.8 40001 typ prflx raddr 192.0.2.10 rport 54321"

    static func relay(_ type: String = "relay") -> String {
        "candidate:4 1 udp 41886207 203.0.113.9 3478 typ \(type) raddr 192.0.2.10 rport 54321"
    }

    static func host(_ port: String) -> String {
        "candidate:1 1 udp 2122260223 192.0.2.10 \(port) typ host"
    }

    static func withField(_ index: Int, _ value: String) -> String {
        var tokens = Array(host.dropFirst(10).split(separator: " ", omittingEmptySubsequences: false))
        tokens[index] = Substring(value)
        return "candidate:" + tokens.joined(separator: " ")
    }

    static func sdp(_ lines: String...) -> String {
        let base = [
            "v=0", "o=- 1 2 IN IP4 192.0.2.10", "s=-", "t=0 0",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0",
            "a=ice-ufrag:AbC1", "a=ice-pwd:0123456789abcdef0123456789abcdef",
        ]
        return (base + lines + [""]).joined(separator: "\r\n")
    }

    static func repeated(_ text: String, _ count: Int) -> String {
        String(repeating: text, count: count)
    }

    static func rejectsEach<T>(_ items: [T], _ code: DirectICEError, _ label: String, _ body: (T) throws -> Void) {
        for (index, item) in items.enumerated() {
            rejects(code, "\(label) #\(index)") { try body(item) }
        }
    }

    // MARK: 入口

    static func main() {
        if CommandLine.arguments.contains("--pipe") {
            runPipe()
            return
        }
        acceptsDirectCandidates()
        rejectsRelay()
        rejectsOtherTypes()
        rejectsRepeatedTypAndHiddenRelay()
        rejectsLineBreaksAndNonPrintable()
        checksPorts()
        checksNumericFields()
        rejectsMalformedAddresses()
        rejectsMalformedStructureAndAttributes()
        enforcesBaseAndTcptypeRules()
        rejectsEmptyAndOversized()
        errorsNeverCarryInput()
        acceptsDirectSDP()
        rejectsRelayInSDP()
        rejectsCandidateLikeLines()
        rejectsInvalidRemoteCandidates()
        rejectsInvalidSDPInput()
        capsSDPCandidates()
        acceptsDirectPair()
        rejectsBadPairTypes()
        checksCandidatePairTexts()
        checksPipeLines()

        print("DirectICECheck: \(tally.passed) passed, \(tally.failed) failed")
        exit(tally.failed == 0 ? 0 : 1)
    }

    // MARK: 候选

    static func acceptsDirectCandidates() {
        let valid = [
            host,
            "1 1 udp 2122260223 192.0.2.10 54321 typ host",
            "candidate:abc+/9 2 udp 1686052607 2001:db8::1 9 typ srflx raddr 2001:db8::2 rport 9",
            "candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype passive",
            "candidate:3 1 udp 1845501695 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0 generation 0 ufrag AbC1 network-id 1 network-cost 10",
            "candidate:3 1 tcp 1845501695 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 0 tcptype so",
            prflx,
            "candidate:5 1 udp 2122260223 9f3a1c2e-1111-2222-3333-444455556666.local 54321 typ host",
            "candidate:5 1 udp 2122260223 host.example.test 54321 typ host",
            "candidate:6 256 udp 2147483647 192.0.2.10 65535 typ host ufrag 1234",
            "candidate:6 1 udp 1 ::1 1 typ host",
            "candidate:6 1 udp 1 ::ffff:192.0.2.10 1 typ host",
            "candidate:" + repeated("a", 32) + " 1 udp 1 192.0.2.10 1 typ host generation 4294967295 ufrag " + repeated("b", 256),
            "candidate:6 1 udp 1 192.0.2.10 1 typ host ufrag abcd network-id 9999999999999999 network-cost 0",
        ]
        for (index, text) in valid.enumerated() {
            acceptsCandidate(text, "valid candidate #\(index)")
        }
    }

    static func rejectsRelay() {
        for type in ["relay", "RELAY", "Relay", "rElAy"] {
            rejects(.relayNotAllowed, "relay case \(type)") {
                _ = try DirectICE.assertDirectCandidate(relay(type))
            }
        }
    }

    static func rejectsOtherTypes() {
        for type in ["foo", "HOST", "Host", "srflx2", "relayx", "host."] {
            rejects(.typeNotAllowed, "other type \(type)") {
                _ = try DirectICE.assertDirectCandidate("candidate:1 1 udp 2122260223 192.0.2.10 54321 typ \(type)")
            }
        }
    }

    static func rejectsRepeatedTypAndHiddenRelay() {
        rejects(.duplicateAttribute, "repeated typ relay") { _ = try DirectICE.assertDirectCandidate(host + " typ relay") }
        rejects(.duplicateAttribute, "repeated typ host") { _ = try DirectICE.assertDirectCandidate(host + " typ host") }
        rejects(.duplicateAttribute, "repeated typ srflx") { _ = try DirectICE.assertDirectCandidate(host + " typ srflx") }
        rejects(.unknownAttribute, "relay attribute") { _ = try DirectICE.assertDirectCandidate(host + " relay 1") }
        rejects(.invalidField, "relay values") {
            _ = try DirectICE.assertDirectCandidate(host + " raddr relay.example.test rport 1 tcptype relay")
        }
    }

    static func rejectsLineBreaksAndNonPrintable() {
        let breaks = ["\n", "\r\n", "\r", "\u{0b}", "\u{0c}", "\u{85}", "\u{2028}", "\u{2029}"]
        for (index, brk) in breaks.enumerated() {
            rejects(.lineBreak, "break appended #\(index)") {
                _ = try DirectICE.assertDirectCandidate(host + brk + "a=" + relay())
            }
            rejects(.lineBreak, "break at end #\(index)") { _ = try DirectICE.assertDirectCandidate(host + brk) }
            rejects(.lineBreak, "break before #\(index)") { _ = try DirectICE.assertDirectCandidate(brk + host) }
        }
        let bad = ["\0", "\t", "\u{7f}", "\u{e9}"]
        for (index, char) in bad.enumerated() {
            rejects(.invalidCharacter, "non-printable at end #\(index)") {
                _ = try DirectICE.assertDirectCandidate(host + char)
            }
            rejects(.invalidCharacter, "non-printable inside #\(index)") {
                _ = try DirectICE.assertDirectCandidate("candidate:1 1" + char + "udp 2122260223 192.0.2.10 54321 typ host")
            }
        }
    }

    static func checksPorts() {
        for port in ["1", "65535"] {
            acceptsCandidate(host(port), "port \(port)")
        }
        for port in ["0", "65536", "99999", "123456", "-1", "+1", "12a", "01", "1.5", "0x10"] {
            rejects(.invalidField, "port \(port)") { _ = try DirectICE.assertDirectCandidate(host(port)) }
        }
        rejects(.invalidCharacter, "fullwidth port") {
            _ = try DirectICE.assertDirectCandidate(host("\u{ff15}\u{ff14}\u{ff13}\u{ff12}\u{ff11}"))
        }
        rejects(.invalidStructure, "empty port") { _ = try DirectICE.assertDirectCandidate(host("")) }
        for port in ["65536", "123456", "-1", "x"] {
            rejects(.invalidField, "rport \(port)") {
                _ = try DirectICE.assertDirectCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport " + port)
            }
        }
        acceptsCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0", "zero base")
    }

    static func checksNumericFields() {
        for value in ["0", "257", "1000", "01", "a", "-1", "+1", "1.0"] {
            rejects(.invalidField, "component \(value)") { _ = try DirectICE.assertDirectCandidate(withField(1, value)) }
        }
        for value in ["0", "2147483648", "12345678901", "-1", "x", "1e3"] {
            rejects(.invalidField, "priority \(value)") { _ = try DirectICE.assertDirectCandidate(withField(3, value)) }
        }
        for value in [repeated("a", 33), "a-b", "a:b", "a.b"] {
            rejects(.invalidField, "foundation \(value)") { _ = try DirectICE.assertDirectCandidate(withField(0, value)) }
        }
        for value in ["UDP", "Udp", "sctp", "SCTP", "udp,"] {
            rejects(.invalidField, "transport \(value)") { _ = try DirectICE.assertDirectCandidate(withField(2, value)) }
        }
        for index in 0..<4 {
            rejects(.invalidStructure, "empty field \(index)") { _ = try DirectICE.assertDirectCandidate(withField(index, "")) }
        }
        rejects(.invalidField, "generation overflow") { _ = try DirectICE.assertDirectCandidate(host + " generation 4294967296") }
        rejects(.invalidField, "generation text") { _ = try DirectICE.assertDirectCandidate(host + " generation x") }
        rejects(.invalidField, "network-id 17 digits") { _ = try DirectICE.assertDirectCandidate(host + " network-id " + repeated("9", 17)) }
        rejects(.invalidField, "network-cost negative") { _ = try DirectICE.assertDirectCandidate(host + " network-cost -1") }
        for value in ["abc", repeated("a", 257), "ab-cd"] {
            rejects(.invalidField, "ufrag \(value.count) chars") { _ = try DirectICE.assertDirectCandidate(host + " ufrag " + value) }
        }
    }

    static func rejectsMalformedAddresses() {
        let bad = [
            "192.0.2.999", "192.0.2", "1.2.3.4.5", "192.0.2.01", "0x7f.1", "2001:db8:::1", "fe80::1%en0", "::1%lo0",
            "host..test", "-bad.test", "bad-.test", "localhost", "host.example.test.", "a_b.test", "host.1",
            repeated("x", 64) + ".test", "host.example.test:54321", "[2001:db8::1]",
        ]
        for (index, address) in bad.enumerated() {
            rejects(.invalidField, "address #\(index)") {
                _ = try DirectICE.assertDirectCandidate("candidate:1 1 udp 2122260223 \(address) 54321 typ host")
            }
            rejects(.invalidField, "raddr #\(index)") {
                _ = try DirectICE.assertDirectCandidate("candidate:1 1 udp 2122260223 192.0.2.10 54321 typ srflx raddr \(address) rport 1")
            }
        }
    }

    static func rejectsMalformedStructureAndAttributes() {
        let bad = [
            "candidate:",
            " " + host,
            host + " ",
            host + "  generation 0",
            "candidate:1  1 udp 2122260223 192.0.2.10 54321 typ host",
            "candidate:1 1 udp 2122260223 host .test 54321 typ host",
            host + " generation",
            host + " generation 0 ufrag",
            "candidate:1 1 udp 2122260223 192.0.2.10 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 TYP host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 generation 0 typ host",
            host + " generation 0 ufrag abcd extra",
        ]
        rejectsEach(bad, .invalidStructure, "structure") { _ = try DirectICE.assertDirectCandidate($0) }
        for (index, text) in ["candidate:candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", "a=" + host, "a=candidate:" + host].enumerated() {
            rejects(.invalidField, "prefixed #\(index)") { _ = try DirectICE.assertDirectCandidate(text) }
        }
        let unknown = ["foo bar", "__proto__ x", "constructor x", "toString x", "rAddr 192.0.2.1 rport 1", "raddr 192.0.2.1 rport 1 relay 1"]
        rejectsEach(unknown, .unknownAttribute, "unknown attribute") { _ = try DirectICE.assertDirectCandidate(host + " " + $0) }
        let duplicated = ["generation 0 generation 1", "ufrag abcd ufrag efgh", "raddr 192.0.2.1 rport 1 raddr 192.0.2.2 rport 2"]
        rejectsEach(duplicated, .duplicateAttribute, "duplicate attribute") { _ = try DirectICE.assertDirectCandidate(host + " " + $0) }
    }

    static func enforcesBaseAndTcptypeRules() {
        rejects(.invalidField, "host with base") { _ = try DirectICE.assertDirectCandidate(host + " raddr 192.0.2.11 rport 1") }
        rejects(.invalidField, "host with raddr") { _ = try DirectICE.assertDirectCandidate(host + " raddr 192.0.2.11") }
        rejects(.invalidField, "host with rport") { _ = try DirectICE.assertDirectCandidate(host + " rport 1") }
        rejects(.invalidField, "srflx without base") {
            _ = try DirectICE.assertDirectCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx")
        }
        rejects(.invalidField, "srflx without rport") {
            _ = try DirectICE.assertDirectCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10")
        }
        rejects(.invalidField, "prflx without raddr") {
            _ = try DirectICE.assertDirectCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx rport 1")
        }
        rejects(.invalidField, "prflx without base") {
            _ = try DirectICE.assertDirectCandidate("candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx")
        }
        rejects(.invalidField, "udp with tcptype") { _ = try DirectICE.assertDirectCandidate(host + " tcptype active") }
        rejects(.invalidStructure, "empty tcptype") {
            _ = try DirectICE.assertDirectCandidate("candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype ")
        }
        for value in ["act", "ACTIVE", "relay"] {
            rejects(.invalidField, "tcptype \(value)") {
                _ = try DirectICE.assertDirectCandidate("candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype " + value)
            }
        }
    }

    static func rejectsEmptyAndOversized() {
        rejects(.invalidInput, "nil candidate") { _ = try DirectICE.assertDirectCandidate(nil) }
        rejects(.invalidInput, "empty candidate") { _ = try DirectICE.assertDirectCandidate("") }
        rejects(.tooLarge, "1025 bytes") { _ = try DirectICE.assertDirectCandidate(repeated("a", 1025)) }
        rejects(.invalidStructure, "1024 bytes") { _ = try DirectICE.assertDirectCandidate(repeated("a", 1024)) }
        rejects(.invalidCharacter, "480 two-byte chars") {
            _ = try DirectICE.assertDirectCandidate(host + " " + repeated("\u{e9}", 480))
        }
        rejects(.tooLarge, "485 two-byte chars") {
            _ = try DirectICE.assertDirectCandidate(host + " " + repeated("\u{e9}", 485))
        }
    }

    static func errorsNeverCarryInput() {
        let marker = "MARKER-7f3a9c"
        let samples = [
            "candidate:\(marker) 1 udp 2122260223 192.0.2.10 54321 typ relay raddr 192.0.2.10 rport 1",
            "candidate:1 1 udp 2122260223 \(marker)..test 54321 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 \(marker) typ host",
            "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host \(marker) x",
        ]
        var messages = Set<String>()
        func collect(_ label: String, _ body: () throws -> Void) {
            do {
                try body()
                check(false, "\(label): nothing thrown")
            } catch let error as DirectICEError {
                let text = String(describing: error)
                check(text == "ice-policy: " + error.code, "\(label): fixed message")
                check(!text.contains(marker) && !error.code.contains(marker), "\(label): no input in error")
                messages.insert(error.message)
            } catch {
                check(false, "\(label): unexpected error")
            }
        }
        for (index, input) in samples.enumerated() {
            collect("candidate marker #\(index)") { _ = try DirectICE.assertDirectCandidate(input) }
        }
        collect("candidate oversized marker") { _ = try DirectICE.assertDirectCandidate(repeated(marker, 300)) }
        for (index, input) in samples.enumerated() {
            collect("sdp marker #\(index)") { _ = try DirectICE.assertDirectSDP("v=0\r\na=" + input + "\r\n") }
        }
        collect("sdp oversized marker") { _ = try DirectICE.assertDirectSDP("a=" + repeated(marker, 65537)) }
        collect("pair local marker") { _ = try DirectICE.assertDirectPair(localType: marker, remoteType: "host") }
        collect("pair remote marker") { _ = try DirectICE.assertDirectPair(localType: "host", remoteType: marker) }
        collect("pair relay") { _ = try DirectICE.assertDirectPair(localType: "host", remoteType: "relay") }
        let expected = [
            "ice-policy: invalid-field", "ice-policy: relay-not-allowed", "ice-policy: sdp-too-large",
            "ice-policy: too-large", "ice-policy: type-not-allowed", "ice-policy: unknown-attribute",
        ]
        check(messages.sorted() == expected, "fixed error set")
        for error in DirectICEError.allCases {
            check(error.message == "ice-policy: " + error.code && !error.message.contains(marker), "fixed error \(error.code)")
        }
    }

    // MARK: SDP

    static func acceptsDirectSDP() {
        let cases = [
            sdp(),
            sdp("a=end-of-candidates"),
            sdp("a=remote-candidates:1 192.0.2.10 54321 2 2001:db8::1 54322"),
            sdp("a=" + host, "a=" + srflx, "a=" + prflx),
            sdp("m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=" + host, "m=video 9 UDP/TLS/RTP/SAVPF 96", "a=" + srflx),
            ["v=0", "a=" + host, "a=" + srflx, ""].joined(separator: "\n"),
            ["v=0", "a=" + host, "a=" + srflx, ""].joined(separator: "\r"),
        ]
        for (index, text) in cases.enumerated() {
            do {
                check(try DirectICE.assertDirectSDP(text), "direct sdp #\(index)")
            } catch {
                check(false, "direct sdp #\(index): unexpected \((error as? DirectICEError)?.code ?? "error")")
            }
        }
    }

    static func rejectsRelayInSDP() {
        for type in ["relay", "RELAY", "Relay"] {
            let line = "a=" + relay(type)
            let cases = [
                sdp(line),
                sdp("a=" + host, line),
                sdp("a=" + host, "m=video 9 UDP/TLS/RTP/SAVPF 96", line),
                "v=0\r\na=" + host + "\r\n" + line,
                "v=0\r\na=" + host + "\n" + line,
                "v=0\r\na=" + host + "\r" + line,
                "v=0\r\na=" + host + "\r\na=" + srflx + "\r\n" + line,
            ]
            for (index, text) in cases.enumerated() {
                rejects(.relayNotAllowed, "relay sdp \(type) #\(index)") { _ = try DirectICE.assertDirectSDP(text) }
            }
        }
    }

    static func rejectsCandidateLikeLines() {
        let structure = [
            sdp(host),
            sdp(" a=" + host),
            sdp("a= " + host),
            sdp("a = " + host),
            sdp("A=" + host),
            sdp("a=CANDIDATE:1 1 udp 2122260223 192.0.2.10 54321 typ host"),
            sdp("a=candidate :1 1 udp 2122260223 192.0.2.10 54321 typ host"),
            sdp("a=candidate:"),
            sdp("a=" + host + " "),
            sdp("a=candidate:" + repeated("x", 1014)),
        ]
        rejectsEach(structure, .invalidStructure, "candidate-like line") { _ = try DirectICE.assertDirectSDP($0) }
        rejects(.duplicateAttribute, "sdp repeated typ") { _ = try DirectICE.assertDirectSDP(sdp("a=" + host + " typ relay")) }
        rejects(.tooLarge, "sdp candidate 1015") { _ = try DirectICE.assertDirectSDP(sdp("a=candidate:" + repeated("x", 1015))) }
    }

    static func rejectsInvalidRemoteCandidates() {
        let lines = [
            "a=remote-candidates:", "a=remote-candidates:1 192.0.2.10", "a=remote-candidates:1 192.0.2.10 0",
            "a=remote-candidates:1 192.0.2.10 65536", "a=remote-candidates:1 192.0.2.999 1", "a=remote-candidates:0 192.0.2.10 1",
            "a=remote-candidates:1 192.0.2.10 1 2",
        ]
        rejectsEach(lines, .invalidRemoteCandidates, "remote-candidates") { _ = try DirectICE.assertDirectSDP(sdp($0)) }
        rejects(.invalidStructure, "bare remote-candidates") { _ = try DirectICE.assertDirectSDP(sdp("remote-candidates:1 192.0.2.10 1")) }
        rejects(.invalidStructure, "indented remote-candidates") { _ = try DirectICE.assertDirectSDP(sdp(" a=remote-candidates:1 192.0.2.10 1")) }
    }

    static func rejectsInvalidSDPInput() {
        rejects(.invalidCharacter, "sdp null") { _ = try DirectICE.assertDirectSDP(sdp("a=" + host + "\0")) }
        rejects(.invalidCharacter, "sdp line separator") {
            _ = try DirectICE.assertDirectSDP(sdp("a=" + host + "\u{2028}" + "a=" + relay()))
        }
        rejects(.invalidCharacter, "sdp non-ascii") { _ = try DirectICE.assertDirectSDP(sdp("s=caf\u{e9}")) }
        rejects(.invalidCharacter, "sdp tab") { _ = try DirectICE.assertDirectSDP(sdp("a=ice-ufrag:Ab\tC1")) }
        rejects(.sdpTooLarge, "sdp 65537") { _ = try DirectICE.assertDirectSDP("a=" + repeated("x", 65537)) }
        do {
            check(try DirectICE.assertDirectSDP("a=" + repeated("x", 65534)), "sdp 65536 bytes")
        } catch {
            check(false, "sdp 65536 bytes: unexpected \((error as? DirectICEError)?.code ?? "error")")
        }
        rejects(.invalidInput, "nil sdp") { _ = try DirectICE.assertDirectSDP(nil) }
        rejects(.invalidInput, "empty sdp") { _ = try DirectICE.assertDirectSDP("") }
    }

    static func capsSDPCandidates() {
        func many(_ count: Int, _ first: Int = 1) -> [String] {
            (0..<count).map { "a=candidate:\(first + $0) 1 udp 2122260223 192.0.2.10 \(10000 + first + $0) typ host" }
        }
        func groups(_ count: Int) -> String {
            (0..<count).map { "\($0 % 2 + 1) 192.0.2.\($0 % 250 + 1) \(10000 + $0)" }.joined(separator: " ")
        }
        func remote(_ count: Int) -> String { "a=remote-candidates:" + groups(count) }
        func sdp(_ lines: [String]) -> String {
            let base = [
                "v=0", "o=- 1 2 IN IP4 192.0.2.10", "s=-", "t=0 0",
                "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0",
                "a=ice-ufrag:AbC1", "a=ice-pwd:0123456789abcdef0123456789abcdef",
            ]
            return (base + lines + [""]).joined(separator: "\r\n")
        }
        func accepts(_ label: String, _ lines: [String]) {
            do {
                check(try DirectICE.assertDirectSDP(sdp(lines)), label)
            } catch {
                check(false, "\(label): unexpected \((error as? DirectICEError)?.code ?? "error")")
            }
        }
        accepts("64 candidates", many(64))
        rejects(.tooManyCandidates, "65 candidates") { _ = try DirectICE.assertDirectSDP(sdp(many(65))) }
        rejects(.tooManyCandidates, "two sections over cap") {
            _ = try DirectICE.assertDirectSDP(sdp(many(40) + ["m=video 9 UDP/TLS/RTP/SAVPF 96"] + many(25, 41)))
        }
        accepts("63 plus srflx", many(2) + ["a=" + srflx] + many(61, 3))
        rejects(.relayNotAllowed, "relay under cap") {
            _ = try DirectICE.assertDirectSDP(sdp(many(2) + ["a=" + relay()] + many(62, 3)))
        }
        rejects(.tooManyCandidates, "relay over cap") { _ = try DirectICE.assertDirectSDP(sdp(many(64) + ["a=" + relay()])) }
        rejects(.tooManyCandidates, "host over cap") { _ = try DirectICE.assertDirectSDP(sdp(many(64) + ["a=" + host])) }
        accepts("63 plus one group", many(63) + [remote(1)])
        rejects(.tooManyCandidates, "63 plus two groups") { _ = try DirectICE.assertDirectSDP(sdp(many(63) + [remote(2)])) }
        rejects(.tooManyCandidates, "64 plus one group") { _ = try DirectICE.assertDirectSDP(sdp(many(64) + [remote(1)])) }
        accepts("64 groups", [remote(64)])
        rejects(.tooManyCandidates, "65 groups") { _ = try DirectICE.assertDirectSDP(sdp([remote(65)])) }
        accepts("32 plus 32 groups", [remote(32), remote(32)])
        rejects(.tooManyCandidates, "33 plus 32 groups") { _ = try DirectICE.assertDirectSDP(sdp([remote(33), remote(32)])) }
        accepts("no candidates", [])
    }

    // MARK: 选中对

    static func acceptsDirectPair() {
        for local in ["host", "srflx", "prflx"] {
            for remote in ["host", "srflx", "prflx"] {
                do {
                    check(try DirectICE.assertDirectPair(localType: local, remoteType: remote), "pair \(local)/\(remote)")
                } catch {
                    check(false, "pair \(local)/\(remote): unexpected \((error as? DirectICEError)?.code ?? "error")")
                }
            }
        }
    }

    static func rejectsBadPairTypes() {
        for flip in [false, true] {
            func sides(_ first: String?, _ second: String?) -> (String?, String?) {
                flip ? (second, first) : (first, second)
            }
            for type in ["relay", "RELAY", "Relay", "rElAy"] {
                let (local, remote) = sides(type, "host")
                rejects(.relayNotAllowed, "pair relay \(type) flip \(flip)") {
                    _ = try DirectICE.assertDirectPair(localType: local, remoteType: remote)
                }
            }
            for type in ["foo", "HOST", "Host", "srflx2", "relayx", "host ", " host", "unknown", "host\n"] {
                let (local, remote) = sides(type, "prflx")
                rejects(.typeNotAllowed, "pair unknown flip \(flip)") {
                    _ = try DirectICE.assertDirectPair(localType: local, remoteType: remote)
                }
            }
            for type in ["", nil] {
                let (local, remote) = sides(type, "srflx")
                rejects(.missingPairType, "pair missing flip \(flip)") {
                    _ = try DirectICE.assertDirectPair(localType: local, remoteType: remote)
                }
            }
        }
        rejects(.relayNotAllowed, "pair relay/relay") { _ = try DirectICE.assertDirectPair(localType: "relay", remoteType: "relay") }
        rejects(.relayNotAllowed, "pair relay/missing") { _ = try DirectICE.assertDirectPair(localType: "relay", remoteType: nil) }
        rejects(.missingPairType, "pair missing/relay") { _ = try DirectICE.assertDirectPair(localType: nil, remoteType: "relay") }
        rejects(.relayNotAllowed, "pair host/RELAY") { _ = try DirectICE.assertDirectPair(localType: "host", remoteType: "RELAY") }
    }

    static func checksCandidatePairTexts() {
        func pair(_ label: String, _ local: String?, _ remote: String?, _ expected: DirectICE.Pair) {
            do {
                check(try DirectICE.assertDirectCandidatePair(local: local, remote: remote) == expected, label)
            } catch {
                check(false, "\(label): unexpected \((error as? DirectICEError)?.code ?? "error")")
            }
        }
        pair("texts host/srflx", host, srflx, DirectICE.Pair(localType: "host", remoteType: "srflx"))
        pair("texts prflx/host", prflx, host, DirectICE.Pair(localType: "prflx", remoteType: "host"))
        pair("texts host/host", host, host, DirectICE.Pair(localType: "host", remoteType: "host"))

        let withoutType = "candidate:1 1 udp 2122260223 192.0.2.10 54321"
        let danglingType = "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ"
        let short = "candidate:1 1 udp 2122260223 192.0.2.10 typ host"
        let unknown = "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ foo"
        let upper = "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ HOST"
        rejects(.relayNotAllowed, "texts host/relay") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: relay()) }
        rejects(.relayNotAllowed, "texts relay/host") { _ = try DirectICE.assertDirectCandidatePair(local: relay(), remote: host) }
        rejects(.relayNotAllowed, "texts host/RELAY") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: relay("RELAY")) }
        rejects(.typeNotAllowed, "texts host/unknown") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: unknown) }
        rejects(.typeNotAllowed, "texts unknown/host") { _ = try DirectICE.assertDirectCandidatePair(local: unknown, remote: host) }
        rejects(.typeNotAllowed, "texts host/HOST") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: upper) }
        rejects(.invalidStructure, "texts host/no typ") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: withoutType) }
        rejects(.invalidStructure, "texts no typ/host") { _ = try DirectICE.assertDirectCandidatePair(local: withoutType, remote: host) }
        rejects(.invalidStructure, "texts host/dangling typ") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: danglingType) }
        rejects(.invalidStructure, "texts host/short") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: short) }
        rejects(.duplicateAttribute, "texts host/hidden relay") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: host + " typ relay") }
        rejects(.invalidInput, "texts empty/host") { _ = try DirectICE.assertDirectCandidatePair(local: "", remote: host) }
        rejects(.invalidInput, "texts nil/host") { _ = try DirectICE.assertDirectCandidatePair(local: nil, remote: host) }
        rejects(.invalidInput, "texts host/nil") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: nil) }
        rejects(.invalidInput, "texts local first") { _ = try DirectICE.assertDirectCandidatePair(local: "", remote: relay()) }
        rejects(.invalidField, "texts srflx without base") { _ = try DirectICE.assertDirectCandidatePair(local: host, remote: "candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx") }
    }

    // MARK: --pipe

    static func base64(_ text: String) -> String {
        Data(text.utf8).base64EncodedString()
    }

    /// 标准 base64；容忍缺失的填充、URL 安全字母和空白。解不出就返回 nil。
    static func decode(_ field: String) -> String? {
        var text = field.filter { !" \t\r\n".utf8.contains($0.utf8.first ?? 0) }
        text = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = text.utf8.count % 4
        if remainder == 1 { return nil }
        if remainder != 0 { text += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: text, options: [.ignoreUnknownCharacters]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// 一行输入对应的唯一输出：ok 或 reject。
    static func judge(_ line: String) -> String {
        let fields = line.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        guard let kind = fields.first else { return "reject" }
        do {
            switch kind {
            case "candidate":
                guard fields.count == 2, let text = decode(fields[1]) else { return "reject" }
                _ = try DirectICE.assertDirectCandidate(text)
            case "sdp":
                guard fields.count == 2, let text = decode(fields[1]) else { return "reject" }
                _ = try DirectICE.assertDirectSDP(text)
            case "pair":
                guard fields.count == 3, let local = decode(fields[1]), let remote = decode(fields[2]) else { return "reject" }
                _ = try DirectICE.assertDirectCandidatePair(local: local, remote: remote)
            default:
                return "reject"
            }
            return "ok"
        } catch {
            return "reject"
        }
    }

    static func runPipe() {
        while let line = readLine(strippingNewline: true) {
            fputs(judge(line) + "\n", stdout)
            fflush(stdout)
        }
    }

    static func checksPipeLines() {
        let padded = base64(host)
        let unpadded = padded.hasSuffix("=") ? String(padded.dropLast()) : padded
        let cases: [(String, String)] = [
            ("candidate " + base64(host), "ok"),
            ("candidate " + base64(srflx), "ok"),
            ("candidate " + base64(relay()), "reject"),
            ("candidate " + base64(""), "reject"),
            ("candidate " + unpadded, "ok"),
            ("sdp " + base64(sdp("a=" + host)), "ok"),
            ("sdp " + base64(sdp("a=" + relay())), "reject"),
            ("pair " + base64(host) + " " + base64(srflx), "ok"),
            ("pair " + base64(host) + " " + base64(relay()), "reject"),
            ("pair " + base64(host), "reject"),
            ("pair " + base64(host) + " " + base64(srflx) + " " + base64(host), "reject"),
            ("candidate", "reject"),
            ("candidate " + base64(host) + " " + base64(host), "reject"),
            ("candidate !!!", "reject"),
            ("bogus " + base64(host), "reject"),
            ("", "reject"),
        ]
        for (index, item) in cases.enumerated() {
            check(judge(item.0) == item.1, "pipe line #\(index)")
        }
    }
}
