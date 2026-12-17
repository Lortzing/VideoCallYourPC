import Foundation

protocol DescriptionEndpoint {
    func send(_ sdp:String) throws -> SignedDescription.Packet
    func receive(_ packet:SignedDescription.Packet) throws -> String
}
extension SignedDescription: DescriptionEndpoint {}

// Test-only partner. Only descriptions cross this pipe. No media or private keys.
final class SDPPartner: DescriptionEndpoint {
    enum Failure: Error { case invalid }
    private let java = Process(), input = Pipe(), output = Pipe()
    private let classes: String
    init(classes:String) { self.classes = classes }

    func start(mac:DeviceKeyPublic, session:String, deadline:UInt64) throws -> DeviceKeyPublic {
        java.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        java.arguments = ["-Djava.awt.headless=true","-Djdk.net.hosts.file=/dev/null","-cp",classes,"com.lortzing.videocall.SDPPartner"]
        java.standardInput = input
        java.standardOutput = output
        try java.run()
        guard let phone = try DeviceKeyPublic(x963:read()) else { throw Failure.invalid }
        try write(mac.x963)
        try write(Data(session.utf8))
        try write(Data(String(deadline).utf8))
        return phone
    }
    deinit { if java.isRunning { java.terminate() } }

    private func write(_ data:Data) throws {
        guard (1...131072).contains(data.count) else { throw Failure.invalid }
        let prefix = withUnsafeBytes(of:UInt32(data.count).bigEndian) { Data($0) }
        try input.fileHandleForWriting.write(contentsOf:prefix + data)
    }
    private func read() throws -> Data {
        let pipe = output.fileHandleForReading
        let header = pipe.readData(ofLength:4)
        let size = header.reduce(0) { ($0 << 8) | Int($1) }
        guard header.count == 4, (1...131072).contains(size) else { throw Failure.invalid }
        let data = pipe.readData(ofLength:size)
        guard data.count == size else { throw Failure.invalid }
        return data
    }
    func receive(_ packet:SignedDescription.Packet) throws -> String {
        try write(packet.message)
        try write(packet.signature)
        guard let value = String(data:try read(),encoding:.ascii) else { throw Failure.invalid }
        return value
    }
    func send(_ sdp:String) throws -> SignedDescription.Packet {
        try write(Data(sdp.utf8))
        let packet = try SignedDescription.Packet(message:read(),signature:read())
        return packet
    }
    func fragment(_ data:Data) throws { try write(data) }
    func decoded() throws -> (Data,Data) { (try read(),try read()) }
    func finish() throws {
        input.fileHandleForWriting.closeFile()
        java.waitUntilExit()
        guard java.terminationStatus == 0 else { throw Failure.invalid }
    }
}
