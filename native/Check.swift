#if LOOPBACK
import AppKit
import CoreImage
@main struct Check {
    @MainActor static func main() async throws {
        for invalid in ["0.0.0.0","127.0.0.1","::1","fe80::1","169.254.1.1","ff02::1","224.0.0.1"] {
            precondition(!LocalAddress.eligible(invalid))
        }
        for address in ["192.168.0.1","fd00::2","2001:db8::1"] {
            precondition(LocalAddress.eligible(address))
            let temporary = try Invite(address,create:true).text
            let pairing = try PairingInvite(address:address).text
            for (text, kind) in [(temporary, InvitationKind.temporary(temporary)), (pairing, .pairing(pairing))] {
                let image = NSBitmapImageRep(cgImage:InvitationQR.generate(text)!)
                let png = image.representation(using:.png,properties:[:])!
                let result = try InvitationQR.extractKind(png)
                precondition(result == kind && InvitationQR.classify(text) == kind)
                let child = Process(), pipe = Pipe()
                child.executableURL = URL(fileURLWithPath:"/usr/bin/java")
                child.arguments = ["-Djava.awt.headless=true","-cp",
                    ".local/direct-test:android/third_party/zxing/core-3.5.4.jar",
                    "com.lortzing.videocall.AppleQRCheck"]
                child.standardInput = pipe
                try child.run()
                let stream = pipe.fileHandleForWriting
                stream.write(withUnsafeBytes(of:UInt16(text.utf8.count).bigEndian) { Data($0) })
                stream.write(Data(text.utf8))
                stream.write(withUnsafeBytes(of:UInt32(png.count).bigEndian) { Data($0) })
                stream.write(png)
                stream.closeFile()
                child.waitUntilExit()
                precondition(child.terminationStatus == 0)
            }
        }
        let invalidQR = NSBitmapImageRep(cgImage:InvitationQR.generate("not an invitation")!)
        precondition((try? InvitationQR.extract(invalidQR.representation(using:.png,properties:[:])!)) == nil)
        print("Address filtering and Apple-to-Swift/JVM QR round trips passed")
        for invalid in ["0.0.0.0","::","example.com","wss://example.com/call","224.0.0.1"] {
            precondition((try? Invite(invalid,create:true)) == nil)
        }
        for address in ["127.0.0.1","::1"] {
            try await check(address)
        }
    }
    @MainActor static func check(_ address: String) async throws {
        let invite = try Invite(address, create:true)
        var a = Cipher(invite,mac:true), b = Cipher(invite,mac:false)
        let packet = try a.seal(Data([42]))
        precondition((try? a.open(packet)) == nil)
        precondition((try? b.open(packet + Data([1]))) == nil)
        precondition((try? b.open(packet)) == Data([42]))
        precondition((try? b.open(packet)) == nil)
        let mac = Link(invite,mac:true)
        let phone = Link(try Invite(invite.text,create:false),mac:false)
        try await mac.listen(on:.any) { port in phone.connect(port:port) }
        async let accept: Void = mac.authenticate()
        try await phone.authenticate()
        try await accept
        try await phone.send(Data([1]))
        let call = try await mac.receive()
        precondition(call == Data([1]))
        let context = CIContext()
        for red in [true,false,true] {
            let image = CIImage(color:red ? .red : .blue).cropped(to:CGRect(x:0,y:0,width:320,height:200))
            let frame = context.jpegRepresentation(of:image,colorSpace:CGColorSpace(name:CGColorSpace.sRGB)!)!
            try await mac.send(frame)
            let decoded = try await phone.receive()
            precondition(decoded == frame)
            let pixel = NSBitmapImageRep(data:decoded)!.colorAt(x:10,y:10)!.usingColorSpace(.sRGB)!
            precondition(red ? pixel.redComponent > 0.9 : pixel.blueComponent > 0.9)
            try await phone.send(Data([2]))
            let ack = try await mac.receive()
            precondition(ack == Data([2]))
        }
        phone.close()
        do { _ = try await mac.receive(); fatalError() } catch {}
        mac.close()
        // A different invitation must fail before a caller can reach ringing.
        let rejected = Link(invite,mac:true)
        let stranger = Link(try Invite(address,create:true),mac:false)
        try await rejected.listen(on:.any) { port in stranger.connect(port:port) }
        let attempt = Task { try await rejected.authenticate() }
        do { try await stranger.authenticate(); fatalError("unexpected authentication") }
        catch { stranger.close() }
        do { try await attempt.value; fatalError("wrong key accepted") } catch {}
        rejected.close()

        let host = Link(invite,mac:true)
        let child = Process(), pipe = Pipe()
        child.executableURL = URL(fileURLWithPath:"/usr/bin/java")
        child.arguments = ["-cp",".local/direct-test","com.lortzing.videocall.Check"]
        child.standardInput = pipe
        try child.run()
        defer { if child.isRunning { child.terminate() } }
        try await host.listen(on:.any) { port in
            pipe.fileHandleForWriting.write(Data("\(invite.text)\n\(port.rawValue)\n".utf8))
            pipe.fileHandleForWriting.closeFile()
        }
        try await host.authenticate()
        for red in [true,false,true] {
            let image = CIImage(color:red ? .red : .blue).cropped(to:CGRect(x:0,y:0,width:320,height:200))
            try await host.send(context.jpegRepresentation(of:image,colorSpace:CGColorSpace(name:CGColorSpace.sRGB)!)!)
            let reply = try await host.receive()
            precondition(reply == Data([2]))
        }
        host.close()
        child.waitUntilExit()
        precondition(child.terminationStatus == 0)
        print("Swift and JVM direct connection passed")
    }
}
#endif
