import Foundation
import CoreImage
import ImageIO
import Network

enum InvitationQR {
    static func generate(_ text: String) -> CGImage? {
        guard let filter = CIFilter(name:"CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8),forKey:"inputMessage")
        filter.setValue("M",forKey:"inputCorrectionLevel")
        guard let code = filter.outputImage else { return nil }
        let rect = code.extent.insetBy(dx:-5,dy:-5)
        let paper = CIImage(color:.white).cropped(to:rect)
        let result = code.composited(over:paper).transformed(by:.init(scaleX:8,y:8))
        return CIContext().createCGImage(result,from:result.extent)
    }

    static func extract(_ data: Data) throws -> String {
        guard data.count <= 12 * 1024 * 1024,
              let source = CGImageSourceCreateWithData(data as CFData,nil),
              CGImageSourceGetCount(source) == 1,
              let props = CGImageSourceCopyPropertiesAtIndex(source,0,nil) as? [CFString:Any],
              let width = props[kCGImagePropertyPixelWidth] as? Int,
              let height = props[kCGImagePropertyPixelHeight] as? Int,
              (1...10000).contains(width), (1...10000).contains(height),
              width * height <= 32_000_000 else { throw LinkError.invalid }
        let options: [CFString:Any] = [kCGImageSourceCreateThumbnailFromImageAlways:true,
            kCGImageSourceThumbnailMaxPixelSize:2048,kCGImageSourceCreateThumbnailWithTransform:true]
        guard let frame = CGImageSourceCreateThumbnailAtIndex(source,0,options as CFDictionary),
              let detector = CIDetector(ofType:CIDetectorTypeQRCode,context:nil,
                                        options:[CIDetectorAccuracy:CIDetectorAccuracyHigh]) else { throw LinkError.invalid }
        let found = detector.features(in:CIImage(cgImage:frame))
        guard found.count == 1, let text = (found.first as? CIQRCodeFeature)?.messageString,
              text.utf8.count <= 160 else { throw LinkError.invalid }
        return try Invite(text,create:false).text
    }
}

#if os(macOS)
import Darwin
struct LocalAddress: Identifiable {
    let name: String
    let address: String
    var id: String { address }
    var label: String { "\(name) · \(address) · \(scope)" }
    var scope: String {
        if let ip = IPv4Address(address) {
            let b = Array(ip.rawValue)
            if b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1])) ||
               (b[0] == 192 && b[1] == 168) || (b[0] == 100 && (64...127).contains(b[1])) {
                return "私网 IPv4"
            }
            return "IPv4，需确认可达"
        }
        return IPv6Address(address)?.rawValue.first.map { $0 & 0xfe == 0xfc } == true
            ? "私网 IPv6" : "IPv6，需确认可达"
    }

    static func eligible(_ value: String) -> Bool {
        guard !value.contains("%") else { return false }
        if let ip = IPv4Address(value) {
            let b = Array(ip.rawValue)
            return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254)
        }
        guard let ip = IPv6Address(value), let first = ip.rawValue.first else { return false }
        return first & 0xe0 == 0x20 || first & 0xfe == 0xfc
    }

    static func available() -> [Self] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var found = [Self]()
        var cursor = head
        while let entry = cursor?.pointee {
            cursor = entry.ifa_next
            guard let addr = entry.ifa_addr, Int32(entry.ifa_flags) & IFF_UP != 0,
                  [AF_INET,AF_INET6].contains(Int32(addr.pointee.sa_family)) else { continue }
            var bytes = [CChar](repeating:0,count:Int(NI_MAXHOST))
            guard getnameinfo(addr,socklen_t(addr.pointee.sa_len),&bytes,socklen_t(bytes.count),nil,0,NI_NUMERICHOST) == 0 else { continue }
            let value = String(cString:bytes)
            if eligible(value), !found.contains(where:{$0.address == value}) {
                found.append(Self(name:String(cString:entry.ifa_name),address:value))
            }
        }
        return found.sorted { $0.label < $1.label }
    }
}
#endif
