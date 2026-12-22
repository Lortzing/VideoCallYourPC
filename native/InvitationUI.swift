import Foundation
import CoreImage
import ImageIO
import Network

enum InvitationKind: Equatable, Sendable {
    case pairing(String)
    case temporary(String)
}

enum InvitationQR {
    static let maxBytes = 12 * 1024 * 1024
    static let maxEdge = 10_000
    static let maxPixels = 32_000_000
    static let decodeEdge = 2048
    static let maxTextBytes = 160

    static func generate(_ text: String) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let code = filter.outputImage else { return nil }
        let rect = code.extent.insetBy(dx: -5, dy: -5)
        let paper = CIImage(color: .white).cropped(to: rect)
        let result = code.composited(over: paper).transformed(by: .init(scaleX: 8, y: 8))
        return CIContext().createCGImage(result, from: result.extent)
    }

    static func canonicalTemporary(_ raw: String) throws -> String {
        guard raw.utf8.count <= maxTextBytes, !raw.contains("\0") else { throw LinkError.invalid }
        let text = try Invite(raw, create: false).text
        guard text.utf8.count <= maxTextBytes else { throw LinkError.invalid }
        return text
    }

    /// 一次性配对邀请（VCP2）的规范校验：地址须为私网或全局单播，密钥须为 32 字节 Base64。
    static func canonicalPairing(_ raw: String) throws -> String {
        guard raw.utf8.count <= maxTextBytes, !raw.contains("\0") else { throw LinkError.invalid }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.components(separatedBy: "|")
        guard parts.count == 3, parts[0] == "VCP2" else { throw LinkError.invalid }
        let address = parts[1]
        guard !address.isEmpty, address.count <= 39,
              !address.contains("%"), !address.contains("\0") else { throw LinkError.invalid }
        if !address.contains(":") {
            let octets = address.split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4,
                  octets.allSatisfy({ !($0.count > 1 && $0.first == "0") }) else { throw LinkError.invalid }
        }
        guard LinkAddress.isEligible(address) else { throw LinkError.invalid }
        _ = try LinkAddress.host(address)
        guard let key = Data(base64Encoded: parts[2]), key.count == 32 else { throw LinkError.invalid }
        let canonical = "VCP2|\(address)|\(key.base64EncodedString())"
        guard canonical.utf8.count <= maxTextBytes else { throw LinkError.invalid }
        return canonical
    }

    static func classify(_ raw: String) -> InvitationKind? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("VCP2|") {
            return (try? canonicalPairing(trimmed)).map { .pairing($0) }
        }
        if trimmed.hasPrefix("VC1|") {
            return (try? canonicalTemporary(trimmed)).map { .temporary($0) }
        }
        return nil
    }

    static func scanned(_ payloads: [String?]) -> InvitationKind? {
        guard payloads.count == 1, let raw = payloads[0], raw.utf8.count <= maxTextBytes else { return nil }
        return classify(raw)
    }

    /// 恰好识别一个有效二维码，返回其对应协议（VCP2 或 VC1）的规范文本。
    static func extract(_ data: Data) throws -> String {
        guard data.count <= maxBytes,
              let source = CGImageSourceCreateWithData(data as CFData, nil),
              CGImageSourceGetCount(source) == 1,
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = props[kCGImagePropertyPixelWidth] as? Int,
              let height = props[kCGImagePropertyPixelHeight] as? Int,
              (1...maxEdge).contains(width), (1...maxEdge).contains(height),
              width * height <= maxPixels else { throw LinkError.invalid }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: decodeEdge,
            kCGImageSourceCreateThumbnailWithTransform: true
        ]
        guard let frame = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary),
              let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                        options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) else {
            throw LinkError.invalid
        }
        let found = detector.features(in: CIImage(cgImage: frame))
        guard found.count == 1,
              let raw = (found.first as? CIQRCodeFeature)?.messageString,
              raw.utf8.count <= maxTextBytes else { throw LinkError.invalid }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("VCP2|") {
            return try canonicalPairing(trimmed)
        }
        return try canonicalTemporary(trimmed)
    }

    static func extractKind(_ data: Data) throws -> InvitationKind {
        let text = try extract(data)
        return text.hasPrefix("VCP2|") ? .pairing(text) : .temporary(text)
    }
}

#if os(macOS)
import Darwin
import SystemConfiguration
struct LocalAddress: Identifiable, Hashable {
    let name: String
    let address: String
    var id: String { address }
    var label: String { "\(name) · \(address) · \(scope)" }
    var isPrivate: Bool {
        if let ip = IPv4Address(address) {
            let b = Array(ip.rawValue)
            return b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1])) ||
                (b[0] == 192 && b[1] == 168) || (b[0] == 100 && (64...127).contains(b[1]))
        }
        return IPv6Address(address)?.rawValue.first.map { $0 & 0xfe == 0xfc } == true
    }
    var scope: String {
        if IPv4Address(address) != nil {
            return isPrivate ? "私网 IPv4" : "IPv4，需确认可达"
        }
        return isPrivate ? "私网 IPv6" : "IPv6，需确认可达"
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

    // Only auto-select a private address on a local network interface. VPNs,
    // VM bridges and public endpoints remain available by explicit choice.
    static func preferred(in values: [Self], primary: String?) -> Self? {
        values.filter { item in
            let suffix = item.name.dropFirst(2)
            return item.name.hasPrefix("en") && !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
                && eligible(item.address) && item.isPrivate
        }.min { lhs, rhs in
            func rank(_ item: Self) -> (Int, Int, String, String) {
                (item.name == primary ? 0 : 1, IPv4Address(item.address) == nil ? 1 : 0, item.name, item.address)
            }
            return rank(lhs) < rank(rhs)
        }
    }

    static func automatic(in values: [Self]) -> Self? {
        let global = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String:Any]
        return preferred(in: values, primary: global?["PrimaryInterface"] as? String)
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

#if os(iOS)
import AVFoundation
import SwiftUI
import VisionKit

// Only mounted after the user taps Scan. VisionKit owns camera capture, preview,
// orientation and focus. No still image, frame or invitation leaves this view.
struct InvitationScanner: UIViewControllerRepresentable {
    static var supported: Bool { DataScannerViewController.isSupported }
    enum Outcome {
        case recognized(InvitationKind), invalid, unavailable
    }
    let finish: (Outcome) -> Void

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var finish: ((Outcome) -> Void)?
        private var permission: Task<Void, Never>?
        private var settle: Task<Void, Never>?

        func start(_ scanner: DataScannerViewController) {
            permission = Task { [weak self, weak scanner] in
                guard let self, let scanner, !Task.isCancelled, finish != nil else { return }
                guard DataScannerViewController.isSupported else { complete(.unavailable, scanner); return }
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                guard !Task.isCancelled, finish != nil else { return }
                guard granted, DataScannerViewController.isAvailable else { complete(.unavailable, scanner); return }
                do { try scanner.startScanning() } catch { complete(.unavailable, scanner) }
            }
        }
        func cancel(_ scanner: DataScannerViewController) {
            finish = nil
            permission?.cancel()
            settle?.cancel()
            scanner.delegate = nil
            scanner.stopScanning()
        }
        private func complete(_ outcome: Outcome, _ scanner: DataScannerViewController) {
            let callback = finish
            cancel(scanner)
            callback?(outcome)
        }
        func dataScanner(_ scanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            complete(.unavailable, scanner)
        }
        func dataScanner(_ scanner: DataScannerViewController, didAdd added: [RecognizedItem], allItems: [RecognizedItem]) {
            // Let a second QR in the same scene be reported before accepting one.
            settle?.cancel()
            guard allItems.count == 1, case .barcode(let code) = allItems[0],
                  let kind = InvitationQR.scanned([code.payloadStringValue]) else {
                complete(.invalid, scanner)
                return
            }
            settle = Task { [weak self, weak scanner] in
                do { try await Task.sleep(for: .milliseconds(350)) } catch { return }
                guard let scanner else { return }
                self?.complete(.recognized(kind), scanner)
            }
        }
        func dataScanner(_ scanner: DataScannerViewController, didRemove removed: [RecognizedItem], allItems: [RecognizedItem]) {
            settle?.cancel()
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                recognizesMultipleItems: true)
        scanner.delegate = context.coordinator
        context.coordinator.finish = finish
        context.coordinator.start(scanner)
        return scanner
    }
    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        coordinator.cancel(scanner)
    }
}
#endif
