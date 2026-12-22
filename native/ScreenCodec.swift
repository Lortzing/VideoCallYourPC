import Foundation
import CoreGraphics
import CoreMedia
import CoreVideo
import VideoToolbox

enum ScreenCodecFailure: Error {
    case invalid, unavailable(OSStatus), failed(OSStatus), timeout
}

private func check(_ status: OSStatus) throws {
    if status != noErr { throw ScreenCodecFailure.failed(status) }
}

// Every submission owns its result, including when a callback outlives a timeout.
private final class FrameResult<Value>: @unchecked Sendable {
    private let ready = DispatchSemaphore(value: 0)
    private var output: Value?
    private var status: OSStatus = noErr

    func complete(_ status: OSStatus, _ value: Value?) {
        self.status = status
        output = value
        ready.signal()
    }

    func wait() throws -> Value {
        guard ready.wait(timeout: .now() + .seconds(1)) == .success else { throw ScreenCodecFailure.timeout }
        try check(status)
        guard let output else { throw ScreenCodecFailure.invalid }
        return output
    }
}

// One VCH1 message is independently decodable. No parameter set or reference
// picture survives into the next message, even on a size change or dropped frame.
enum ScreenH264 {
    private static let magic = Data("VCH1".utf8)
    private static let limit = 2 * 1024 * 1024
    fileprivate static func validSize(_ value: Int) -> Bool {
        (16...1280).contains(value) && value.isMultiple(of: 2)
    }

    private struct Frame {
        let width: Int
        let height: Int
        let format: CMVideoFormatDescription
        let offset: Int
    }

    private static func inspect(_ bytes: Data) throws -> Frame {
        guard bytes.count <= limit, bytes.count >= 8, bytes.starts(with: magic) else { throw ScreenCodecFailure.invalid }
        return try bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let width = Int(raw.loadUnaligned(fromByteOffset: 4, as: UInt16.self).bigEndian)
            let height = Int(raw.loadUnaligned(fromByteOffset: 6, as: UInt16.self).bigEndian)
            guard validSize(width), validSize(height) else { throw ScreenCodecFailure.invalid }
            var next = 8
            func nal(maximum: Int) throws -> Range<Int> {
                guard raw.count - next >= 4 else { throw ScreenCodecFailure.invalid }
                let length = Int(raw.loadUnaligned(fromByteOffset: next, as: UInt32.self).bigEndian)
                next += 4
                guard length > 0, length <= maximum, length <= raw.count - next,
                      raw[next] & 0x80 == 0 else { throw ScreenCodecFailure.invalid }
                let start = next
                next += length
                return start..<next
            }
            let sps = try nal(maximum: 4096)
            let pps = try nal(maximum: 4096)
            guard raw[sps.lowerBound] & 0x1f == 7, raw[pps.lowerBound] & 0x1f == 8 else {
                throw ScreenCodecFailure.invalid
            }
            let offset = next
            var count = 0, idr = false
            while next < raw.count {
                count += 1
                guard count <= 64 else { throw ScreenCodecFailure.invalid }
                let range = try nal(maximum: limit)
                switch raw[range.lowerBound] & 0x1f {
                case 5: idr = true
                case 6, 9: break
                default: throw ScreenCodecFailure.invalid
                }
            }
            guard idr, let base = raw.bindMemory(to: UInt8.self).baseAddress else { throw ScreenCodecFailure.invalid }
            var description: CMFormatDescription?
            try check(CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: nil, parameterSetCount: 2,
                parameterSetPointers: [base + sps.lowerBound, base + pps.lowerBound],
                parameterSetSizes: [sps.count, pps.count], nalUnitHeaderLength: 4, formatDescriptionOut: &description))
            guard let format = description else { throw ScreenCodecFailure.invalid }
            let size = CMVideoFormatDescriptionGetDimensions(format)
            guard size.width == width, size.height == height else { throw ScreenCodecFailure.invalid }
            return Frame(width: width, height: height, format: format, offset: offset)
        }
    }

    static func decode(_ bytes: Data) throws -> CGImage {
        let frame = try inspect(bytes)
        let length = bytes.count - frame.offset
        var block: CMBlockBuffer?
        try check(CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: length,
            blockAllocator: nil, customBlockSource: nil, offsetToData: 0, dataLength: length, flags: 0,
            blockBufferOut: &block))
        guard let block else { throw ScreenCodecFailure.invalid }
        try bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { throw ScreenCodecFailure.invalid }
            try check(CMBlockBufferReplaceDataBytes(with: base + frame.offset, blockBuffer: block,
                offsetIntoDestination: 0, dataLength: length))
        }
        var sample: CMSampleBuffer?
        try check(CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: frame.format,
            sampleCount: 1, sampleTimingEntryCount: 0, sampleTimingArray: nil, sampleSizeEntryCount: 1,
            sampleSizeArray: [length], sampleBufferOut: &sample))
        guard let sample else { throw ScreenCodecFailure.invalid }

        var decoder: VTDecompressionSession?
        let attributes = [kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA] as CFDictionary
        try check(VTDecompressionSessionCreate(allocator: nil, formatDescription: frame.format,
            decoderSpecification: nil, imageBufferAttributes: attributes, outputCallback: nil,
            decompressionSessionOut: &decoder))
        guard let decoder else { throw ScreenCodecFailure.invalid }
        defer { VTDecompressionSessionInvalidate(decoder) }
        let result = FrameResult<CVPixelBuffer>()
        try check(VTDecompressionSessionDecodeFrame(decoder, sampleBuffer: sample,
            flags: [._EnableAsynchronousDecompression], infoFlagsOut: nil) { status, flags, pixels, _, _ in
                result.complete(status, flags.contains(.frameDropped) ? nil : pixels)
            })
        let pixels = try result.wait()
        guard CVPixelBufferGetWidth(pixels) == frame.width,
              CVPixelBufferGetHeight(pixels) == frame.height else { throw ScreenCodecFailure.invalid }
        var image: CGImage?
        try check(VTCreateCGImageFromCVPixelBuffer(pixels, options: nil, imageOut: &image))
        guard let image, image.width == frame.width, image.height == frame.height else { throw ScreenCodecFailure.invalid }
        return image
    }

    #if os(macOS)
    fileprivate static func pack(_ sample: CMSampleBuffer, width: Int, height: Int) throws -> Data {
        guard CMSampleBufferGetNumSamples(sample) == 1, CMSampleBufferDataIsReady(sample),
              let format = CMSampleBufferGetFormatDescription(sample),
              let block = CMSampleBufferGetDataBuffer(sample) else { throw ScreenCodecFailure.invalid }
        let length = CMBlockBufferGetDataLength(block)
        guard (1...limit).contains(length) else { throw ScreenCodecFailure.invalid }
        var data = magic
        withUnsafeBytes(of: UInt16(width).bigEndian) { data.append(contentsOf: $0) }
        withUnsafeBytes(of: UInt16(height).bigEndian) { data.append(contentsOf: $0) }
        for index in 0...1 {
            var pointer: UnsafePointer<UInt8>?
            var size = 0, count = 0
            var header: Int32 = 0
            try check(CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: index,
                parameterSetPointerOut: &pointer, parameterSetSizeOut: &size, parameterSetCountOut: &count,
                nalUnitHeaderLengthOut: &header))
            guard let pointer, count == 2, header == 4, (1...4096).contains(size) else { throw ScreenCodecFailure.invalid }
            withUnsafeBytes(of: UInt32(size).bigEndian) { data.append(contentsOf: $0) }
            data.append(pointer, count: size)
        }
        let offset = data.count
        guard length <= limit - offset else { throw ScreenCodecFailure.invalid }
        data.count += length
        try data.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
            guard let base = raw.baseAddress else { throw ScreenCodecFailure.invalid }
            try check(CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: length, destination: base + offset))
        }
        _ = try inspect(data)
        return data
    }
    #endif
}

#if os(macOS)
// Owned by one serial capture queue. A session can be reused across bitrate
// changes. Never silently select a software encoder in a production build.
final class ScreenEncoder {
    private let hardware: Bool
    private var encoder: VTCompressionSession?
    private var width = 0, height = 0, rate = 0, frequency = 0
    private var tick: Int64 = 0

    init() { hardware = true }
    #if SCREEN_CODEC_TEST
    init(testSoftware: Bool) { hardware = !testSoftware }
    #endif

    deinit { reset() }
    private func reset() {
        if let encoder { VTCompressionSessionInvalidate(encoder) }
        encoder = nil
        tick = 0
        rate = 0
    }

    private func session(width: Int, height: Int, bitrate: Int, fps: Int) throws -> VTCompressionSession {
        if self.width != width || self.height != height || frequency != fps { reset() }
        frequency = fps
        if encoder == nil {
            let specification = hardware ? [kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: true]
                                         : [kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: false]
            let source = [kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA]
            let status = VTCompressionSessionCreate(allocator: nil, width: Int32(width), height: Int32(height),
                codecType: kCMVideoCodecType_H264, encoderSpecification: specification as CFDictionary,
                imageBufferAttributes: source as CFDictionary, compressedDataAllocator: nil,
                outputCallback: nil, refcon: nil, compressionSessionOut: &encoder)
            guard status == noErr, let encoder else { throw ScreenCodecFailure.unavailable(status) }
            let settings: [CFString: Any] = [
                kVTCompressionPropertyKey_RealTime: true,
                kVTCompressionPropertyKey_AllowFrameReordering: false,
                kVTCompressionPropertyKey_MaxKeyFrameInterval: 1,
                kVTCompressionPropertyKey_ProfileLevel: kVTProfileLevel_H264_Baseline_AutoLevel,
                kVTCompressionPropertyKey_ExpectedFrameRate: fps,
                kVTCompressionPropertyKey_AverageBitRate: bitrate
            ]
            try check(VTSessionSetProperties(encoder, propertyDictionary: settings as CFDictionary))
            try check(VTCompressionSessionPrepareToEncodeFrames(encoder))
            if hardware {
                var property: Unmanaged<CFTypeRef>?
                try check(VTSessionCopyProperty(encoder, key: kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                                                allocator: nil, valueOut: &property))
                guard property?.takeRetainedValue() as? Bool == true else { throw ScreenCodecFailure.invalid }
            }
            self.width = width
            self.height = height
            rate = bitrate
        }
        guard let encoder else { throw ScreenCodecFailure.invalid }
        if bitrate != rate {
            try check(VTSessionSetProperty(encoder, key: kVTCompressionPropertyKey_AverageBitRate,
                                           value: NSNumber(value: bitrate)))
            rate = bitrate
        }
        return encoder
    }

    private func draw(_ image: CGImage, using encoder: VTCompressionSession) throws -> CVPixelBuffer {
        guard let pool = VTCompressionSessionGetPixelBufferPool(encoder) else { throw ScreenCodecFailure.invalid }
        var pixels: CVPixelBuffer?
        try check(CVPixelBufferPoolCreatePixelBuffer(nil, pool, &pixels))
        guard let pixels, CVPixelBufferGetPixelFormatType(pixels) == kCVPixelFormatType_32BGRA,
              CVPixelBufferGetWidth(pixels) == width, CVPixelBufferGetHeight(pixels) == height else {
            throw ScreenCodecFailure.invalid
        }
        try check(CVPixelBufferLockBaseAddress(pixels, []))
        defer { CVPixelBufferUnlockBaseAddress(pixels, []) }
        guard let base = CVPixelBufferGetBaseAddress(pixels),
              let context = CGContext(data: base, width: width, height: height, bitsPerComponent: 8,
                bytesPerRow: CVPixelBufferGetBytesPerRow(pixels), space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
        else { throw ScreenCodecFailure.invalid }
        context.setBlendMode(.copy)
        context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        return pixels
    }

    func encode(_ image: CGImage, bitrate: Int, fps: Int = 15) throws -> Data {
        guard ScreenH264.validSize(image.width), ScreenH264.validSize(image.height),
              (1...30).contains(fps), (1...Int(Int32.max)).contains(bitrate) else { throw ScreenCodecFailure.invalid }
        do {
            let encoder = try session(width: image.width, height: image.height, bitrate: bitrate, fps: fps)
            let pixels = try draw(image, using: encoder)
            let result = FrameResult<CMSampleBuffer>()
            let force = [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary
            try check(VTCompressionSessionEncodeFrame(encoder, imageBuffer: pixels,
                presentationTimeStamp: CMTime(value: tick, timescale: Int32(fps)), duration: CMTime(value: 1, timescale: Int32(fps)),
                frameProperties: force, infoFlagsOut: nil) { status, flags, sample in
                    result.complete(status, flags.contains(.frameDropped) ? nil : sample)
                })
            tick += 1
            return try ScreenH264.pack(result.wait(), width: width, height: height)
        } catch {
            reset()
            throw error
        }
    }
}
#endif
