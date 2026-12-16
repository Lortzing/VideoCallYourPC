import Foundation
import CoreImage
import AppKit
let qr = CIFilter(name: "CIQRCodeGenerator")!
qr.setValue(Data(CommandLine.arguments[1].utf8), forKey:"inputMessage")
let img = qr.outputImage!.transformed(by: CGAffineTransform(scaleX: 8,y: 8))
let cg = CIContext().createCGImage(img, from: img.extent)!
FileHandle.standardOutput.write(NSBitmapImageRep(cgImage:cg).representation(using:.png, properties:[:])!)
