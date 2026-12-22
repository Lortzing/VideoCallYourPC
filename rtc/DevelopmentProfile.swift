// Called by iphone_device.py after codesign verification. Read the effective
// entitlements through Security.framework, including DER-only signatures.
import Foundation
import Security

func readSigningInfo(_ url: URL) -> (Data, [String: Any])? {
    var code: SecStaticCode?
    var info: CFDictionary?
    guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
          SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let fields = info as? [String: Any],
          let leaf = (fields[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first,
          let signed = fields[kSecCodeInfoEntitlementsDict as String] as? [String: Any]
    else { return nil }
    return (SecCertificateCopyData(leaf) as Data, signed)
}

guard CommandLine.arguments.count == 2,
      let (leaf, signed) = readSigningInfo(URL(fileURLWithPath: CommandLine.arguments[1]))
else { exit(1) }
#if SIGNING_METADATA_TEST
guard !leaf.isEmpty, !signed.isEmpty else { exit(1) }
print("System signature metadata readable")
#else
guard isatty(STDOUT_FILENO) == 0, isatty(STDIN_FILENO) == 0,
      let allowed = try? PropertyListDecoder().decode([Data].self, from: FileHandle.standardInput.readDataToEndOfFile()),
      allowed.contains(leaf) else { exit(1) }
let keys = ["com.apple.developer.team-identifier", "application-identifier", "get-task-allow"]
let filtered = signed.filter { keys.contains($0.key) }
guard let output = try? PropertyListSerialization.data(fromPropertyList: filtered, format: .binary, options: 0)
else { exit(1) }
FileHandle.standardOutput.write(output)
#endif
