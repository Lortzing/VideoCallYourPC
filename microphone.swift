import Foundation
import CoreAudio

let system = AudioObjectID(kAudioObjectSystemObject)
func address(_ selector: AudioObjectPropertySelector) -> AudioObjectPropertyAddress {
    AudioObjectPropertyAddress(mSelector: selector, mScope: kAudioObjectPropertyScopeGlobal,
                               mElement: kAudioObjectPropertyElementMain)
}
func devices() -> [AudioDeviceID] {
    var key = address(kAudioHardwarePropertyDevices)
    var size: UInt32 = 0
    guard AudioObjectGetPropertyDataSize(system, &key, 0, nil, &size) == noErr, size > 0 else { return [] }
    var ids = [AudioDeviceID](repeating: 0, count: Int(size)/4)
    guard AudioObjectGetPropertyData(system, &key, 0, nil, &size, &ids) == noErr else { return [] }
    return ids.filter { id in
        var input = address(kAudioDevicePropertyStreams)
        input.mScope = kAudioDevicePropertyScopeInput
        var bytes: UInt32 = 0
        return AudioObjectGetPropertyDataSize(id, &input, 0, nil, &bytes) == noErr && bytes > 0
    }
}
func uid(_ id: AudioDeviceID) -> String {
    var key = address(kAudioDevicePropertyDeviceUID)
    var value: Unmanaged<CFString>?
    var size = UInt32(MemoryLayout.size(ofValue: value))
    guard AudioObjectGetPropertyData(id, &key, 0, nil, &size, &value) == noErr,
          let str = value else { return "" }
    return str.takeRetainedValue() as String
}
func current() -> String {
    var key = address(kAudioHardwarePropertyDefaultInputDevice)
    var id: AudioDeviceID = 0, size: UInt32 = 4
    guard AudioObjectGetPropertyData(system, &key, 0, nil, &size, &id) == noErr else { return "" }
    return uid(id)
}
let target = "BlackHole2ch_UID"
let inputs = devices()
let args = CommandLine.arguments
if args.count == 3 {
    guard args[1] == current(), !args[1].isEmpty, !args[2].isEmpty,
          args[1] == target || args[2] == target,
          var device = inputs.first(where: { uid($0) == args[2] }) else { exit(2) }
    var key = address(kAudioHardwarePropertyDefaultInputDevice)
    guard AudioObjectSetPropertyData(system, &key, 0, nil, 4, &device) == noErr else { exit(3) }
    for _ in 0..<40 {
        if current() == args[2] { exit(0) }
        usleep(20000)
    }
    exit(4)
}
let status: [String: Any] = [
    "installed": FileManager.default.fileExists(atPath: "/Library/Audio/Plug-Ins/HAL/BlackHole2ch.driver"),
    "available": inputs.contains { uid($0) == target },
    "input": current(), "target": target
]
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: status))
