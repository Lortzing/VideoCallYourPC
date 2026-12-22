"""Inspect the local SDK APK without installing it or loading native libraries."""
from pathlib import Path
import struct
import zipfile

apk = Path(".local/android/VideoCallYourPC-rtc.apk")
aar = Path(".local/rtc/150.7871.10/maven.aar")
abis = {"arm64-v8a": 183, "armeabi-v7a": 40, "x86": 3, "x86_64": 62}


def check(condition, stage):
    if not condition:
        raise SystemExit("RTC APK failed: " + stage)


with zipfile.ZipFile(apk) as package, zipfile.ZipFile(aar) as sdk:
    paths = package.namelist()
    check(len(set(paths)) == len(paths), "duplicate entries")
    check([p for p in paths if p.endswith(".dex")] == ["classes.dex"], "dex count")
    dex = package.read("classes.dex")
    # Read the actual class definitions, not references in the string pool.
    def table(offset):
        count, start = struct.unpack_from("<II", dex, offset)
        return [struct.unpack_from("<I", dex, start + i * (32 if offset == 96 else 4))[0]
                for i in range(count)]

    strings, types, classes = table(56), table(64), table(96)
    names = set()
    for index in classes:
        offset = strings[types[index]]
        while dex[offset] & 128:
            offset += 1
        names.add(dex[offset+1:dex.index(b"\0", offset+1)])
    prefix = b"Lcom/lortzing/videocall/"
    for name in [prefix + b"PairedCalls;", prefix + b"PairedDialer;", prefix + b"SignalConfig;",
                 prefix + b"TrustedDial;", prefix + b"DirectRTC;", prefix + b"DirectPeer;",
                 prefix + b"ScreenVideo;", prefix + b"InviteScanner;", prefix + b"CallTools;", prefix + b"CallAudio;", prefix + b"PhoneBoard;",
                 prefix + b"PhoneInbox;", prefix + b"ToolWire;", prefix + b"ScreenChannel;", prefix + b"ScreenReceiver;", b"Lorg/webrtc/PeerConnection;"]:
        check(name in names, "missing class")
    check(not any(n.startswith(prefix) and (b"Check" in n or b"SDPPartner" in n)
                  for n in names), "test class")
    for abi, machine in abis.items():
        path = abi + "/libjingle_peerconnection_so.so"
        entry = package.getinfo("lib/" + path)
        check(entry.compress_type == zipfile.ZIP_STORED, "compressed JNI")
        data = package.read(entry)
        check(data == sdk.read("jni/" + path), "JNI mismatch")
        check(data[:4] == b"\x7fELF" and struct.unpack_from("<H", data, 18)[0] == machine, "ABI")
        if abi in ("arm64-v8a", "x86_64"):
            check(data[4:6] == b"\x02\x01", "ELF format")
            start = struct.unpack_from("<Q", data, 32)[0]
            size, count = struct.unpack_from("<HH", data, 54)
            loads = [struct.unpack_from("<Q", data, i+48)[0]
                     for i in range(start, start+count*size, size)
                     if struct.unpack_from("<I", data, i)[0] == 1]
            check(loads and min(loads) >= 16384, "64-bit ELF alignment")
print("RTC APK classes, four JNI libraries and 64-bit ELF alignment passed")
