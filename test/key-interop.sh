#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/key-interop
mkdir -p "$out"
javac --release 8 -Xlint:-options -d "$out" android/src/{DeviceKey,SignalInput}.java android/test/{DeviceKeyCheck,AppleKeyCheck}.java
swiftc -parse-as-library native/{DeviceKey,SignalInput}.swift test/KeyInterop.swift -o "$out/check"
python3 -c 'import subprocess; subprocess.run([".local/key-interop/check"],check=True,timeout=25)'
