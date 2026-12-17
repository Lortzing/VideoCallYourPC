#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/pair-wire-cross
mkdir -p "$out/classes"
swiftc -parse-as-library native/{DeviceKey,PairingWire}.swift test/PairingWireCheck.swift -o "$out/apple"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{DeviceKey,PairingWire}.java android/test/PairingWireCheck.java
# Both implementations must pass against the same three in-memory transcripts.
python3 - "$out" <<'PY'
import subprocess,sys
out=sys.argv[1]
samples=subprocess.check_output(["node","test/pairing-vectors.js"],timeout=20)
failed=False
for command in [[out+"/apple"],["java","-cp",out+"/classes","com.lortzing.videocall.PairingWireCheck"]]:
    failed |= subprocess.run(command,input=samples,timeout=45).returncode != 0
sys.exit(int(failed))
PY
