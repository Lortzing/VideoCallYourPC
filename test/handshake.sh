#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/handshake
mkdir -p "$out/classes"
swiftc -parse-as-library native/{DeviceKey,PairingWire,PairingHandshake}.swift \
  test/PairingHandshakeCheck.swift -o "$out/apple"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{DeviceKey,PairingWire,PairingHandshake}.java \
  android/test/PairingHandshakeCheck.java
node test/pairing-vectors.js | "$out/apple"
java -cp "$out/classes" com.lortzing.videocall.PairingHandshakeCheck
bash test/live-pair.sh
