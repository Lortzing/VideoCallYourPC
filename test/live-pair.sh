#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/live-pair
mkdir -p "$out/classes"
javac --release 8 -Xlint:-options -d "$out/classes" \
 android/src/{DeviceKey,PairingWire,PairingHandshake,PairingRegistration,TrustedPeers,SignalInput,Presence}.java \
 android/test/{DeviceKeyCheck,LivePairCheck}.java
swiftc -parse-as-library native/{DeviceKey,PairingWire,PairingHandshake,PairingRegistration,TrustedPeers,SignalInput,Presence}.swift \
 test/LivePairCheck.swift -o "$out/check"
python3 -c 'import subprocess; subprocess.run([".local/live-pair/check"],check=True,timeout=30)'
