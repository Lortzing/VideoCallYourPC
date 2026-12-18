#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/pair-session
mkdir -p "$out/classes"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{Direct,DeviceKey,TrustedPeers,Pairing{Wire,Handshake,Registration,Transport,Session}}.java \
  android/test/{DeviceKeyCheck,PairingSessionCheck}.java
swiftc -DLOOPBACK -parse-as-library native/{Link,DeviceKey,TrustedPeers,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift \
  test/PairingSessionCheck.swift -o "$out/check"
python3 -c 'import subprocess; subprocess.run([".local/pair-session/check"],check=True,timeout=45)'
