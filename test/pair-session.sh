#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/pair-session
mkdir -p "$out/classes"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{Direct,DeviceKey,TrustedPeers,Pairing{Wire,Handshake,Registration,Transport,Session}}.java \
  android/test/{DeviceKeyCheck,PairingSessionCheck,EnrollmentHandoffCheck}.java
swiftc -DLOOPBACK -parse-as-library native/{Link,DeviceKey,TrustedPeers,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift \
  test/PairingSessionCheck.swift -o "$out/check"
python3 -c 'import subprocess; subprocess.run([".local/pair-session/check"],check=True,timeout=45)'
swiftc -DLOOPBACK -parse-as-library native/{Link,DeviceKey,TrustedPeers,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift \
  test/EnrollmentHandoffCheck.swift -o "$out/handoff"
python3 - "$out" <<'PY'
import subprocess, sys
out = sys.argv[1]
for command in ([out + '/handoff'], ['java', '-Djdk.net.hosts.file=/dev/null', '-cp',
                  out + '/classes', 'com.lortzing.videocall.EnrollmentHandoffCheck']):
    subprocess.run(command, check=True, timeout=60)
PY
