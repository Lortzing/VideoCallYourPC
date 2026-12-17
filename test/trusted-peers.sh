#!/bin/bash
# Offline P05/P06 tests only. Both suites create isolated temporary stores.
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/trusted-peers-test
mkdir -p "$out/classes"
swiftc -parse-as-library native/DeviceKey.swift native/TrustedPeers.swift \
  test/TrustedPeersCheck.swift -o "$out/apple"
"$out/apple"
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -d "$out/classes" \
  android/src/DeviceKey.java android/src/TrustedPeers.java android/test/TrustedPeersCheck.java
java -cp "$out/classes" com.lortzing.videocall.TrustedPeersCheck
