#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/pair-transport-test
mkdir -p "$out/classes"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{Direct,PairingTransport}.java \
 android/test/PairingTransportCheck.java
# Disable the JVM system resolver even for malformed host-name cases.
java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.PairingTransportCheck
sources=(native/{Link,InvitationUI,PairingTransport}.swift test/PairingTransportCheck.swift)
swiftc -parse-as-library "${sources[@]}" -o "$out/address"
"$out/address"
swiftc -DLOOPBACK -parse-as-library "${sources[@]}" -o "$out/loopback"
"$out/loopback"
bash test/pair-session.sh
