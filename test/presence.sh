#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/presence-test
mkdir -p "$out/classes"
node --test test/{https-service,enrollment,enrollment-http,rendezvous,presence,signed-session,session,negotiation,ice-policy,pairing}.js
swiftc -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,Presence}.swift \
 test/PresenceCheck.swift -o "$out/apple"
"$out/apple"
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -d "$out/classes" \
 android/src/{DeviceKey,TrustedPeers,SignalInput,Presence}.java android/test/PresenceCheck.java
java -cp "$out/classes" com.lortzing.videocall.PresenceCheck
bash test/live-pair.sh
