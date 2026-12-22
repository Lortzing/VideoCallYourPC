#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac --release 8 -Xlint:-options -d "$out" android/src/OfflineSpeech.java android/test/OfflineSpeechCheck.java
java -cp "$out" com.lortzing.videocall.OfflineSpeechCheck
javac --release 8 -Xlint:-options -d "$out" android/src/{Direct,ScreenSession,TemporaryScreen,ToolWire,ToolPresentation,BoardMark,PhoneInbox}.java android/test/ToolWireCheck.java
java -Djdk.net.hosts.file=/dev/null -cp "$out" com.lortzing.videocall.ToolWireCheck
javac --release 8 -Xlint:-options -cp "$out" -d "$out" android/test/ToolInterop.java
swiftc -module-cache-path "$out/modules" -parse-as-library native/{ScreenStream,ToolWire}.swift android/test/ToolInterop.swift -o "$out/interop"
"$out/interop" "$out"
