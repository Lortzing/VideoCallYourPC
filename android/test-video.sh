#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac --release 8 -Xlint:-options -d "$out" android/src/{ScreenAVC,ScreenPixels,CallDiagnostics,ToolWire}.java android/test/ScreenAVCCheck.java
swiftc -module-cache-path "$out/modules" -parse-as-library -D SCREEN_CODEC_TEST \
    native/ScreenCodec.swift android/test/ScreenFrames.swift -o "$out/frames"
"$out/frames" | java -Djdk.net.hosts.file=/dev/null -cp "$out" com.lortzing.videocall.ScreenAVCCheck
