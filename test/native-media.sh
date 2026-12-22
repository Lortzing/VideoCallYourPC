#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local/native-check
swiftc -parse-as-library -target arm64-apple-macos14.0 \
  native/{ScreenStream,ToolWire,CaptureLifetime,NativeSound,SkydiveVoice,DeviceKey,TrustedPeers,ToolInbox}.swift \
  test/NativeMediaCheck.swift -o .local/native-check/media
.local/native-check/media
