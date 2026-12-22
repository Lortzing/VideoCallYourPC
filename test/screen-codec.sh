#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/screen-codec
mkdir -p "$out"
swiftc -module-cache-path "$out/cache" -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" \
    -target arm64-apple-ios17.0 -typecheck native/ScreenCodec.swift
swiftc -module-cache-path "$out/cache" -parse-as-library -D SCREEN_CODEC_TEST \
    native/ScreenCodec.swift test/ScreenCodecCheck.swift -o "$out/check"
"$out/check"
swiftc -parse-as-library -target arm64-apple-macos14.0 native/{ScreenCodec,VideoPlan,CaptureLifetime,ScreenFeed,ScreenStream,ToolWire}.swift \
  test/ScreenFeedCheck.swift -o "$out/feed"
"$out/feed"
