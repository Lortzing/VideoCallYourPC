#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
for sdk in macosx iphoneos; do
  xcodebuild -project VideoCallYourPC.xcodeproj -target VideoCallYourPC -sdk "$sdk" \
    -configuration Release SYMROOT="$PWD/.local/apps" OBJROOT="$PWD/.local/obj" \
    CODE_SIGNING_ALLOWED=NO build
done
app=.local/apps/Release/VideoCallYourPC.app
codesign -s - --force "$app"
codesign --verify --strict "$app"
android/build.sh
