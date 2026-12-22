#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
case "${1:-}" in
  "") suffix="" ;;
  --rtc) suffix=-rtc; source rtc/apple/extract.sh ;;
  *) echo 'Usage: build-native.sh [--rtc]' >&2; exit 2 ;;
esac
apps="$PWD/.local/apps$suffix"
mkdir -p "$apps"
signal_plist="$apps/Signal.plist"
python3 rtc/signal_config.py apple "$signal_plist"
for sdk in macosx iphoneos; do
  extra=(CODE_SIGNING_ALLOWED=NO "INFOPLIST_FILE=$signal_plist")
  if [[ -n "$suffix" ]]; then
    if [[ $sdk == iphoneos ]]; then
      platform=ios; bundle="$apps/Release-iphoneos/VideoCallYourPC.app"
      runpath=@executable_path/Frameworks
    else
      platform=macos; bundle="$apps/Release/VideoCallYourPC.app/Contents"
      runpath=@executable_path/../Frameworks
    fi
    framework="$PWD/$(cat "$out/$platform.path")"
    extra+=("FRAMEWORK_SEARCH_PATHS=\"$framework\"" "OTHER_LDFLAGS=-framework WebRTC"
      "LD_RUNPATH_SEARCH_PATHS=$runpath" "DEAD_CODE_STRIPPING=NO")
  fi
  xcodebuild -project VideoCallYourPC.xcodeproj -target VideoCallYourPC -sdk "$sdk" \
    -configuration Release SYMROOT="$apps" OBJROOT="$PWD/.local/obj$suffix" \
    "${extra[@]}" build
  if [[ -n "$suffix" ]]; then
    dst="$bundle/Frameworks/WebRTC.framework"
    mkdir -p "$bundle/Frameworks"
    ditto "$framework/WebRTC.framework" "$dst"
    executable="$bundle/VideoCallYourPC"
    if [[ $sdk == macosx ]]; then
      executable="$bundle/MacOS/VideoCallYourPC"
      codesign --force -s - "$dst"
    fi
    test -f "$dst/WebRTC"
    otool -L "$executable" | grep -F '@rpath/WebRTC.framework/'
    otool -l "$executable" | grep -F "path $runpath "
  fi
done
app="$apps/Release/VideoCallYourPC.app"
resources="$app/Contents/Resources"
helpers="$app/Contents/Helpers"
mkdir -p "$resources/Tasks/vendor" "$helpers"
cp skydive.applescript "$resources/"
mkdir -p "$resources/Speech"
cp speech/{render.py,pyproject.toml,uv.lock} "$resources/Speech/"
cp native-tasks.js tasks.js cron.js task.applescript "$resources/Tasks/"
printf '%s\n' '{"private":true,"type":"module"}' > "$resources/Tasks/package.json"
cp vendor/croner.js vendor/croner.LICENSE "$resources/Tasks/vendor/"
swiftc SkydiveReturn.swift -o "$helpers/skydive-return"
codesign -s - --force "$helpers/skydive-return"
codesign -s - --force "$app"
codesign --verify --deep --strict "$app"
android/build.sh "$@"
python3 test/signal-config.py "${1:-default}"
