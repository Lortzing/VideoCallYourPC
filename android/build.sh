#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tools=${BUILD_TOOLS:-${ANDROID_HOME:-}/build-tools/35.0.0}
platform=${ANDROID_JAR:-${ANDROID_HOME:-}/platforms/android-35/android.jar}
if [[ ! -x "$tools/d8" && -x .local/direct/android-15/d8 ]]; then tools=.local/direct/android-15; fi
if [[ ! -e "$platform" && -e .local/direct/android-35/android.jar ]]; then platform=.local/direct/android-35/android.jar; fi
out=.local/android
zxing_dir=android/third_party/zxing
zxing="$zxing_dir/core-3.5.4.jar"
( cd "$zxing_dir" && shasum -a 256 -c core-3.5.4.sha256 )
mkdir -p "$out"
tmp=$(mktemp -d "$out/build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
javac --release 8 -classpath "$platform:$zxing" -d "$tmp/classes" android/src/*.java
"$tools/d8" --min-api 26 --lib "$platform" --output "$tmp" "$tmp"/classes/com/lortzing/videocall/*.class "$zxing"
"$tools/aapt2" link -I "$platform" --manifest android/AndroidManifest.xml -o "$tmp/app.apk"
mkdir -p "$tmp/assets/zxing"
cp "$zxing_dir/LICENSE" "$zxing_dir/NOTICE" "$tmp/assets/zxing/"
(cd "$tmp" && zip -q app.apk classes.dex assets/zxing/{LICENSE,NOTICE})
"$tools/zipalign" -f 4 "$tmp/app.apk" "$tmp/aligned.apk"
if [[ ! -f "$out/debug.jks" ]]; then
  keytool -genkeypair -keystore "$out/debug.jks" -storepass android -keypass android -alias debug -keyalg RSA -validity 365 -dname CN=LocalDebug
fi
"$tools/apksigner" sign --ks "$out/debug.jks" --ks-pass pass:android --out "$out/VideoCallYourPC.apk" "$tmp/aligned.apk"
"$tools/apksigner" verify --verbose "$out/VideoCallYourPC.apk"
