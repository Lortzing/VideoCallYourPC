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
mkdir -p "$tmp/assets"
python3 rtc/signal_config.py android "$tmp/assets/SignalEndpoint.txt"
apk="$out/VideoCallYourPC.apk"
sources=(android/src/*.java)
libs=("$zxing")
classpath="$platform:$zxing"
case "${1:-}" in
  --rtc)
    apk="$out/VideoCallYourPC-rtc.apk"
    aar=.local/rtc/150.7871.10/maven.aar
    echo "a7fce0bd117e52e7dcf5f89a8a706ff4b7c03fb54f496fb404a03f87b215e343  $aar" | shasum -a 256 -c -
    unzip -q "$aar" classes.jar 'jni/*/*.so' -d "$tmp"
    mv "$tmp/jni" "$tmp/lib"
    for abi in arm64-v8a armeabi-v7a x86 x86_64; do
      test -s "$tmp/lib/$abi/libjingle_peerconnection_so.so"
    done
    sources+=(rtc/android/DirectRTC.java rtc/android/DirectPeer.java rtc/android/ScreenChannel.java rtc/android/TrustedDial.java rtc/android/PairedDialer.java)
    libs+=("$tmp/classes.jar")
    classpath="$classpath:$tmp/classes.jar"
    ;;
  "") sources+=(android/src/noRtc/PairedDialer.java) ;;
  *) echo 'Usage: android/build.sh [--rtc]' >&2; exit 2 ;;
esac
javac --release 8 -classpath "$classpath" -d "$tmp/classes" "${sources[@]}"
"$tools/d8" --min-api 26 --lib "$platform" --output "$tmp" "$tmp"/classes/com/lortzing/videocall/*.class "${libs[@]}"
"$tools/aapt2" link -I "$platform" --manifest android/AndroidManifest.xml -o "$tmp/app.apk"
mkdir -p "$tmp/assets/zxing"
cp "$zxing_dir/LICENSE" "$zxing_dir/NOTICE" "$tmp/assets/zxing/"
(cd "$tmp" && zip -q app.apk classes.dex assets/{SignalEndpoint,StunEndpoint}.txt assets/zxing/{LICENSE,NOTICE})
if [[ -d "$tmp/lib" ]]; then
  (cd "$tmp" && zip -q -0 app.apk lib/*/*.so)
fi
"$tools/zipalign" -P 16 -f 4 "$tmp/app.apk" "$tmp/aligned.apk"
if [[ ! -f "$out/debug.jks" ]]; then
  keytool -genkeypair -keystore "$out/debug.jks" -storepass android -keypass android -alias debug -keyalg RSA -validity 365 -dname CN=LocalDebug
fi
"$tools/apksigner" sign --ks "$out/debug.jks" --ks-pass pass:android --out "$tmp/signed.apk" "$tmp/aligned.apk"
"$tools/apksigner" verify --verbose "$tmp/signed.apk"
"$tools/zipalign" -c -P 16 4 "$tmp/signed.apk"
# Rotation must preserve the current Activity. Check the compiled manifest
# in both variants: orientation, screenLayout, screenSize, smallestScreenSize.
"$tools/aapt2" dump xmltree --file AndroidManifest.xml "$tmp/signed.apk" > "$tmp/manifest.txt"
grep -Eq 'android:configChanges[^=]*=0x0*[dD]80$' "$tmp/manifest.txt"
mv "$tmp/signed.apk" "$apk"
