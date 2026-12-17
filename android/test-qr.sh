#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
zxing=android/third_party/zxing/core-3.5.4.jar
( cd android/third_party/zxing && shasum -a 256 -c core-3.5.4.sha256 )
out=.local/m0-android
mkdir -p "$out"
javac --release 8 -classpath "$zxing" -d "$out/qr-test" \
  android/src/InvitationQR.java android/test/InvitationQRTest.java
java -cp "$out/qr-test:$zxing" com.lortzing.videocall.InvitationQRTest
