#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local/direct-test
(cd android/third_party/zxing && shasum -a 256 -c core-3.5.4.sha256)
javac -cp android/third_party/zxing/core-3.5.4.jar -d .local/direct-test \
  android/src/{Direct,InvitationQR,ToolWire}.java android/test/{Check,AppleQRCheck}.java
swiftc -DLOOPBACK native/{Link,InvitationUI,PairingTransport,ScreenStream,ToolWire,Check}.swift -o .local/direct-test/check
python3 -c 'import subprocess; subprocess.run([".local/direct-test/check"],check=True,timeout=25)'
