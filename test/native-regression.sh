#!/bin/bash
# Offline synthetic checks, random loopback ports, and unsigned/device-free builds.
# Optional SDK checks require local verified artifacts. Never fetch on test runs.
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}
case "${1:-}" in
  ""|--sdk) ;;
  *) echo 'Usage: test/native-regression.sh [--sdk]' >&2; exit 2 ;;
esac
out=.local/native-regression
mkdir -p "$out"
for unit in AccessPolicy DeviceKey; do
  swiftc -parse-as-library "native/$unit.swift" "test/${unit}Check.swift" -o "$out/$unit"
  "$out/$unit"
done
for script in test/native-media test/native-tasks test/native-board android/test-tools \
              android/test-device-key android/test-qr test/key-interop test/trusted-peers \
              test/auto-admission test/screen-stream test/direct test/pairing-wire test/handshake \
              test/pair-transport test/pair-controller test/paired-routes test/presence test/rendezvous-client test/ice-interop; do
  echo "Running $script"
  bash "$script.sh"
done
if [[ ${1:-} == --sdk ]]; then
  bash test/screen-codec.sh
  bash android/test-video.sh
  bash test/rtc-android.sh
  bash build-native.sh --rtc
  python3 test/rtc-apk.py
  .local/native-tasks/check apps-rtc
  bash test/rtc-apple.sh
fi
bash build-native.sh
.local/native-tasks/check apps
