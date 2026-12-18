#!/bin/bash
# Type-check the native adapter against the pinned SDK, without starting WebRTC.
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}
source rtc/apple/extract.sh
for sdk in iphoneos macosx; do
  if [[ $sdk == iphoneos ]]; then platform=ios; target=arm64-apple-ios17.0
  else platform=macos; target=arm64-apple-macos14.0; fi
  xcrun --sdk "$sdk" swiftc -typecheck -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -target "$target" -F "$(cat "$out/$platform.path")" \
    native/{DirectICE,ICENegotiation,DirectRTC,ScreenStream,DeviceKey,TrustedPeers,Presence,SignalInput,SignedDescription,RendezvousClient,RendezvousFlow}.swift native/RTC/{WebRTCBridge,ScreenChannel,DirectPeer}.swift
  echo "WebRTC $sdk SDK type-check passed"
done
framework=$(cat "$out/macos.path")
xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 \
  -F "$framework" -framework WebRTC -Xlinker -rpath -Xlinker "$PWD/$framework" \
  native/{DirectICE,ICENegotiation,DirectRTC,ScreenStream,DeviceKey,TrustedPeers,Presence,SignalInput,SignedDescription,RendezvousClient,RendezvousFlow}.swift native/RTC/{WebRTCBridge,ScreenChannel,DirectPeer}.swift rtc/apple/WebRTCBridgeCheck.swift -o "$out/check"
"$out/check"
xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 \
  -F "$framework" -framework WebRTC -Xlinker -rpath -Xlinker "$PWD/$framework" \
  native/{DirectICE,ICENegotiation,DirectRTC,ScreenStream,DeviceKey,TrustedPeers,Presence,SignalInput,SignedDescription,RendezvousClient,RendezvousFlow}.swift native/RTC/{WebRTCBridge,ScreenChannel,DirectPeer}.swift -D RTC_LOOP test/{RendezvousClientCheck,DirectPeerCheck}.swift -o "$out/peer-check"
python3 -c 'import subprocess,sys; subprocess.run(["/usr/bin/sandbox-exec","-p","(version 1)(allow default)(deny network*)",sys.argv[1]],check=True,timeout=75)' "$out/peer-check"
# Two local data-only peers. Refuse to run without the network sandbox.
xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 \
  -F "$framework" -framework WebRTC -Xlinker -rpath -Xlinker "$PWD/$framework" \
  native/{DirectICE,ICENegotiation,DirectRTC,ScreenStream,DeviceKey,TrustedPeers,Presence,SignalInput,SignedDescription,RendezvousClient,RendezvousFlow}.swift native/RTC/{WebRTCBridge,ScreenChannel,DirectPeer}.swift \
  -D RTC_LOOP -D RTC_PEER_LOOP test/{RendezvousClientCheck,SDPPartner,RTCService,RTCDataLoop}.swift -o "$out/data-loop"
# Avoid writing any SDK network diagnostics to test logs.
javac --release 8 -Xlint:-options -d "$out/java" android/src/{DeviceKey,Direct,DirectICE,SignalInput,SignedDescription,ScreenReceiver}.java \
  android/test/{DeviceKeyCheck,SDPPartner}.java
python3 - "$out/data-loop" "$out/java" <<'PY'
import subprocess,sys
profile='(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))'
for args in [["--peer"],["--http"],[],[sys.argv[2]]]:
    subprocess.run(['/usr/bin/sandbox-exec','-p',profile,sys.argv[1],*args],
               stderr=subprocess.DEVNULL,check=True,timeout=35)
PY
