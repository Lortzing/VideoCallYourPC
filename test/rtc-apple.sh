#!/bin/bash
# Type-check the native adapter against the pinned SDK, without starting WebRTC.
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}
archive=.local/rtc/150.7871.10/WebRTC.zip
echo "932388d130d5ff97adcee4a03f217a66f5ed24826d498e41bf4f45875e3bd572  $archive" | shasum -a 256 -c -
out=$(mktemp -d .local/rtc/apple.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
python3 - "$archive" "$out" <<'PY'
import plistlib,sys,zipfile,subprocess
from pathlib import Path
archive,root=sys.argv[1:]
with zipfile.ZipFile(archive) as z:
    info,=[p for p in z.namelist() if p.endswith('WebRTC.xcframework/Info.plist') and not p.startswith('__MACOSX/')]
    manifest=plistlib.loads(z.read(info))
    for platform in ('ios','macos'):
        lib,=[x for x in manifest['AvailableLibraries'] if x['SupportedPlatform']==platform
              and not x.get('SupportedPlatformVariant') and 'arm64' in x['SupportedArchitectures']]
        folder=Path(info).parent / lib['LibraryIdentifier']
        prefix=str(folder / lib['LibraryPath'])+'/'
        # macOS frameworks use versioned symlinks. Preserve them on extraction.
        subprocess.run(['unzip','-q',archive,prefix+'*','-d',root],check=True)
        Path(root,platform+'.path').write_text(str(Path(root,folder)))
PY
for sdk in iphoneos macosx; do
  if [[ $sdk == iphoneos ]]; then platform=ios; target=arm64-apple-ios17.0
  else platform=macos; target=arm64-apple-macos14.0; fi
  xcrun --sdk "$sdk" swiftc -typecheck -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -target "$target" -F "$(cat "$out/$platform.path")" \
    native/{DirectICE,ICENegotiation,DirectRTC}.swift rtc/apple/WebRTCBridge.swift
  echo "WebRTC $sdk SDK type-check passed"
done
framework=$(cat "$out/macos.path")
xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 \
  -F "$framework" -framework WebRTC -Xlinker -rpath -Xlinker "$PWD/$framework" \
  native/{DirectICE,ICENegotiation,DirectRTC}.swift rtc/apple/*.swift -o "$out/check"
"$out/check"
# Two local data-only peers. Refuse to run without the network sandbox.
xcrun --sdk macosx swiftc -parse-as-library -target arm64-apple-macos14.0 \
  -F "$framework" -framework WebRTC -Xlinker -rpath -Xlinker "$PWD/$framework" \
  native/{DirectICE,ICENegotiation,DirectRTC}.swift rtc/apple/WebRTCBridge.swift \
  native/{DeviceKey,SignalInput,SignedDescription}.swift test/{SDPPartner,RTCService,RTCDataLoop}.swift -o "$out/data-loop"
# Avoid writing any SDK network diagnostics to test logs.
javac --release 8 -Xlint:-options -d "$out/java" android/src/{DeviceKey,Direct,DirectICE,SignalInput,SignedDescription}.java \
  android/test/{DeviceKeyCheck,SDPPartner}.java
python3 - "$out/data-loop" "$out/java" <<'PY'
import subprocess,sys
profile='(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))'
for args in [["--http"],[],[sys.argv[2]]]:
    subprocess.run(['/usr/bin/sandbox-exec','-p',profile,sys.argv[1],*args],
               stderr=subprocess.DEVNULL,check=True,timeout=35)
PY
