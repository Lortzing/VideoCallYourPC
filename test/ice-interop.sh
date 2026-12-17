#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/ice-cross
mkdir -p "$out/classes"
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -d "$out/classes" android/src/{Direct,DirectICE,ICENegotiation,SignalInput,DeviceKey,SignedDescription}.java \
 android/test/{DirectICECheck,ICENegotiationCheck,DeviceKeyCheck,SignedDescriptionCheck}.java
for name in DirectICECheck ICENegotiationCheck SignedDescriptionCheck; do
 java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" "com.lortzing.videocall.$name"
done
swiftc -parse-as-library native/DirectICE.swift test/DirectICECheck.swift -o "$out/apple"
"$out/apple"
swiftc -parse-as-library native/{DirectICE,ICENegotiation}.swift test/ICENegotiationCheck.swift -o "$out/state"
"$out/state"
swiftc -parse-as-library native/{DirectICE,ICENegotiation,DirectRTC}.swift test/DirectRTCCheck.swift -o "$out/rtc"
"$out/rtc"
swiftc -parse-as-library native/{DeviceKey,SignalInput,SignedDescription,DirectICE}.swift \
 test/SignedDescriptionCheck.swift -o "$out/signed"
"$out/signed"
node test/ice-interop.js
