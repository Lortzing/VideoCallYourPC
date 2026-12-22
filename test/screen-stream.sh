#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/screen-stream
mkdir -p "$out"
swiftc -parse-as-library native/ScreenStream.swift test/ScreenStreamCheck.swift -o "$out/check"
"$out/check"
javac --release 8 -Xlint:-options -d "$out/classes" android/src/{ScreenReceiver,FrameZoom}.java android/test/{ScreenReceiver,FrameZoom}Check.java
java -cp "$out/classes" com.lortzing.videocall.ScreenReceiverCheck
java -cp "$out/classes" com.lortzing.videocall.FrameZoomCheck
swiftc -D RTC_PEER_LOOP -parse-as-library native/{Call,StandbyGroup,VideoPlan,ToolWire,InvitationUI,Link,ScreenStream}.swift test/ScreenCallCheck.swift -o "$out/call"
"$out/call"
