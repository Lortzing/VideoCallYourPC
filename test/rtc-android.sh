#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tools=${BUILD_TOOLS:-.local/direct/android-15}
platform=${ANDROID_JAR:-.local/direct/android-35/android.jar}
out=.local/rtc/android-test
aar=.local/rtc/150.7871.10/maven.aar
mkdir -p "$out"
out=$(mktemp -d "$out/run.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/classes" "$out/dex"
echo "a7fce0bd117e52e7dcf5f89a8a706ff4b7c03fb54f496fb404a03f87b215e343  $aar" | shasum -a 256 -c -
unzip -p "$aar" classes.jar > "$out/rtc.jar"
javac --release 8 -Xlint:-options -cp "$out/rtc.jar:$platform" -d "$out/classes" \
 android/src/{DeviceKey,Direct,DirectICE,ICENegotiation,SignalInput,SignedDescription,ScreenSession,ScreenReceiver,Presence,TrustedPeers,RendezvousClient,RendezvousWire,RendezvousDial,PairedRouteStore,RouteEnrollment,AndroidKeyStoreBackend,PairingController,PairingWire,PairingHandshake,PairingRegistration,PairingTransport,PairingSession,SignalConfig,PairedCalls,ToolWire,PhoneInbox}.java rtc/android/{DirectRTC,DirectPeer,ScreenChannel,TrustedDial,PairedDialer}.java
javac --release 8 -Xlint:-options -cp "$out/classes:$out/rtc.jar:$platform" -d "$out/tests" rtc/android/{DirectRTCCheck,DirectPeerCheck,TrustedDialCheck,PairedCallsCheck}.java
java -Djdk.net.hosts.file=/dev/null -cp "$out/tests:$out/classes:$out/rtc.jar:$platform" com.lortzing.videocall.PairedCallsCheck rtc
# Compile the capability constant into the default adapter separately. No RTC jar at runtime.
javac --release 8 -Xlint:-options -cp "$out/classes:$platform" -d "$out/default" android/src/{noRtc/PairedDialer,PairedCalls}.java
java -Djdk.net.hosts.file=/dev/null -cp "$out/default:$out/tests:$out/classes:$platform" com.lortzing.videocall.PairedCallsCheck default
java -Djdk.net.hosts.file=/dev/null -cp "$out/tests:$out/classes:$out/rtc.jar" com.lortzing.videocall.DirectRTCCheck
java -Djdk.net.hosts.file=/dev/null -cp "$out/tests:$out/classes:$out/rtc.jar" com.lortzing.videocall.DirectPeerCheck
java -Djdk.net.hosts.file=/dev/null -cp "$out/tests:$out/classes:$out/rtc.jar" com.lortzing.videocall.TrustedDialCheck
"$tools/d8" --min-api 26 --lib "$platform" --output "$out/dex" "$out/rtc.jar" \
 "$out"/classes/com/lortzing/videocall/*.class
