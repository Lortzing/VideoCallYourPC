#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/rtc/dial-check
mkdir -p "$out"
swiftc -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow}.swift \
  test/RendezvousClientCheck.swift -o "$out/check"
"$out/check"
platform=${ANDROID_JAR:-${ANDROID_HOME:-}/platforms/android-35/android.jar}
if [[ ! -f "$platform" ]]; then platform=.local/direct/android-35/android.jar; fi
javac --release 8 -Xlint:-options -classpath "$platform" -d "$out/classes" \
  android/src/{PairingController,AndroidKeyStoreBackend}.java \
  android/src/{DeviceKey,TrustedPeers,Presence,SignalInput,Direct,DirectICE,SignedDescription,RendezvousClient,RendezvousWire,RendezvousDial,RouteEnrollment,PairedRouteStore,Pairing{Wire,Handshake,Registration,Transport,Session}}.java \
  android/test/{MacConfirmation,DeviceKeyCheck,RouteEnrollmentCheck,LiveDial,RendezvousClientCheck}.java
java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.RendezvousClientCheck
java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.RouteEnrollmentCheck
sources=(native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow,PairedRouteStore,RouteEnrollment,Link,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift)
swiftc -DLOOPBACK -parse-as-library "${sources[@]}" test/RouteEnrollmentCheck.swift -o "$out/enroll"
"$out/enroll"
sources+=(native/PairingController.swift native/TrustedRendezvous.swift)
swiftc -DLOOPBACK -D RTC_LOOP -parse-as-library "${sources[@]}" \
  test/{RendezvousClientCheck,TrustedRendezvousCheck}.swift -o "$out/trusted"
"$out/trusted"
swiftc -DLOOPBACK -D RTC_LOOP -parse-as-library "${sources[@]}" \
  test/{RendezvousClientCheck,RTCService,LiveDial}.swift -o "$out/live"
for address in 127.0.0.1 ::1; do
  python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=30)' "$out/live" "$out/classes" "$address"
  python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=30)' "$out/live" "$out/classes" "$address" --controllers
done
# Delay the Mac beyond the old five-second Android handoff deadline.
python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=35)' "$out/live" "$out/classes" 127.0.0.1 --slow-provider
