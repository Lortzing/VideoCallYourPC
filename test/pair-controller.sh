#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/pair-controller
mkdir -p "$out/classes"
platform=${ANDROID_JAR:-${ANDROID_HOME:-}/platforms/android-35/android.jar}
if [[ ! -f "$platform" ]]; then platform=.local/direct/android-35/android.jar; fi
test -f "$platform"
run_check() {
  python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=60)' "$@"
}
sources=(DeviceKey TrustedPeers PairingWire PairingHandshake PairingRegistration PairingTransport PairingSession PairingController
         SignalInput DirectICE Presence SignedDescription RendezvousClient PairedRouteStore RouteEnrollment)
java_sources=()
swift_sources=()
for name in "${sources[@]}"; do
  java_sources+=("android/src/$name.java")
  swift_sources+=("native/$name.swift")
done
javac --release 8 -Xlint:-options -classpath "$platform" -d "$out/classes" \
  "${java_sources[@]}" android/src/{Direct,AndroidKeyStoreBackend,RendezvousWire}.java android/test/{MacConfirmation,DeviceKeyCheck,PairingControllerCheck}.java
run_check java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.PairingControllerCheck
swiftc -DLOOPBACK -parse-as-library native/{Link,DeliveryScope}.swift "${swift_sources[@]}" test/PairingControllerCheck.swift -o "$out/check"
run_check "$out/check"
swiftc -parse-as-library native/{Link,InvitationUI,DeliveryScope}.swift "${swift_sources[@]}" test/PairingControllerCheck.swift -o "$out/production"
run_check "$out/production"
