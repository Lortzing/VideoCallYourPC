#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/rtc/dial-check
mkdir -p "$out"
swiftc -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow}.swift \
  test/RendezvousClientCheck.swift -o "$out/check"
"$out/check"
javac --release 8 -Xlint:-options -d "$out/classes" \
  android/src/{DeviceKey,TrustedPeers,Presence,SignalInput,Direct,DirectICE,SignedDescription,RendezvousClient,RendezvousWire,RendezvousDial,PairedRouteStore,Pairing{Wire,Handshake,Registration,Transport,Session}}.java \
  android/test/{DeviceKeyCheck,LiveDial,RendezvousClientCheck}.java
java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.RendezvousClientCheck
swiftc -DLOOPBACK -D RTC_LOOP -parse-as-library native/{DeviceKey,TrustedPeers,SignalInput,DirectICE,Presence,SignedDescription,RendezvousClient,RendezvousFlow,PairedRouteStore,Link,Pairing{Wire,Handshake,Registration,Transport,Session}}.swift \
  test/{RendezvousClientCheck,RTCService,LiveDial}.swift -o "$out/live"
for address in 127.0.0.1 ::1; do
  python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=30)' "$out/live" "$out/classes" "$address"
done
# Delay the Mac beyond the old five-second Android handoff deadline.
python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:],check=True,timeout=35)' "$out/live" "$out/classes" 127.0.0.1 --slow-provider
