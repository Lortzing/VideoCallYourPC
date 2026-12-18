#!/bin/bash
# Temporary private stores, synthetic identities and endpoint strings only.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local/paired-routes
out=$(mktemp -d .local/paired-routes/run.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/classes"
common=(DeviceKey TrustedPeers SignalInput DirectICE Presence SignedDescription RendezvousClient PairedRouteStore)
apple=()
android=()
for unit in "${common[@]}"; do
  apple+=("native/$unit.swift")
  android+=("android/src/$unit.java")
done
swiftc -parse-as-library "${apple[@]}" test/PairedRouteStoreCheck.swift -o "$out/apple"
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -d "$out/classes" \
  "${android[@]}" android/src/{Direct,RendezvousWire}.java android/test/{PairedRouteStoreCheck,RouteEndpointCheck}.java
python3 - "$out" <<'PY'
import subprocess, sys
out = sys.argv[1]
for command in ([out + '/apple'], ['java', '-Djdk.net.hosts.file=/dev/null', '-cp',
                  out + '/classes', 'com.lortzing.videocall.PairedRouteStoreCheck']):
    subprocess.run(command, check=True, timeout=60)
PY
swiftc -parse-as-library "${apple[@]}" test/RouteEndpointCheck.swift -o "$out/endpoints"
"$out/endpoints" < test/route-endpoints.txt
java -Djdk.net.hosts.file=/dev/null -cp "$out/classes" com.lortzing.videocall.RouteEndpointCheck < test/route-endpoints.txt
