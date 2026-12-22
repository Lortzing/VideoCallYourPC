#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/auto-admission
mkdir -p "$out"
sources=(native/{DeviceKey,TrustedPeers,AutoAnswerGuard}.swift)
swiftc -parse-as-library "${sources[@]}" test/AutoAnswerGuardCheck.swift -o "$out/guard"
"$out/guard"
swiftc -parse-as-library "${sources[@]}" native/{AccessPolicy,AutoAdmission}.swift test/AutoAdmissionCheck.swift -o "$out/check"
"$out/check"
swiftc -parse-as-library "${sources[@]}" native/{AccessPolicy,AutoAdmission,StandbyGrant}.swift test/StandbyGrantCheck.swift -o "$out/grants"
"$out/grants"
