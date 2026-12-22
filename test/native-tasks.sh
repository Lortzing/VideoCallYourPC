#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .local/native-tasks
swiftc -D RETURN_RECEIPT_TEST SkydiveReturn.swift -o .local/native-tasks/receipt
.local/native-tasks/receipt
node --test test/native-tasks.js test/desk.js
swiftc -D NATIVE_TASK_TEST -parse-as-library -target arm64-apple-macos14.0 \
  native/NativeTasks*.swift test/NativeTasksCheck.swift -o .local/native-tasks/check
.local/native-tasks/check
