#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/native-board
mkdir -p "$out"
# Compile the same two color declarations without the full app or SDK.
sed -n '1p; /^extension Color {/,/^}/p; /^struct StudioPalette {/,/^}/p' native/PairingViews.swift > "$out/Palette.swift"
swiftc -module-cache-path "$out/check-cache" -parse-as-library -target arm64-apple-macos14.0 native/{NativeBoard,NativeAssistant,NativeSound,CaptureLifetime,ScreenStream,ToolWire}.swift \
    "$out/Palette.swift" test/NativeBoardCheck.swift -o "$out/check"
"$out/check"
node --input-type=module - "$out/check" <<'JS'
import {execFileSync} from 'node:child_process'
import assert from 'node:assert/strict'
import {validateDrawing,colors} from './public/ink.js'
const sample=validateDrawing(colors.flatMap(color=>[5,10,18].flatMap(size=>[
  {tool:'pen',color,size,xy:[0,0,100,200,1080,720]},
  {tool:'arrow',color,size,xy:[1,2,3,4]},
  {tool:'box',color,size,xy:[400,300,0,0]},
  {tool:'text',color,size,xy:[1000,700],label:'已完成 🐋'}
])))
const result=execFileSync(process.argv[2],['--ink'],{input:JSON.stringify(sample),timeout:5000})
assert.deepEqual(validateDrawing(JSON.parse(result)),sample)
console.log('Swift and public/ink.js drawing round trip passed')
JS
