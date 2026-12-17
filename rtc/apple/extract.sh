#!/bin/bash
# Sourced in the caller's shell. Preserve the framework symlinks and remove
# the temporary slices when the test or build completes.
archive=.local/rtc/150.7871.10/WebRTC.zip
echo "932388d130d5ff97adcee4a03f217a66f5ed24826d498e41bf4f45875e3bd572  $archive" | shasum -a 256 -c -
out=$(mktemp -d .local/rtc/apple.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
python3 - "$archive" "$out" <<'PY'
import plistlib,sys,zipfile,subprocess
from pathlib import Path
archive,root=sys.argv[1:]
with zipfile.ZipFile(archive) as z:
    info,=[p for p in z.namelist() if p.endswith('WebRTC.xcframework/Info.plist') and not p.startswith('__MACOSX/')]
    manifest=plistlib.loads(z.read(info))
    for platform in ('ios','macos'):
        lib,=[x for x in manifest['AvailableLibraries'] if x['SupportedPlatform']==platform
              and not x.get('SupportedPlatformVariant') and 'arm64' in x['SupportedArchitectures']]
        folder=Path(info).parent / lib['LibraryIdentifier']
        prefix=str(folder / lib['LibraryPath'])+'/'
        # macOS frameworks use versioned symlinks. Preserve them on extraction.
        subprocess.run(['unzip','-q',archive,prefix+'*','-d',root],check=True)
        Path(root,platform+'.path').write_text(str(Path(root,folder)))
PY
