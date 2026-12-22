"""Synthetic configuration and optional packaged artifact checks. Never open a URL."""
import os
from pathlib import Path
import plistlib
import runpy
import sys
from zipfile import ZipFile

root = Path(__file__).resolve().parent.parent
config = runpy.run_path(str(root / "rtc/signal_config.py"))
endpoint, stun_endpoint = config["endpoint"], config["stun_endpoint"]
for raw in ["", "stun:stun.example.test:3478", "stun:one.example:65535"]:
    if stun_endpoint(raw) != raw:
        sys.exit("Valid STUN configuration rejected")
for raw in ["turn:a.test:3478", "stun:127.0.0.1:3478", "stun:m.local:443", "stun:m.internal:80",
            "stun:x.home.arpa:1", "stun:m.test:0", "stun:m.test:01", "stun:m.test:65536",
            "stun:x@m.test:80", "stun:m.test:80/path", "stun:m.test:80\n", "stun:M.test:80"]:
    try:
        stun_endpoint(raw)
    except ValueError:
        continue
    sys.exit("Invalid STUN endpoint accepted")
for raw, expected in [
    ("", ""),
    ("https://Signal.test:443/v1", "https://signal.test/v1"),
    ("https://example.test.:8443/v1", "https://example.test.:8443/v1"),
    ("https://[2001:DB8::1]:443/v1", "https://[2001:db8::1]/v1"),
    ("https://192.0.2.1/v1", "https://192.0.2.1/v1"),
]:
    if endpoint(raw) != expected:
        sys.exit("Signal endpoint normalization failed")

for raw in [
    "http://127.0.0.1:1234/v1", "https://a/v1?", "https://a/v1#",
    "https://user@host/v1", "https://a/v1/", "https://a:0/v1",
    "https://a:65536/v1", "https://host/v1\n", "https://127.1/v1",
    "https://[::1%25en0]/v1", "https://[:::]/v1", "https://a..b/v1",
    "https://a%2eb/v1", "https://a/v1?token=x", "https://a\\@host/v1",
]:
    try:
        endpoint(raw)
    except ValueError:
        continue
    sys.exit("Invalid signal endpoint accepted")

if len(sys.argv) > 1:
    suffix = {"default": "", "--rtc": "-rtc"}[sys.argv[1]]
    expected = endpoint(os.environ.get("VC_SIGNAL_ENDPOINT", ""))
    stun = stun_endpoint(os.environ.get("VC_STUN_ENDPOINT", ""))
    apps = root / ".local" / ("apps" + suffix)
    for target in ["Release/VideoCallYourPC.app/Contents", "Release-iphoneos/VideoCallYourPC.app"]:
        info = plistlib.loads((apps / target / "Info.plist").read_bytes())
        permission = "NSAppleEventsUsageDescription" if target.endswith("Contents") else "NSMicrophoneUsageDescription"
        if not target.endswith("Contents") and not info.get("NSCameraUsageDescription"):
            sys.exit("Error: missing iOS camera purpose")
        if not info.get(permission):
            sys.exit("Error: missing " + permission)
        if info.get("VCStunEndpoint") != (stun or None):
            sys.exit("Unexpected Apple STUN configuration")
        if info.get("VCSignalEndpoint") != (expected or None):
            sys.exit("Unexpected Apple signaling configuration")
    contents = apps / "Release/VideoCallYourPC.app/Contents"
    resources = contents / "Resources"
    for resource in ["native-tasks.js", "tasks.js", "cron.js", "task.applescript",
                     "vendor/croner.js", "vendor/croner.LICENSE", "skydive.applescript"]:
        folder = resources if resource == "skydive.applescript" else resources / "Tasks"
        if (folder / resource).read_bytes() != (root / resource).read_bytes():
            sys.exit("Error: unexpected native task or voice resource")
    if not os.access(contents / "Helpers/skydive-return", os.X_OK):
        sys.exit("Error: missing native helper")
    with ZipFile(root / ".local/android" / ("VideoCallYourPC" + suffix + ".apk")) as apk:
        if apk.read("assets/StunEndpoint.txt") != stun.encode("ascii"):
            sys.exit("Unexpected Android STUN configuration")
        if apk.read("assets/SignalEndpoint.txt") != expected.encode("ascii"):
            sys.exit("Unexpected Android signaling configuration")
    print("Packaged signaling configuration matches on all three platforms")
print("Signal endpoint configuration checks passed")
