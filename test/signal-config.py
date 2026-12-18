"""Synthetic configuration and optional packaged artifact checks. Never open a URL."""
import os
from pathlib import Path
import plistlib
import runpy
import sys
from zipfile import ZipFile

root = Path(__file__).resolve().parent.parent
endpoint = runpy.run_path(str(root / "rtc/signal_config.py"))["endpoint"]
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
    apps = root / ".local" / ("apps" + suffix)
    for target in ["Release/VideoCallYourPC.app/Contents", "Release-iphoneos/VideoCallYourPC.app"]:
        info = plistlib.loads((apps / target / "Info.plist").read_bytes())
        if info.get("VCSignalEndpoint") != (expected or None):
            sys.exit("Unexpected Apple signaling configuration")
    with ZipFile(root / ".local/android" / ("VideoCallYourPC" + suffix + ".apk")) as apk:
        if apk.read("assets/SignalEndpoint.txt") != expected.encode("ascii"):
            sys.exit("Unexpected Android signaling configuration")
    print("Packaged signaling configuration matches on all three platforms")
print("Signal endpoint configuration checks passed")
