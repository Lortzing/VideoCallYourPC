"""Local iPhone development builds only. No provisioning updates or installation."""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import plistlib
import re
from secrets import token_hex
import subprocess
from tempfile import TemporaryDirectory

APP = "VideoCallYourPC"
DEFAULT_ID = "com.lortzing.VideoCallYourPC"
ROOT = Path(".local")
BASELINE = ROOT / "apps/Release-iphoneos" / (APP + ".app")


def check(condition, stage):
    if not condition:
        raise SystemExit("iPhone check failed: " + stage)


def run(stage, *args, timeout=60, data=b""):
    # Never echo raw build output, identities, entitlements, profiles or UDIDs.
    env = os.environ.copy()
    developer = Path("/Applications/Xcode.app/Contents/Developer")
    if not env.get("DEVELOPER_DIR") and developer.is_dir():
        env["DEVELOPER_DIR"] = str(developer)
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, env=env)
    check(result.returncode == 0, stage)
    return result.stdout


def profile_check(profile, signed, bundle, expected_team, now):
    team = signed.get("com.apple.developer.team-identifier")
    check(bool(team) and (not expected_team or team == expected_team)
          and profile.get("TeamIdentifier") == [team], "team")
    end = profile.get("ExpirationDate")
    check(isinstance(end, datetime) and end > now, "profile expiry")
    devices = profile.get("ProvisionedDevices")
    check(isinstance(devices, list) and len(devices) > 0 and "iOS" in profile.get("Platform", []),
          "profile platforms or devices")
    grant = profile["Entitlements"]
    check(grant.get("get-task-allow") is True and signed.get("get-task-allow") is True,
          "development entitlements")
    app = signed.get("application-identifier")
    check(app in [prefix + "." + bundle for prefix in profile["ApplicationIdentifierPrefix"]],
          "signed application ID")
    rule = grant["application-identifier"]
    check(rule == app or (rule.endswith(".*") and app.startswith(rule[:-1])), "profile application ID")


def verify(path, bundle, team, signed):
    info = plistlib.loads((path / "Info.plist").read_bytes())
    base = plistlib.loads((BASELINE / "Info.plist").read_bytes())
    check(info.get("CFBundleIdentifier") == bundle and info.get("CFBundleExecutable") == APP,
          "bundle identity")
    check(all(info[k] == base[k] for k in ("CFBundleVersion", "CFBundleShortVersionString",
          "MinimumOSVersion")), "version differs from offline build")
    check(info.get("CFBundleSupportedPlatforms") == ["iPhoneOS"] and 1 in info["UIDeviceFamily"],
          "physical iPhone target")
    check(all(info.get(k) for k in ("NSMicrophoneUsageDescription", "NSLocalNetworkUsageDescription",
                                    "NSCameraUsageDescription")), "permission descriptions")
    check("VCSignalEndpoint" not in info and "VCStunEndpoint" not in info
          and not (path / "Frameworks/WebRTC.framework").exists(), "offline VC1 build")
    run("arm64", "lipo", path / APP, "-verify_arch", "arm64")
    libraries = run("linked libraries", "otool", "-L", path / APP)
    check(b"WebRTC.framework/" not in libraries, "unexpected WebRTC dependency")
    embedded = path / "embedded.mobileprovision"
    if not signed:
        check(not embedded.exists() and not (path / "_CodeSignature").exists(), "unexpected signing")
        print("Unsigned physical iPhone build verified. No installable signature.")
        return
    run("code signature", "codesign", "--verify", "--deep", "--strict", path)
    profile = plistlib.loads(run("embedded profile", "security", "cms", "-D", "-i", embedded))
    entitlements = plistlib.loads(run("signer and entitlements", "xcrun", "--sdk", "macosx", "swift",
                                     "rtc/DevelopmentProfile.swift", path,
                                     data=plistlib.dumps(profile["DeveloperCertificates"])))
    profile_check(profile, entitlements, bundle, team, datetime.now(timezone.utc).replace(tzinfo=None))
    print("Development signature and profile verified. Target phone registration and installation untested.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true", help="compile unsigned, then discard")
    mode.add_argument("--sign", action="store_true", help="use existing development signing assets")
    mode.add_argument("--verify", type=Path, metavar="APP", help="inspect an Xcode-built offline iPhone app")
    args = parser.parse_args()
    check((BASELINE / "Info.plist").is_file(), "build default offline baseline first")
    bundle = os.environ.get("VC_IOS_BUNDLE_ID", DEFAULT_ID)
    team = os.environ.get("VC_DEVELOPMENT_TEAM")
    check(re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", bundle), "invalid bundle identifier")
    check(not team or re.fullmatch(r"[A-Z0-9]{10}", team), "invalid team")
    if args.verify:
        verify(args.verify.resolve(strict=True), bundle, team, True)
        return
    check(not os.environ.get("XCODE_XCCONFIG_FILE"), "unexpected Xcode settings override")
    extra = ["CODE_SIGNING_ALLOWED=NO"]
    if args.sign:
        check(team, "select a development team (VC_DEVELOPMENT_TEAM)")
        extra = ["CODE_SIGNING_ALLOWED=YES", "CODE_SIGNING_REQUIRED=YES", "CODE_SIGN_STYLE=Automatic",
                 "CODE_SIGN_IDENTITY=Apple Development", "DEVELOPMENT_TEAM=" + team]
    with TemporaryDirectory(dir=ROOT) as tmp:
        work = Path(tmp).resolve()
        products = work / "products"
        run("Xcode build. Check local team, certificate and profile in Xcode.",
            "xcodebuild", "-project", APP + ".xcodeproj", "-target", APP, "-configuration", "Release",
            "-sdk", "iphoneos", "-disableAutomaticPackageResolution", "ARCHS=arm64",
            "PRODUCT_BUNDLE_IDENTIFIER=" + bundle, "SYMROOT=" + str(products),
            "OBJROOT=" + str(work / "objects"), *extra, "build", timeout=600)
        app = products / "Release-iphoneos" / (APP + ".app")
        verify(app, bundle, team, args.sign)
        if args.sign:
            target = ROOT / ("iphone-development-" + token_hex(5))
            target.mkdir(mode=0o700)
            app.rename(target / app.name)
            print("Verified local build:", target / app.name)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError, plistlib.InvalidFileException, subprocess.TimeoutExpired):
        raise SystemExit("iPhone check failed. Inspect local tools, build and profile in Xcode.") from None
