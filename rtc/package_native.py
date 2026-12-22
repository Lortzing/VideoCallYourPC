"""Assemble local offline builds only. Never provision, install or publish."""
import csv
from hashlib import file_digest
import os
from pathlib import Path
import plistlib
from shutil import copy, copytree
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from acceptance_report import FIELDS, summarize

out = Path(".local")
tools = Path(os.environ.get("BUILD_TOOLS", ".local/direct/android-15"))
name = "VideoCallYourPC"
version = None


def check(condition, stage):
    if not condition:
        raise SystemExit("Build archive check failed: " + stage)


def run(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=90).stdout


def inventory(root):
    result = {}
    for item in sorted(root.rglob("*")):
        path = item.relative_to(root).as_posix()
        if item.is_symlink():
            check(not item.readlink().is_absolute() and item.resolve(strict=True).is_relative_to(root.resolve()),
                  "external link")
            result[path] = "link " + str(item.readlink())
        elif not item.is_dir():
            check(item.is_file() and item.suffix.lower() not in {
                ".key", ".pem", ".jks", ".p12", ".mobileprovision", ".log", ".sqlite", ".bin",
            } and not item.name.startswith("."), "unexpected file")
            with item.open("rb") as source:
                result[path] = file_digest(source, "sha256").hexdigest()
    return result


def apple_files(mac, rtc):
    files = {"Info.plist", "PkgInfo"}
    if mac:
        files.update({"MacOS/" + name, "_CodeSignature/CodeResources", "Helpers/skydive-return",
                      "Resources/skydive.applescript"})
        files.update("Resources/Speech/" + file for file in ("render.py", "pyproject.toml", "uv.lock"))
        files.update("Resources/Tasks/" + file for file in (
            "cron.js", "native-tasks.js", "package.json", "task.applescript", "tasks.js",
            "vendor/croner.js", "vendor/croner.LICENSE"))
    else:
        files.add(name)
    if rtc:
        archive = out / "rtc/150.7871.10/WebRTC.zip"
        with archive.open("rb") as source:
            check(file_digest(source, "sha256").hexdigest() ==
                  "932388d130d5ff97adcee4a03f217a66f5ed24826d498e41bf4f45875e3bd572", "SDK archive")
        sdk = "macos-arm64_x86_64" if mac else "ios-arm64"
        prefix = f"WebRTC.xcframework/{sdk}/WebRTC.framework/"
        with ZipFile(archive) as contents:
            files.update("Frameworks/WebRTC.framework/" + path[len(prefix):]
                         for path in contents.namelist() if path.startswith(prefix) and not path.endswith("/"))
        if mac:
            files.add("Frameworks/WebRTC.framework/Versions/A/_CodeSignature/CodeResources")
    return {"Contents/" + file if mac else file for file in files}


def verify(base, rtc):
    global version
    for platform in ["macOS", "iOS"]:
        app = base / platform / (name + ".app")
        root = app / "Contents" if platform == "macOS" else app
        allowed = apple_files(platform == "macOS", rtc)
        contents = inventory(app)
        check(contents.keys() <= allowed, "unexpected application resource")
        check(all(path.startswith("Contents/Frameworks/WebRTC.framework/") or not value.startswith("link ")
                  for path, value in contents.items()), "link outside framework")
        check(set(path for path in allowed if "Frameworks/" not in path) <= contents.keys(), "missing resource")
        info = plistlib.loads((root / "Info.plist").read_bytes())
        values = (info["CFBundleShortVersionString"], info["CFBundleVersion"])
        if version is None:
            version = values
        check(version == values, "Apple version")
        check("VCSignalEndpoint" not in info and "VCStunEndpoint" not in info, "Apple endpoint")
        check((root / "Frameworks/WebRTC.framework/WebRTC").is_file() == rtc, "SDK variant")
        if platform == "macOS":
            run("codesign", "--verify", "--deep", "--strict", app)
        else:
            check(not (app / "embedded.mobileprovision").exists(), "iOS provisioning")
    apk = base / "Android" / (name + ".apk")
    run(tools / "apksigner", "verify", apk)
    run(tools / "zipalign", "-c", "-P", "16", "4", apk)
    manifest = run(tools / "aapt2", "dump", "badging", apk).decode()
    check(f"versionName='{version[0]}'" in manifest and f"versionCode='{version[1]}'" in manifest
          and all(permission in manifest for permission in ("android.permission.RECORD_AUDIO", "android.permission.CAMERA")),
          "Android version or declarations")
    with ZipFile(apk) as archive:
        allowed = {"AndroidManifest.xml", "resources.arsc", "classes.dex", "assets/SignalEndpoint.txt",
                   "assets/StunEndpoint.txt", "assets/zxing/LICENSE", "assets/zxing/NOTICE",
                   "META-INF/DEBUG.SF", "META-INF/DEBUG.RSA", "META-INF/MANIFEST.MF"}
        if rtc:
            allowed.update(f"lib/{abi}/libjingle_peerconnection_so.so"
                           for abi in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64"))
        check(len(archive.namelist()) == len(allowed) and set(archive.namelist()) == allowed, "APK content")
        check(not any(archive.read("assets/" + key + "Endpoint.txt") for key in ("Signal", "Stun")),
              "Android endpoint")
        check(any(path.endswith("libjingle_peerconnection_so.so") for path in archive.namelist()) == rtc,
              "Android SDK variant")


def checklists(directory):
    plan = (directory / "PROJECT_PLAN.md").read_text(encoding="utf-8")

    def rows(header):
        section = plan.split(header, 1)[1].split("\n##", 1)[0]
        entries = [[field.strip() for field in row.strip("|").split("|")]
                   for row in section.splitlines() if row.startswith("|")][2:]
        check(entries and all(len(row) == 3 and all(
            field and field[0] not in "=+-@" for field in row) for row in entries), "checklist")
        return entries

    general = rows("### 本批新增的统一验收项")
    networks = rows("### 网络实测表")
    with (directory / "acceptance.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["手机平台", "构建", "系统版本", "需求", "步骤和预期", "状态", "实际结果", "缺陷编号"])
        for phone in ("iOS", "Android"):
            for identifier, steps, status in general:
                writer.writerow([phone, "", "", identifier, steps, status, "", ""])
    with (directory / "network.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(FIELDS)
        for phone in ("iOS", "Android"):
            for row in networks:
                for attempt in range(1, 11):
                    writer.writerow([phone, *row, attempt, *([""] * (len(FIELDS)-5))])
    with (directory / "network.csv").open(encoding="utf-8-sig", newline="") as file:
        check(not summarize(file), "blank network report")


with TemporaryDirectory(dir=out) as tmp:
    work = Path(tmp)
    bundle = work / (name + "-offline")
    for variant, suffix in [("default", ""), ("rtc", "-rtc")]:
        base = bundle / variant
        for platform, config in [("macOS", "Release"), ("iOS", "Release-iphoneos")]:
            app = out / ("apps" + suffix) / config / (name + ".app")
            check(app.is_dir() and not app.is_symlink(), "Apple source")
            inventory(app)
            copytree(app, base / platform / app.name, symlinks=True, copy_function=copy)
        (base / "Android").mkdir()
        apk = out / "android" / (name + suffix + ".apk")
        check(apk.is_file() and not apk.is_symlink(), "Android source")
        copy(apk, base / "Android" / (name + ".apk"))
        verify(base, bool(suffix))
    for doc in ["LICENSE", "NATIVE_TOOLS.md", "NATIVE_DELIVERY.md", "PROJECT_PLAN.md"]:
        check(not Path(doc).is_symlink(), "document")
        copy(doc, bundle / doc)
    checklists(bundle)
    (bundle / "README.txt").write_text(
        f"VideoCallYourPC {version[0]} ({version[1]}) · 本地构建存档，未通过真机验收。\n"
        "default 为手动临时直连，rtc 额外包含 WebRTC SDK。两版均未配置公网信令或 STUN。\n"
        "两种构建共用应用标识。Mac 为本机临时签名，iOS 未签名，Android 仅调试签名。\n"
        "仅供工作区核验，不是安装或分发包。不要跳过系统安全提示。\n"
        "acceptance.csv 与 network.csv 是空白记录表。不要填写地址、标识、凭证、媒体或提示词。\n"
        "任务中心需本机已有 Node.js 22.13+。权限及实机清单见随附说明。\n", encoding="utf-8")
    hashes = inventory(bundle)
    (bundle / "SHA256SUMS").write_text("".join(
        f"{digest}  {path}\n" for path, digest in hashes.items() if not digest.startswith("link ")
    ), encoding="utf-8")
    archive = work / (bundle.name + ".zip")
    run("ditto", "-c", "-k", "--norsrc", "--keepParent", bundle, archive)
    run("ditto", "-x", "-k", "--norsrc", archive, work / "verify")
    restored = work / "verify" / bundle.name
    check(inventory(restored) == inventory(bundle), "archive round trip")
    for variant in ["default", "rtc"]:
        verify(restored / variant, variant == "rtc")
    destination = out / archive.name
    check(not destination.is_symlink(), "archive target")
    archive.replace(destination)
    print(f"Offline archive {version[0]} ({version[1]}), two builds per platform, verified after extraction")
