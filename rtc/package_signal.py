"""Build a source-only, single-Mac HTTPS service archive and test its contents."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import subprocess

modules = (
    "https-service", "signaling-service", "registration-store", "enrollment",
    "presence", "signed-session", "session", "negotiation", "ice-policy",
)
files = [Path("direct") / (name + ".js") for name in modules]
files.extend([Path("LICENSE"), Path("DEPLOY_SIGNAL.md")])
out = Path(".local")
out.mkdir(exist_ok=True)
archive = out / "VideoCallYourPC-https.zip"
with TemporaryDirectory(dir=out) as directory:
    root = Path(directory)
    bundle = root / archive.name
    with ZipFile(bundle, "w", compression=ZIP_DEFLATED) as package:
        def put(name, data):
            entry = ZipInfo(name)
            entry.external_attr = 0o100644 << 16
            package.writestr(entry, data, compress_type=ZIP_DEFLATED)

        put("package.json", b'{"private":true,"type":"module"}\n')
        for file in files:
            if not file.is_file() or file.is_symlink():
                raise SystemExit("Unexpected HTTPS source file")
            put(file.as_posix(), file.read_bytes())
    with ZipFile(bundle) as package:
        package.extractall(root)
    # Exercise the extracted copy, including the dynamic SQLite import. Tests
    # and the throwaway TLS identity are never included in the archive.
    (root / "test").mkdir()
    for file in ("https-service.js", "rendezvous-descriptions.js"):
        (root / "test" / file).write_bytes((Path("test") / file).read_bytes())
    subprocess.run(["node", "--test", "test/https-service.js"], cwd=root, timeout=30, check=True)
    bundle.replace(archive)
print("HTTPS package and isolated TLS check passed")
