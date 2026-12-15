#!/usr/bin/env python3
"""Build portable CLI and desktop archives from an explicit file list."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [(system, arch) for system in ("darwin", "linux", "windows") for arch in ("amd64", "arm64")]


def build(staging, version, system, arch, desktop):
    prefix = "uneasyconnect-desktop" if desktop else "uneasyconnect"
    name = f"{prefix}_{version}_{system}_{arch}"
    package = staging / name
    package.mkdir()
    binary = package / ("UnEasyConnect" if desktop else "uneasyconnect")
    if system == "windows":
        binary = binary.with_suffix(".exe")
    if desktop and system == "darwin":
        contents = package / "UnEasyConnect.app/Contents"
        binary = contents / "MacOS/UnEasyConnect"
        binary.parent.mkdir(parents=True)
        resources = contents / "Resources"
        resources.mkdir()
        shutil.copyfile(ROOT / "desktop/assets/AppIcon.icns", resources / "AppIcon.icns")
        number = version[1:].split("-")[0]
        (contents / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleExecutable": "UnEasyConnect",
            "CFBundleIconFile": "AppIcon.icns",
            "CFBundleName": "UnEasyConnect",
            "CFBundleIdentifier": "io.github.nemoalex.uneasyconnect",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": number,
            "CFBundleVersion": number,
            "LSUIElement": True,
            "NSHighResolutionCapable": True,
        }))
    if desktop and system == "windows":
        # NSGo embeds the icon group and version resources in the PE executable.
        target = "windows_x64" if arch == "amd64" else "windows_arm64"
        output = package / "nsgo"
        subprocess.run([
            "nsgo", "build",
            "-release", "-installers=false", "-version", version[1:],
            "-target", target, "-output", str(output),
        ], cwd=ROOT / "desktop", check=True)
        binary = output / f"UnEasyConnect-{version[1:]}-{target}" / "UnEasyConnect.exe"
    else:
        cmd = ["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", str(binary)]
        cmd += ["-tags", "nsgo_release", "."] if desktop else ["./cmd/uneasyconnect"]
        env = dict(os.environ, CGO_ENABLED="0", GOOS=system, GOARCH=arch)
        subprocess.run(cmd, cwd=ROOT / "desktop" if desktop else ROOT, env=env, check=True)

    # Archive the app itself, never its staging directory or build sidecars.
    if system == "windows":
        archive = staging / f"{name}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            output.write(binary, binary.name)
    else:
        app = package / "UnEasyConnect.app" if desktop and system == "darwin" else binary
        archive = staging / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            output.add(app, arcname=app.name)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="v1.2.3 or v1.2.3-rc.1")
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--target", choices=["_".join(t) for t in TARGETS])
    args = parser.parse_args()
    if not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?", args.version):
        parser.error("version must look like v1.2.3 or v1.2.3-rc.1")
    if args.validate_only:
        return
    dist = ROOT / "dist"
    if dist.exists() and any(dist.iterdir()):
        parser.error("dist is not empty; move or remove previous artifacts first")
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="uneasyconnect-release-") as temp:
        staging = Path(temp)
        targets = [args.target.split("_")] if args.target else TARGETS
        artifacts = [build(staging, args.version, system, arch, desktop)
                     for system, arch in targets for desktop in (False, True)]
        checksums = staging / "SHA256SUMS"
        checksums.write_text("".join(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in sorted(artifacts)), encoding="utf-8")
        for file in artifacts + [checksums]:
            shutil.move(str(file), dist / file.name)
    print(f"Built {len(artifacts)} release packages in {dist}")


if __name__ == "__main__":
    main()
