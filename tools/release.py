#!/usr/bin/env python3
"""Build CLI archives and desktop release packages."""
import argparse
import hashlib
import json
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
APP_ID = "io.github.nemoalex.uneasyconnect"
TARGETS = [(system, arch) for system in ("darwin", "linux", "windows") for arch in ("amd64", "arm64")]


def sign_macos(app, identity):
    subprocess.run(["codesign", "--force", "--options", "runtime", "--timestamp",
                    "--sign", identity, app], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--verbose=2",
                    "-R=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
                    app], check=True)


def notarize(upload, profile, keychain):
    auth = ["--keychain-profile", profile]
    if keychain:
        auth.extend(["--keychain", keychain])
    result = json.loads(subprocess.check_output([
        "xcrun", "notarytool", "submit", upload, *auth,
        "--wait", "--timeout", "90m", "--output-format", "json",
    ]))
    print(f"Apple notarization: {result}", flush=True)
    report = json.loads(subprocess.check_output([
        "xcrun", "notarytool", "log", result["id"], *auth,
    ]))
    if result["status"] != "Accepted" or report["status"] != "Accepted":
        raise RuntimeError(f"Notarization failed: {report.get('issues')}")
    if report["sha256"] != hashlib.sha256(upload.read_bytes()).hexdigest():
        raise RuntimeError("Notarization report does not match uploaded archive")
    return report


def verify_notarized(app, tickets):
    subprocess.run(["codesign", "--verify", "--strict", app], check=True)
    metadata = subprocess.check_output(["codesign", "-dvvv", app], text=True, stderr=subprocess.STDOUT)
    match = re.search(r"^CDHash=([0-9a-fA-F]+)$", metadata, re.MULTILINE)
    if not match or match[1].lower() not in tickets:
        raise RuntimeError(f"Missing Apple notarization ticket for {app}")
    # Standalone command-line binaries cannot carry a stapled ticket.
    if app.suffix == ".app":
        subprocess.run(["xcrun", "stapler", "validate", app], check=True)
        subprocess.run(["spctl", "--assess", "--type", "execute", "--verbose=2", app], check=True)


def build(staging, version, system, arch, desktop):
    prefix = "uneasyconnect-desktop" if desktop else "uneasyconnect-cli"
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
            "CFBundleIdentifier": APP_ID,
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
            "-ldflags", f"-X main.releaseVersion={version}",
            "-target", target, "-output", str(output),
        ], cwd=ROOT / "desktop", check=True)
        binary = output / f"UnEasyConnect-{version[1:]}-{target}" / "UnEasyConnect.exe"
    else:
        flags = "-s -w"
        if desktop:
            # NSGo skips single-instance handoff without the compiled app ID.
            flags += f" -X main.releaseVersion={version}"
            flags += f" -X github.com/nsgo-dev/nsgo/core.appID={APP_ID}"
        cmd = ["go", "build", "-trimpath", "-ldflags", flags, "-o", str(binary)]
        cmd += ["-tags", "nsgo_release", "."] if desktop else ["./cmd/uneasyconnect"]
        env = dict(os.environ, CGO_ENABLED="0", GOOS=system, GOARCH=arch)
        subprocess.run(cmd, cwd=ROOT / "desktop" if desktop else ROOT, env=env, check=True)

    return package, (package / "UnEasyConnect.app" if desktop and system == "darwin" else binary)


def build_dmg(archive, app, tickets, args):
    # Only the macOS runner needs dmgbuild. It combines the 1x and 2x
    # backgrounds into a Retina TIFF and writes the Finder layout headlessly.
    import dmgbuild

    if tickets is not None:
        subprocess.run(["xcrun", "stapler", "staple", app], check=True)
    # Hiding the .app extension adds FinderInfo and breaks strict signature checks.
    dmgbuild.build_dmg(str(archive), "UnEasyConnect", settings={
        "files": [str(app)],
        "symlinks": {"Applications": "/Applications"},
        "background": str(ROOT / "tools/dmg-background.png"),
        "window_rect": ((160, 140), (560, 300)),
        "icon_locations": {app.name: (132, 132), "Applications": (428, 132)},
        "icon_size": 112,
        "text_size": 13,
        "format": "UDZO",
    })
    if args.sign_macos:
        subprocess.run(["codesign", "--sign", args.sign_macos, "--timestamp", archive], check=True)
    if tickets is not None:
        notarize(archive, args.notary_profile, args.notary_keychain)
        subprocess.run(["xcrun", "stapler", "staple", archive], check=True)
        subprocess.run(["xcrun", "stapler", "validate", archive], check=True)
        subprocess.run(["spctl", "--assess", "--type", "open", "--context",
                        "context:primary-signature", "--verbose=2", archive], check=True)
    if args.sign_macos:
        subprocess.run(["codesign", "--verify", "--strict", archive], check=True)
    verify_dmg(archive, app.name, tickets)


def verify_dmg(archive, app_name, tickets):
    subprocess.run(["hdiutil", "verify", archive], check=True)
    with tempfile.TemporaryDirectory(dir=archive.parent) as folder:
        mount = Path(folder)
        subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", mount, archive], check=True)
        try:
            if not (mount / app_name).is_dir() or os.readlink(mount / "Applications") != "/Applications":
                raise RuntimeError("Missing application or Applications link in DMG")
            if not all((mount / name).is_file() for name in (".DS_Store", ".background.tiff")):
                raise RuntimeError("Missing Finder layout or Retina background in DMG")
            if tickets is not None:
                verify_notarized(mount / app_name, tickets)
        finally:
            subprocess.run(["hdiutil", "detach", mount], check=True)


def anonymous_owner(info):
    # Keep local account details out of distributed archives.
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def archive_product(staging, package, app, tickets, args):
    # Archive the app itself, never its staging directory or build sidecars.
    if app.suffix == ".app":
        archive = staging / f"{package.name}.dmg"
        build_dmg(archive, app, tickets, args)
    elif app.suffix == ".exe":
        archive = staging / f"{package.name}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            output.write(app, app.name)
    else:
        archive = staging / f"{package.name}.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            output.add(app, arcname=app.name, filter=anonymous_owner)
        if tickets is not None:
            with tempfile.TemporaryDirectory(dir=staging) as extracted:
                subprocess.run(["tar", "-xzf", archive, "-C", extracted], check=True)
                verify_notarized(Path(extracted) / app.name, tickets)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="v1.2.3 or v1.2.3-rc.1")
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--sign-macos", metavar="IDENTITY",
                        help="build both Mac architectures using a Developer ID Application identity")
    parser.add_argument("--notary-profile", help="submit signed Mac builds using a notarytool keychain profile")
    parser.add_argument("--notary-keychain", help="custom keychain containing the notarytool profile")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--target", choices=["_".join(t) for t in TARGETS])
    args = parser.parse_args()
    if not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?", args.version):
        parser.error("version must look like v1.2.3 or v1.2.3-rc.1")
    if args.notary_keychain and not args.notary_profile:
        parser.error("--notary-keychain requires --notary-profile")
    if args.notary_profile is not None and (not args.notary_profile.strip() or not args.sign_macos):
        parser.error("--notary-profile requires --sign-macos")
    if args.sign_macos is not None:
        if not args.sign_macos.strip() or args.sign_macos == "-" or (args.target and not args.target.startswith("darwin_")):
            parser.error("--sign-macos requires a Developer ID identity and a Mac target")
    if args.validate_only:
        return
    dist = args.output
    if dist.exists() and any(dist.iterdir()):
        parser.error(f"{dist} is not empty; choose another --output directory")
    dist.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="uneasyconnect-release-") as temp:
        staging = Path(temp)
        targets = [args.target.split("_")] if args.target else TARGETS
        if args.sign_macos:
            targets = [t for t in targets if t[0] == "darwin"]
        packages = staging / "products"
        packages.mkdir()
        products = [build(packages, args.version, system, arch, desktop)
                    for system, arch in targets for desktop in (False, True)]
        if args.sign_macos:
            for _, app in products:
                sign_macos(app, args.sign_macos)
        tickets = None
        if args.notary_profile:
            upload = staging / "notarization.zip"
            subprocess.run(["ditto", "-c", "-k", "--norsrc", packages, upload], check=True)
            report = notarize(upload, args.notary_profile, args.notary_keychain)
            tickets = {entry["cdhash"].lower() for entry in report["ticketContents"]}
        artifacts = [archive_product(staging, package, app, tickets, args) for package, app in products]
        checksums = staging / "SHA256SUMS"
        checksums.write_text("".join(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in sorted(artifacts)), encoding="utf-8")
        for file in artifacts + [checksums]:
            shutil.move(str(file), dist / file.name)
    print(f"Built {len(artifacts)} release packages in {dist}")


if __name__ == "__main__":
    main()
