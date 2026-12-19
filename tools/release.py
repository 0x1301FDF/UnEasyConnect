#!/usr/bin/env python3
"""Build portable CLI and desktop archives from an explicit file list."""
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
TARGETS = [(system, arch) for system in ("darwin", "linux", "windows") for arch in ("amd64", "arm64")]


def sign_macos(app, identity):
    subprocess.run(["codesign", "--force", "--options", "runtime", "--timestamp",
                    "--sign", identity, app], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--verbose=2",
                    "-R=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
                    app], check=True)


def notarize(packages, profile, keychain):
    # Submit one zip containing only the signed products, in distinct architecture folders.
    upload = packages.parent / "notarization.zip"
    subprocess.run(["ditto", "-c", "-k", "--norsrc", packages, upload], check=True)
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
    return {entry["cdhash"].lower() for entry in report["ticketContents"]}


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
    prefix = "uneasyconnect-desktop" if desktop else "uneasyconnect_cli"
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

    return package, (package / "UnEasyConnect.app" if desktop and system == "darwin" else binary)


def archive_product(staging, package, app, tickets):
    # Archive the app itself, never its staging directory or build sidecars.
    if app.suffix == ".exe":
        archive = staging / f"{package.name}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            output.write(app, app.name)
    else:
        if tickets is not None and app.suffix == ".app":
            subprocess.run(["xcrun", "stapler", "staple", app], check=True)
        archive = staging / f"{package.name}.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            output.add(app, arcname=app.name)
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
            tickets = notarize(packages, args.notary_profile, args.notary_keychain)
        artifacts = [archive_product(staging, package, app, tickets) for package, app in products]
        checksums = staging / "SHA256SUMS"
        checksums.write_text("".join(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in sorted(artifacts)), encoding="utf-8")
        for file in artifacts + [checksums]:
            shutil.move(str(file), dist / file.name)
    print(f"Built {len(artifacts)} release packages in {dist}")


if __name__ == "__main__":
    main()
