#!/usr/bin/env python3
"""
Build a macOS app image from an upstream release.

Usage:
  ./build.py --upstream owner/repo --dmg download.dmg
  ./build.py --upstream owner/repo
  SIGN_IDENTITY="My Builder" ./build.py --upstream owner/repo --version 3.4.0

macOS only. Needs lipo, codesign and hdiutil.
"""
import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESOLVER = ROOT / "patcher.py"
APPCAST_URL = "https://raw.githubusercontent.com/oenderg/grasp/main/appcast.xml"
SPARKLE_PUBLIC_KEY = "MQEMtxrlAP1XyYthvetCdxX11JMtzPPh4HFRNNYCZ+M="
UPSTREAM_REPO = os.environ.get("UPSTREAM_REPO", "")


def die(message):
    raise SystemExit(f"ERROR: {message}")


def run(*cmd, env=None, check=True):
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if check and res.returncode != 0:
        if res.stderr:
            print(res.stderr.rstrip(), file=sys.stderr)
        die(f"command failed ({res.returncode}): {' '.join(map(str, cmd))}")
    return res


def sign(app, identity, keychain):
    ad_hoc = identity is None
    identity = identity or "-"
    command = ["codesign", "--force", "--sign", identity, "--options", "0",
               "--preserve-metadata=entitlements"]
    if not ad_hoc and keychain:
        command += ["--keychain", keychain]

    def is_code(path):
        res = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True)
        return "Mach-O" in (res.stdout or "")

    nested = []
    for root, dirs, files in os.walk(app / "Contents"):
        for name in files:
            path = Path(root) / name
            if path.is_file() and is_code(path):
                nested.append(path)
        for name in dirs:
            path = Path(root) / name
            if path.suffix in (".app", ".xpc", ".framework") or name.endswith(".dylib"):
                nested.append(path)
    nested.sort(key=lambda p: (len(p.parts), str(p)), reverse=True)
    for path in nested:
        run(*command, str(path))
    run(*command, str(app))
    run("codesign", "--verify", "--deep", "--strict", str(app))
    if ad_hoc:
        print("signed ad-hoc (hardened runtime removed)")
    else:
        print(f"signed by: {identity}")


def apply_sites(app, feed_url, public_key, keep_feed, backup_root):
    env = os.environ.copy()
    env["GRASP_BACKUP_ROOT"] = str(backup_root)
    cmd = [sys.executable, str(RESOLVER), "--app", str(app), "--no-sign"]
    if keep_feed:
        cmd.append("--keep-feed")
    else:
        cmd += ["--feed-url", feed_url, "--sparkle-public-key", public_key]
    res = run(*cmd, env=env, check=False)
    if res.returncode != 0:
        sys.stderr.write(res.stdout or "")
        sys.stderr.write(res.stderr or "")
        die("resolver failed")
    ver = run(*cmd, "--verify", env=env, check=False)
    text = (ver.stdout or "") + (ver.stderr or "")
    if ver.returncode != 0 or " 0 todo" not in text or "UNEXPECTED" in text:
        sys.stderr.write(text)
        die("output app failed --verify")
    for line in (res.stdout or "").splitlines():
        if line.startswith(("sites", "plist", "done")):
            print(line)


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def latest_release(upstream):
    request = urllib.request.Request(
        f"https://api.github.com/repos/{upstream}/releases/latest",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "grasp-build"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def download_release(destination, version, upstream):
    if not upstream:
        die("--upstream is required when no --dmg is given")
    release = latest_release(upstream)
    tag = release["tag_name"].removeprefix("v")
    if version and version != tag:
        die(f"latest upstream release is {tag}, not {version}")
    assets = [a for a in release.get("assets", []) if a["name"].endswith(".dmg")]
    if len(assets) != 1:
        die(f"release {tag} has {len(assets)} dmg assets, expected one")
    asset = assets[0]
    print(f"downloading {asset['name']} ({asset['size'] / 1e6:.1f} MB)")
    request = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "grasp-build"})
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
        shutil.copyfileobj(response, output)
    expected = (asset.get("digest") or "").removeprefix("sha256:")
    if expected and digest(destination) != expected:
        die("downloaded DMG digest does not match GitHub's")
    return tag


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--upstream", default=UPSTREAM_REPO, help="release repository, owner/name")
    parser.add_argument("--dmg", type=Path, help="edit this official DMG instead of downloading one")
    parser.add_argument("--version", help="version to require (or to download when --dmg is absent)")
    parser.add_argument("--out", type=Path, default=ROOT / "dist",
                        help="output directory (default: ./dist next to this script)")
    parser.add_argument("--identity", default=os.environ.get("SIGN_IDENTITY"),
                        help="codesign identity (default: $SIGN_IDENTITY, else ad-hoc)")
    parser.add_argument("--keychain", default=os.environ.get("SIGN_KEYCHAIN"),
                        help="keychain holding the identity (default: $SIGN_KEYCHAIN)")
    parser.add_argument("--appcast-url", default=APPCAST_URL, help="Sparkle feed URL to embed")
    parser.add_argument("--sparkle-public-key", default=SPARKLE_PUBLIC_KEY,
                        help="public half of the EdDSA key that signs the feed")
    parser.add_argument("--keep-feed", action="store_true", help="leave upstream's Sparkle feed")
    parser.add_argument("--no-sign", action="store_true", help="skip code signing (inspection only)")
    args = parser.parse_args()

    if sys.platform != "darwin":
        die("macOS only")

    work = Path(tempfile.mkdtemp(prefix="grasp-build-"))
    mount = work / "mnt"
    mount.mkdir()
    dmg = args.dmg
    try:
        if dmg is None:
            dmg = work / "upstream.dmg"
            version = download_release(dmg, args.version, args.upstream)
        else:
            dmg = dmg.resolve()
            if not dmg.is_file():
                die(f"no such DMG: {dmg}")
            print(f"sha256 {digest(dmg)}  {dmg.name}")

        run("hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mount), str(dmg))
        apps = list(mount.glob("*.app"))
        if len(apps) != 1:
            die(f"expected one .app in the image, found {len(apps)}")
        app = work / "App.app"
        run("ditto", str(apps[0]), str(app))

        info = app / "Contents" / "Info.plist"
        if not info.is_file():
            die("image does not look like a supported app")
        with info.open("rb") as handle:
            plist = plistlib.load(handle)
        executable = plist.get("CFBundleExecutable")
        if not executable or not (app / "Contents" / "MacOS" / executable).is_file():
            die("image does not look like a supported app")
        version = plist["CFBundleShortVersionString"]
        if args.version and version != args.version:
            die(f"image is version {version}, expected {args.version}")

        if not args.no_sign:
            run("codesign", "--verify", "--deep", "--strict", str(app))
        apply_sites(app, args.appcast_url, args.sparkle_public_key, args.keep_feed, work / "backup")
        if not args.no_sign:
            sign(app, args.identity, args.keychain)

        args.out.mkdir(parents=True, exist_ok=True)
        stage = work / "stage"
        stage.mkdir()
        run("ditto", str(app), str(stage / "App.app"))
        (stage / "Applications").symlink_to("/Applications")
        output = args.out / f"Grasp-{version}.dmg"
        output.unlink(missing_ok=True)
        run("hdiutil", "create", "-quiet", "-volname", f"Grasp {version}", "-srcfolder", str(stage),
            "-format", "UDZO", "-ov", str(output))
        print(f"built {output}")
    finally:
        subprocess.run(["hdiutil", "detach", str(mount), "-quiet"], check=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
