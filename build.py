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
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

APPCAST_URL = "https://raw.githubusercontent.com/oenderg/grasp/main/appcast.xml"
SPARKLE_PUBLIC_KEY = "MQEMtxrlAP1XyYthvetCdxX11JMtzPPh4HFRNNYCZ+M="

UPSTREAM_REPO = os.environ.get("UPSTREAM_REPO", "")

SET_ACTIVE_ARM = bytes.fromhex(
    "ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191f30302aaf40301aaf50300aa"
)
SET_ACTIVE_X86 = bytes.fromhex(
    "554889e5415741564155415453504189d74989f64889fb"
)
SET_ACTIVE_STORE_ARM = bytes.fromhex("f33f0039e00315aa")
SET_ACTIVE_ARG_ARM = bytes.fromhex("f30302aa")
SET_ACTIVE_ARG_X86 = bytes.fromhex("4189d7")
TRIAL_PROLOGUE_ARM = bytes.fromhex("f657bda9")
TRIAL_PROLOGUE_X86 = bytes.fromhex("554889e5")

ARCHES = ("arm64", "x86_64")


def text_section_range(code):
    if len(code) < 32 or struct.unpack_from("<I", code, 0)[0] != 0xFEEDFACF:
        die("thin binary is not a 64-bit Mach-O")
    ncmds = struct.unpack_from("<I", code, 16)[0]
    p = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", code, p)
        if cmd == 0x19:
            seg = code[p + 8:p + 24].split(b"\0")[0]
            nsects = struct.unpack_from("<I", code, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                sect = code[q:q + 16].split(b"\0")[0]
                if seg == b"__TEXT" and sect == b"__text":
                    _addr, size = struct.unpack_from("<QQ", code, q + 32)
                    off = struct.unpack_from("<I", code, q + 48)[0]
                    return off, off + size
                q += 80
        p += cmdsize
    die("missing __TEXT,__text section")


def die(message):
    raise SystemExit(f"ERROR: {message}")


def run(*cmd, **kwargs):
    kwargs.setdefault("check", True)
    kwargs.setdefault("text", True)
    kwargs.setdefault("capture_output", True)
    try:
        return subprocess.run(cmd, **kwargs)
    except subprocess.CalledProcessError as error:
        if error.stderr:
            print(error.stderr.rstrip(), file=sys.stderr)
        die(f"command failed ({error.returncode}): {' '.join(map(str, cmd))}")


def find_set_active(code, arch, text_start, text_end):
    needle = SET_ACTIVE_ARM if arch == "arm64" else SET_ACTIVE_X86
    marker = rb"\xf3\x3f\x00\x39\xe0\x03\x15\xaa" if arch == "arm64" else rb"\x44\x88\x7d(.)"
    candidates = []
    offset = code.find(needle, text_start, text_end)
    while offset >= 0:
        match = re.search(marker, code[offset:min(offset + 0x100, text_end)], re.S)
        if match:
            candidates.append((offset, offset + match.start(), match))
        offset = code.find(needle, offset + 1, text_end)
    if not candidates:
        die("r1 anchor not found")
    if len(candidates) > 1:
        die(f"r1 anchor matched {len(candidates)} candidates")
    return candidates[0]


def trial_target(code, start, arch, text_start, text_end):
    prologue = TRIAL_PROLOGUE_ARM if arch == "arm64" else TRIAL_PROLOGUE_X86
    end = min(start + 0x100, text_end)
    if arch == "arm64":
        for offset in range(start, end - 3, 4):
            insn = struct.unpack_from("<I", code, offset)[0]
            if insn & 0xFC000000 != 0x94000000:
                continue
            immediate = insn & 0x03FFFFFF
            if immediate & 0x02000000:
                immediate -= 0x04000000
            target = offset + (immediate << 2)
            if text_start <= target <= text_end - 4 and code[target:target + 4] == prologue:
                return target
    else:
        index = start
        while index <= end - 5:
            if code[index] == 0xE8:
                target = index + 5 + struct.unpack_from("<i", code, index + 1)[0]
                if text_start <= target <= text_end - 4 and code[target:target + 4] == prologue:
                    return target
            index += 1
    die("r2 target not found")


def guard_sites(code, impl, arch, text_start, text_end):
    sites = []
    if arch == "arm64":
        for offset in range(text_start, text_end - 8, 4):
            insn = struct.unpack_from("<I", code, offset)[0]
            if insn & 0xFC000000 != 0x94000000:
                continue
            immediate = insn & 0x03FFFFFF
            if immediate & 0x02000000:
                immediate -= 0x04000000
            if offset + (immediate << 2) != impl:
                continue
            follow = struct.unpack_from("<I", code, offset + 4)[0]
            if (follow & 0xFFF8001F) == 0x36000000:
                sites.append(offset + 4)
    else:
        index = text_start
        while index < text_end - 8:
            if code[index] != 0xE8:
                index += 1
                continue
            target = index + 5 + struct.unpack_from("<i", code, index + 1)[0]
            follow = index + 5
            if (
                target == impl
                and code[follow:follow + 2] == b"\xa8\x01"
                and (code[follow + 2] in (0x74, 0x75) or code[follow + 2:follow + 4] in (b"\x0f\x84", b"\x0f\x85"))
            ):
                sites.append(follow)
                index += 5
            else:
                index += 1
    if not sites:
        die("r3 anchor not found")
    return sites


def edit_arm64(code):
    text_start, text_end = text_section_range(code)
    start, store, _ = find_set_active(code, "arm64", text_start, text_end)
    impl = trial_target(code, store + 8, "arm64", text_start, text_end)

    sites = guard_sites(code, impl, "arm64", text_start, text_end)[:1]
    struct.pack_into("<I", code, sites[0], 0xD503201F)
    struct.pack_into("<II", code, impl, 0x52800000, 0xD65F03C0)
    arg = code.find(SET_ACTIVE_ARG_ARM, start, start + 0x40)
    if arg < 0:
        die("r1 argument load not found")
    struct.pack_into("<I", code, arg, 0x52800033)
    verify_arm64(code, impl, arg, sites)


def verify_arm64(code, impl, arg, sites):
    if struct.unpack_from("<II", code, impl) != (0x52800000, 0xD65F03C0):
        die("arm64 r2 verification failed")
    if struct.unpack_from("<I", code, arg)[0] != 0x52800033:
        die("arm64 r1 verification failed")
    if struct.unpack_from("<I", code, sites[0])[0] != 0xD503201F:
        die("arm64 r3 verification failed")


def edit_x86_64(code):
    text_start, text_end = text_section_range(code)
    start, store, _ = find_set_active(code, "x86_64", text_start, text_end)
    impl = trial_target(code, store + 4, "x86_64", text_start, text_end)

    sites = guard_sites(code, impl, "x86_64", text_start, text_end)[:1]
    code[sites[0]:sites[0] + 2] = b"\x0c\x01"
    code[impl:impl + 3] = b"\x31\xc0\xc3"
    arg = code.find(SET_ACTIVE_ARG_X86, start, start + 0x40)
    if arg < 0:
        die("r1 argument load not found")
    code[arg:arg + 3] = b"\x41\xb7\x01"
    verify_x86_64(code, impl, arg, sites)


def verify_x86_64(code, impl, arg, sites):
    if code[impl:impl + 3] != b"\x31\xc0\xc3":
        die("x86_64 r2 verification failed")
    if code[arg:arg + 3] != b"\x41\xb7\x01":
        die("x86_64 r1 verification failed")
    if code[sites[0]:sites[0] + 2] != b"\x0c\x01":
        die("x86_64 r3 verification failed")


def edit_binary(binary):
    edited = []
    for arch in ARCHES:
        thin = binary.with_name(f".{binary.name}.{arch}")
        run("lipo", "-thin", arch, str(binary), "-output", str(thin))
        try:
            code = bytearray(thin.read_bytes())
            if arch == "arm64":
                edit_arm64(code)
            else:
                edit_x86_64(code)
            destination = binary.with_name(f".{binary.name}.{arch}.edited")
            destination.write_bytes(code)
            destination.chmod(0o755)
            edited.append(str(destination))
        finally:
            thin.unlink(missing_ok=True)
    run("lipo", "-create", *edited, "-output", str(binary))
    for part in edited:
        Path(part).unlink(missing_ok=True)
    print(f"edited {binary}")


def sign(app, identity, keychain):
    ad_hoc = identity is None
    identity = identity or "-"
    # The build certificate is self-signed and has no Team ID, so library validation would refuse
    # the nested frameworks with the hardened runtime on. Strip it, as the ad-hoc path does.
    command = ["codesign", "--force", "--sign", identity, "--options", "0",
               "--preserve-metadata=entitlements"]
    if not ad_hoc and keychain:
        command += ["--keychain", keychain]

    def is_code(path):
        try:
            return run("file", "-b", str(path)).stdout.find("Mach-O") >= 0
        except subprocess.CalledProcessError:
            return False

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
    # Deepest paths first, then files before the bundles that contain them.
    nested.sort(key=lambda p: (len(p.parts), str(p)), reverse=True)
    for path in nested:
        run(*command, str(path))
    run(*command, str(app))
    run("codesign", "--verify", "--deep", "--strict", str(app))
    if ad_hoc:
        print("signed ad-hoc (hardened runtime removed)")
    else:
        print(f"signed by: {identity}")


def edit_feed(app, url, key):
    plist_path = app / "Contents" / "Info.plist"
    raw = plist_path.read_bytes()
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
    plist = plistlib.loads(raw)
    plist["SUFeedURL"] = url
    plist["SUPublicEDKey"] = key
    with plist_path.open("wb") as handle:
        plistlib.dump(plist, handle, fmt=fmt, sort_keys=False)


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
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "dist",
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

    work = Path(tempfile.mkdtemp(prefix="grasp-patch-"))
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
        if not args.keep_feed:
            edit_feed(app, args.appcast_url, args.sparkle_public_key)
        edit_binary(app / "Contents" / "MacOS" / executable)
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
