#!/usr/bin/env python3
"""
Grasp
=====

    python3 patcher.py --app <bundle> --dry-run
    python3 patcher.py --app <bundle>
    python3 patcher.py --app <bundle> --verify
    python3 patcher.py --app <bundle> --revert
    python3 patcher.py --app <bundle> --list
    ... --feed-url URL
    ... --sparkle-public-key BASE64
    ... --keep-feed
    ... --no-sign
"""
import argparse
import os
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BACKUP_ROOT = os.environ.get(
    "GRASP_BACKUP_ROOT",
    os.path.expanduser("~/Library/Application Support/GraspBackups"),
)
BACKUP_BINARY = "app-binary"
INFO_PLIST = "Contents/Info.plist"
APPCAST_URL = "https://raw.githubusercontent.com/oenderg/grasp/main/appcast.xml"
SPARKLE_PUBLIC_KEY = "MQEMtxrlAP1XyYthvetCdxX11JMtzPPh4HFRNNYCZ+M="

SET_ACTIVE_ARM = bytes.fromhex(
    "ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191f30302aaf40301aaf50300aa"
)
SET_ACTIVE_X86 = bytes.fromhex(
    "554889e5415741564155415453504189d74989f64889fb"
)
SET_ACTIVE_ARG_ARM = bytes.fromhex("f30302aa")
SET_ACTIVE_ARG_X86 = bytes.fromhex("4189d7")
TRIAL_PROLOGUE_ARM = bytes.fromhex("f657bda9")
TRIAL_PROLOGUE_X86 = bytes.fromhex("554889e5")

ARCHES = ("arm64", "x86_64")


class PatchError(Exception):
    pass


def run(*cmd, check=True):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise PatchError("command failed (%d): %s%s"
                         % (res.returncode, " ".join(map(str, cmd)),
                            "\n" + detail if detail else ""))
    return res


def text_section_range(code):
    if len(code) < 32 or struct.unpack_from("<I", code, 0)[0] != 0xFEEDFACF:
        raise PatchError("thin binary is not a 64-bit Mach-O")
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
    raise PatchError("missing __TEXT,__text section")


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
        raise PatchError("%s r1 anchor not found" % arch)
    if len(candidates) > 1:
        raise PatchError("%s r1 anchor matched %d candidates" % (arch, len(candidates)))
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
    raise PatchError("%s r2 target not found" % arch)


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
                and (code[follow + 2] in (0x74, 0x75)
                     or code[follow + 2:follow + 4] in (b"\x0f\x84", b"\x0f\x85"))
            ):
                sites.append(follow)
                index += 5
            else:
                index += 1
    if not sites:
        raise PatchError("%s r3 anchor not found" % arch)
    return sites


def resolve_arch(code, arch):
    text_start, text_end = text_section_range(code)
    start, store, _ = find_set_active(code, arch, text_start, text_end)
    if arch == "arm64":
        impl = trial_target(code, store + 8, arch, text_start, text_end)
        site = guard_sites(code, impl, arch, text_start, text_end)[0]
        arg = code.find(SET_ACTIVE_ARG_ARM, start, start + 0x40)
        if arg < 0:
            raise PatchError("arm64 r1 argument load not found")
        edits = [
            (site, bytes(code[site:site + 4]), struct.pack("<I", 0xD503201F), "r3"),
            (impl, bytes(code[impl:impl + 8]), struct.pack("<II", 0x52800000, 0xD65F03C0), "r2"),
            (arg, bytes(code[arg:arg + 4]), struct.pack("<I", 0x52800033), "r1"),
        ]
    else:
        impl = trial_target(code, store + 4, arch, text_start, text_end)
        site = guard_sites(code, impl, arch, text_start, text_end)[0]
        arg = code.find(SET_ACTIVE_ARG_X86, start, start + 0x40)
        if arg < 0:
            raise PatchError("x86_64 r1 argument load not found")
        edits = [
            (site, bytes(code[site:site + 2]), b"\x0c\x01", "r3"),
            (impl, bytes(code[impl:impl + 3]), b"\x31\xc0\xc3", "r2"),
            (arg, bytes(code[arg:arg + 3]), b"\x41\xb7\x01", "r1"),
        ]
    edits.sort(key=lambda e: e[0])
    return edits


def thin_slice(binary, arch, out_path):
    run("lipo", "-thin", arch, str(binary), "-output", str(out_path))
    return out_path.read_bytes()


def app_info(app):
    path = Path(app) / INFO_PLIST
    if not path.is_file():
        raise PatchError("missing %s" % path)
    raw = path.read_bytes()
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
    return plistlib.loads(raw), fmt, path


def binary_path(app):
    info, _fmt, _path = app_info(app)
    exe = info.get("CFBundleExecutable")
    if not exe:
        raise PatchError("Info.plist has no CFBundleExecutable")
    path = Path(app) / "Contents" / "MacOS" / exe
    if not path.is_file():
        raise PatchError("executable not found: %s" % path)
    return path


def app_version(app):
    info, _fmt, _path = app_info(app)
    return (str(info.get("CFBundleShortVersionString", "?")),
            str(info.get("CFBundleVersion", "?")))


def backup_dir(version, build):
    return Path(BACKUP_ROOT) / ("%s-%s" % (version, build))


def edit_feed(app, url, key):
    info, fmt, plist_path = app_info(app)
    changed = False
    if info.get("SUFeedURL") != url:
        info["SUFeedURL"] = url
        changed = True
    if key is not None and info.get("SUPublicEDKey") != key:
        info["SUPublicEDKey"] = key
        changed = True
    if changed:
        with plist_path.open("wb") as handle:
            plistlib.dump(info, handle, fmt=fmt, sort_keys=False)
        print("  plist    updated                      SUFeedURL")
    return changed


def get_entitlements(app):
    res = subprocess.run(["codesign", "-d", "--entitlements", "-", "--xml", str(app)],
                         capture_output=True, text=True)
    text = res.stdout + "\n" + res.stderr
    idx = text.find("<?xml")
    if idx < 0:
        return None
    try:
        return plistlib.loads(text[idx:].strip().encode())
    except Exception:
        return None


def write_entitlements_file(entitlements, directory):
    if not entitlements:
        return None
    path = Path(directory) / "entitlements.plist"
    with path.open("wb") as handle:
        plistlib.dump(entitlements, handle, fmt=plistlib.FMT_XML)
    return path


def ensure_backup(app, version, build, entitlements):
    dst_dir = backup_dir(version, build)
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src, name in ((binary_path(app), BACKUP_BINARY), (Path(app) / INFO_PLIST, "Info.plist")):
        dst = dst_dir / name
        if not dst.exists():
            dst.write_bytes(src.read_bytes())
    ent_dst = dst_dir / "entitlements.plist"
    if entitlements and not ent_dst.exists():
        with ent_dst.open("wb") as handle:
            plistlib.dump(entitlements, handle, fmt=plistlib.FMT_XML)
    print("backup   : %s" % dst_dir)
    return dst_dir


def sign_adhoc(app, entitlements_path=None):
    subprocess.run(["xattr", "-cr", str(app)], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cmd = ["codesign", "--force", "--sign", "-", "--options", "0"]
    if entitlements_path:
        cmd += ["--entitlements", str(entitlements_path)]
    cmd.append(str(app))
    run(*cmd)


def resolve_all(binary):
    plan = {}
    with tempfile.TemporaryDirectory(prefix="grasp-res-") as td:
        for arch in ARCHES:
            code = thin_slice(binary, arch, Path(td) / arch)
            plan[arch] = resolve_arch(code, arch)
    return plan


def apply_binary(binary, plan):
    with tempfile.TemporaryDirectory(prefix="grasp-edit-") as td:
        parts = []
        for arch in ARCHES:
            code = bytearray(thin_slice(binary, arch, Path(td) / arch))
            for off, old, new, label in plan[arch]:
                cur = bytes(code[off:off + len(old)])
                if cur != old:
                    raise PatchError("%s 0x%X (%s) not pristine: expected %s, found %s"
                                     % (arch, off, label, old.hex(), cur.hex()))
                code[off:off + len(new)] = new
            for off, _old, new, label in plan[arch]:
                if bytes(code[off:off + len(new)]) != new:
                    raise PatchError("%s 0x%X (%s) verification failed" % (arch, off, label))
            out = Path(td) / (arch + ".edited")
            out.write_bytes(code)
            out.chmod(0o755)
            parts.append(str(out))
        run("lipo", "-create", *parts, "-output", str(binary))


def main():
    parser = argparse.ArgumentParser(description="Grasp anchor resolver")
    parser.add_argument("--app", default=os.environ.get("GRASP_TARGET_APP", ""))
    parser.add_argument("--feed-url", default=APPCAST_URL)
    parser.add_argument("--sparkle-public-key", default=SPARKLE_PUBLIC_KEY)
    parser.add_argument("--keep-feed", action="store_true")
    parser.add_argument("--no-sign", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true")
    group.add_argument("--verify", action="store_true")
    group.add_argument("--revert", action="store_true")
    group.add_argument("--list", action="store_true")
    args = parser.parse_args()

    try:
        if not args.app:
            raise PatchError("--app is required (or set GRASP_TARGET_APP)")
        app = Path(args.app)
        if not app.is_dir():
            raise PatchError("%s not found" % app)
        version, build = app_version(app)
        bin_path = binary_path(app)
        print("target   : %s" % app)
        print("version  : %s (%s)" % (version, build))

        if args.revert:
            bak_dir = backup_dir(version, build)
            bak = bak_dir / BACKUP_BINARY
            if not bak.exists():
                raise PatchError("no backup at %s" % bak)
            bin_path.write_bytes(bak.read_bytes())
            bak_info = bak_dir / "Info.plist"
            if bak_info.exists():
                (app / INFO_PLIST).write_bytes(bak_info.read_bytes())
            if not args.no_sign:
                ent = bak_dir / "entitlements.plist"
                sign_adhoc(app, ent if ent.exists() else None)
            print("reverted : original binary + Info.plist restored")
            return

        if args.verify or args.list:
            bak = backup_dir(version, build) / BACKUP_BINARY
            ref = bak if bak.exists() else bin_path
            plan = resolve_all(ref)
            if args.list:
                for arch in ARCHES:
                    for off, old, new, label in plan[arch]:
                        print("%-6s 0x%08X  %-16s -> %-16s %s"
                              % (arch, off, old.hex(), new.hex(), label))
                return
            if bak.exists():
                print("reference: pristine backup (%s)" % bak)
            ok = True
            done = todo = 0
            with tempfile.TemporaryDirectory(prefix="grasp-ver-") as td:
                for arch in ARCHES:
                    code = thin_slice(bin_path, arch, Path(td) / arch)
                    for off, old, new, label in plan[arch]:
                        cur = code[off:off + len(new)]
                        if cur == new:
                            state = "done"
                            done += 1
                        elif cur == old:
                            state = "todo"
                            todo += 1
                        else:
                            state = "UNEXPECTED (%s)" % cur.hex()
                            ok = False
                        print("  %-6s 0x%08X  %-24s %s" % (arch, off, state, label))
            feed_ok = True
            if not args.keep_feed:
                info, _fmt, _p = app_info(app)
                feed_ok = (info.get("SUFeedURL") == args.feed_url
                           and (args.sparkle_public_key is None
                                or info.get("SUPublicEDKey") == args.sparkle_public_key))
                print("  plist  %-24s SUFeedURL (%s)"
                      % ("done" if feed_ok else "todo", info.get("SUFeedURL")))
            print("summary  : %d done, %d todo" % (done, todo))
            if not ok or not feed_ok:
                raise PatchError("current bundle does not match the expected state")
            return

        plan = resolve_all(bin_path)
        total = sum(len(plan[arch]) for arch in ARCHES)
        print("sites    : %d locations resolved" % total)
        for arch in ARCHES:
            for off, _old, _new, label in plan[arch]:
                print("  %-6s 0x%08X  %-24s %s" % (arch, off, "todo", label))
        if not args.keep_feed:
            info, _fmt, _p = app_info(app)
            feed_ok = (info.get("SUFeedURL") == args.feed_url
                       and (args.sparkle_public_key is None
                            or info.get("SUPublicEDKey") == args.sparkle_public_key))
            print("  plist  %-24s SUFeedURL (%s)"
                  % ("done" if feed_ok else "todo", info.get("SUFeedURL")))
        if args.dry_run:
            print("dry-run  : no change written")
            return

        entitlements = get_entitlements(app)
        ensure_backup(app, version, build, entitlements)
        apply_binary(bin_path, plan)
        if not args.keep_feed:
            edit_feed(app, args.feed_url, args.sparkle_public_key)
        if not args.no_sign:
            with tempfile.TemporaryDirectory(prefix="grasp-ent-") as td:
                sign_adhoc(app, write_entitlements_file(entitlements, td))
        print("done     : %s" % bin_path)
    except PatchError as exc:
        print("ERROR    : %s" % exc, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
