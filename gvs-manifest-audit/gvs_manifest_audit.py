#!/usr/bin/env python3
"""Audit npm tarballs and pnpm lockfiles for GVS version-path escapes.

CVE-2026-145650: pnpm 12.0.0-12.9.1 feeds a non-registry dependency's
manifest version into the global-virtual-store slot path without validating
path separators or '..'. This tool reads the manifest, rebuilds the slot path
lexically for Linux or Windows, and reports whether the version segment
escapes the store or the package directory.
"""
import argparse
import json
import ntpath
import os
import posixpath
import re
import sys
import tarfile
from pathlib import Path

HASH = "HASH"


def read_manifest(path):
    p = Path(path)
    if p.is_dir():
        return json.loads((p / "package.json").read_text(encoding="utf-8"))
    with tarfile.open(p, "r:*") as t:
        for name in ("package/package.json", "package.json"):
            try:
                member = t.getmember(name)
            except KeyError:
                continue
            return json.loads(t.extractfile(member).read().decode("utf-8"))
    raise SystemExit("no package/package.json in %s" % path)


def split_version(version, platform):
    if platform == "windows":
        return re.split(r"[\\/]+", version)
    return version.split("/")


def simulate(store_root, name, version, platform):
    if platform == "windows":
        pathmod = ntpath
        store = ntpath.abspath(store_root)
    else:
        pathmod = posixpath
        store = posixpath.abspath(store_root)
    prefix = "" if name.startswith("@") else "@/"
    package_dir = pathmod.join(store, prefix + name)
    slot = pathmod.join(package_dir, version, HASH)
    normalized = pathmod.normpath(slot)
    package_norm = pathmod.normpath(package_dir)
    store_norm = pathmod.normpath(store)
    if platform == "windows":
        normalized_cmp = normalized.lower()
        package_cmp = package_norm.lower()
        store_cmp = store_norm.lower()
    else:
        normalized_cmp = normalized
        package_cmp = package_norm
        store_cmp = store_norm
    sep = "\\" if platform == "windows" else "/"
    in_store = normalized_cmp == store_cmp or normalized_cmp.startswith(store_cmp + sep)
    in_package = normalized_cmp == package_cmp or normalized_cmp.startswith(package_cmp + sep)
    if not in_store:
        verdict = "ESCAPE_STORE"
    elif not in_package:
        verdict = "ESCAPE_PACKAGE"
    else:
        verdict = "OK"
    reasons = []
    if version == "":
        reasons.append("empty version")
    if version in (".", ".."):
        reasons.append("dot segment")
    if "/" in version or "\\" in version:
        reasons.append("path separator")
    if platform == "windows" and len(version) > 1 and version[1] == ":":
        reasons.append("drive absolute")
    if platform == "posix" and version.startswith("/"):
        reasons.append("absolute")
    return {
        "name": name,
        "version": version,
        "platform": platform,
        "store": store_norm,
        "package_dir": package_norm,
        "slot": normalized,
        "verdict": verdict,
        "reasons": reasons,
    }


def scan_lockfile(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    bad = []
    for lineno, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s+version:\s*(.+?)\s*$", line)
        if not m:
            continue
        value = m.group(1).strip("'\"")
        if value in (".", "..") or "/" in value or "\\" in value or re.match(r"^[A-Za-z]:", value):
            bad.append((lineno, value))
    return bad


def main():
    ap = argparse.ArgumentParser(description="Audit npm tarballs/lockfiles for pnpm GVS version-path escapes")
    ap.add_argument("target", help="tarball, package directory, or pnpm-lock.yaml")
    ap.add_argument("--store-root", default="/tmp/pnpm-store",
                    help="GVS root to simulate (default: /tmp/pnpm-store)")
    ap.add_argument("--platform", choices=["posix", "windows"], default="posix")
    ap.add_argument("--json", action="store_true", help="print JSON")
    args = ap.parse_args()

    if args.target.endswith((".yaml", ".yml")):
        findings = scan_lockfile(args.target)
        if args.json:
            print(json.dumps({"lockfile": args.target, "findings": findings}, ensure_ascii=False))
        else:
            if not findings:
                print("no suspicious version fields in %s" % args.target)
            for lineno, value in findings:
                print("%s:%d: suspicious version %r" % (args.target, lineno, value))
        return 0 if not findings else 1

    manifest = read_manifest(args.target)
    name = manifest.get("name", "")
    version = manifest.get("version", "")
    result = simulate(args.store_root, name, version, args.platform)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("name:      %s" % result["name"])
        print("version:   %s" % result["version"])
        print("platform:  %s" % result["platform"])
        print("store:     %s" % result["store"])
        print("slot:      %s" % result["slot"])
        print("verdict:   %s" % result["verdict"])
        if result["reasons"]:
            print("reasons:   %s" % ", ".join(result["reasons"]))
    return 0 if result["verdict"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
