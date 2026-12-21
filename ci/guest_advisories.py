#!/usr/bin/env python3
"""Reports guest packages that have an Alpine security fix newer than the lock.

    python3 ci/guest_advisories.py [--json]

Reads both guest package locks and the guest kernel pin. For each locked
package it finds the source package in Alpine's APKINDEX, and it compares the
locked version against every fix that Alpine's security database
(secdb.alpinelinux.org) records for that source. A locked version older than a
fix is affected. It also reports locked packages that Alpine has pruned from
its index, since a fresh build from source then fails, and a newer guest
kernel in the kernel's branch.

Exits 1 when anything is affected or pruned, 0 otherwise. The weekly guest
patch workflow runs it; docs/ARTIFACTS.md describes the refresh.
"""

import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCKS = {
    "aarch64": ROOT / "spikes" / "guest-packages.lock",
    "x86_64": ROOT / "spikes" / "guest-packages-x86_64.lock",
}
KERNEL_SCRIPT = ROOT / "spikes" / "fetch-guest-kernel.sh"
MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
SECDB = "https://secdb.alpinelinux.org"

SUFFIXES = ["alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"]
VERSION = re.compile(
    r"^(?P<numbers>\d+(?:\.\d+)*)(?P<letter>[a-z]?)"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:~[0-9a-f]+)?(?:-r(?P<revision>\d+))?$"
)


def version_key(version: str) -> tuple:
    """A sort key that orders versions as apk does, for the forms Alpine uses."""
    match = VERSION.match(version)
    if not match:
        raise ValueError(f"not an apk version: {version!r}")
    numbers = tuple(int(part) for part in match["numbers"].split("."))
    suffixes = tuple(
        (SUFFIXES.index(name), int(number or 0))
        for name, number in re.findall(r"_([a-z]+)(\d*)", match["suffixes"])
    )
    # No suffix sorts between rc and cvs, so pad with it.
    suffixes += ((SUFFIXES.index(""), 0),)
    return (numbers, match["letter"], suffixes, int(match["revision"] or 0))


def newer(candidate: str, than: str) -> bool:
    return version_key(candidate) > version_key(than)


def split_name_version(text: str) -> tuple[str, str]:
    """Splits `name-version-rN` where the name may contain hyphens."""
    parts = text.split("-")
    for index in range(1, len(parts)):
        version = "-".join(parts[index:])
        if VERSION.match(version):
            return "-".join(parts[:index]), version
    raise ValueError(f"no version in {text!r}")


def read_locks() -> tuple[str, dict]:
    """The Alpine branch and, per architecture, {(repository, name): version}."""
    branch = None
    locked = {}
    for arch, path in LOCKS.items():
        entries = {}
        for line in path.read_text().splitlines():
            if line.startswith("# Base image: alpine:"):
                branch = "v" + line.split("alpine:")[1].split("@")[0]
            if not line or line.startswith("#"):
                continue
            _set, repository, package, _sha = line.split()
            name, version = split_name_version(package)
            entries[(repository, name)] = version
        locked[arch] = entries
    if branch is None:
        sys.exit("guest_advisories: no base image line in the locks")
    return branch, locked


def read_kernel() -> tuple[str, str]:
    text = KERNEL_SCRIPT.read_text()
    version = re.search(r'^version="([^"]+)"$', text, re.M)
    branch = re.search(r"alpine/(v[0-9.]+)/main", text)
    if not version or not branch:
        sys.exit("guest_advisories: cannot read the kernel pin")
    return branch[1], version[1]


def fetch(url: str) -> bytes:
    return subprocess.run(
        ["curl", "--proto", "=https", "-fsSL", "--max-time", "120", url],
        check=True,
        capture_output=True,
    ).stdout


def apkindex(branch: str, repository: str, arch: str) -> dict:
    """{name: (version, origin)} from a repository's APKINDEX."""
    archive = tarfile.open(fileobj=io.BytesIO(fetch(f"{MIRROR}/{branch}/{repository}/{arch}/APKINDEX.tar.gz")))
    text = archive.extractfile("APKINDEX").read().decode()
    index = {}
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line[:2])
        if "P" in fields:
            index[fields["P"]] = (fields["V"], fields.get("o", fields["P"]))
    return index


def secfixes(branch: str, repository: str) -> dict:
    """{source package: [(fixed version, [advisories])]}."""
    data = json.loads(fetch(f"{SECDB}/{branch}/{repository}.json"))
    fixes = {}
    for entry in data["packages"]:
        package = entry["pkg"]
        fixes[package["name"]] = [
            (version, ids) for version, ids in package.get("secfixes", {}).items() if version != "0"
        ]
    return fixes


def affected(locked_version: str, fixes: list) -> list:
    found = []
    for fixed, ids in fixes:
        try:
            if newer(fixed, locked_version):
                found.append({"fixed": fixed, "advisories": ids})
        except ValueError:
            continue
    return found


def report(branch: str, locked: dict, kernel: tuple[str, str]) -> dict:
    findings = {"affected": [], "pruned": [], "kernel": {}}
    seen = set()
    for arch, entries in locked.items():
        indexes = {repository: apkindex(branch, repository, arch) for repository in {r for r, _ in entries}}
        databases = {repository: secfixes(branch, repository) for repository in indexes}
        for (repository, name), version in sorted(entries.items()):
            current = indexes[repository].get(name)
            if current is None or current[0] != version:
                if current is None or newer(current[0], version):
                    findings["pruned"].append(
                        {"arch": arch, "package": name, "locked": version, "current": current[0] if current else None}
                    )
            origin = current[1] if current else name
            fixes = affected(version, databases[repository].get(origin, []))
            if fixes and (origin, version) not in seen:
                seen.add((origin, version))
                findings["affected"].append(
                    {"package": name, "origin": origin, "locked": version, "fixes": fixes}
                )
    kernel_branch, kernel_version = kernel
    for arch in locked:
        current = apkindex(kernel_branch, "main", arch).get("linux-virt")
        findings["kernel"][arch] = {
            "locked": kernel_version,
            "current": current[0] if current else None,
        }
    return findings


def main() -> int:
    branch, locked = read_locks()
    findings = report(branch, locked, read_kernel())
    if "--json" in sys.argv[1:]:
        print(json.dumps(findings, indent=2))
    else:
        for item in findings["affected"]:
            ids = sorted({advisory for fix in item["fixes"] for advisory in fix["advisories"]})
            latest = max((fix["fixed"] for fix in item["fixes"]), key=version_key)
            print(f"AFFECTED {item['origin']} ({item['package']}) {item['locked']}: fixed in {latest}: {' '.join(ids)}")
        for item in findings["pruned"]:
            print(f"PRUNED   {item['arch']} {item['package']} {item['locked']} (index has {item['current']})")
        for arch, kernel in findings["kernel"].items():
            state = "current" if kernel["current"] == kernel["locked"] else f"index has {kernel['current']}"
            print(f"KERNEL   {arch} linux-virt {kernel['locked']} ({state})")
    stale_kernel = any(kernel["current"] != kernel["locked"] for kernel in findings["kernel"].values())
    return 1 if findings["affected"] or findings["pruned"] or stale_kernel else 0


if __name__ == "__main__":
    sys.exit(main())
