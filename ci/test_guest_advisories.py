#!/usr/bin/env python3
"""Tests ci/guest_advisories.py without the network: the apk version order,
name-version splitting, the lock and kernel readers, and fix matching."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest_advisories as ga  # noqa: E402

FAILURES: list[str] = []


def expect(label: str, condition: bool, detail: object = "") -> None:
    if not condition:
        FAILURES.append(f"{label}: {detail}")


ORDERED = [
    "1.0_alpha1",
    "1.0_beta",
    "1.0_rc2",
    "1.0",
    "1.0-r1",
    "1.0_p1",
    "1.0a",
    "1.0.1",
    "1.2",
    "1.10",
    "2.0_git20240101",
]
for lower, higher in zip(ORDERED, ORDERED[1:]):
    expect(f"{higher} > {lower}", ga.newer(higher, lower))
    expect(f"{lower} !> {higher}", not ga.newer(lower, higher))
expect("equal is not newer", not ga.newer("3.5.4-r0", "3.5.4-r0"))
expect("revision orders", ga.newer("3.5.4-r1", "3.5.4-r0"))
expect("numeric not lexical", ga.newer("6.12.120-r0", "6.12.99-r9"))

try:
    ga.version_key("not-a-version")
    expect("garbage refused", False)
except ValueError:
    pass

for text, want in [
    ("abseil-cpp-strings-20250814.1-r0", ("abseil-cpp-strings", "20250814.1-r0")),
    ("busybox-static-1.37.0-r20", ("busybox-static", "1.37.0-r20")),
    ("py3-pip-25.1.1-r0", ("py3-pip", "25.1.1-r0")),
    ("libcrypto3-3.5.4-r0", ("libcrypto3", "3.5.4-r0")),
]:
    got = ga.split_name_version(text)
    expect(f"split {text}", got == want, got)

branch, locked = ga.read_locks()
expect("branch from base image", branch.startswith("v3."), branch)
expect("both arches locked", set(locked) == {"aarch64", "x86_64"}, set(locked))
expect("locks not empty", all(len(entries) > 50 for entries in locked.values()))
kernel_branch, kernel_version = ga.read_kernel()
expect("kernel pin read", kernel_branch.startswith("v3.") and kernel_version.endswith("-r0"), (kernel_branch, kernel_version))

FIXES = [("3.5.4-r0", ["CVE-A"]), ("3.5.5-r0", ["CVE-B"]), ("garbage version", ["CVE-C"])]
got = ga.affected("3.5.4-r0", FIXES)
expect("only newer fixes", [item["advisories"] for item in got] == [["CVE-B"]], got)
expect("current version unaffected", ga.affected("3.5.5-r0", FIXES) == [])
expect("older version sees both", len(ga.affected("3.5.3-r0", FIXES)) == 2)

if FAILURES:
    print("\n".join(FAILURES))
    sys.exit(1)
print("guest advisories: ok")
