#!/usr/bin/env python3
"""Writes spikes/guest-images.lock from the release workflow's built images.

    python3 ci/write-guest-lock.py VERSION INPUTS BASE_URL DIST

DIST holds one directory per guest architecture (aarch64, x86_64), each with
the four files setup installs, at the paths the image build writes them. The
files are renamed in place to their release asset names, and the lock that
names them is printed. The format is `keel-cli/src/guest_images.rs`'s.
"""

import hashlib
import json
import sys
from pathlib import Path

FILES = [
    "kernel/Image",
    "kernel/release",
    "keel-phase1-rootfs.squashfs",
    "keel-phase1-initramfs.cpio.zst",
]
ARCHES = ["aarch64", "x86_64"]


def main() -> None:
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    version, inputs, base_url, dist = sys.argv[1:]
    if len(inputs) != 64 or any(c not in "0123456789abcdef" for c in inputs):
        sys.exit(f"inputs is not a SHA-256: {inputs!r}")
    if not base_url.startswith("https://"):
        sys.exit(f"base_url is not https: {base_url!r}")
    images = {}
    for arch in ARCHES:
        entries = {}
        for name in FILES:
            source = Path(dist) / arch / name
            if not source.is_file():
                sys.exit(f"missing {source}")
            asset = f"keel-{version}-guest-{arch}-{name.replace('/', '-')}"
            target = Path(dist) / asset
            source.rename(target)
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            entries[name] = {"file": asset, "sha256": digest}
        images[arch] = entries
    lock = {
        "version": 1,
        "release": version,
        "inputs": inputs,
        "base_url": base_url,
        "images": images,
    }
    print(json.dumps(lock, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
