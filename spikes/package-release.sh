#!/bin/sh
# Packages the source release: an archive of HEAD, which a user builds with
# `keel setup`. Keel ships no host binaries. A release without
# spikes/guest-images.lock ships no guest images either, and setup builds them
# (D129). A release with that lock pins images the release workflow built, so
# the archive refuses to build unless the lock applies to HEAD: a release whose
# images do not match its source would make every user build them locally.
#
# The checkout must be clean, so the archive is exactly HEAD. It lands in
# target/dist with its .sha256, which detects corruption in transit. With
# KEEL_RELEASE_SIGN=1 the archive is signed with the release key (KSR-051).
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
if [ -n "$(git -C "$repo_root" status --porcelain --untracked-files=no)" ]; then
    echo "the checkout has uncommitted changes; a release is built from HEAD only" >&2
    exit 1
fi
if [ "${KEEL_RELEASE_SIGN:-0}" = 1 ]; then
    if ! command -v cosign >/dev/null 2>&1; then
        echo "KEEL_RELEASE_SIGN=1 needs cosign (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2
        exit 1
    fi
    if [ ! -s "$repo_root/keel-release.pub" ]; then
        echo "KEEL_RELEASE_SIGN=1 needs the committed public key keel-release.pub" >&2
        exit 1
    fi
    # The private key never lives in the checkout, so it cannot be committed
    # or shipped by accident.
    case "${KEEL_RELEASE_KEY:-}" in
    "") echo "KEEL_RELEASE_SIGN=1 needs KEEL_RELEASE_KEY, the path to the private key" >&2; exit 1 ;;
    "$repo_root"/*) echo "KEEL_RELEASE_KEY must be outside the checkout" >&2; exit 1 ;;
    esac
    if [ ! -r "$KEEL_RELEASE_KEY" ]; then
        echo "cannot read KEEL_RELEASE_KEY: $KEEL_RELEASE_KEY" >&2
        exit 1
    fi
fi

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo_root/Cargo.toml" | head -n 1)
release_version="${KEEL_RELEASE_VERSION:-$version}"
lock="$repo_root/spikes/guest-images.lock"
if [ -e "$lock" ]; then
    inputs=$(cd "$repo_root" && cargo run --locked -q -p keel-cli --bin keel -- setup --image-inputs)
    pinned=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["inputs"])' "$lock")
    if [ "$inputs" != "$pinned" ]; then
        echo "spikes/guest-images.lock pins images for other inputs ($pinned, HEAD has $inputs)" >&2
        exit 1
    fi
    locked=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["release"])' "$lock")
    if [ "$locked" != "$release_version" ]; then
        echo "spikes/guest-images.lock is for release $locked, not $release_version" >&2
        exit 1
    fi
else
    echo "no spikes/guest-images.lock: a source-only release; setup builds the guest images"
fi
name="keel-$release_version-src"
dist="$repo_root/target/dist"
mkdir -p "$dist"
git -C "$repo_root" archive --format=tar.gz --prefix="keel-$release_version/" \
    --output="$dist/$name.tar.gz" HEAD
(cd "$dist" && sha256 "$name.tar.gz" > "$name.tar.gz.sha256")
echo "packaged $dist/$name.tar.gz"
cat "$dist/$name.tar.gz.sha256"

# The signature is also recorded in Sigstore's public transparency log under
# the key, not under any account or email. The bundle is checked here against
# the committed keel-release.pub, so a release signed with the wrong key is
# caught before it is published.
if [ "${KEEL_RELEASE_SIGN:-0}" = 1 ]; then
    bundle="$dist/$name.tar.gz.sigstore.json"
    cosign sign-blob --yes --key "$KEEL_RELEASE_KEY" --bundle "$bundle" "$dist/$name.tar.gz"
    cosign verify-blob --key "$repo_root/keel-release.pub" --bundle "$bundle" "$dist/$name.tar.gz"
    echo "signed $bundle"
fi
