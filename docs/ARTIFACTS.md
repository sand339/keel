# Pinned artifacts

`keel setup` downloads and builds everything Keel runs. This page lists every
external artifact, its source, how it is pinned, and how to update it. This
repository redistributes none of these artifacts. Each user's setup fetches
them from the original source.

## Checksum-pinned downloads

Each script downloads into `.phase0/`, `.phase1/` (aarch64 guest),
`.phase1-x86_64/` (x86_64 guest), or, for the Linux runtime,
`target/downloads/`. It refuses a file whose SHA-256 differs from the pinned
value, and it reuses a verified file on later runs. `KEEL_GUEST_ARCH` selects the
guest architecture and defaults to the architecture of the build host.

| Artifact | Version | Source | Pinned in |
|---|---|---|---|
| Guest Linux kernel (`linux-virt`) and its modules, aarch64 and x86_64 | 6.12.120-r0 | Alpine Linux v3.21 `main` (`dl-cdn.alpinelinux.org`) | `spikes/fetch-guest-kernel.sh` |
| Claude Code (Linux arm64 or x64 musl) | 2.1.287 | `downloads.claude.ai` | `spikes/build-phase1-image.sh` |
| `agent-browser` (musl arm64 or x64 binary from the npm package) | 0.38.2 | `registry.npmjs.org` | `spikes/build-phase1-image.sh` (package and binary checksums) |
| Deno (host: macOS arm64, Linux x86_64 and aarch64) | 2.9.7 | GitHub releases, `denoland/deno` | `spikes/fetch-deno.sh` |
| Cloud Hypervisor (Linux host, static x86_64 and aarch64 binaries) | v53.0 | GitHub releases, `cloud-hypervisor/cloud-hypervisor` | `spikes/build-linux-runtime.sh` |
| virtiofsd (Linux host, built from source) | 1.14.0 | crates.io, `cargo install --locked` (its lockfile, checksummed by crates.io) | `spikes/build-linux-runtime.sh` |
| `@xterm/headless` | 6.0.0 | `registry.npmjs.org` | `spikes/fetch-xterm-headless.sh` |
| `@xterm/addon-serialize` | 0.14.0 | `registry.npmjs.org` | `spikes/fetch-xterm-headless.sh` |
| vmette bundle (phase-0 smoke image only) | 0.11.0 | GitHub releases, `chamuka-inc/vmette` | `spikes/fetch-phase0.sh` |

## Digest-pinned build images

The guest image is assembled in Docker containers that are pinned by image digest.
Docker is a build tool here. It is not the runtime isolation boundary.

| Image | Pinned in |
|---|---|
| `alpine:3.23@sha256:85fe1e81…` | `spikes/build-phase1-image.sh` (`alpine_image`) |
| `rust:1.97-alpine3.23@sha256:c4a364dd…` | `spikes/build-phase1-image.sh` (`rust_image`) |

## Source dependencies

- **Rust crates.** `Cargo.lock` pins them, and the build uses `--locked`.
  `cargo deny check` (configured in `deny.toml`) checks advisories, bans,
  licenses, and sources.
- **The Rust toolchain.** `rust-toolchain.toml` pins it (1.97.1).

## Locked guest packages

Every Alpine package that the image build installs is pinned in
[`spikes/guest-packages.lock`](../spikes/guest-packages.lock) (aarch64) and
[`spikes/guest-packages-x86_64.lock`](../spikes/guest-packages-x86_64.lock)
(x86_64). Each entry has the repository, name, exact version, and SHA-256, and
the locks include dependencies. Each lock has two sets:

- `rootfs` is the guest root filesystem, from Alpine 3.23 `main` and `community`.
  It holds Chromium, Node, Python, git, tmux, and the gcc, make, npm, pip, Rust,
  and Go toolchains.
- `tools` is what the build adds to the pinned base image to make the squashfs
  disk, the stage-1 busybox, and the zstd initramfs.

`spikes/build-phase1-image.sh` downloads each locked file into
`.phase1/apk-cache/` (`.phase1-x86_64/apk-cache/` for x86_64). It refuses a file
whose digest differs, and it installs the files offline, so the build resolves
nothing against Alpine's live index. apk still checks each package's Alpine
signature. The build then fails unless the installed set equals the `rootfs` set
exactly.

**The guest image is reproducible.** The root disk and the initramfs have fixed
timestamps. The build regenerates the font caches against fixed directory
times, and it writes the initramfs in sorted order with fixed inode numbers.
Three builds of the same checkout on one machine produced byte-identical
`keel-phase1-rootfs.squashfs` and `keel-phase1-initramfs.cpio.zst`.
These limits apply:

- **The guest bridge.** The build compiles `keel-mcp-guest` from this checkout in the
  pinned Rust image and reuses it while its sources are unchanged. Byte-identical
  output across different machines is expected but not yet verified.
- **Updates are deliberate.** Chromium and every other guest package stay at
  their locked versions until you refresh the lock, so security fixes no
  longer arrive with each setup.
- **Alpine prunes old versions.** The CDN keeps only the current version in a
  branch. A cached file keeps working. A fresh checkout whose lock names a
  pruned version fails to download, and the fix is to refresh the lock.

Each build still records the SHA-256 of every root filesystem file in
`.phase1/rootfs.sha256` (or `.phase1-x86_64/rootfs.sha256`). Each run records the
image digests in its admission manifest (`kernel.run-admitted`).

To refresh a lock, run `spikes/lock-guest-packages.sh` (with
`KEEL_GUEST_ARCH=x86_64` for the x86_64 lock). Review the diff of the lock
file, Chromium's version especially. Then follow the steps below from step 3.

## Guest patch cadence

Because the guest is locked, its security fixes arrive only through a refresh
and a release. The *Guest patches* workflow
(`.github/workflows/guest-patches.yml`) runs every Monday in the private
repository, and on demand:

1. **Watch.** `ci/guest_advisories.py` maps each locked package to its Alpine
   source package through the branch's `APKINDEX`, and compares the locked
   version against every fix in Alpine's security database
   (`secdb.alpinelinux.org`) for that source. It also lists locked versions the
   mirror has superseded, and a guest kernel that is behind its branch.
   `cargo deny check advisories` does the same for Rust dependencies. The job
   fails when any of them finds something, and the failure is the notice.
2. **Refresh.** Both locks are regenerated on native runners for each
   architecture.
3. **Boot.** When a lock changed, the refreshed x86_64 image is built and
   booted under KVM, and must pass `keel doctor`, the end-to-end cases that
   call no model, and the adversarial evaluation.
4. **Propose.** The workflow then opens or updates one pull request on the
   `guest-patches` branch, with the advisory report in its body. The aarch64
   image is not booted in CI, so run the Mac end-to-end cases before merging.

The kernel is not refreshed automatically: its pin carries a checksum and a
configuration check, so follow [Updating a pin](#updating-a-pin) when the watch
reports it. The workflow needs the repository setting that lets GitHub Actions
create pull requests. Pull requests opened with the workflow's token do not
trigger CI, so the boot step above stands in for the `linux-vm` job. To run
the watch locally, use `python3 ci/guest_advisories.py`; it needs `curl` and
the network, and `--json` prints the findings as JSON.

A merged refresh ships in the next release. [SECURITY.md](../SECURITY.md)
states what this does and does not promise.

## Pinned guest images

Releases ship no guest images (D129), so no release has this lock yet.
The mechanism stays for a later release. A lock pins its built guest images in `spikes/guest-images.lock`: for each
guest architecture, the release asset and SHA-256 of `kernel/Image`,
`kernel/release`, the root disk, and the initramfs. The lock also records the
SHA-256 of the image build's inputs (`keel setup --image-inputs`): every file
under `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `crates/`, `spikes/`,
and `images/`, except Markdown, hidden paths, `target/`, and the lock. Setup
downloads the images only when the checkout's inputs match, and refuses a
file whose digest differs. Elsewhere it builds them as above. The release
workflow (`.github/workflows/release-images.yml`) writes the lock with
`ci/write-guest-lock.py`. A downloaded image keeps a tag working after Alpine
prunes the package versions its lock names.

## Updating a pin

1. Change the version and the expected SHA-256 together in the script named
   above. Compute the digest from a download that you verified against the
   project's own release notes or signatures, where the project publishes them.
2. For the guest kernel, check the new kernel's configuration as described in
   `spikes/fetch-guest-kernel.sh` (Landlock first in `CONFIG_LSM`, seccomp, and
   the virtio-fs, vsock, block, squashfs, and overlay drivers).
3. Run `keel setup`, then `keel doctor`. Then run a VM smoke run (`keel run
   --isolation vm-v8 v8 docs/examples/v8-smoke.mjs`) and a Claude session.
4. If the change affects a security property, record it in the [decision log](DECISIONS.md).

Alpine removes superseded packages from its CDN, so an old kernel pin
eventually fails to download with a 404. That failure tells you to update the pin.
