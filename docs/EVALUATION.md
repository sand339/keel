# Evaluation results

This page reports one run of every scripted harness and every measurement on two hosts: an Apple silicon Mac and an x86_64 Ubuntu server. Every number comes from an evidence bundle, one per platform:

- [macOS arm64 at `8f354a9`](../evidence/8f354a93fed4/macos-arm64/)
- [Linux x86_64 at `09f6581`](../evidence/09f65815dd2e/linux-x86_64/)

Each bundle also holds the raw samples, the exact commands, and the audit chain of each session, so a reader can check every figure against it.

On both hosts, all 13 adversarial cases, 5 model-free end-to-end cases, and the lifecycle faults passed. The claims ledger checked 15 claims across 9 objectives with 110 tests, and it listed 4 known gaps. Trusted code is 20,862 lines. A microVM run reaches its first command in a median 1.22 s on the Mac and 1.92 s on Linux. On a fast link, HTTPS through Keel's relay reached a median 187 Mbit/s, against about 615 Mbit/s for the same host fetching directly.

## Environment

| Item | macOS | Linux |
| --- | --- | --- |
| Source revision | `8f354a93fed4` | `09f65815dd2e` |
| Date | 2026-12-20, UTC | 2026-12-20, UTC |
| Host | Mac16,7, Apple M4 Pro, 14 cores, 48 GiB memory | A cloud virtual machine with KVM, AMD EPYC (Turin), 8 vCPUs, 15.6 GiB memory |
| Operating system | macOS 26.7.3 (Darwin 25.6.0), arm64 | Ubuntu 24.04.5 LTS, kernel 6.8.0-155-generic, x86_64 |
| Hypervisor | Virtualization.framework | Cloud Hypervisor under KVM |
| Guest | Keel's guest kernel 6.12.120-0-virt, 2 vCPUs, 2 GiB memory, `vm` isolation, the `shell` harness | The same |
| Toolchain | rustc 1.97.1, Python 3.14.4, tokei 15.0.0 | rustc 1.97.1, Python 3.12.3, tokei 15.0.0 |
| Network | A home broadband connection. Direct downloads ran at about 77 Mbit/s | A data-center connection. Direct downloads ran at about 615 Mbit/s |

The Linux host is itself a virtual machine, so the guest runs under nested virtualization. A Linux workstation running KVM directly would likely start faster.

The two revisions differ. The macOS install was set up from `099c86b`, and the commits between it and `8f354a9` change only files under `ci/`. Between `8f354a9` and `09f6581`, two commits fix Linux setup: one runs the renderer's self-test without `LD_LIBRARY_PATH`, and one refreshes the x86_64 guest package lock, because Alpine had removed `busybox-1.37.0-r31`. The trusted crates are the same at both revisions. Each `MANIFEST.json` lists the SHA-256 of every installed binary and image, and the digests each session's admission manifest recorded. On each host, every session recorded the same digests, and they match the installed files.

The runner removes the operator's model settings from the environment, and it gives each harness a placeholder Anthropic key. No harness here calls a model.

## Security outcomes

The results were the same on both hosts.

| Harness | Result | What it covers |
| --- | --- | --- |
| `ci/check_claims.py` | 15 claims, 9 objectives, 110 tests, 4 known gaps | Each threat-model objective has a positive and a negative test that exist |
| `ci/check_invariants.py` | Pass | The trusted-code invariants, including the size limits below |
| `ci/eval.py` | 13 of 13 cases passed | The scripted attacker cases in [end-to-end acceptance](E2E.md#adversarial-evaluation) |
| `ci/e2e.py` | 5 of 5 cases passed | `doctor`, `v8-vm`, `refusals`, `credential-sources`, `v8-fetch` |
| `ci/faults.py` | 6 of 6 cases passed | Teardown under a backend that ignores signals, orphaned processes, and a killed supervisor |

Every audit chain in both bundles verifies as `VERIFIED AND SEALED` with `keel audit verify`.

These outcomes show that the scripted attacks failed against these builds. They do not show that an attack the scripts do not try would fail. The four known gaps are printed in `results/claims.log` and listed in [the claims ledger](../ci/claims.toml).

## Trusted code and dependencies

| Crate | Lines | Third-party crates it depends on directly |
| --- | --- | --- |
| keel-kernel | 6,349 | nix, ring, serde_json |
| keel-input | 5,450 | nix, ring, serde, serde_json |
| keel-secrets | 4,215 | rcgen, ring, rustls, serde_json, webpki-roots, zeroize |
| keel-provenance | 2,472 | serde, serde_json |
| keel-audit | 1,488 | ring, serde, serde_json, zeroize |
| keel-policy | 888 | cedar-policy, ring, serde, serde_json |
| Total | 20,862 | |

Lines are tokei's code lines in each crate's `src/`, the same count the invariants check. Inline tests are included. The ceiling for the six crates is 30,000.

The trusted crates pull in 128 third-party packages in total on `aarch64-apple-darwin`, and 127 on `x86_64-unknown-linux-gnu`, counting normal dependencies only. Build and development dependencies are excluded. Cargo resolves features across the whole workspace, so an untrusted crate can enable a feature that adds a package to this count. Each bundle's `results/measure.json` lists every package with its version.

## Startup

`keel run shell start.sh` was run 21 times in one state directory. The workload creates a file in the shared workspace and exits. The harness timed each run on the host's monotonic clock.

| Measure | macOS median | macOS range | Linux median | Linux range |
| --- | --- | --- | --- | --- |
| Launch to the workload's first command | 1.223 s | 1.198 to 1.259 s | 1.917 s | 1.897 to 1.958 s |
| Launch to exit, including teardown and the sealed chain | 1.569 s | 1.540 to 1.655 s | 2.471 s | 2.402 to 2.482 s |
| First run in a fresh state directory, to first command | 1.209 s | | 1.888 s | |

Each median is over 20 runs. The first run used the same installed images and a warm page cache, so it is not a cold start after `keel setup`. A first run after setup on a busy machine took minutes in an earlier walkthrough, as [usage](USAGE.md) describes. These figures are for the `shell` harness. A Claude Code session adds the agent's own startup.

## Proxied HTTPS

The guest fetched a fixed-size response from `speed.cloudflare.com` 20 times per size, through Keel's egress relay, its TLS termination, and the kernel's decision. The host fetched the same URLs directly 20 times before the guest run and 20 times after it. Each time is curl's own `time_total`, measured on the machine that ran curl.

| Size | Host | Guest through Keel | Host direct, before | Host direct, after |
| --- | --- | --- | --- | --- |
| 1 byte | macOS | 0.236 s | 0.125 s | 0.108 s |
| 1 byte | Linux | 0.102 s | 0.058 s | 0.048 s |
| 5 MB | macOS | 0.682 s, 58.6 Mbit/s | 0.518 s, 77.1 Mbit/s | 0.521 s, 76.7 Mbit/s |
| 5 MB | Linux | 0.214 s, 186.6 Mbit/s | 0.064 s, 628.2 Mbit/s | 0.066 s, 604.8 Mbit/s |

All values are medians. Every one of the 240 requests returned 200 with the full body.

A small request took about 0.05 s longer through Keel on Linux and about 0.12 s longer on the Mac. On the Mac, the home link limited both paths, so throughput through Keel was only about 24% lower than direct. On Linux, the link was fast enough to show the relay's own limit: Keel carried about 187 Mbit/s, roughly a third of the direct rate. Every byte crosses the guest relay, vsock, the host relay, and two TLS sessions, so some gap is expected. The relay has not been tuned for throughput, and a gap of this size is worth work.

The endpoint is a third-party service on the public internet, so its latency varies, and the ranges in each bundle show the spread. Some Linux runs, direct and through Keel, took several seconds. The medians are not affected. The endpoint refused 10 MB requests with HTTP 429 during this work, which is why the larger size is 5 MB.

Git relay throughput was not measured. It needs a credential and a repository to push to.

## Approval latency

The guest made 20 requests to `https://example.org/`, which the run did not admit, so each one stopped at the trusted gate. The harness played the operator: it pressed secure attention and approved each request on the trusted screen. Before each request, the guest wrote a marker file to the shared workspace. The harness timed each step on the host's monotonic clock, polling every 10 ms.

| Step | macOS median | macOS range | Linux median | Linux range |
| --- | --- | --- | --- | --- |
| Request held to the pending notice in the terminal | 0.048 s | 0.023 to 0.051 s | 0.020 s | 0.010 to 0.081 s |
| Secure attention key to the trusted screen | 0.013 s | 0.012 to 0.013 s | 0.010 s | 0.010 s |
| Approval to the guest holding the answer | 0.187 s | 0.158 to 0.373 s | 0.071 s | 0.061 to 0.081 s |
| The same request from the host directly, for comparison | 0.117 s | 0.084 to 0.206 s | 0.029 s | 0.024 to 0.040 s |

On each host, all 20 requests were approved and returned 200. The first step includes the time for the marker file to reach the host through the shared workspace. The second is at the 10 ms polling interval, so it is accurate only to about 10 ms. The third includes the request to `example.org` itself. The time a person takes to decide is not included. Keel discards input typed before its trusted screen is drawn, so the harness waited 0.8 s after the screen appeared before it approved. That wait is not in the third figure.

## What this evaluation does not cover

- **A cold start.** The startup figures come from warm runs.
- **Linux on bare metal, and ARM64 Linux.** The Linux host is a cloud virtual machine, so its guest runs nested.
- **Model requests.** No harness calls a model, so the relay's overhead on model traffic and the overhead of model credential injection are not measured. Measuring them would cost money and would need a direct baseline.
- **Prompt injection driven by a live model.** The attacker is a script. See the [roadmap](ROADMAP.md#security-evaluation-and-reproducible-evidence).
- **Git relay throughput.**

## Reproduce

Start from a clean checkout of the revision, set up Keel, and run the runner:

```sh
git checkout REVISION
cargo run -p keel-cli --bin keel -- setup
python3 ci/evidence.py --keel ~/.local/bin/keel --runs 20
```

The runner refuses to start if files that change what the harnesses test have uncommitted changes. It runs each harness in the order of the table above, then writes the bundle to `evidence/REVISION/PLATFORM/`. Before it writes the checksums, it replaces the home directory with `~` in the harness output, which is not signed. Linux `script` writes the full command line into each transcript header. It then searches the bundle for the home directory, user name, host name, and Git identity, and fails if any of them appears. Signed session files cannot be edited, so on macOS they keep the per-user temporary directory path. To run one measure on its own, use `python3 ci/measure.py --list` and `--only NAME`.

The invariants need `tokei` 15.0.0 (`cargo install tokei --version 15.0.0 --locked`), and the faults harness compiles its misbehaving backends with `clang`. On Ubuntu, install it with `sudo apt-get install clang`. The proxy and approval measures need network access to `speed.cloudflare.com` and `example.org`. The faults harness builds debug binaries with `cargo build`.

## Bundle contents

| Path | Contents |
| --- | --- |
| `MANIFEST.json` | Revision, uncommitted paths, platform, tool versions, installed and admitted artifact digests, the environment, the exact commands, and each harness's outcome |
| `results/` | Each harness's full output, `e2e-summary.json` and `eval-summary.json`, and `measure.json` with every raw sample |
| `sessions/` | The audit chain, public key, and teardown receipt of each session the harnesses made |
| `SHA256SUMS` | The SHA-256 of every other file |

To check the bundle, run this in its directory:

```sh
shasum -a 256 -c SHA256SUMS
keel audit verify sessions/eval/SESSION/audit-ID.ndjson sessions/eval/SESSION/audit-ID.key
```

The paths in the bundle are temporary directories. The session chains name the macOS per-user temporary directory, because they are signed and cannot be edited.
