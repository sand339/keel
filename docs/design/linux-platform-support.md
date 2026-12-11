# Extending Keel to Linux

**Status: implemented on Ubuntu 24.04 x86_64.** `keel setup` builds and
installs from source, and `keel doctor` passes. The headless end-to-end suite
(15 cases), the lifecycle fault suite (5 cases), and the workspace test suite
all pass. Ubuntu is the supported Linux distribution. Other distributions may
work, but nobody has tested them. ARM64 runs, but only a nested VM has tested
it. Publishing signed releases remains. See
[What remains](#what-remains).

This document explains how Keel adds a supported Linux host runtime while it
preserves the existing security boundary. The design targets native KVM
execution. It does not use Docker or a container runtime as the isolation
boundary.

## Objective

Run the same Keel policy kernel, broker, audit, provenance, terminal, and guest
workload on Linux, with security properties equivalent to those of the macOS
Virtualization.framework runtime.

The first supported configuration has these parts:

- Ubuntu 24.04 LTS
- x86_64
- KVM
- Cloud Hypervisor
- a pinned Linux kernel and initramfs
- a pinned `virtiofsd`
- interactive and noninteractive Claude Code sessions

ARM64 Linux follows once the x86_64 path is stable. Keel accepts another
distribution only after the kernel, KVM, cgroup, and packaging behavior of that
distribution pass the same conformance suite.

## Existing portable components

These components need little or no Linux-specific redesign:

- `keel-kernel` authorization, budgets, grants, and session facts,
- Cedar policy evaluation and policy-bundle verification,
- provenance accounting and floor persistence,
- credential custody, TLS termination, SigV4, and Git credential scope,
- authenticated audit chains,
- the trusted terminal-input state machine,
- the untrusted terminal renderer and tab-aware session manager,
- guest MCP, egress, Git, and terminal protocols,
- the Linux guest init process and workload environment.

Before Linux support, the platform-specific implementation sat in the VZ
launcher, the setup checks, the renderer confinement command, the guest image
architecture, and the runtime configuration names. Linux adds the `keel-ch`
backend and the bubblewrap confinement adapter beside them (D86).

## Host architecture

```text
keel CLI
   |
trusted keel-input + kernel broker
   |
untrusted Linux runtime supervisor
   |-- cloud-hypervisor
   |-- virtiofsd
   |-- vsock service relay
   `-- guest console/PTY relay
          |
       Linux guest
```

Cloud Hypervisor is the first backend because it supports direct kernel boot,
virtio-vsock, virtio-fs, serial consoles, and an intentionally small set of
virtual devices. Firecracker was the alternative. Its block-device and API
lifecycle model needs more adaptation for an interactive local workspace, and
the noninteractive fleet use that it suits is out of scope (D89).

Cloud Hypervisor and `virtiofsd` remain outside Keel's TCB. They provide
isolation mechanisms. Keel's trusted kernel still decides authority, holds
credentials, and records actions.

## Workstream 1: platform abstraction

Keel replaces macOS-specific runtime assumptions with a small host-backend
contract:

```text
prepare(run)
start(run, channels)
wait()
terminate(deadline)
inspect()
cleanup()
```

The contract describes behavior and does not expose VZ or KVM concepts to the
rest of the system. It needs:

- canonical kernel and initramfs paths,
- CPU and memory configuration,
- read-write workspace attachment,
- read-only control attachment,
- console transport,
- service transports for MCP, egress, Git, and terminal traffic,
- process and helper ownership,
- shutdown and cleanup results,
- host-side network-device inventory.

Rename `KEEL_VZ_BACKEND` and the VZ-specific configuration fields to
backend-neutral names. If existing installations depend on the old names, keep
compatibility aliases for one release.

## Workstream 2: Cloud Hypervisor backend

The untrusted `keel-ch` launcher does the following:

- checks `/dev/kvm` availability and permissions,
- creates a unique VM identity and vsock CID,
- boots the admitted kernel and initramfs directly,
- assigns the configured vCPU and memory limits,
- attaches no network device,
- starts and supervises `virtiofsd`,
- attaches the selected workspace and control directory,
- exposes the guest console to Keel's existing PTY protocol,
- routes the existing guest service ports over vsock,
- reports backend state and process identifiers to the supervisor,
- terminates the VM and helpers within bounded deadlines.

To read lifecycle state, the launcher uses Cloud Hypervisor's API socket. It
does not parse human-readable process output.

## Workstream 3: vsock and relay extraction

The current VZ backend combines Apple VM configuration with service handlers.
Keel extracts backend-independent relay code for:

- MCP calls,
- model and ordinary egress,
- mediated Git operations,
- guest terminal traffic,
- connection accounting and shutdown.

The Linux backend adapts Cloud Hypervisor's host vsock socket to these same
byte-stream interfaces. No authorization logic moves into the adapter. Every
consequential request still reaches the trusted kernel broker.

## Workstream 4: workspace sharing

Keel runs one pinned `virtiofsd` instance per VM. The configuration lets the
guest see only:

- the selected canonical Git worktree,
- a read-only run control directory,
- no host home directory, SSH directory, cloud configuration, or credential
  cache.

The supervisor owns `virtiofsd` and terminates it. Live tests must cover
workspace containment, symlink behavior, user ID and group ID mapping, file
locking, executable bits, and Git rename semantics.

For stronger fleet isolation, replace live host-directory sharing with an
ephemeral block image or overlay image. Local interactive Linux support starts
with virtio-fs, because virtio-fs matches the current VZ workspace model.

## Workstream 5: multi-architecture guest images

Keel builds the packaged guest for both architectures, and x86_64 is the one that Ubuntu tests (D86). It uses reproducible builds for:

- `x86_64-unknown-linux-musl`,
- `aarch64-unknown-linux-musl`.

Each architecture needs these pinned components:

- Linux kernel,
- guest initramfs,
- Claude Code binary,
- guest MCP and relay helpers,
- shell, Git, CA bundle, tmux, curl, and required system tools.

Keel publishes image manifests with the architecture, the component versions,
and the digests. Run admission binds the exact kernel and initramfs digests
before boot.

## Workstream 6: Linux host confinement

`vm-v8` needs no separate Linux boundary. Node and V8 run inside the same guest
image and KVM boundary as the other VM harnesses. Keel must not enable the
lower-assurance `v8-sandboxed` profile on Linux merely because Deno runs there.
Linux support for that profile requires a platform adapter that uses
namespaces, seccomp, and Landlock or bubblewrap. It also requires the same
explicit `isolation:v8-sandboxed` grant and the same conformance tests. No such
adapter exists, so Linux rejects the host V8 profile today. The trusted
`keel-input-runtime` refuses the request before it starts a backend (D86).

Trusted `keel-input-runtime` confines four untrusted children with
`sandbox-exec` today:

- the runtime, which launches the VM backend and writes only its guest event
  stream in the session directory,
- the renderer,
- the session launcher,
- the `keel-extract` helper (W3), which may reach only the broker socket and
  may not write, fork, or execute anything else.

On Linux, the same four children go through one adapter built on bubblewrap.
Keel chose bubblewrap over in-process Landlock and seccomp. Bubblewrap is an
external OS binary, which is the trust position `sandbox-exec` holds today. The
in-process route would add `landlock` and `seccompiler` to the trusted
dependency set and roughly double the trusted lines. The adapter only builds
argument vectors from the same allowlists that the macOS profiles encode. For
each child, the adapter must:

- retain pipe-only renderer input and exclusive trusted ownership of the real
  terminal,
- prevent renderer access to `/dev/tty`,
- drop capabilities and set `no_new_privs`,
- unshare the network namespace, while the Unix sockets that its profile allows
  stay reachable by bound path,
- bind only the paths its macOS profile allows, read-only unless the profile
  allows writes,
- run in its own PID namespace with `--die-with-parent`, so the child dies with
  bubblewrap, and bubblewrap dies with the trusted runtime or with its own
  command,
- record every VM and helper process in the run resource registry.

Bubblewrap has no system call filter of its own. It only applies a filter that
its caller compiled. The macOS profiles filter no system calls either, so
parity needs no filter, and the trusted code compiles no BPF.

The PID namespace makes teardown stronger than on macOS, and it made a per-run
cgroup unnecessary for teardown. Three failures cannot happen: a backend that
ignores `SIGTERM`, a backend that a killed trusted runtime leaves running, and
a group member that outlives its leader. The kernel kills each of them when the
namespace ends. The fault suite checks this on Linux. On macOS, the same suite
checks escalation and recovery.

Ubuntu 23.10 and later restrict unprivileged user namespaces through
`AppArmor`. Bubblewrap can create the namespace but holds no capability in it,
so it cannot bring up loopback in the new network namespace. A profile that
grants `/usr/bin/bwrap` user namespaces lifts the restriction for bubblewrap,
which is how Ubuntu behaved before 23.10. `keel doctor` detects the restriction
and prints the one-line install of that profile. The install needs root once.

Trusted host Git (`trusted_git_command`) is not confined on either platform.
It clones the accepted `HEAD` for `workspace:own` runs (W4a), and it clones the
private copy that push derivation resolves against. It runs with a cleared
environment and no global or system configuration, and Linux preserves that
behavior unchanged.

Host confinement supplements the microVM boundary and the trusted input
boundary. It must not become a second policy engine.

## Workstream 7: setup, packaging, and diagnostics

Linux setup does the following:

- identify the supported distribution and architecture,
- check KVM availability and group membership,
- install or download pinned Cloud Hypervisor and `virtiofsd` artifacts,
- verify artifact digests,
- install the correct guest image,
- configure backend-neutral runtime paths,
- check vsock, seccomp, and Landlock availability (no cgroup check, because teardown needs no cgroup),
- report unsupported optional defenses separately from required isolation,
- avoid requiring Docker during normal use.

Release artifacts include an SBOM, checksums, signatures, and the exact
supported host combinations.

## Network isolation

The Linux VM configuration contains no virtual NIC. The guest reports:

- no default route,
- no external DNS resolver,
- no metadata reachability,
- no private-network reachability.

The host independently confirms:

- no network device was configured,
- all guest egress arrived through the expected vsock relay,
- structural metadata and private-address denials still happen before policy,
- killing the broker makes egress fail closed.

Host firewall rules can add defense, but isolation must not depend on a
mutable global firewall configuration.

## Lifecycle and teardown

Linux support integrates the
[run admission and verified teardown](run-admission-and-verified-teardown.md)
work, which both platforms now implement, instead of creating another
temporary lifecycle. The integration does the following:

- bind backend and image digests before boot,
- record the VM, the Cloud Hypervisor API socket, the vsock socket,
  `virtiofsd`, the cgroup, and the temporary directories,
- stop accepting actions before termination,
- terminate and verify every recorded process,
- remove sockets, mounts, cgroups, and transient files,
- emit a durable teardown receipt.

## Testing strategy

### Portable CI

Ordinary Linux CI runs:

- formatting, Clippy, and unit tests,
- trusted dependency and line-count invariants,
- request and admission schema tests,
- relay protocol tests,
- command construction and failure-path tests,
- guest-image reproducibility checks.

### KVM integration CI

A dedicated KVM-capable worker runs:

- boot and shutdown,
- MCP round trip,
- interactive terminal and resize,
- detach and reattach,
- workspace reads and writes,
- mediated Git push,
- approved and denied egress,
- no-network preflight,
- process, socket, mount, and cgroup teardown,
- backend crash and forced-kill recovery,
- repeated parallel sessions.

### Cross-platform conformance

The same scenario suite runs against macOS VZ and Linux Cloud Hypervisor.
Backend-specific code may differ. Authorization decisions, audit records,
provenance behavior, guest-visible tools, and teardown outcomes must match.

## Milestones

1. **Compile:** all host crates build and unit tests pass on Ubuntu x86_64.
2. **Boot:** an x86_64 guest boots with no NIC and exits cleanly.
3. **Channels:** MCP, egress, Git, and terminal protocols pass over vsock.
4. **Workspace:** virtio-fs supports a real Git and Claude workflow.
5. **Security parity:** policy, credentials, provenance, audit, and approvals
   pass the shared conformance suite.
6. **Lifecycle:** detach, reattach, crash recovery, admission, and verified
   teardown pass.
7. **Release:** signed installer artifacts and Linux documentation are
   published.

## Acceptance criteria

- A supported Linux host can install and run Keel without Docker.
- The guest has no NIC, route, host DNS, metadata access, or direct private
  network path.
- The guest receives no real credentials.
- Every external action crosses the same trusted broker used on macOS.
- Workspace access is limited to the admitted worktree.
- Terminal approval remains exclusively owned by trusted input.
- Mac and Linux produce equivalent policy and audit outcomes for the shared
  scenario suite.
- `keel stop` verifies removal of all Linux backend resources.
- Kernel and initramfs digests are bound before VM creation.

## Expected effort

| Target | Estimated effort | Approximate new code |
|---|---:|---:|
| ARM64 Linux development prototype | 2–3 weeks | 1,500–2,500 lines |
| Ubuntu x86_64 feature parity | 4–6 weeks | 3,000–5,000 lines |
| Polished ARM64 and x86_64 release | 6–9 weeks | 4,000–7,000 lines |

Most additions stay outside the TCB. The Cloud Hypervisor launcher, relay
extraction, `virtiofsd` supervision, guest images, and setup are untrusted.
The trusted kernel, policy, provenance, audit, and secrets crates are already
portable. The trusted Linux-specific code sits in `keel-input-runtime`.

The estimate before building was 350–500 trusted lines, all in
`keel-input-runtime`. The build used 221 and raised the `keel-input` line limit
from 4,768 to 4,989. The table shows what each item replaces:

| Item | Replaces on macOS |
|---|---|
| Bubblewrap adapter, and one helper that confines all four children | `sandbox-exec` profiles |
| Foreground-terminal peer check via `SO_PEERCRED` and `/proc` | `LOCAL_PEERPID` and `ps` |
| Crash-recovery process identity via `/proc/<pid>/exe` | `ps -o comm=`, which Linux cuts to 15 bytes |
| Manifest binding of `cloud-hypervisor` and `virtiofsd`, plus platform selection | `keel-vz-spike` binding |

The build did not need the per-run cgroup (see Workstream 6). D65 retired the
aggregate cap, so each line is justified by its review cost and held to the
per-crate line limit.

## What remains

- ARM64 Linux on real hardware. On Ubuntu 24.04 ARM64 in a nested VM on an
  M4 Mac, `keel setup`, `keel doctor`, and the fault suite pass. 13 of the
  15 E2E cases pass with `KEEL_E2E_TIMEOUT_SCALE=4`, because the guest there
  boots several times slower than native. Two cases fail. The model provider's
  safety filter refuses `build-offline` on its first request, before any tool
  runs. In `browser-mcp`, the browser tools register after Claude's first
  turn. The guest image is the macOS guest's, built from the same lock, and it
  passes both cases on macOS.
- Publishing. Release tarballs are built and tested (`spikes/package-release.sh`,
  `keel setup --prebuilt`), so a user's install no longer fetches the guest
  kernel from Alpine's CDN, which drops superseded versions. Signing is built.
  `KEEL_RELEASE_SIGN=1 package-release.sh` signs a tarball with the release
  key (KSR-051, D90). No release is published yet, and the first signed
  release is pending.

## Principal risks

- Cloud Hypervisor vsock behavior may not map cleanly to the current four-port
  VZ listener model.
- `virtiofsd` security and filesystem semantics may vary by distribution.
- Standard hosted CI generally cannot provide the KVM coverage required for a
  credible release.
- Supporting multiple distributions too early can hide backend bugs behind
  packaging differences.
- Duplicating VZ relay logic in a Linux binary would create two drifting
  implementations next to the enforcement path. Extraction should happen
  first.
