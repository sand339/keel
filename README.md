# Keel

Keel is a research prototype that runs AI coding and research workloads inside a local security boundary. It treats the model, its harness, repository content, tool output, and network content as potentially hostile. A small trusted kernel sits in front of every sensitive action.

Keel runs on Apple silicon macOS and on Ubuntu Linux with KVM (tested on 24.04 x86_64). Use it for research, evaluation, and local experimentation. It is not yet production ready.

<p align="center">
  <img src="docs/assets/keel-launcher.png" alt="Keel secure-session launcher with Claude Code and V8 isolation profiles" width="900">
</p>

## Why Keel exists

An agent can read an untrusted file or web page and then act with the authority
of the person who launched it. Keel is for the moments when that matters:

- **Working in code you don't trust.** Examples are a stranger's pull request,
  an unfamiliar dependency, and a bug-report repository. Repository hooks,
  build scripts, and Git configuration can't use your credentials unseen.
- **Letting an agent read issues and the web while it can push.** After the
  agent reads external content, a push or pull request reaches a trusted gate
  instead of going through silently.
- **Installing dependencies without exposing secrets.** Install scripts never
  see your API keys or tokens. Keel adds each credential at the boundary, for
  one endpoint.
- **Reproducing a finding against its target, and nowhere else.** Scoped runs
  admit only the hosts you name.
- **Leaving a run unattended.** Budgets cap model use, approvals wait for you,
  and credentials stay on your machine.
- **Showing afterwards what happened.** Every run ends with a signed audit chain
  and teardown receipt.

Conventional sandboxing helps, but it does not answer these questions:

- May this particular process send data to this destination?
- Did the proposed write depend on untrusted input?
- Is an approval prompt genuine, or was it drawn by the agent?
- Can the workload use a credential without receiving the credential itself?
- Can an operator later verify what the security boundary allowed?

Keel makes those decisions outside the workload. Don't use it for CI
pipelines, multi-tenant hosting, or agents that should act without approvals.

## How it works

<p align="center">
  <img src="docs/assets/keel-architecture.svg" alt="Keel architecture: the workload runs in a microVM with no network device, or, on macOS only and with an explicit grant, in a lower-assurance host V8 sandbox. Untrusted relays carry its requests to the trusted Keel kernel, which approves or denies each effect, and trusted TLS termination adds a credential for one endpoint before the effect reaches an allowed host." width="900">
</p>

The workload proposes actions. Keel reconstructs and validates each action, rejects structurally unsafe requests, and evaluates policy and provenance constraints. When required, it asks for trusted operator approval. Narrow relays then perform the permitted actions, and Keel records authenticated audit events. The relays transport effects and never grant their own authority.

## Isolation profiles

| Profile | Intended use | Boundary |
| --- | --- | --- |
| Claude Code - microVM | Interactive agent sessions | A VM with no ordinary guest NIC: Virtualization.framework on macOS, Cloud Hypervisor inside bubblewrap on Linux |
| V8 script - microVM | JavaScript automation with the stronger boundary | Node/V8 inside the microVM |
| V8 script - host sandbox | Fast local JavaScript experiments, macOS only | Pinned Deno process with restricted capabilities; lower assurance and requires an explicit grant |

The two V8 profiles use the same trusted action broker, policy, provenance, budgets, and audit pipeline. They differ in where the JavaScript engine runs, so they differ in the strength of the isolation boundary.

## What the guest provides

The Claude microVM guest is an Alpine Linux image with:

- Claude Code, with Keel's own MCP tools for pull requests and issue reads.
- A headless Chromium driven by `agent-browser`. The agent uses it through MCP,
  and you can drive it yourself from a guest shell. Screenshots, downloads, and
  HAR files land in `.keel-browser/` in the workspace. See
  [the guest browser](docs/USAGE.md#the-guest-browser).
- Build toolchains: gcc, make, npm, pip, Rust, and Go. Registries are reached
  through Keel's proxy. See
  [building software in the guest](docs/USAGE.md#building-software-in-the-guest).

A scoped run (`--profile scoped --scope RULE`) confines a run to the hosts the
operator declares and refuses everything else without a prompt. Use it, for
example, to reproduce a vulnerability report against its target. `--scope none`
admits no host beyond the run's own, such as its model endpoint. Use it to
validate a finding in code offline. See [scoped runs](docs/USAGE.md#10-scoped-runs).

## Quick start

### Install a release

A release is signed source. It ships no host binaries and no guest images:
`keel setup` builds both from the tagged checkout, and uses Docker to build the
guest image. Keep a
copy of the maintainer's keys, [`keel-release.signers`](keel-release.signers)
for tags and [`keel-release.pub`](keel-release.pub) for archives, from the
first release you trust, and check later releases against that copy.

~~~sh
git clone --branch vX.Y.Z https://github.com/sand339/keel.git && cd keel
git -c gpg.ssh.allowedSignersFile="$HOME/keel-release.signers" tag -v vX.Y.Z
cargo run -p keel-cli --bin keel -- setup
export PATH="$HOME/.local/bin:$PATH"
keel doctor
~~~

`git tag -v` checks that the maintainer's SSH key signed the tag. To use the
source archive from the [releases page](https://github.com/sand339/keel/releases)
instead, check it with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) before
unpacking it:

~~~sh
cosign verify-blob keel-X.Y.Z-src.tar.gz \
    --bundle keel-X.Y.Z-src.tar.gz.sigstore.json --key keel-release.pub
~~~

Every input to the guest image build is pinned by version and SHA-256 in the
signed source, so the image is as trustworthy as the tag. Releases do not ship
prebuilt images because the image contains the Linux kernel and Claude Code,
which a published image would redistribute. Setup can install images pinned in
`spikes/guest-images.lock`, and it checks each one's SHA-256, but no release
ships that lock yet.

The guest build fetches pinned Alpine packages, and Alpine's mirrors keep only
the current version of each. When Alpine drops a version that a release pins,
setup at that release fails at the download. Install the latest release; a
weekly job refreshes the pins on `main`.

### Requirements

On macOS:

- Apple silicon Mac
- Xcode Command Line Tools: `xcode-select --install`. If a newer beta macOS
  SDK is installed beside older tools, see
  [linking fails](docs/USAGE.md#13-common-errors).
- Docker Desktop, running during setup. It builds the guest image. It is not the isolation boundary.
- Rust through [rustup](https://rustup.rs). The first `cargo` command in the
  checkout installs the toolchain pinned in `rust-toolchain.toml`.
- cpio, curl, git, gzip, Python 3, shasum, and tar. The Command Line Tools
  provide them on macOS.
- For Bedrock, the AWS CLI v2.
- About 7 GB of free disk for downloads, build caches, and the installed
  runtime, plus about 2 GB for Docker's build images.

On Linux, Keel supports only Ubuntu. You need:

- An x86_64 or ARM64 host with KVM (`/dev/kvm`) and your user in the `kvm`
  group. ARM64 is tested only in a nested VM.
- Docker, running during setup, with your user in the `docker` group. It builds the guest image. It is not the isolation boundary.
- bubblewrap at `/usr/bin/bwrap`, which confines Keel's host-side children.
- Rust through [rustup](https://rustup.rs), a C toolchain, `pkg-config`, and
  the libseccomp and libcap-ng headers. Building virtiofsd needs the toolchain
  and the headers.
- curl, git, gzip, Python 3, `sha256sum`, and tar.

On Ubuntu 24.04:

~~~sh
sudo apt-get install -y build-essential pkg-config bubblewrap docker.io \
    libseccomp-dev libcap-ng-dev
sudo usermod -aG kvm,docker "$USER"    # then log in again
~~~

Ubuntu 23.10 and later also restrict the user namespaces that bubblewrap needs.
`keel doctor` detects this and prints the one-line `sudo` fix.

### Build and install the local runtime artifacts

~~~sh
git clone https://github.com/sand339/keel.git && cd keel
cargo run -p keel-cli --bin keel -- setup     # about 7 minutes on a first run
export PATH="$HOME/.local/bin:$PATH"          # if ~/.local/bin is not on PATH yet
keel doctor
~~~

The setup command builds the runtime, installs the launcher at `~/.local/bin/keel`,
and prepares the pinned guest, V8, and xterm-headless renderer artifacts that
the current checkout uses. Every download, including every Alpine package in the
guest, is pinned by version and SHA-256. The guest image builds
byte-identically from the same checkout on one machine. See
[pinned artifacts](docs/ARTIFACTS.md).

### Configure model access

Run guided setup once. It records where each credential comes from in
`~/.keel/sources.json`. A source is, for example, a Keychain item, a
password-manager command, or your `gh` login. Setup stores no key. It ends with
a two-minute first session on the trusted approval screen:

~~~sh
keel init
~~~

After setup you need no environment variable, and Keel binds a push to the
workspace's own GitHub repository at admission. See
[credential sources](docs/USAGE.md#credential-sources-instead-of-environment-variables).

Environment variables still work and take priority. For Anthropic API access, set:

~~~sh
export ANTHROPIC_API_KEY='...'
~~~

For Amazon Bedrock with AWS SSO, run:

~~~sh
aws sso login --profile PROFILE
export KEEL_MODEL_PROVIDER=bedrock
export AWS_REGION=us-west-2
export KEEL_AWS_CREDENTIAL_PROCESS='aws configure export-credentials --profile PROFILE --format process'
~~~

For OpenRouter, run the following. OpenRouter serves any model, priced from a snapshot you admit at launch.

~~~sh
export OPENROUTER_API_KEY='sk-or-...'
keel mux --auth openrouter --model anthropic/claude-sonnet-4.6
~~~

Signing in to Claude Code on the host does not transfer that SSO session into Keel. Use an Anthropic API key, OpenRouter, or the Bedrock configuration above.

### Start a session

~~~sh
keel mux
~~~

The launcher asks for a runtime and a workspace. For V8 workloads, it also asks for a JavaScript entry file, relative to the selected workspace.

The per-run model token ceiling defaults to 20,000,000. Override it with
`--model-token-budget TOKENS`. An elevated ceiling needs your confirmation on
the trusted task-admission screen. Keel does not cap dollar spend. Set a dollar
cap with your model provider.

To start a V8 workload directly, run one of these:

~~~sh
# Recommended: V8 inside the microVM
keel run --isolation vm-v8 v8 docs/examples/v8-smoke.mjs

# Lower-assurance host sandbox; the explicit grant is intentional
keel run --isolation v8-sandboxed \
  --allow isolation:v8-sandboxed \
  v8 docs/examples/v8-smoke.mjs
~~~

Before the lower-assurance process starts, the trusted terminal requires a
second, exact `HOST V8` confirmation.

## Security posture

| Prevents | Gates on operator approval | Records |
| --- | --- | --- |
| Credentials reaching the guest | Egress to unadmitted hosts | Every permitted action, in the audit chain |
| Guest networking; link-local, loopback, and private destinations | Pushes and PRs outside a branch scope or from workspace code | Each action's task-intent and payload verdicts |
| Admitted secrets leaving | Actions below the provenance floor | |
| `deny:` rules, and anything outside a scoped run | Private content to an uncleared destination; writes to an admitted package registry | |
| Renderer-drawn approvals; guest writes to the audit log | Unaccounted lines in protected files of a push; floor lifts | |

| Property | Tests |
| --- | --- |
| Credentials stay on the host; the guest gets sentinels | [`credential_scope.rs`](crates/trusted/keel-secrets/tests/support/credential_scope.rs), [`openrouter.rs`](crates/trusted/keel-secrets/tests/openrouter.rs) |
| No guest NIC; each request is brokered and authorized after TLS termination | [`relay.rs`](crates/untrusted/keel-isolate/src/relay.rs), [`provenance_gate.rs`](crates/trusted/keel-kernel/tests/provenance_gate.rs) |
| A second confinement layer in the guest: no capabilities, Landlock, seccomp, cgroup | [`keel-mcp`](crates/untrusted/keel-mcp/src/lib.rs) `confinement_preflight_requires_every_layer` |
| Each request names the guest process behind it | [`push_provenance.rs`](crates/trusted/keel-kernel/tests/push_provenance.rs) |
| Policy, provenance, budgets, and approval combine | [`primary_scenario.rs`](crates/trusted/keel-policy/tests/primary_scenario.rs), [`write_inheritance.rs`](crates/trusted/keel-provenance/tests/write_inheritance.rs), [`model_budget.rs`](crates/trusted/keel-kernel/tests/model_budget.rs) |
| Approval input is isolated from the renderer | [`secure_attention.rs`](crates/trusted/keel-input/tests/secure_attention.rs) |
| `A` approves one action once; `G` grants are scoped and expire | [`egress_grant_scope.rs`](crates/trusted/keel-kernel/tests/egress_grant_scope.rs) |
| Scoped runs refuse everything outside their scope | [`scoped_run.rs`](crates/trusted/keel-input/tests/scoped_run.rs) |
| Every run records its admission manifest first | [`admission_manifest.rs`](crates/trusted/keel-input/tests/admission_manifest.rs) |
| The audit log is authenticated, hash-chained, and sealed | [`verification_status.rs`](crates/trusted/keel-audit/tests/verification_status.rs) |
| The trusted code is about 20,900 lines, each crate held to a line limit that only goes down, under a hard 30,000-line ceiling | [`check_invariants.py`](ci/check_invariants.py) I1 |

Keel does not judge whether an action is harmful. It does not stop an operator
from approving an accurately shown action, and it does not stop exfiltration
through permitted output. It also gives no protection against a compromised
host, hypervisor, or trusted dependency. See the
[threat model](docs/THREAT-MODEL.md).

## Known limitations

- **Payload checks are verbatim.** Keel does not detect paraphrased or re-encoded content.
- **Extraction is schema-bounded.** Tasks that need an issue's prose still read it raw.
- **HTTP/1.1 only.** WebSocket upgrades close at the first frame.
- **Chromium updates with the package lock.** It runs without its own sandbox inside the VM.
- **No live browser view.** Use the `agent-browser` CLI and its screenshots.
- **Platforms.** Keel supports Apple silicon macOS and Ubuntu 24.04 or later (x86_64, and ARM64 tested only nested). Host V8 is macOS-only.
- **Crash cleanup.** A killed runtime's VM stops with it on both platforms. Its scratch directories wait for `keel recover`, the next `keel run` or `keel attach` (after a 15-minute grace), or the opt-in hourly reaper. Recovery records are unsigned.
- **Process attribution is the guest's claim.** The guest's PID 1 reports which guest process issued a push, read just after each exec. The claim can only add a gate and never remove one.
- **Unsigned releases.** A release without a `.sigstore.json` bundle is unsigned. Treat it as unverified.
- **Push scope derivation supports GitHub only.** It reads `https://github.com/OWNER/REPO` origins. Other hosts and SSH remotes use the `KEEL_GIT_*` variables.

## Documentation

| Document | Purpose |
| --- | --- |
| [Usage](docs/USAGE.md) | Installation, credentials, sessions, approvals, audit, and troubleshooting |
| [Architecture](docs/ARCHITECTURE.md) | Components, trust boundaries, action flow, and code map |
| [Threat model](docs/THREAT-MODEL.md) | Assets, adversaries, intended guarantees, assumptions, and residual risks |
| [Roadmap](docs/ROADMAP.md) | Future work only, with links to detailed design notes |
| [Pinned artifacts](docs/ARTIFACTS.md) | Every downloaded artifact, its source and pin, and how to update it |
| [Documentation index](docs/README.md) | Design notes, examples, and historical project material |
| [Security policy](SECURITY.md) | Private vulnerability reporting, scope, and response process |
| [Contributing](CONTRIBUTING.md) | Development workflow and trust-boundary rules |

## Project status

The repository contains these working parts:

- the microVM and V8 execution paths, and scoped runs
- policy enforcement, with policy-first approvals: grants in an accepted
  policy, drafted from the prompts you answered (`keel report --approvals`)
- a prompt cap for unattended runs (`--max-prompts`, `--unattended`)
- a conservative session-wide provenance floor, and payload checks on what
  leaves a run
- trusted approvals on a screen the workload cannot draw
- credential-aware relays that mask credentials a host echoes back
- process attribution, and session review (`keel export`, `keel index`,
  `keel query`, and `keel report --html`, which writes a session as one
  static page)
- guided setup (`keel init`)
- an audited admission manifest, checked teardown with a signed stop
  receipt, and crash recovery from the audit chain
- authenticated audit logs, in versioned formats that later builds keep
  reading
- an adversarial evaluation of thirteen cases, run in CI with the end-to-end
  cases that call no model

The security evaluation for macOS and Linux is published in [evaluation results](docs/EVALUATION.md). Remaining work includes Linux live-model tests in CI, an external review, and host V8 on Linux. See the [roadmap](docs/ROADMAP.md).

To judge security-sensitive behavior, read the current source, tests, and threat model. Don't rely on roadmap items or design proposals.

## License

Keel is licensed under the [Apache License 2.0](LICENSE). Embedded dependency
attributions are listed in [Third-party notices](THIRD_PARTY_NOTICES.md).
