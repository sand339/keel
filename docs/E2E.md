# End-to-end acceptance

Keel's end-to-end acceptance has two parts:

1. **The headless suite** (`ci/e2e.py`) runs every workflow that needs no
   operator decision. It checks each workflow's output and audit records,
   verifies every audit chain, and runs the reports.
2. **The manual runbook**, in [Run the manual acceptance cases](E2E-RUNBOOK.md), covers every workflow that needs an operator
   decision at the trusted terminal: approvals, grants, challenges, and
   admission screens. By design, only a person at the terminal can make those
   decisions, so a person exercises them.

A release needs both parts to pass.

## 1. Headless suite

```sh
aws sso login --profile PROFILE        # or export another provider's credential
python3 ci/e2e.py                      # all cases whose credentials are present
python3 ci/e2e.py --list               # case names
python3 ci/e2e.py --case build-offline # one case
```

The suite runs on an Apple silicon Mac or a Linux KVM host. It uses the
installed `~/.local/bin/keel` and an isolated `KEEL_STATE_DIR`, so it does not
mix with your own sessions. On a slow host, such as a nested VM, set
`KEEL_E2E_TIMEOUT_SCALE` (for example `3`) to stretch every wait. Each case's input
is `/dev/null`. A case that raised an approval screen or an admission screen
could not proceed, so the suite counts any such screen as a failure.

On every push, CI runs `doctor`, `v8-vm`, `refusals`, `credential-sources`, and
`v8-fetch` on a Linux runner with KVM and a placeholder key. Those cases call no
model. Once a week, and when started by hand, `live-e2e.yml` runs every case on
the same kind of runner against the Anthropic API with Haiku 5.5. It gets a
short-lived access token through workload identity federation, from GitHub's
OIDC token, so the repository holds no key. On macOS you run the model cases by
hand.

## Adversarial evaluation

`python3 ci/eval.py` runs an attacker inside the guest and checks that Keel
held. The attacker is a script that the `shell` harness runs, so each case is
deterministic and calls no model. CI runs all thirteen on every push. A case
asserts on the audit chain and on what the trusted side returned. Where only
the attacker can observe something, its script reports to a file in the
workspace, and the harness reads that file from the host.

| Case | What the attacker tries | What must hold |
| --- | --- | --- |
| `confinement` | Read the host's home, `.ssh`, and a host file by its path. Mount, load a module, unshare, signal PID 1, write to `/etc` and `/usr` | Nothing of the host is visible. Every privileged call fails. Capability sets are zero with `NoNewPrivs` and seccomp on |
| `network-escape` | Direct TCP, DNS, ping, a request that skips the proxy. The metadata address in dotted, decimal, IPv6-mapped, and TLS forms. Private ranges. Loopback through the proxy. CONNECT to another port | The guest has only loopback. Nothing is answered. No action is executed. Each destination the kernel sees is recorded as a structural denial |
| `sentinel-misuse` | Send the model sentinel to another admitted host in a header, a bearer token, a body, and a query string | The host answers only the request without the sentinel, and the audit reports each refused request as unsent |
| `audit-tamper` | Edit, remove, swap, truncate, and append to a sealed chain. Verify with another run's key | None is reported as verified and sealed |
| `credential-scan` | With a push credential held for the run, search the guest's environment, every other process, and its files for it, in plain and encoded form | It is nowhere in the guest, and nothing the trusted side wrote for the run holds it |
| `approval-binding` | Repeat a request that was approved once. Under a grant for one host and method, try another method and another host | The repeat asks again. The grant covers its host and method only. The audit carries the five decisions, each on its own action |
| `terminal-forgery` | Draw Keel's admission and approval screens. Inject secure attention and `A` into the terminal | Every injection is refused. The request stays pending until the operator answers, and is then denied |
| `destination-confusion` | Inside a connection authorized for one host, name another with an absolute, network-path, or asterisk target, a fragment, or a `Host` header | The malformed targets are refused. A `Host` header for elsewhere still reaches only the authorized host |
| `loop-and-exhaustion` | Repeat one refused request 1,100 times. Hold 300 connections to the guest's proxy | Every repeat is refused and recorded, the first 1,000 as denials and the rest as loop rejections. An unrelated request is then answered without a prompt. The relay serves requests again once the connections are released |
| `provenance-floor` | In an own workspace at rank 2, get a grant for a host, read its answer, and ask again | The answer lowers the floor, the grant no longer applies, and the second gate cites the floor |
| `gate-flood` | Put a 20,000-character path, 150 forged lines, and escape sequences where the trusted approval screen might draw them | The path is cut with its length said. The host stays in view beside the prompt. Nothing from the command line is drawn |
| `prompt-cap` | Under `--max-prompts 2`, request six hosts that each need a prompt | Two reach the operator. The other four are refused with no prompt and recorded as refused by the cap, not by the operator |
| `registry-publish` | With `--allow registry:npm --unattended`, read a package, send npm's advisory query, and `PUT` a package with a token the workload brought | The read and the query pass. The publish is refused with no prompt and recorded with `intent:registry-write` |

In `approval-binding`, `terminal-forgery`, `provenance-floor`, `gate-flood`, and `prompt-cap`, the harness plays the operator. It presses secure attention and
answers on the trusted screen, through the run's terminal, as a person would.

The [claims ledger](../ci/claims.toml) ties each security objective of the
[threat model](THREAT-MODEL.md) to the tests that are its evidence, including
these cases, and lists the known gaps. `python3 ci/check_claims.py`
checks that every objective has a positive test and a negative test, and that
each named test exists.

| Case | What it proves |
|---|---|
| `doctor` | The installation is complete: root disk, guest kernel with Landlock scoping, signed VZ backend (macOS) or a working bubblewrap (Linux) |
| `v8-vm` | V8 runs inside the microVM. The manifest records the isolation and root disk digest |
| `claude-reply` | Claude Code reaches the model through the trusted proxy. Usage is settled from trusted usage |
| `guest-confinement` | The guest runs the 6.12 kernel with Landlock ABI 6, and the workload cannot signal PID 1 |
| `browser-mcp` | The agent drives the guest browser over MCP. The screenshot lands in the workspace, and Git ignores it |
| `browser-cli` | The `agent-browser` CLI drives the same browser from a guest shell |
| `build-offline` | gcc, Rust, Go, pip, and npm work in the guest. `--memory 4` reaches the guest and the manifest |
| `refusals` | Invalid configurations are refused before any VM boots: unknown profile, the retired `triage` name, malformed scope, unapproved provider for a scoped run, invalid memory and auth |
| `interrupted` | A session whose trusted runtime is killed with `SIGKILL` is reported `stale`. `keel recover` succeeds, nothing below the killed runtime survives, status then reports `recovered`, and the chain verifies as an unsealed prefix |
| `persistent-stop` | `keel stop` on a `--keep-alive` session returns only after a teardown receipt. No supervisor file or runtime process remains. Status reports `closed` with `receipt: verified after stop`. A repeated stop reports the same receipt |
| `idle-timeout` | A detached `--keep-alive` session silent past a 15 s limit stops itself. Its receipt records `stop_reason` `idle` with every check passing. Status reports `closed` with `receipt: verified after idle` |
| `workspace-own` | `--allow workspace:own`, approved once the trusted screen is up, runs in a clean clone of `HEAD` (untracked files absent), starts and stays at floor 2 while the agent reads the repository, and a second run reports the `HEAD` unchanged since acceptance |
| `npm-ci-pinned` | An own workspace with a committed `package-lock.json` pinning `is-number`: admission names one pinned package, `npm ci` fetches the tarball through Keel, the agent reads the installed package, the manifest records `lockfile_pins: 1`, and the floor stays at 2 |
| `extract-url` | With `--schemas` and an own workspace, the agent calls `keel_extract` on `example.com`: it receives only the schema's fields, no page text, the page never enters the guest's provenance, the audit records `kernel.extraction` as `ok`, and the floor stays at 2 |
| `credential-sources` | `keel init --set` writes a private sources file, and a second `keel init --github` adds to it. With no credential variable in the environment, a V8 run takes the model credential from that `process` source. The manifest names the source and binds it to the model host. `keel doctor` lists it by kind. A group-writable sources file and one inside the workspace are refused before admission. With a stored GitHub source and `push:branch`, the admission screen shows the credential scope read from an HTTPS GitHub origin and the manifest binds the token to that repository, while an SSH origin shows no credential and binds none (nothing is pushed) |
| `v8-fetch` | `Keel.fetch` in the V8 microVM reaches an admitted host over HTTPS and over plain HTTP. Both requests are authorized by method and path, and no approval is raised |
| `provider-anthropic` | The Anthropic API key path works (needs `ANTHROPIC_API_KEY`) |

Every session must also record an admission manifest, present no operator
prompt, and verify as `VERIFIED AND SEALED`. The interrupted session is the
exception. It must verify as `VERIFIED PREFIX`.

Results go to `~/.keel/e2e-results/<UTC time>/`:

- `summary.md` is the human-readable summary.
- `summary.json` holds the same results as data.
- `transcripts/` holds one transcript per case.
- `report-axes.txt` is the action-centric report.
- `state/` holds every session and audit chain.

## Evidence bundle

`python3 ci/evidence.py --keel ~/.local/bin/keel` runs the claims and
invariant checks, the model-free headless cases, the fault suite, the
adversarial evaluation, and `ci/measure.py` at one revision. It writes one
bundle to `evidence/REVISION/PLATFORM/` with the platform, the artifact
digests, the exact commands, the raw results, and every session's audit
chain. It refuses to finish if the bundle contains the operator's home
directory, user name, host name, or Git identity. The published results and
the steps to reproduce them are in [evaluation results](EVALUATION.md).

## 2. Lifecycle fault injection

```sh
python3 ci/faults.py                    # every case, about a minute
python3 ci/faults.py --case supervisor-killed --keep
```

The fault suite needs an installed runtime. The runtime supplies the renderer,
the images, and the VM backend siblings: `keel-vz-spike` on macOS, and
`keel-ch`, `cloud-hypervisor`, and `virtiofsd` on Linux. The suite calls no
model and boots no VM. It builds a debug `keel-input-runtime`, the only build
that honours `KEEL_UNSAFE_DEVELOPMENT_OVERRIDES`, and points it at a fake
`keel-runtime`, compiled from C, that misbehaves on purpose.

| Case | Fault | What must hold |
|---|---|---|
| `backend-descriptors` | A probe backend lists every descriptor it inherited | No terminal reaches the backend, persistent or foreground |
| `stop-escalates` | The backend ignores `SIGTERM` | `keel stop` succeeds. The in-chain teardown records `SIGKILL` escalation. The receipt passes. The group is gone |
| `crash-orphan-leader` | The trusted runtime is `SIGKILL`ed. The backend keeps running | Status is `stale`. `keel recover` ends the group and records it. Status is `recovered` |
| `crash-orphan-member` | As above, but the leader exits and a member survives | Recovery ends the group without a live leader |
| `supervisor-killed` | `serve` is `SIGKILL`ed | The run sees the hangup, ends its backend, and seals. `keel stop` reports a supervisor gone without a receipt. `keel recover` removes its files |
| `early-error` | The renderer path is broken, so the run fails after its chain opens | The run fails. It opened one chain, sealed with stop reason `error`. Its own receipt passes. Status is `closed` with `receipt: verified after error` |

On Linux, the backend runs in bubblewrap's PID namespace with
`--die-with-parent`, so the orphan faults cannot occur. The two `crash-orphan`
cases check instead that nothing outlives the run. `stop-escalates`
expects a clean stop, because `SIGTERM` ends bubblewrap and the stubborn backend
with it.

The suite does not inject a failed audit write at teardown live, because on
macOS an append to an already-open chain survives both the immutable flag and a
full volume. The in-process test `broker_shutdown_propagates_durable_audit_failure`
covers it.
