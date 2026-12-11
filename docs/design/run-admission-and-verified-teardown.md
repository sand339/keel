# Run admission and verified teardown

**Status: implemented.** The slices below describe admission manifests (D57),
in-chain teardown (D73), the supervisor receipt and two-stage stop (D74), crash
recovery (D75), the idle timeout and recovery on use (D76), and fault injection
(D77). Roadmap R1 then finished the rest, as the
[R1 slice](#r1-slice-every-run-receipted-and-bound) describes: receipts for
every run, relay and approval checks, credential wiping, booting the hashed
image copies, and the opt-in reaper. That slice also lists what Keel does not
claim.

This hardening phase gives every VM boot a complete, immutable identity. It
also makes `keel stop` return only after Keel has checked the observable
teardown postconditions. The phase strengthens lifecycle evidence. It does not
claim hardware measured boot or proof that physical memory has been erased.

## Goals

1. Bind every authority-bearing input before VM creation.
2. Refuse a run when any admitted input changes or cannot be verified.
3. Shut down the complete run process group and the trusted broker.
4. Return a durable teardown receipt that describes every checked
   postcondition.
5. Keep the intended evidence, such as audit and provenance history, and delete
   the transient control and credential material.

## Run admission

Keel constructs a versioned admission manifest that contains:

- the run ID and the continuation parent, when one applies
- the SHA-256 digests of the Linux kernel and the guest initramfs
- the digests of the accepted policy artifact and the materialized policy
  bundle
- the canonical GitHub repository identity and the canonical worktree root
- the normalized capability set
- the selected isolation profile and its pinned VM image or V8 engine digest
- the credential provider and the exact host, method, and path scope, without
  secrets
- the harness, model provider, provenance mode, CPU count, and
  connection-reuse mode
- the exact cumulative model token ceiling (D104 removed the micro-US-dollar ceiling).

The trusted runtime validates and canonicalizes these fields and hashes the
canonical manifest. It then writes `kernel.run-admitted` to the authenticated
audit chain before it spawns the runtime backend. Admission fails closed if a
field is missing, disagrees with trusted configuration, or changes between
validation and handoff.

The implementation opens or copies the boot artifacts into a private immutable
staging directory before it hashes them. It keeps those exact objects until the
VMM has started. If it hashed a path and reopened the path later, a
time-of-check to time-of-use gap would open.

Admission gives a strong local claim: the trusted runtime authorized specific
bytes and specific authority for one run. It does not prove that a malicious
VMM booted those bytes. That stronger claim requires measured boot or
hardware-backed guest attestation, which is a separate research project.

## v1 slice: admission manifest and session status

The first increment builds only the admission manifest and an untrusted session
status. Later slices add the teardown receipt, the two-stage stop, the resource
registry, crash-recovery cleanup, and private staging of boot artifacts.

**Why first.** The shadow reports (`keel report --axes` and `--context`) are
the evidence for promoting verdicts to enforcement. Without a manifest, an
audit chain does not say which guest image, kernel, policy, provider, price, or
capability set produced it. Sessions then blend together across those changes.
The provenance design also places W2–W4 enforcement after this binding.

### Event

`kernel.run-admitted` follows only the broker's startup enforcement state and
precedes every action. The broker writes it after trusted admission, including
any operator-admitted summary, and before `keel-input-runtime` spawns the
untrusted runtime. No VM process exists before the record is durable. The
record carries `manifest`, which is canonical JSON (sorted keys, no whitespace,
`"version": 1`), and `manifest_sha256`. A hashing or write failure refuses the
run.

### Fields

| Group | Field | Source |
|---|---|---|
| Identity | `run_id`, `keel_build` (crate version) | The session ID and the compile time. A continued session keeps its ID and starts a new chain. |
| Components and boot artifacts (SHA-256) | `trusted_runtime`, `runtime`, `kernel`, `initramfs`, `rootfs` (D61), `vz_backend` or `v8_runtime` and `v8_sdk`, `renderer`, and `kernel_release` | The paths that `keel-input-runtime` already selects. The Git relay is part of the VZ backend. |
| Policy | `policy_bundle`, `extraction_schemas` (D83) | `policy_bundle_hash` and the pinned schema bundle hash. |
| Workspace | `root` (canonical), `head` (commit or `unborn`), `git_control` (existing digest), `origin` (credential host and path), `dirty`, `declared_rank` (D80), `lockfile_pins` (D85) | The worktree at admission. |
| Authority | `capabilities` (normalized), `egress_hosts`, `credential_scopes` (host, methods, path prefix, and sentinel name, never the secret) | The runtime intent and the credential vault. |
| Model | `provider` (`anthropic`, `bedrock`, `openrouter`), `host`, `region`, `model`, `token_ceiling` (D104 removed `tariff` and `microusd_ceiling`) | The trusted provider selection and budget. |
| Run shape | `harness`, `isolation`, `cpus`, `memory_gib`, `provenance_mode`, `starting_floor`, `connection_reuse`, `mux`, `record_targets` (D69), `ephemeral_workspace` (D70), `profile` and `scope` (D58, D67) | The runtime request and intent. |
| Admission | `admitted_by` (`trusted-terminal` or `not-required`), `summary_sha256` (the SHA-256 of the exact summary admitted) | Trusted input. |

The manifest excludes secrets of any kind, the price list behind a snapshot,
environment dumps, and any guest state.

### Limits

- Boot-artifact digests are evidence, not enforcement. The untrusted VZ backend
  reads the files itself. In v1 the runtime hashes at admission without a
  private staging copy, because the threat model trusts the host OS. R1 closed
  this gap: the launcher hashes and boots private copies. See the
  [R1 slice](#r1-slice-every-run-receipted-and-bound).
- `head` and `dirty` describe the workspace at admission. They do not describe
  later changes.

### Untrusted consumers

- `keel status SESSION` reports `closed` (sealed), `active` (unsealed, with its
  trusted runtime alive), or `interrupted` (unsealed, with the runtime gone).
  Each report includes a manifest summary. The v4 slice splits `interrupted`
  into `stale`, `recovered`, and `recovered-unclean`.
- `keel report --axes` and `--context` print the manifest summary (harness,
  model, provider, kernel release, and policy bundle) for each session. The
  reports do not yet split totals by group.

### Tests

- Canonical serialization is byte-stable.
- The existing redactor finds no configured credential in any manifest.
- Each provider fills `provider` correctly (D104 removed `tariff`).
- In a real run, `kernel.run-admitted` precedes every other runtime record.
- A refused admission writes no manifest.
- Status classifies a sealed chain, a dead writer, and a live process that is
  not the trusted runtime.

### Cost

The slice adds 249 trusted lines (D57). Input takes 184, secrets takes 34
(credential scopes and the tariff source), kernel takes 20, and audit takes 11.
Status and report summaries are untrusted.

## v2 slice: in-chain teardown for one run

The second increment makes one runtime process clean up everything it created,
verify each postcondition, and record the result as `kernel.run-teardown`
inside the authenticated chain, immediately before the seal. Later slices add
the serve-side two-stage stop, crash recovery, and the fault-injection suite.

### Defects it closes

- The untrusted backend runs in its own process group (`process_group(0)` in
  `keel-input-runtime`). A forced stop that signals only the trusted runtime's
  group therefore leaves `keel-runtime`, the VMM or `deno`, and Git running.
  The graceful path sends `SIGTERM` to the backend group but never escalates.
- An error between creating the run scratch directory and spawning the backend
  leaves the directory behind. A refused admission is one such error. An error
  after the spawn also leaves the backend running, because dropping a `Child`
  does not kill it.
- The runtime saves `floor.json` after the seal, so the chain cannot attest it.

### Resource registry

One trusted guard, created at the start of `spawn_runtime`, registers each
resource as the runtime creates it. The registered resources are the backend
process group, the renderer, the run scratch directory, the kernel broker
directory and socket, and the V8 proxy listener. The scratch directory contains
the VM or V8 control directory, `ca.pem`, `launch`, and the Git mirror. The
guard is the only cleanup path. On the normal path and on drop, it signals the
backend group with `SIGTERM`. It escalates to `SIGKILL` after a bounded
deadline, reaps the processes, removes the paths, and checks that:

- no group member remains (`killpg(pgid, 0)` reports `ESRCH`)
- each removed path is absent (`symlink_metadata` reports `NotFound`)
- the listener is closed.

### Event

The broker loop writes `kernel.run-teardown` after the shutdown enforcement
state and before `audit.sealed`. It receives the record through
`shutdown_with_teardown`, beside the Git-control boundary. The record carries:

- `admission_sha256`
- `stop_reason` (`exited`, `shutdown`, or `error`)
- whether the stop needed escalation
- one `check.N.KIND` field per resource, which is `ok` or the unmet
  postcondition followed by a secret-free identifier
- an overall `ok`.

The broker adds a check for its own socket and directory. It removes them once
no client can connect. When a runtime-side check fails, the run exits nonzero
and names the postcondition (D71–D73).

The runtime still saves `floor.json` after the seal. Moving the save earlier
would mean reading session facts before the broker has closed its pushes and
reservations.

### Consumers

- `keel status` prints a `teardown:` line and adds `closed-unclean`, which
  means sealed with a teardown `ok` of false. A chain without the record
  reports `not recorded`. An early-error exit that seals the chain produces
  such a chain. Verification does not reject it, because that exit is not
  tampering.
- `keel report` prints the teardown outcome beside the manifest summary.

### Limits

- The event does not cover facts established after the seal, including all
  serve-side cleanup (attach socket, pid file, request file, and `attach.exit`).
  The [v3 slice](#v3-slice-supervisor-receipt-and-two-stage-stop) adds a receipt
  bound to the sealed chain tip.
- Virtualization.framework may host the guest in a launchd-managed XPC service
  outside every Keel process group. Until a spike confirms otherwise, the event
  reports the VM as stopped through the framework API. It does not report an
  absent process.

### Tests

- Normal VZ and V8 runs end with a passing teardown event that checks every
  registered resource.
- A backend that ignores `SIGTERM` records escalation and leaves no group
  member.
- A refusal after the scratch directory exists leaves no directory. An error
  injected after the spawn leaves no backend process.
- An unremovable path yields a nonzero exit, the named postcondition, and a
  failing event.
- The audit chain binds the record to the admission digest and places it before
  the seal. An unmet postcondition yields `ok` false.
- The redactor finds no configured credential in the event.

### Cost

The estimate is 250–320 trusted lines. `keel-input` takes about 200 (registry
and checks), `keel-kernel` takes about 40 (event plumbing), and `keel-audit`
takes about 20 (sink and verification rule). Status and report changes are
untrusted.

## v3 slice: supervisor receipt and two-stage stop

**Status: implemented (D74).** The persistent session supervisor
(`keel-input-runtime serve`) now owns the facts established after the seal and
records them in a signed receipt. `keel stop` returns only once that receipt is
durable.

### Key anchoring

The chain's run key never leaves the run process, so the supervisor cannot sign
with it. Instead, `serve` generates its own Ed25519 key, holds it only in
memory, and passes the public half to the run it spawns. The run records that
half as `supervisor_key` in `kernel.run-teardown`, inside the authenticated
chain. A receipt therefore verifies only under the key that its own sealed
chain names.

### Protocol

1. `STOP` makes `serve` send the cooperative shutdown control and reply
   `STOPPING`. It holds the connection and accepts no further clients.
2. When the run exits, or when the run is terminated after 5 s, `serve` closes
   its listener. It ends whatever remains of the runtime's process group
   (`SIGTERM`, then `SIGKILL`), removes the attach socket, pid file, and request
   file, and checks that each is gone.
3. It locates the run's chain, which is named for the runtime pid and written
   after the spawn. It requires the chain to be sealed with a teardown record
   that names this supervisor. It records the seal's record digest as
   `chain_tip`.
4. It records the SHA-256 of each file that Keel keeps on purpose
   (`attach.exit` and `floor.json`) and signs the receipt. It writes
   `AUDIT.receipt.json` beside the chain, with `fsync` of the file and the
   directory, and replies `STOPPED AUDIT.receipt.json`.
5. `keel stop` reads the receipt, names every unmet check, and exits nonzero if
   any check is unmet. If you repeat the command after the session has gone, it
   reports the latest receipt.

A run that exits on its own writes a receipt by the same path, with
`stop_reason` `exited`.

### Consumers

`keel status` verifies the receipt beside the chain against `supervisor_key` and
the verified seal, and prints a `receipt:` line. A receipt that does not verify,
or that names another chain, is an error, as an edited chain is. A sealed chain
is `closed-unclean` in either of two cases. Its receipt has an unmet check. Or
its `floor.json` or `attach.exit` no longer matches the recorded digest. This
gives `floor.json` the attestation that the v2 slice could not.

### Limits

- The receipt's trust is the chain's trust. It is local tamper evidence, not
  attestation. Anyone who can replace the chain, its key file, and the receipt
  together can forge all three.
- `KEEL_SUPERVISOR_KEY` is honoured only with `KEEL_INPUT_SOURCE` set to
  `trusted-supervisor`. The untrusted CLI could set both variables on a direct
  `run`. A forged key can only vouch for serve-side files.
- A supervisor that crashes or is killed writes no receipt. `keel stop` reports
  a stale socket as a supervisor that is gone without one. Crash recovery
  remains the next slice. (The v4 slice built it.)
- The receipt does not yet record deny-pending-approval at stop, secret
  zeroization, or connection-pool checks. (R1 added them.)

## v4 slice: in-chain resources and crash recovery

**Status: implemented (D75).**

### Registration

The run records each host resource in the authenticated chain as
`kernel.run-resource` (`kind`, `detail`) before the backend can act on it. The
resources are the broker's private directory, the run scratch directory, and the
backend's process group. Keel `fsync`s audit records as it writes them, so the
records survive a `SIGKILL` of the run. If the run cannot write the record for a
resource, it refuses to continue, and the D71 guard releases the resource.

### Recovery

`keel recover SESSION` runs trusted `keel-input-runtime recover`. The command
acts on each chain in the session directory that meets three conditions. The
chain is unsealed. Its writer, which is the pid in its file name, is not a live
`keel-input-runtime`. And it has no recovery record. For each such chain, the
command reads the authenticated prefix and releases each recorded resource:

- It removes a directory only if the directory is in the expected temporary root
  and is named for that run's pid (`keel-runtime-PID-…`, `keel-kernel-PID-…`).
  Otherwise it reports the directory and does not remove it. Since KSR-053 the
  expected root is the canonical path that the chain recorded. Recovery accepts
  the directory when it has the run's naming and is a private directory of this
  user, or when it is already gone.
- It ends a process group only if every member is a Keel backend component and
  a live leader started before the run recorded the group. The components are
  `sandbox-exec`, `keel-runtime`, `keel-vz-spike`, `deno`, `git`, `git-*`, and
  `keel-extract`. On Linux they are `bwrap`, `keel-runtime`, `keel-ch`,
  `cloud-hypervisor`, `virtiofsd`, `git`, and `keel-extract`. A group whose
  leader is gone cannot have been reused while members remain. Recovery ends
  such a group with `SIGTERM`, then `SIGKILL`, and checks that the group is
  empty. If the process table is unreadable, recovery refuses and sends no
  signal.

The command writes `AUDIT.recovery.json` with `fsync`. The file holds the chain,
the authenticated record count, the recovery time, one check per resource, and
`ok`. The command never touches the chain. If `attach.pid` names a supervisor
that is gone, the command also removes the attach socket and pid file and
records `attach-PID.recovery.json`.

### Consumers

`keel status` reports an unsealed chain whose writer is gone as `stale` until
recovery has run. It then reports `recovered` or `recovered-unclean`, with a
`recovery:` line. `keel doctor` warns of stale sessions and names the command to
run.

### Limits

- The recovery record is unsigned, because no key that the chain names outlives
  the crash. It describes what recovery observed and when. It does not describe
  the state at the crash.
- Keel does not record a backend that was spawned but killed before its record
  was written. The window is one `spawn` return. KSR-054 closed it: the backend
  starts behind a gate that opens only once its process group is in the chain.
- Virtualization.framework may keep the VM in an XPC service outside the
  recorded group (see the v2 limits).
- Recovery runs only when you invoke it, and `keel run` does not yet reconcile
  at start. (The v5 slice's recovery on use supersedes this.)
- Recovery does not remove run request files, because one may belong to a
  session that is starting concurrently.

## v5 slice: idle timeout and recovery on use

**Status: implemented (D76). The opt-in reaper followed in R1.** A session
can be stale in two ways that need different answers. It can have crashed and
left resources behind, or it can be alive with nobody attending it. The second
case holds a VM and live credentials, so it is the larger risk.

### Idle timeout

`serve` stops a session that is detached and has produced no output for its idle
limit. It uses the same cooperative shutdown as `STOP`, so the run seals and the
receipt records `stop_reason` `idle`. A pending approval with no one attached
counts as idle, because the agent is blocked on a person. The limit defaults to
12 hours. `keel run --idle-timeout HOURS` (0 to 720, where 0 disables the limit)
reaches `serve` as `KEEL_IDLE_TIMEOUT_SECS`. A malformed value keeps the default
and does not disable the limit. The setting is untrusted input, but it can only
end a session sooner.

### Recovery on use

There is no daemon. `keel run` and `keel attach` first recover every stale
session whose chain has not changed for a grace period. The grace period is 15
minutes, set by `KEEL_RECOVERY_GRACE_MINUTES`, and `KEEL_AUTO_RECOVER=off`
disables the recovery. The commands report one line and never block. The grace
period exists only to keep a fresh crash's scratch directory for inspection.
Recovery's own checks, not the timer, make recovery safe. A cheap pre-filter
skips chains that are recovered, receipted, sealed (by their last line), or
recently written. Keel authenticates only the remaining chains in full. On 217
session directories, a warm pass takes about 80 ms. `keel recover --all` runs
the same pass with no grace period. `keel status` and `keel doctor` only
report.

### Opt-in reaper (built in R1)

On a host where you do not use Keel for days, an orphaned backend would survive
until the next command. `keel setup --install-reaper` installs a launchd agent
on macOS, or a systemd user timer on Linux, that runs `keel recover --all`
hourly. The command changes host configuration, so it is opt-in and was not part
of this slice.

### Fault injection (D77)

`ci/faults.py` runs the trusted runtime in front of a fake backend that
misbehaves on purpose. Its first runs found three defects. D77 fixed all three:

- **The supervisor's pty reached the backend.** `openpty` returns descriptors
  without close-on-exec. The run, and through it the untrusted backend,
  inherited both ends of the persistent supervisor's terminal and could write to
  them from inside the sandbox. The master is the trusted operator-input path,
  and the slave is the operator's screen. Now `serve` marks both close-on-exec.
  The trusted runtime also refuses to start while it holds any inherited
  terminal-class descriptor, because trusted code cannot mark a raw inherited
  descriptor itself without `unsafe`.
- **A cooperative stop never escalated.** On the shutdown control or a forwarded
  signal, the run sent `SIGTERM` to the backend group and waited for the backend
  indefinitely. A backend that ignored the signal outlived the run when `serve`
  killed the run's own group. Now each stop request escalates to `SIGKILL` after
  the same 2 s grace that teardown uses, and the in-chain teardown records the
  escalation. A forced stop in `serve` also runs recovery on the chain before it
  writes its receipt.
- **A run outlived its supervisor.** With the master leaked, a dead `serve`
  never produced a hangup. The run kept going unattended, reported `active`, and
  could be neither stopped nor recovered. With the master closed, the run now
  treats end-of-input on its terminal as a hangup and stops in order.

### Not done

Keel never deletes session directories automatically. Chains are evidence, and
pruning them is a retention decision for the operator.

## R1 slice: every run receipted and bound

- **Every run ends with a receipt.** A `RunSession` guard owns the broker and
  the run's resources from the broker's start. On every exit, including early
  errors, the guard releases the resources and seals the chain with a teardown
  record. The stop reason is `error` on an early error. For a run that no
  `serve` supervises, the guard also signs its own receipt. It uses a key held
  only in memory, and the teardown record names the key's public half.
- **Relays, pools, and approvals.** The broker joins every client thread before
  it seals. Each thread owns its guest relay and any upstream connection it
  reuses. The teardown record names how many were open at stop
  (`relay-sessions`) and whether the broker denied a pending approval
  (`pending-approval`).
- **Credentials are wiped.** Beyond `SecretBytes`, Keel wipes each forwarded
  request with its credential or session token injected. It also wipes every
  intermediate buffer of the injection, the session token's copies in signing,
  the credential-process and `gh` output, and the redactor's copies.
- **The hashed images are the booted images.** The launcher copies the kernel,
  initramfs, and root disk into a private run directory, hashes the copies for
  the manifest, and boots those copies. The directory is a recorded resource.
  Teardown removes it, and recovery releases it.
- **Opt-in reaper.** `keel setup --install-reaper` runs `keel recover --all`
  hourly through launchd or a systemd user timer.
- **A killed runtime's VM stops with it (D89).** On macOS, `keel-runtime`
  polls its parent every 250 ms. Once the trusted runtime is gone, it kills the
  backend, which is the VZ VM or the host V8's Deno. On Linux, bubblewrap's
  `--die-with-parent` already ended the backend. Recovery still releases
  whatever a crash leaves behind.

Limits:

- A process of the same user can race the private image copy. On ext4 the copy
  costs about 2 s and 700 MB per run. Where copy-on-write is available, the copy
  is free.
- Keel does not wipe the process environment block or `ring`'s derived signing
  keys. Wiping the first needs `unsafe`, and the second lives inside `ring`'s
  types.
- A crashed supervisor still writes no receipt, and recovery records stay
  unsigned.
- The receipt is local tamper evidence, not attestation.

## Verified teardown

The v3 slice implements the two-stage protocol and the receipt below for
persistent sessions. R1 recorded the remaining supervisor duties (denying a
pending approval, relays and connection pools, and zeroization) and gave every
run a receipt. The list keeps the original requirements.

`keel stop RUN` is a two-stage protocol:

1. `STOPPING` acknowledges that the trusted supervisor accepted the request.
2. `STOPPED` is returned only after the teardown checks pass and the receipt is
   durable.

The supervisor must:

- deny any pending approval and stop accepting new actions
- close the kernel broker and durably finish the audit chain
- terminate the VM and its complete process group, and escalate from `SIGTERM`
  to `SIGKILL` after a bounded deadline
- verify that every recorded process has exited
- remove the attach, broker, relay, and temporary sockets, and verify that they
  are absent
- remove VM control directories, temporary CA files, request files, and
  credential-process output
- drop proxy connection pools and verify that no run-owned process remains to
  hold a connection
- zeroize Keel-owned secret buffers before their owners exit
- retain only the documented durable state: authenticated audits, audit keys,
  accepted policy metadata, provenance history, and the teardown receipt.

The receipt identifies the admission digest, run ID, stop reason, timestamps,
termination escalation, each checked resource, the retained files, and the final
success or failure. `keel stop` must exit nonzero if it cannot establish a
required postcondition. If you repeat the command, it should return the existing
valid receipt or complete the interrupted cleanup.

## Crash recovery

The [v4 slice](#v4-slice-in-chain-resources-and-crash-recovery) implements the
first form of this section.

Normal shutdown is not enough, because the host or the supervisor can crash.
Startup and `keel doctor` should detect session directories that have no live
supervisor and no successful teardown receipt. A recovery command can remove the
recorded transient resources and append a recovery receipt. It must never
rewrite the earlier audit chain, and it must never claim that the cleanup it did
not observe happened at the original crash time.

## Implementation stages

The v1–v3 slices implement stages 1, 2, 3, and 5. The v1 slice implements stage
4 for the audit event, and R1 implements it for the private image copies. The v4
slice implements stage 6, and the v5 slice runs it automatically. Stage 7 is
implemented for backend hangs, ignored signals, and crashed runs (`ci/faults.py`,
D77). The suite does not inject the other faults that stage 7 lists.

1. Define canonical admission and teardown receipt schemas.
2. Add an explicit run resource registry owned by the supervisor.
3. Move runtime control directories under that registry and make cleanup
   guard-based on every error path.
4. Add trusted admission validation and the pre-boot audit event.
5. Change the stop protocol to wait for verified completion.
6. Add stale-session detection and recovery.
7. Add fault-injection tests for backend hangs, leaked sockets, failed audit
   flushes, changed images, changed repositories, and mismatched credential
   scope.

## Acceptance criteria

- Mutating any admitted field before boot refuses the run.
- Changing a boot artifact after hashing cannot alter the object handed to the
  VMM.
- No VM process is created before `kernel.run-admitted` is durable.
- `keel stop` does not report success while a recorded process, socket,
  connection owner, or transient control directory remains.
- A failed cleanup produces a nonzero exit and names the unmet postcondition.
- Secrets never appear in either the manifest or the receipt.
- Admission and teardown events verify as part of the existing authenticated
  audit chain.
- The full lifecycle passes repeated start and stop, forced-kill, and
  host-crash recovery tests.

## Scope and TCB budget

The pragmatic implementation is expected to add roughly 700–1,200 first-party
lines across trusted validation, untrusted orchestration, schemas, and tests.
This proposal predated D39. Since D65, Keel holds each trusted crate to a line
limit with no aggregate ceiling. Trusted growth raises a crate's limit with a
stated reason and must not move silently.
