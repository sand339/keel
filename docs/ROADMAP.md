# Keel roadmap

This roadmap lists future work only. [Architecture](ARCHITECTURE.md) describes what is built. The decision log and Git hold its history. The order of the sections expresses dependency and security priority, not a delivery date.

## R2: security evaluation and reproducible evidence

The goal is to turn the test suite into a publishable evaluation of Keel's claims.

Built so far:

- A claims ledger ties every threat-model objective to a positive and a negative test, and CI checks it.
- A scripted attacker (`keel run shell`) runs four adversarial cases, and CI runs them on every push (see [end-to-end acceptance](E2E.md#adversarial-evaluation)).

Remaining:

- Adversarial scenarios for prompt injection, credential theft, destination confusion, replay, parser differentials, terminal forgery, provenance laundering, and audit tampering.
- Fuzzing for action parsers, relay framing, policy inputs, and audit verification.
- Measurements of trusted-code size, dependency surface, startup time, overhead, approval latency, and relay throughput, on macOS and Linux.
- Negative tests for what Keel intentionally does not prevent.
- A published source revision, platform, artifact hashes, commands, and raw results.


Exit criteria:

- Each threat-model objective has at least one positive and one negative test.
- Results reproduce from a clean checkout.
- Every claim states its environment and limitations.

## Enforce the action-centric verdicts

Keel records two kinds of verdict in shadow, so neither decides yet. One is task intent outside branch scopes. The other is the action-centric decision table. Promote them once real sessions show they help, and measure that with `keel report --axes`. Promotion needs three things:

- A run of real sessions, on both platforms, where the action-centric rules remove more prompts than they add.
- No added denial of an action that the operator would have approved.
- Each verdict switched on separately, with the rule it replaces retired.

Exit criteria:

- The README no longer lists shadow verdicts as a limitation.
- `keel report --axes` shows the measured prompt change for each switch.

## Linux and VM tests in CI

On every push, CI now boots a Linux guest under KVM. It runs `keel setup` from the checkout, `keel doctor`, the end-to-end cases that call no model, and the fault suite. Linux runs that call a model are still manual, and CI boots no VM on macOS.

Remaining:

- Release tarballs that CI builds, that a user with no toolchain installs, and that CI smoke-tests.
- Live model cases on a schedule, behind a credential that the repository holds.

Exit criteria:

- A change that breaks Linux setup, boot, confinement, or teardown fails CI.
- Every published tarball comes from CI, not from a workstation.

## Guest patch cadence

The guest's Chromium, Node, toolchains, and kernel are pinned. They get patched only when someone refreshes the lock by hand, and Alpine removes superseded versions from its CDN. In November 2026, a clean setup had been failing for weeks before the first CI run that performed one found it.

The work:

- A scheduled lock refresh for both architectures, rebuilt and run through the E2E suite.
- Security advisories watched for every pinned guest package and VMM binary.
- The guest kernel and images published with each release, so installs never depend on Alpine keeping an old version.

Exit criteria:

- A published advisory for a pinned component reaches a rebuilt release within a stated window.
- A fresh setup from any release tag still succeeds after Alpine moves on.

## Guided setup (`keel init`)

First use stalls on credentials, not on installing. Model keys are environment variables in every shell, and an authenticated push needs three hand-built variables per repository. `keel init` records where each credential comes from (Keychain, a credential process, or `gh`) without storing any secret. It derives the push scope from the workspace's `origin` at admission, and it ends with a short first session on the real trusted screen.

Built: the credential sources file and its checks, the push scope derived from `origin`, `keel init`, and the first session (see [Using Keel](USAGE.md#guided-setup)). Remaining:

- Doctor checks as structured results, with fixes that `init` can apply.
- Verifying a provider with one model request.
- GitHub Enterprise hosts.
- The timed clean-account runs in the exit criteria.


Exit criteria:

- A clean macOS account and a clean Ubuntu user go from a release download to a gated push in about ten minutes with no environment variables.
- The admission screen names every credential source and derived scope that a run uses.
- Keel refuses a sources file that is inside the workspace or writable by others.

## More harnesses

Only Claude Code runs in the guest. The boundary is meant to be agent-agnostic, and a second harness tests that claim.

- Add one more coding agent, such as Codex CLI or Gemini CLI. The trusted proxy brokers its provider, as it does for the existing ones.
- Show the same credential, egress, provenance, and audit guarantees with the same E2E cases.

Exit criteria:

- A second harness passes the E2E suite with no harness-specific trusted code.
- The README states which guarantees depend on the harness, if any.

## Proxy protocol coverage

The trusted proxy speaks HTTP/1.1 only and relays no WebSockets, so some tools and pages do not work.

- Relay WebSockets after the proxy judges the HTTP upgrade, and count the frames against the same budgets.
- Support HTTP/2 where a required endpoint needs it.

Exit criteria:

- The payload checks and audit records cover upgraded connections.
- The README limitation is removed or narrowed.

## Host V8 on Linux

The lower-assurance `v8-sandboxed` profile is macOS-only, and Linux refuses it. To support it, Keel needs a bubblewrap adapter for the Deno process, the same explicit `isolation:v8-sandboxed` grant, and the same conformance tests. The priority is low while `vm-v8` works on both platforms.

## Per-turn content provenance (dropped)

Keel measured this idea and dropped it (D105). A simulated run of 33 realistic tasks, including triage, security research, and pushes, raised 39 gates and no floor-only gate. Every push gated on the floor also fired `push-after-unowned-host`, and the pushes that touched a manifest also fired `kernel:gate-required`. A per-turn floor would therefore remove no prompt. The harness is `ci/usage_sim.py`. If the gate rules change, rerun it. See the [design note](design/guest-confinement-attribution-and-turn-provenance.md#80-w4a-and-w4b-a-declared-rank-floor-d79).

## Cross-cutting

- The first signed release (key-pair signing is built, D90), releases that CI builds and signs so the signer is a workflow and not a key, and notarized macOS binaries.
- A software bill of materials and dependency provenance.
- ARM64 Linux on real hardware. Today only a nested VM tests it.
- External audit witnessing and optional hardware-backed keys.
- Clearer policy-authoring diagnostics.
- Compatibility and migration rules for policy, audit, and admission formats.

## Non-goals

Keel does not aim to do the following:

- Judge whether an action is semantically or morally safe.
- Prevent all leakage through permitted output.
- Use containers as a substitute for a VM boundary.
- Silently fall back to a weaker isolation mode.
- Interpret natural language in the live authorization path.
- Add a plugin system inside the trusted computing base.
- Support multi-tenant or fleet operation. Keel is a local, single-operator boundary.

## Proposing work

A design note may explore an idea without committing to it. To become roadmap work, a proposal states these things:

- The problem.
- Its effect on the trust boundary.
- Its dependencies and cost.
- Testable exit criteria.
- Its trusted-code impact.
- Its failure and rollback behavior.
