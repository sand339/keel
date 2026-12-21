# Keel roadmap

This roadmap lists future work only. [Architecture](ARCHITECTURE.md) describes what is built. The decision log and Git hold its history. The order of the sections expresses dependency and security priority, not a delivery date.

## Security evaluation and reproducible evidence

The goal is to turn the test suite into a publishable evaluation of Keel's claims.

Built so far:

- A claims ledger ties every threat-model objective to a positive and a negative test, and CI checks it (D96). `ci/check_claims.py` prints each known gap on every run.
- A scripted attacker (`keel run shell`) runs thirteen adversarial cases from `ci/eval.py`, and CI's `linux-vm` job runs them on every push (see [end-to-end acceptance](E2E.md#adversarial-evaluation)). The cases cover confinement, network escape, sentinel misuse, audit tampering, credential scanning, approval binding, terminal forgery, destination confusion, loops and exhaustion, the provenance floor, gate flooding, the prompt cap, and a registry publish.
- Seeded, structure-aware randomized tests of the trusted parsers, 20,000 iterations per test by default (D103). They found the request-smuggling defect fixed in v0.1.1.
- A runner, `ci/evidence.py`, runs every scripted harness and `ci/measure.py` at one revision and writes an evidence bundle: platform, artifact digests, commands, raw results, and session chains (D125). Results for macOS arm64 and Linux x86_64 are in [evaluation results](EVALUATION.md). The measures are trusted-code size, dependency surface, startup time, proxied HTTPS overhead and throughput, and approval latency.

Remaining:

- Prompt-injection scenarios driven by a live model, not a scripted attacker.
- A differential test of the trusted HTTP parser against a second parser, and coverage-guided fuzzing, which needs a nightly toolchain.
- Relay throughput. On a fast link, HTTPS through Keel ran at about a third of the direct rate.
- Git relay throughput, a cold start after setup, and the overhead on model requests. None of these is measured yet.
- Negative tests for what Keel intentionally does not prevent.


Exit criteria:

- Each threat-model objective has at least one positive and one negative test.
- Results reproduce from a clean checkout.
- Every claim states its environment and limitations.

## Session review

Built as D116: `keel index` and `keel query`, tool calls as guest events, and the action-to-tool-call link in `keel export`. D127 added `keel report --html`, which writes a session as one static page. Remaining: the exit criteria below have unit tests but no end-to-end check on a live run yet, and hosts admitted outside the task envelope (the model endpoint) are still recorded only as hashes.

Keel records what crossed the boundary, and it can prove that the record was not edited. It does not record why the agent acted, and its reports answer fixed questions. Two additions would make a session easier to review. Neither adds trusted code, and neither reaches a decision.

- **A local index over sealed sessions.** A SQLite file built from authenticated audit chains and guest events, so that an operator can query across runs. The audit chain stays the source of truth, and the index can be deleted and rebuilt from it.
- **The agent's tool calls as guest claims.** The harness reports each tool call, and Keel writes it beside the guest's process events. `keel export` joins a tool call to the kernel actions that it caused. A tool call is a guest claim: unsigned, outside the audit chain, and marked `keel.trust = guest-claim`.

Keel does not store prompts or tool output in readable form. A tool call records its name and a bounded, redacted summary of its arguments.

Exit criteria:

- One query lists every host that any session contacted in a date range, without reading each session by hand.
- An exported trace shows which tool call led to a gated action.
- Removing the index or the tool-call events changes no decision and no audit verification result.

## Linux and VM tests in CI

On every push, CI now boots a Linux guest under KVM. It runs `keel setup` from the checkout, `keel doctor`, the end-to-end cases that call no model, the fault suite, and the adversarial evaluation. A weekly workflow (`live-e2e.yml`) runs every end-to-end case against the Anthropic API. It authenticates through workload identity federation, so the repository stores no model key (D128). CI boots no VM on macOS.

Remaining:

- A VM boot on macOS, which GitHub's hosted runners do not offer.

Exit criteria:

- A change that breaks Linux setup, boot, confinement, or teardown fails CI.
- Releases ship source and no host binaries (D122). Release 1.0 ships no guest images either (D129); a later release that ships them builds them in CI, not on a workstation.

## Guest patch gaps

A weekly workflow checks and refreshes the guest locks (D123). These gaps remain:

- Releases ship no guest images (D129), so a release tag stops setting up when Alpine drops a package version it pins. Shipping images needs a source offer for the kernel and Claude Code installed at setup rather than inside a published image.

- Advisories for artifacts outside the Alpine locks and Keel's `Cargo.lock` are not watched: Cloud Hypervisor, virtiofsd, Deno, Claude Code, `agent-browser`, and the xterm modules.
- The aarch64 refresh is not booted in CI.
- The guest kernel pin is refreshed by hand.

## Guest images built with Nix (after v1.0)

The guest image build reproduces on one machine, and across machines it is expected but not verified. Alpine's CDN also keeps only the current version of each package, so setup cannot rebuild an old tag. And each pinned artifact has its own fetch script and update steps ([pinned artifacts](ARTIFACTS.md)).

Nix pins every build input by hash, caches sources so an old tag still builds, and puts the whole guest in one `flake.lock`. It also makes a custom guest kernel config maintainable. That would compile out `io_uring`, `bpf`, `userfaultfd`, and module loading, which seccomp now blocks at runtime, so a guest kernel exploit has less to work with.

The costs are real. Nix adds trust in nixpkgs and in `cache.nixos.org`'s signing key, so release builds should disable substitutes. The guest is musl today, and a Nix guest probably means glibc builds of Claude Code and `agent-browser`, a recheck of the confinement preflight, and a larger image. macOS still needs a Linux builder in place of Docker.

The work is a timeboxed spike, not a migration:

1. Build the x86_64 root disk and initramfs with Nix, with the kernel unchanged.
2. Build the same commit on two machines, a macOS Linux builder and a Linux host, and compare the bytes.
3. Run `keel doctor`, the model-free E2E cases, and the adversarial evaluation against the image, and compare its size with the Alpine image.
4. If those pass, build the guest kernel with the features above compiled out, and rerun step 3.

Exit criteria:

- Two machines produce byte-identical guest images from one commit. If they do not, Keel keeps the Alpine build and the spike ends.
- The confinement preflight, the E2E cases, and the evaluation pass on the Nix image.
- An old release tag still builds its guest images after Alpine drops the versions it pins.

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

## Cross-cutting

- Guest images that CI builds and attests, attached to a release (D122 built the mechanism; D129 left them out of 1.0). Prebuilt and notarized host binaries are deferred past 1.0.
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
- Lower the provenance floor per turn. A 33-task simulation found no prompt it would remove (D105, `ci/usage_sim.py`).

## Proposing work

A design note may explore an idea without committing to it. To become roadmap work, a proposal states these things:

- The problem.
- Its effect on the trust boundary.
- Its dependencies and cost.
- Testable exit criteria.
- Its trusted-code impact.
- Its failure and rollback behavior.
