# Contributing to Keel

Keel is a security-boundary project, so a locally correct change can still be architecturally unsafe. Every contribution must preserve the distinction between untrusted execution and trusted authorization.

Start with the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), and [usage guide](docs/USAGE.md).

## Before opening a change

For a small bug fix, a documentation correction, or a test improvement, open a pull request directly.

Open an issue or design discussion first when your proposal does any of these:

- Adds authority, credentials, networking, host access, or a new action class.
- Changes the boundary between the trusted crates and the untrusted crates.
- Adds a dependency to a trusted crate.
- Increases a trusted crate's line limit.
- Changes policy, provenance, approval, audit, or secret semantics.
- Adds an isolation backend or weakens an existing boundary.
- Changes a persistent policy, audit, admission, or session format.
- Implements a roadmap design that has migration or compatibility consequences.

Don't file public issues for suspected vulnerabilities. Follow [SECURITY.md](SECURITY.md).

## Development environment

Keel targets Apple silicon macOS and Ubuntu 24.04 or later with KVM. The
host V8 sandbox runs only on macOS.

On macOS, install:

- Xcode Command Line Tools.
- Docker Desktop, for guest-image setup.
- cpio, curl, git, gzip, Python 3, shasum, and tar.
- The Rust toolchain that `rust-toolchain.toml` pins.

On Ubuntu, install the same Rust toolchain and the KVM, Docker, bubblewrap, and
build requirements in the [README](README.md#requirements).

From the repository root, run:

~~~sh
cargo run -p keel-cli --bin keel -- setup
keel doctor
~~~

See [Using Keel](docs/USAGE.md) for provider credentials and runtime details. Never place real credentials in source, fixtures, screenshots, audit logs, or pull requests.

## Repository boundary

The source tree separates trusted crates from untrusted crates on purpose:

~~~text
crates/
  trusted/
    keel-audit
    keel-input
    keel-kernel
    keel-policy
    keel-provenance
    keel-secrets
  untrusted/
    keel-cli
    keel-compile
    keel-conn
    keel-gitd
    keel-isolate
    keel-mcp
    keel-render
~~~

"Untrusted" does not mean low quality. It means that a buggy or compromised component must not be able to grant itself a protected effect.

## Security architecture rules

Your contribution must preserve these rules:

1. **Only trusted code grants authority.** Launchers, renderers, relays, harnesses, guests, and policy translators can request or transport an action. They never decide it.
2. **Untrusted facts are asserted, not trusted.** The kernel reconstructs principal, provenance, session, budget, and other authority-bearing facts.
3. **Structural denials run before discretionary authorization.** Policy and operator approval must not override a malformed or categorically forbidden action.
4. **The live authorization path does not call a model.** Model-assisted policy translation stays outside the trusted computing base.
5. **Credentials remain host-owned.** Workloads receive handles or sentinels. Trusted code binds secret use to the authorized destination and operation.
6. **Normal terminal output is not trusted input.** Approval authority stays behind secure attention and an action-bound, single-use decision.
7. **A live provenance floor rises only through an explicit operator lift.** Compaction and relay behavior must not silently reset influence. A new or continued broker starts fail closed at rank 0. It must never import authority from unsigned continuation state.
8. **No silent isolation downgrade.** If a microVM fails to start, Keel must not fall back to the host sandbox.
9. **Fail closed on ambiguity and partial state.** Unknown actions, fields, versions, outcomes, and missing enforcement state must not create authority.
10. **Security-relevant decisions are auditable.** New protected effects need structured events and verification coverage.

If you propose an exception, explain it in the pull request and update the architecture and threat model. Discuss an exception that changes the security thesis before you implement it.

## Trusted computing base budget

CI holds each of the six trusted crates to a per-crate line limit in [`ci/check_invariants.py`](ci/check_invariants.py) (invariant I1). The limit only goes down unless a change raises it. CI also checks dependency direction and allowlists. A change that grows a trusted crate past its limit fails CI until the same change raises the number. The trusted total is about 20,300 lines, held under a hard ceiling of 30,000 lines. CI fails when the crates total more than the ceiling, or when the limits sum to more than the ceiling. Moving the ceiling takes a recorded decision.

When you change trusted code:

- Keep the change as small and explicit as possible.
- Don't move convenience code or protocol code into the trusted boundary.
- Prefer closed enums and bounded inputs over extensible strings.
- Document new authority and failure states.
- Add negative tests for bypass, replay, malformed input, and partial failure.
- When you raise a line limit, say in the commit message what the new trusted lines buy.

The line limit keeps the trusted code reviewable. It is not a security proof.

## Coding expectations

- Forbid unsafe Rust in trusted crates.
- Pin dependencies as the workspace policy requires.
- Don't add hidden network access, dynamic code loading, or ambient credentials.
- Keep platform-specific behavior explicit.
- Keep parsing deterministic and bounded at security boundaries.
- Use typed errors and fail-closed defaults.
- Keep unrelated refactors out of security-sensitive pull requests.
- Comment invariants and non-obvious security reasoning. Don't comment syntax.

Format with `cargo fmt` and fix the relevant Clippy warnings.

## Tests

Before you open a pull request, run the standard checks:

~~~sh
./ci/phase0.sh    # fmt, clippy, tests, invariants, pre-push guard test, cargo-deny
~~~

Add focused tests that fit the change:

- Unit tests for normal and malformed inputs.
- Integration tests that cross the boundary between the trusted crates and the untrusted crates.
- Negative tests that prove a denied action stays denied.
- Replay and state-transition tests for approvals and sessions.
- Audit verification tests for new security events.
- xterm-headless renderer tests for split sequences, canonical snapshots,
  terminal replies, approval overlays, modes, and resizing.
- Tests on both V8 profiles when the behavior should be portable.

A test that needs a live provider must be opt-in and must not expose credentials. It should record enough environment information to interpret the result.

## Documentation

When behavior changes, update the documentation in the same pull request:

- `README.md` covers the public product surface and the quick start.
- `docs/USAGE.md` covers operator-visible commands and troubleshooting.
- `docs/ARCHITECTURE.md` covers components, trust boundaries, and implemented behavior.
- `docs/THREAT-MODEL.md` covers assumptions, guarantees, attacks, and residual risk.
- `docs/ROADMAP.md` covers unfinished work only.
- `docs/design/` holds detailed proposals and design reasoning.

Mark each design note as implemented, planned, or exploratory. Don't describe planned behavior as a current guarantee.

## Pull requests

A useful pull request includes:

- The problem and the intended outcome.
- The affected trust boundary.
- A summary of the implementation.
- The tests you ran and their results.
- New dependencies and trusted-code growth.
- Compatibility and migration impact.
- Documentation changes.
- Known limitations and follow-up work.

Keep commits reviewable. Don't mix generated artifacts, unrelated formatting, or local runtime state into the change.

## Review priorities

Reviewers check these in order of priority:

1. Authority and trust-boundary changes.
2. Fail-closed behavior and state transitions.
3. Credential and destination binding.
4. Policy and provenance consequences.
5. Audit completeness.
6. Negative and adversarial tests.
7. Compatibility and operator clarity.
8. Code quality and performance.

A security-critical change can need more review even when the test suite passes.

## License

When you submit a contribution, you agree to license it under the repository's [Apache License 2.0](LICENSE). The exception is material that you explicitly mark as one you are not authorized to contribute.
