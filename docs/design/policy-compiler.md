# Policy compiler

## Security boundary

The policy compiler is untrusted. A host model may propose a translation, but
no model runs in the live authorization path. Claude runs in `--bare` mode with
tools disabled, so project instructions, plugins, hooks, MCP servers, and
memory never enter the translation context. The compiler accepts only a closed
intermediate representation (IR). From that IR it produces a complete Cedar
bundle and a separate Rego oracle.

```text
policy text
  → tool-disabled model proposal
  → closed-IR validation
  → Cedar + Rego generation
  → generated scenarios
  → Cedar/Rego/Rust differential check
  → reviewable draft
  → explicit acceptance
  → independently pinned runtime bundle
```

Generated rules can only restrict behavior. Both `escalate` and `deny` compile
to Cedar `forbid`. A `deny:` rule ID tells the kernel that approval cannot
override the rule. Protected state and forbidden network ranges stay hardcoded
outside policy.

## Closed intermediate representation

A policy selects existing capabilities and defines up to 64 stateful rules.
Each rule selects one action, one effect, and predicates combined with logical
AND.

The closed capability vocabulary is:

- `push:branch`: ordinary branch push.
- `push:ref:refs/heads/PATTERN`: pushes limited to matching branches. This is
  the only way to admit a default-branch push.
- `pr:create`: pull-request creation. `pr:target:BRANCH` narrows it to one base
  branch.
- `github:read-private-issues`: authenticated reads of issues in the exact
  repository.
- `egress:HOST`: exact-host egress.
- `deny:force-push`: force-push denial.
- `workspace:public`: a declaration that the repository's committed content is
  public.
- `isolation:v8-sandboxed`: an explicit acceptance of the lower-assurance host
  V8 boundary. It never causes a fallback and never weakens the VM profiles.

Repository-scoped grants require an exact GitHub `owner/name`.

Actions are `read`, `write`, `push`, `run`, `commit`, `egress`,
`pull_request`, `publish`, `delete`, and `lift_floor`.

Predicates are:

- always
- provenance floor below a rank
- recent writes or distinct files at a threshold
- denials or escalations at a threshold
- registry contacted
- write target not created by this vertex
- source host outside operator-owned domains
- raw Git force update.

The compiler also validates exact executable and argument-role annotations. It
preserves them for review and for a mediated command channel. The current guest
shell is not host-mediated, so an annotation does not claim that Keel
intercepts arbitrary in-guest process execution.

## Verification

The compiler emits:

- the complete default schema
- the default Cedar policies plus generated restrictions
- a Rego implementation of generated restrictions
- safe baselines for all action classes
- a triggering scenario for every rule
- one near-miss scenario for every non-`always` condition
- independently computed expected violation IDs
- a verification report
- a runtime bundle hash and an outer artifact hash.

Acceptance regenerates and reverifies every derived field. It refuses blockers,
hash changes, Cedar warnings, Rego errors, missing rule coverage, generated
permits, and any Cedar, Rego, or Rust disagreement.

`keel policy compile` prints the acceptance command with the draft's hash. The
command `keel policy accept DRAFT.json --hash HASH --output POLICY.json`
requires that hash, which is the one in the review the operator read. It
refuses a draft whose hash differs (KSR-046). Acceptance records the hash in a
ledger under the state root (`accepted-policies`). A run refuses an artifact
that the ledger does not name (D43), because an artifact's own accepted status
is self-asserted.

Verification catches disagreement between the compiler and the engines over
the closed IR. It does not prove that the compiler interpreted the
natural-language intent correctly. The operator still reviews the exact
translation.

## Runtime loading

`keel mux --policy ACCEPTED.json` (or `keel run --policy`) verifies the
artifact and the current HTTPS GitHub origin. It materializes the exact bundle
in the private session directory and places the bundle's digest independently
in the run request. Trusted `keel-input` loads the bundle through
`keel-policy`. Before it starts the broker, `keel-policy` recomputes the digest
and performs strict Cedar validation.

The bundle is immutable for that runtime. To continue a session, select the
accepted policy again so that the run request carries the expected digest
again.
