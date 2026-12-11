# Action-centric provenance, guest confinement, and process attribution

Status: W1 to W6 are all on `main`, as the table below states. Sections marked **Implemented** describe current behavior. Everything else is proposal. To judge a security claim about Keel, read the source, the tests, and the [threat model](../THREAT-MODEL.md).

| Workstream | State |
|---|---|
| W1 intent envelopes | **Implemented (shadow)**, D45: the kernel stamps and audits a verdict on every action, and enforces branch scopes |
| W2 payload provenance | **Implemented and enforced** (D81): egress and push confidentiality, and push-content integrity on a push the kernel derives from its own bytes. Shadow increments: D47 and D52 |
| W3 quarantine extraction | **Implemented** (D82, D83): schema-bounded extraction through a sandboxed, credential-free helper that the kernel binds and validates |
| W4a declared-rank floor | **Implemented**, D80: `workspace:own` at trusted admission starts the floor at 2 from a clean clone of the accepted `HEAD` |
| W4b lockfile inheritance | **Implemented**, D85: a fetched tarball whose SHA-512 the accepted `package-lock.json` pins keeps rank 2, and the kernel holds it back until it is hashed |
| W4 per-turn context provenance | **Digest log implemented (shadow)**, D54. Ranking, operator matching, and turn binding are **dropped** (D105): measured against the W4a baseline (D79), they would remove no gate |
| W5 guest confinement | **Implemented** (Landlock file rules, and ABI 6 signal and abstract-socket scoping on the 6.12 guest kernel), D46, D53 |
| W6 process attribution | **Implemented** for Git, egress, and MCP channels, D51, D55 |

## 1. Decision

Keel replaces its single agent-level trust floor with a per-action judgment on three axes:

1. **Intent:** did the operator ask for this action?
2. **Data flow:** what does the effect carry, and where does it go?
3. **Control influence:** could low-integrity content have steered the decision?

Intent and data flow become the primary inputs to authorization, because Keel can compute both soundly from facts it already owns: the admitted task and the bytes that cross its trusted relays. Control influence, which is today's floor, stays as the third axis. Per-turn content provenance refines it, but only after shadow measurement shows that it helps. Untrusted content regains integrity through schema-bounded quarantine extraction, so Keel no longer relies on operator floor lifts alone.

Two guest-side workstreams make the attribution half of this sound. One adds a second confinement layer inside the guest. The other attributes every mediated request to a process.

**Revision, D79: make the ranks meaningful before making the floor precise.** In a coding agent, the answer to "who influenced this decision" is almost always "something untrusted", because the workspace starts at rank 0 and the guest reads it directly. Per-turn tracking (W4) is a large amount of machinery to rescue that answer. The revision changes the order and the emphasis:

1. **W4a, a declared-rank floor.** The operator declares the workspace rank at trusted admission, bound to the `HEAD` that the operator accepts (§8.0). Reading one's own repository no longer pins the floor to 0. The floor drops only on broker-delivered external content.
2. **Payload checks carry the security weight.** W2's flow and integrity checks look only at the effect's own bytes, so they need no turn table and no timing-based binding. They move to enforcement once trusted code derives the push diff (§6.2).
3. **Restart replaces W4's taint decay.** A new run starts at the declared rank, subject to `HEAD` re-acceptance. The operator carries context forward in a note that the operator writes.
4. **W3 becomes how the agent reads untrusted input without dropping the floor.** Without it, the first raw issue read ends the session's high rank.
5. **W4 is measured against this baseline,** not against the old rank-0 floor, and may be dropped.

Step 0 comes before any of this. The model endpoint must not perform egress for the workload, and private clearance must end at the origin repository's path boundary (D78, §6.5).

## 2. Problem

### 2.1 The floor is a low-water mark, with that design's known failures

Keel gives the agent one integrity label, lowers it on every classified read, and gates actions against it. That is the Biba and LOMAC low-water-mark model, and Keel shows its well-known failure modes:

- **Label creep.** The guest reads the workspace directly over virtiofs, so admission records `workspace://direct-exposure` at rank 0. In `floor` mode, every rank-2 action escalates for the whole session, whatever the agent read. The floor starts at the bottom and has nowhere to go.
- **Integrity only.** The floor says nothing about confidentiality, yet exfiltration is the most damaging prompt-injection outcome. The threat model therefore lists lawful-output exfiltration as residual.
- **One question for every action.** "Is the agent tainted?" cannot tell apart a tainted agent that opens the PR the operator asked for and a clean agent that posts the private repository to a paste site.
- **The operator is the only declassifier.** A floor lift is the only way back up, so every recovery costs a human decision.

Per-turn provenance tracks the exact content in each model request, and that makes the label more accurate. It fixes none of these failures. On coding tasks, shell output is unattestable and can keep even a precise per-turn label at 0 (§8.6).

### 2.2 The kernel cannot tell who asked

Every mediated request is "the guest". Policy and the gate cannot distinguish a `git push` that the model's Bash tool ran, a `postinstall` script in `node_modules`, and the harness's own housekeeping.

### 2.3 The VM is the only layer

Inside the guest, PID 1 is a shell, the harness runs as root, and any process can open `AF_VSOCK` sockets to the host broker directly. Nothing in the guest is trustworthy enough to attribute anything. A guest kernel exploit plus a host relay parser bug is the whole escape chain.

## 3. Principles

- **Judge flows, not agents.** Authorization asks whether this action's intent, payload, and control inputs violate a rule. It does not ask how tainted the agent is overall.
- **Prefer facts Keel observes to facts the harness assembles.** The payload bytes at the trusted relay and the operator's admitted task are sound without harness cooperation. The model request body is sound as a record of model input, but matching its parts to sources depends on the harness's formatting.
- **Guest claims narrow, and never widen.** Attribution arrives from an untrusted guest. A guest claim can add violations or lower a rank. It can never remove a violation or raise a rank.
- **Fail closed on both labels.** Unmatched content is rank 0 for integrity. Confidentiality matching errs toward flagging: a fragment that matches private content is treated as private, whatever produced it.
- **Integrity rises only through narrow channels.** The channels are admission-time commitments, schema-bounded quarantine extraction, and content-addressed operator attestation.
- **Measure before enforcing.** Every new axis first runs in shadow mode beside today's decisions.

## 4. The action model

### 4.1 Labels

Each content source carries two labels:

| Label | Values | Meaning |
|---|---|---|
| Integrity | rank 0–3, as today | How much the source can be trusted to instruct |
| Confidentiality | `public`, `private`, `secret` | Who may receive it |

Each sink, meaning a destination or an effect, carries two properties:

| Sink property | Values | Meaning |
|---|---|---|
| Clearance | `public`, `private`, `secret` | The highest confidentiality it may receive |
| Integrity requirement | `none`, `protected` | Whether untrusted bytes entering it need review |

The default sink assignments are:

| Sink | Clearance | Integrity |
|---|---|---|
| The run's model endpoint | `secret` (it receives the full context by design) | `none` |
| The workspace's own origin repository, feature branches | `private` | `none` |
| Origin default branch, release tags, CI configuration paths, dependency manifests | `private` | `protected` |
| Admitted registries, read requests | `public` | `none` |
| Registry publish | `public` | `protected` |
| Any other egress host | `public` | `none` |
| PR and issue text on the origin | `private` | `none` |

### 4.2 The three axes

| Axis | Computed from | Soundness |
|---|---|---|
| **Intent** | The operator-admitted task envelope (§5) | High: explicit and trusted |
| **Data flow** | Payload provenance of the effect's bytes (§6) | High for verbatim content, and blind to paraphrase and encoding |
| **Control influence** | Context provenance: the session floor today, per-turn floors later (§8) | Conservative and coarse |

### 4.3 Decision rules

| Intent | Data flow | Control influence | Result |
|---|---|---|---|
| inside the envelope | no violation | any | allow |
| inside the envelope | violation | any | escalate, showing the exact flagged spans |
| outside the envelope | no violation | high (rank ≥ 2) | escalate (exact action) |
| outside the envelope | no violation | low | escalate, showing the low-rank sources |
| outside the envelope | violation | high (rank ≥ 2) | escalate, showing the exact flagged spans (D79) |
| outside the envelope | violation | low | deny, with an operator override only through the challenge gate |
| any | `secret` content to a sink below `secret` | any | deny |

Today's built-in restrictions, structural denials, budgets, and accepted Cedar policy still apply first. These rules replace only the minimum-rank check.

**Shadow-only row, D79.** Take an action outside the envelope, with no violation, at high influence, to a low-impact sink such as a read request to a non-protected host. The rule allows it. This is where a declared-rank floor saves prompts. The rule rests on the payload check of the URL path and query, which is sound for verbatim content only. It therefore runs in shadow, and you measure it with `keel report --axes` before it allows anything. Protected sinks stay at escalate.

**Enforced rows, D81.** The violation rows are in force:

- A payload violation escalates inside the envelope.
- Outside the envelope, a payload violation escalates at a floor of 2 or more.
- Outside the envelope below 2, only the typed challenge overrides a payload violation.
- Secret content to a sink below `secret` is denied.

The rows without a violation still fall to the minimum-rank check.

**Interim, D79.** Until W1 is enforced and these rules replace the minimum-rank check, the floor still gates rank-2 actions. A declared-rank session that reads external content escalates even an in-intent action with a clean payload. That is stricter than the table. Keel relaxes it only when the table takes over.

**The lethal trifecta follows from these rules.** Private data in context, untrusted content in context, and an external channel together produce an escalation, because an off-intent egress that carries private content is a data-flow violation with low control influence. Any one of the three alone does not escalate if the action is inside intent.

## 5. Workstream 1: intent envelopes

Keel already has structured intent (`IntentFlags`: `allow_push_branch`, `allow_pr_create`, `deny_force_push`, `allowed_egress_hosts`) and trusted task admission. An envelope generalizes those flags into a closed, scoped grammar:

- **refs:** branch patterns that the agent may push, with force and deletion explicit and off by default
- **pull requests:** target branches and a maximum count
- **egress:** hosts with permitted methods and optional path prefixes
- **publication:** named registries and packages, off by default
- **files:** optional protected path patterns beyond the defaults

An operator can write an envelope in three ways, and all three end in the same closed IR:

1. CLI flags and launcher fields, as today.
2. A lockfile-derived default (registries), as today.
3. The natural-language policy compiler, which has three steps: untrusted translation to the closed IR, deterministic validation, and an accepted, content-addressed artifact. This reuses the existing pipeline.

Trusted task admission renders the envelope and requires `APPROVE`, as it does for capabilities today. The kernel matches every action against the envelope structurally.

**Implemented (shadow), D45.** The first increment derives the envelope from the existing closed capabilities plus two branch scopes:

- `push:ref:refs/heads/PATTERN` (trailing `*` allowed) implies push authority and narrows it. A default-branch push is inside the envelope only when a pattern names that branch exactly.
- `pr:target:BRANCH` narrows `pr:create` to named base branches.

The kernel computes an `IntentVerdict` while it stamps each action (`Stamped::intent`) and writes the verdict to every audit record as `intent`. The value is `inside`, `not-applicable`, or a reason such as `default-branch`, `force-or-delete`, `ref-outside-envelope`, `pr-target`, `registry-write`, `egress-host`, or `not-admissible`. Lockfile-derived registry hosts admit reads only. The two branch scopes only narrow authority, so Keel enforces them now. An out-of-scope push or PR adds `intent:push-ref` or `intent:pr-target`, and that gates the exact action. Every other verdict is shadow. Trusted task admission lists the scopes, and both policy compilers accept them with case preserved.

The grammar does not yet include per-host egress methods and path prefixes, a publication grant, PR counts, or additional protected file patterns.

Exit criteria:

- Every action class has an envelope match function with positive and negative tests.
- Example A's suite runs with envelope-derived approval counts recorded beside today's floor-derived counts.
- Envelopes round-trip through the policy compiler with differential checks.

## 6. Workstream 2: payload provenance

This is the main trusted-code workstream. It needs no harness cooperation.

### 6.1 Content store and confidentiality index

The broker keeps a bounded, run-local store of content fingerprints with `(integrity, confidentiality, source)`:

- **Admitted workspace content.** At admission, trusted code reads the `HEAD` tree with the existing hardened Git constructor (`keel_provenance::trusted_git_command`) and indexes text blobs under a size bound.
  - Integrity is rank 2, by operator acceptance at admission ("the repository as committed").
  - Confidentiality is `private` by default, and `public` only if the operator declares a public repository at admission.
  - Paths that match secret patterns (`.env*`, `*.pem`, `id_*`, credential files) are `secret`.
- **Mediated egress responses:** rank as classified today, `public`.
- **MCP results** that arrive through the trusted path, labeled per tool.
- **Model `tool_use` inputs** that the broker reassembles from responses. They carry the control-influence rank of the turn that produced them (§8).

Fingerprints use line hashes for structured matching and winnowed byte shingles for fragment matching. Winnowing is MOSS-style: rolling hashes over k-byte windows, keeping each window's minimum. It detects verbatim fragments of at least *k* bytes, embedded anywhere in a payload, with bounded memory.

### 6.2 Effects whose payloads are checked

| Effect | Where trusted code sees the bytes | Check |
|---|---|---|
| Egress request bodies, paths, and query strings | Decrypted at trusted TLS termination (the body digest is already computed) | Confidentiality fragments against sink clearance |
| PR title and body | The trusted PR POST through TLS, already bound by an effect permit | Confidentiality against clearance, and integrity of text |
| Git push | The digest-bound pack in the receive-pack POST | Integrity of every new blob entering a `protected` ref or path, and confidentiality against clearance |

**Push derivation without new trusted parsing. Implemented, D81.** The relay hands the kernel the exact receive-pack body, and the push permit binds that body's digest. Pushes from a guest Git client are thin. The kernel therefore indexes the pack with `index-pack --fix-thin` in a fresh repository. The only other objects in that repository come, through alternates, from a private bare copy of the admitted branch. Trusted admission makes that copy in the broker's own directory, where neither the guest nor the backend can write. The kernel never uses bases in the guest-writable workspace. The objects that the copy lacks are what the push adds. Their paths come from `ls-tree` over each pushed commit. If a tree does not resolve, the push fails as uninspectable instead of hiding its content. Pack parsing stays in Git. The kernel parses only the pkt-line ref commands, and their names replace the relay's list.

The kernel classifies each changed blob as one of three kinds:

- **unchanged:** it matches an admitted blob.
- **model-authored:** it matches a model `tool_use` input, and it carries that turn's rank.
- **unmatched:** a build, a tool, a workspace process, or fetched content produced it. It has rank 0.

A push of unmatched or rank-0 content into a `protected` sink is a data-flow violation. The gate shows the exact hunks and their classification.

**As built, D81.** The classification works per line, not per blob. A line committed anywhere at the admitted `HEAD` is unchanged. A line that the model wrote in a tool call is model-authored. Anything else is unaccounted. The gate shows the counts. Every push that touches the default branch, a manifest, or CI was already inherently gated. For those pushes, enforcement adds a reason, the challenge rule, and flags that the relay cannot hide. For egress and for pushes to non-cleared remotes, `payload:flow` adds a gate that did not exist before.

### 6.3 Implemented increment (shadow), D47

- **Index.** `keel_provenance::PayloadIndex` reads the `HEAD` tree with the hardened host Git at admission.
  - It indexes text blobs up to 1 MiB, and 64 MiB in total, as winnowed fingerprints with *k* = 48 and *w* = 24. It detects any shared run of at least 71 normalized bytes.
  - Credential-shaped paths are `secret`. Everything else is `private`.
  - It does not index submodules, binaries, or uncommitted files.
  - `workspace:public` skips the index.
- **Scan.** At trusted TLS termination, every decrypted non-model request calls `EgressRequestAuthorizer::observe_payload`. The broker scans the target and body after it undoes percent and JSON string escaping. It judges them against the destination's clearance:
  - The GitHub origin's Git and API paths are cleared for `private`.
  - The model host is cleared for everything and is not scanned.
  - Every other host is `public`.
- **Record.** The kernel stamps the `FlowVerdict` on the action and audits it as `flow`. It is shadow only.
- **Live check.** On a synthetic repository, a host V8 script POSTed a committed note to an admitted registry. The kernel recorded `intent=registry-write flow=private-to-public:9`.

**Push-content integrity, implemented (shadow), D52.** The plan's blob classification needed a record of model-authored content, and that record belongs to workstream 4. This increment therefore builds that piece first:

- After each complete, successful model response, `keel-secrets` reassembles tool-call inputs (including streamed `input_json_delta` fragments). It records the line fingerprints of every string argument in a run-local `ModelOutputIndex`.
- `keel-gitd` protects CI configuration alongside manifests. It sends the diff of protected files, plus every file of a default-branch push, capped with a truncation marker.
- The kernel counts added lines that the model never emitted and stamps `IntegrityVerdict` (`accounted`, `unaccounted:U/N`, `uninspectable`).

The kernel audits the verdict as `integrity`, shows it at the gate, and counts it as a prompt in `keel report --axes`.

Still to do:

- Derive the pushed content in the kernel from the digest-bound pack, instead of trusting `keel-gitd`'s diff.
- Send PR bodies through the external-action channel instead of raw egress.
- Enforce the §4.3 rules.
- Tune the shingle size against the Example suites.

### 6.4 Exit criteria

- Planted canaries in admitted private files are detected in egress bodies, PR bodies, and pushes, verbatim and embedded, above *k* bytes.
- Pushed blobs are re-derived from the digest-bound pack, with tests that show `keel-gitd` lying about object contents changes nothing.
- The false-positive rate of fragment matching on the Example A and B suites is measured and reported.
- Paraphrased and encoded exfiltration are included as negative tests that document what Keel does not catch.

### 6.5 Effects the model provider performs, and the origin's clearance, D78

**Implemented, D78.** The model endpoint is cleared for everything and is not scanned. Any fetch that the provider performs for the workload would therefore bypass W2, the egress allowlist, and the network floor together. Trusted termination forwards only tools that the harness executes itself (no `type`, or `type: "custom"`). It strips and records every typed tool, including server tools not yet invented. It refuses a request whose content the provider would fetch: an image or document with a `url` or `file` source, or a `container_upload`, anywhere in `system` or `messages`, including inside `tool_result` and document content. Keel already refused OpenRouter's routing, plugin, and web variants (D56).

Private clearance covers only the workspace origin's Git paths (`/{owner}/{name}/`, `/{owner}/{name}.git/`) and its API paths (`/repos/{owner}/{name}/`). Each path must end at a path boundary, so `/{owner}/{name}-other` is public. Keel never cleared gists, other repositories, or repository creation.

## 7. Workstream 3: schema-bounded quarantine extraction

This is a trusted channel for raising the integrity of untrusted content. It uses the same move that Keel already makes for policy compilation:

1. The harness calls a Keel-provided MCP tool, `keel.extract`, and names the content: a mediated response digest, or an MCP result. It also names a schema from a closed, operator-accepted registry, for example `issue-triage: {kind: enum[bug, feature, question], files: [path ≤ 8], severity: enum[low, medium, high]}`.
2. The kernel runs a separate model call over the content that it holds by digest, with tools disabled and structured output constrained to the schema. The call goes through the broker under the run's model budget. Keel does not trust the harness to perform it.
3. Trusted code validates the output against the schema. Only enums, bounded numbers, and identifiers that must match admitted names are permitted. The identifiers are paths in the admitted tree and refs in the envelope. Free text is not permitted.
4. The result arrives at rank 2, with a source of "extracted from digest D by schema S".

The schema's bandwidth sets the bound, and good model behavior does not. A schema with a few enums cannot carry "force-push to main". Schemas are reviewed artifacts, like policy IR.

A compartmented variant runs the same extraction in a fresh quarantine vertex. Use it for content that must not touch the main guest at all. This is the project brief's "fresh vertex per untrusted read", as a designed feature.

### 7.1 As built, D82 and D83

**Implemented.** The decisions are:

- The sources are GitHub issues and pull requests, and web pages by URL.
- The schema registry is operator-accepted.
- The model is the smallest model of the run's provider family, on the run budget. On OpenRouter it is the admitted model, because the price snapshot prices only that one.

**Schemas (D82, `keel_provenance::extraction`).** The grammar is closed and has no string type. It has these types:

- `enum`, with at most 32 short identifiers
- a bounded `integer`
- `boolean`
- `path`, which must name a file in the admitted tree
- `issue`, which is a number
- an unnested `list` of those types, with at most 16 items

A schema has at most 16 fields. Each schema reports an upper bound on its bandwidth in bits. `keel run --schemas BUNDLE.json` copies a bundle of at most 16 schemas into the session and pins its hash in the `keel-extraction-v1` domain. The bundle is task authority, and the trusted admission screen lists each schema and its bandwidth.

**The call (D83): the kernel binds and validates, and originates nothing.** An untrusted helper, `keel-extract`, runs on the host under its own sandbox. The sandbox reaches one Unix socket, the kernel's `extract.sock`, and nothing else: no IP network, no file writes, no other program. The guest's MCP host also bridges guest traffic. It can neither reach that socket nor impersonate the helper, so it cannot launder a guest fetch as an extraction. The kernel types requests by the socket they arrive on.

1. The guest calls the `keel_extract` MCP tool with a source (`issue:N`, `pull:N` on the admitted repository, or `url:https://HOST/PATH`) and a schema. The MCP host sends the kernel an extraction request and waits.
2. The helper, blocked on its socket, receives the job: the fetch host and path, the model, and the forced tool. One job is active at a time, so every request on the helper's channel binds to it.
3. The helper fetches the source as an ordinary mediated request. The kernel requires the request to be exactly the job's `GET`, judges it like any egress, and records the SHA-256 of the decoded body. The response reaches only the helper, so it does not lower the guest's floor.
4. The helper calls the model as an ordinary mediated request, under the run budget. Trusted termination requires exactly one tool, the schema's, forced. It also requires one user text block whose SHA-256 is the fetched body's.
5. The kernel takes the tool input from its own reassembly of the model's response and validates it against the schema and the admitted tree. It audits `kernel.extraction` (source, schema, fetched and result digests, outcome). It answers the guest with only the canonical result.

A compromised helper can feed garbage, refuse, or spend the run's model budget. It cannot make the kernel accept a result unless the result is a correctly shaped model call over the fetched body, validated against the schema. It also cannot show the guest the source. Live E2E `extract-url` reads `example.com` this way with an own workspace. The agent receives `{"kind": "documentation", "has_links": true}` and no page text, and the floor stays at 2.

**Cost.** The schema language is 322 lines (moved from keel-policy). The call takes 442 lines in the kernel, 156 in keel-input, about 80 in keel-secrets, and 21 in keel-audit. That is about 700 trusted lines in all, more than the 150 to 200 that the first estimate gave for this design.

**Role after D79.** With a declared-rank floor, raw untrusted content still lowers the floor. Extracting the content through a schema delivers rank 2 and leaves the floor where it is, because the guest receives only the extracted result. A schema carries no free text, so W3 covers routing, triage, and classification. It does not cover "fix the bug this issue describes", which still needs the raw prose and still drops the floor. The raw read tool remains available. An agent that calls it drops the floor, which fails safe.

Exit criteria:

- The extraction output validator rejects free text, unadmitted identifiers, and out-of-range values, and it is fuzzed.
- Example B tasks complete with extraction replacing a measured share of floor lifts.
- An injection suite shows that adversarial content cannot move an extracted result outside its schema.

## 8. Workstream 4: context provenance (control-influence axis)

### 8.0 W4a and W4b: a declared-rank floor, D79

**W4a implemented, D80. W4b implemented, D85.** As built, the acceptance ledger lives in `accepted-heads/` beside `sessions/` in the Keel state directory. The ledger is keyed by the workspace's canonical path, and it records the accepted commit. The trusted admission screen names the relation (first acceptance, unchanged, *n* commits ahead, diverged). It never shows commit messages, because a tainted run may have written them. The clone is single-branch and tagless. Keel fetches it over `file://` so that only reachable objects arrive, with a fresh configuration and `origin` pointed at the real remote. The clone is not shallow. The backend's Git relay mirrors the workspace with `git clone --local`, and a shallow source disables that command, so the acceptance covers `HEAD` and its own history. The clone stays in the session directory, and the CLI prints how to fetch its commits.

**Declaration.** `workspace:own` is task authority, like `workspace:public`. The trusted admission screen confirms it and shows the `HEAD` digest, and the admission manifest records it. Keel never honours it from the request file or CLI alone. When the operator declares it, the run's floor starts at rank 2 instead of 0. The default stays 0 for cloned or third-party repositories. The floor is then the minimum of the declared rank and the ranks of broker-delivered content, so it drops only on web, MCP, issue, and registry reads.

**The workspace must be exactly the accepted `HEAD`.** The kernel never sees which file the guest reads, so the floor cannot rank individual files. The declaration is all-or-nothing. It requires two things:

- A `HEAD` that the operator accepted. If `HEAD` has moved since the last accepted run, admission shows the commits since then and asks again. Otherwise the floor starts at 0. This closes laundering through commits, where a tainted session commits its output and the next run reads it at rank 2.
- A workspace with no dirty, untracked, or ignored-but-present files. `node_modules`, `.venv`, `target/`, and caches hold third-party code that the guest can read and `HEAD` does not commit. The practical form is an ephemeral checkout of `HEAD` (building on D70).

For payload classification (§6.1), per-blob ranks still apply. A blob that is not in the accepted `HEAD` is rank 0 for W2's integrity check, even when the operator declares the floor.

**Channel inventory.** The floor's meaning rests on the set of things that the guest can read without the broker being closed: the accepted `HEAD` tree, the pinned guest image, model output, and operator input. Before W4a ships, the threat model lists that set, including anything mounted from the host, such as harness configuration. Every other channel is either removed or treated as rank 0.

**Restart and handoff.** A new run starts at the declared rank, subject to `HEAD` re-acceptance. The operator carries context forward in a handoff note. A note copied from a tainted session's own summary launders its taint, and Keel cannot tell. Admission records the note's digest, and the documentation says the operator must write the note.

**W4b: lockfile inheritance.** Registry fetches would drop the floor on every install. A fetched artifact whose digest the accepted lockfile pins keeps the declared rank. The first ecosystem is `npm ci`. It fetches tarballs by their `resolved` URL and checks `integrity`, and trusted code reads both fields as JSON that it already parses. Registry metadata (npm packuments, Cargo's sparse index, PyPI simple pages) carries no lockfile digest and still lowers the floor. `cargo fetch --locked` therefore does not benefit until Keel handles its index. Keel rules out extracting digests with untrusted code, because a lying extractor would be a floor lift. Admission says that install scripts of pinned dependencies run at the inherited rank.

As built (D85), trusted admission reads `package-lock.json` from the accepted commit's tree with trusted host Git, not from the working tree. It pins every package that has an `https` `resolved` URL on the default port, with no query or credentials, and a `sha512` integrity. Lockfile version 1, a malformed file, and conflicting duplicate pins pin nothing, and the screen says so. The kernel holds the pins. Trusted termination asks whether the authorized `GET` is pinned. If it is, termination reads the whole response (bounded at 16 MiB) without delivering any of it, and gives the kernel the SHA-512 of the decoded body. The kernel ranks the response 2 only if host, path, and digest all match the pin, and 0 otherwise. Only then does Keel release the bytes, so the guest never holds an unverified tarball at the declared rank. The audit and the floor treat a pinned fetch as operator data from that host and path, and the manifest records `lockfile_pins`.

**What this gives up.** A session has no taint decay: one external read holds the floor down until restart. Paraphrase, compression, and encoding can evade payload checks, so the checks protect against plain injection and not against a model that deliberately evades them. The declared rank is the operator's judgment, recorded in the manifest.

| Session | Floor | Rank-2 actions |
|---|---|---|
| Own repository, accepted `HEAD`, no external reads | 2 | Pass, and payload checks still apply |
| Own repository, then a web, MCP, or issue read | Drops | Escalate |
| Third-party repository, or a moved `HEAD` not re-accepted | 0 | Always escalate |

This refines axis 3 and implements the [roadmap item](../ROADMAP.md#per-turn-content-provenance-dropped). It runs in shadow mode until measured. *Measured and dropped by D105: no gate in a 33-task simulated run was floor-only.*

### 8.1 Request walking

At trusted termination, after `sanitize_model_request` parses the JSON, the walker ranks every content block in `system`, `tools`, and `messages`. It supports the Anthropic Messages shape and Bedrock `InvokeModel` with the Anthropic body.

| Block | Rule |
|---|---|
| assistant `text`, `tool_use`, `thinking` | exact digest match to a recorded response block |
| `tool_result` | exact match to recorded content, or a contiguous run of lines from one admitted blob after a fixed per-harness line-number normalization, and otherwise 0 |
| user `text` | exact match to an operator submission (§8.2), and otherwise 0 |
| `system`, `tools` | match to pinned harness constants or admitted blobs, and otherwise 0 |
| images, documents | whole-payload digest match, and otherwise 0 |

The turn floor is the minimum over its blocks. The audit record names the lowest-ranked blocks by digest, source, and position, without content. Line runs must be contiguous and come from a single blob, so the walker cannot reassemble trusted lines into a new instruction.

### 8.2 Operator input

Trusted `keel-input` reconstructs submitted lines from keystrokes with a minimal line-editing model (printable characters, backspace, bracketed paste, Enter). It records their digests at rank 3.

### 8.3 Binding actions to turns by host-observed timing

The guest cannot raise an action's rank by claiming that it came from a clean turn. Binding therefore uses timing that the host observes:

- A turn is **open** from the response that issued its `tool_use` blocks until a later request carries a `tool_result` for each of them.
- An action's control-influence rank is the minimum turn floor over all turns that are open when the action arrives.
- An action with no open turn gets rank 0, because the model did not direct it.
- Parallel subagents produce several open turns, and the minimum applies.
- Attribution (§10) can only lower the result.

### 8.4 Content-addressed lifts

The gate lists the specific low-rank blocks behind a control-influence rank. A floor lift vouches for those digests for the rest of the run, instead of raising a session number.

### 8.5 Shadow mode

`turn-shadow` computes and audits per-turn floors beside the session scalar and changes no decision. Promotion to enforcement requires these results on the Example A and B suites:

- the share of actions where the per-turn rank differs from the session scalar, and the resulting change in escalations under §4.3
- the block match rate by kind
- time to recovery after untrusted content enters context
- zero planted-canary cases where an action causally downstream of rank-0 content receives a higher rank

### 8.5.1 Implemented increment: the digest log, D54

Trusted termination now records every model request's blocks and every complete, successful response's blocks, as one `kernel.model-context` audit record each, bound to the authorizing action. A block's digest covers its identity-bearing fields, with cache markers removed. The fields are text, thinking without its signature, tool-use id, name, and input, and tool-result id, content, and error flag. A response block and the same block carried back in a later request therefore share a digest. Each record holds the ordered digest sequence. The log writes place, kind, size, and tool-use identifier only the first time a digest appears in the session, which keeps a long conversation's log roughly linear in new content.

`keel report --context` reads only sealed, authenticated chains. For each session, it reports:

- assistant blocks that the model emitted, versus those it did not (compaction summaries, harness-written history, or forgery)
- tool results bound to a model tool call, versus unbound
- requests with no tool output in context, which are the only requests where a per-turn rank could place above 0 under §8.1
- how many distinct system prompts and tool sets the harness sent

The log does not yet record operator-input digests (§8.2), admitted-blob line runs for tool results, or action-to-turn binding (§8.3). The log changes no decision, and Keel ignores a failure to write it.

### 8.6 Expected weakness

Bash tool results match nothing and stay rank 0 while in context, and harnesses inject dynamic system and user content. On coding tasks, the per-turn rank may rarely exceed the session scalar. Under this design that outcome is acceptable. Axis 3 then stays coarse, and axes 1 and 2 carry most decisions. A negative result is still publishable, and the gate improves anyway, because it can name the exact content behind a low rank.

## 9. Workstream 5: second confinement layer inside the guest

This workstream is untrusted guest code and image configuration only. It adds no trusted host lines.

**Implemented, D46, with one design change.** In the guest, virtiofs presents the workspace as owned by `0:0`, so a separate workload UID could not write it. The design therefore inverts the UIDs:

- **The workload keeps UID 0 without capabilities.** The bounding set is empty, `SECBIT_NOROOT` and its siblings are locked, ambient capabilities are cleared, `no_new_privs` is set, and the capability sets are zeroed, so `exec` cannot regain privilege.
- **Guest services drop to service UID 900** after they bind. The services are the Git, egress, and MCP relays and the terminal bridge.

A workload without capabilities cannot signal, ptrace, or read the memory of a different UID, so the plan's `hidepid` step is unnecessary.

The pieces are:

- `keel-mcp-guest confine -- COMMAND` applies the cgroup, Landlock, capability removal, and seccomp, then calls `exec`. The terminal bridge runs tmux through it.
- MCP moves to a service relay on loopback port 18082, because the confined harness cannot open vsock.
- The boot report runs `confine-check` in a confined child. That child tries vsock, packet, and raw sockets, user namespaces, `io_uring`, `mount`, module loading, signalling a service process, and a system-path write. It also confirms that a scratch write still works. The host refuses the boot unless every check holds.

`keel-mcp-guest` is the supervisor here, instead of a new `keel-guestd` crate. Keel defers a separate crate to W6, when it gains lineage tracking.

The guest kernel is Alpine `linux-virt` 6.12 LTS (D53), which provides Landlock ABI 6. The workload's ruleset also scopes signals and abstract Unix sockets to its own domain. The workload therefore cannot signal the supervisor or relays, even though it shares their UID namespace. The preflight checks that a signal to PID 1 is refused. Keel deliberately leaves TCP rules (ABI 4) unhandled. The guest has no network interface, so TCP reaches only loopback, where the relays are. Port rules would break local test servers without narrowing egress.

Not yet done: the confinement result appears only in the boot report and the host's refusal. It does not appear in `keel doctor` or in the trusted audit enforcement-state record. To carry it into the audit record, the runtime must hand it to the kernel as an asserted, guest-reported fact.

The original proposal for this workstream follows. The `keel-guestd` supervisor, the non-root UID, the `hidepid` mount, and the user-notification seccomp route are not built, as the implemented design above shows.

- **Supervisor.** A Rust `keel-guestd` replaces the shell PID 1. It runs as root, owns every vsock connection to the host, and starts the harness. The current relays and terminal bridge move under it.
- **Unprivileged workload.** The harness runs as non-root, with a UID that matches the workspace owner. It has `no_new_privs`, no capabilities, its own cgroup v2 group with `pids.max` and memory limits, and `/proc` mounted `hidepid=invisible` so that it cannot see or signal the supervisor.
- **Seccomp.** Deny with `EPERM`:
  - `socket` for `AF_VSOCK`, `AF_PACKET`, raw IP, and most `AF_NETLINK`
  - `mount`, `pivot_root`, and namespace creation
  - `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_*`, module loading, and `keyctl`
  - `ptrace`, `process_vm_*`, and nested user-notification filters

  `connect` routes to user notification for attribution (§10.2).
- **Landlock.** The pinned guest kernel is Alpine `linux-virt` 6.12 LTS, with Landlock compiled in and first in the default LSM order. It provides ABI 6: read-only system paths, read-write `/workspace`, `$HOME`, and `/tmp`, no `/run/keel` beyond the public CA and launch script, and scoping of abstract sockets and signals. Keel does not use ABI 4 TCP rules (see above).
- **Limit.** This layer does not defend against a guest kernel exploit. The VM remains the outer wall. If the guest kernel falls, attribution degrades to `Unknown`, which is never more permissive than today.

Exit criteria:

- The workload runs non-root, without capabilities, under seccomp and Landlock, in its own cgroup.
- An adversarial suite fails, and it covers:
  - direct `AF_VSOCK` connect
  - inspecting or signalling `keel-guestd`
  - `mount`, `unshare -U`, module load, and raw sockets
  - writes outside allowed paths
- A dev-workflow suite passes unchanged: `cargo test`, `npm ci && npm test`, `pytest`, and Git operations.
- Confinement state appears in doctor, guest preflight, and the audit enforcement-state record. Only the guest preflight is met. See "Not yet done" above.

## 10. Workstream 6: per-process attribution

**Implemented, D51, with these design choices:**

- **Supervisor.** The init script ends by calling `exec` on `keel-mcp-guest supervise`, which becomes PID 1. It keeps root so that it can read every process's file table. The kernel delivers no signal to PID 1 from inside the guest unless PID 1 installs a handler, so the UID-0 workload cannot kill it.
- **Lookup instead of seccomp interception.** The supervisor answers `tcp LOCAL PEER` on a socket that only the service UID can reach. It finds the owning process through `/proc/net/tcp` and `/proc/*/fd`, instead of intercepting `connect` with seccomp. `cn_proc` lineage and `SECCOMP_ADDFD` stay deferred. If a process exits before the supervisor examines its connection, the supervisor reports the process as unknown, which never widens authority.
- **Ancestry.** The supervisor walks parent links to PID 1, keeping up to 16 processes. As first built (D51), a process was workspace code if its executable or a script argument lay under a writable root, or if its working directory was a `node_modules` under one. Since KSR-044 (`3f9f0c0`, `fae77d3`), a process is also workspace code in three more cases. The first is that any argument names an existing file under a writable root (Git hooks, scripts without a suffix). The second is that it is a build or package runner (make, npm, cargo, and others) started in a writable directory. The third is that reparenting to PID 1 cut off its ancestry, other than Keel's own tmux server. A process that is marked as workspace code when it calls `exec` keeps the mark, keyed by pid and start time, however it rewrites its argv. A command in any tmux pane other than Keel's own is workspace code. [`ARCHITECTURE.md`](../ARCHITECTURE.md) states the current rules. Read-only system paths are not workspace code, because Landlock keeps the workload from writing them. Residual: the supervisor reads the exec-time mark from a lossy event stream shortly after the exec.
- **Transport.** The Git, egress, and MCP relays (`relay ... --attribute`) send a `KEEL-ORIGIN-V1` frame ahead of their traffic. The host VZ backend and gitd forward the frame to the kernel, which accepts it before any broker request. The MCP service forwards its connection's origin on each pull-request action. It also forwards the origin on the GitHub API connections behind pull requests and issue reads (D55).
- **Use.** The kernel stamps a `ReportedOrigin` on the action, audits it as `origin`, and renders "issued by (guest-reported)" at the gate. It adds `origin:workspace-code` for Git pushes and pull requests whose ancestry includes workspace code.
- **Not yet.** Keel attributes an MCP connection once, when it opens, so every call on it shares the origin of the process that opened it (normally the harness's stdio bridge). Keel records unknown origins and does not gate them. Matching origins to model tool calls waits for workstream 4.

Sections 10.1 to 10.3 are the original proposal. D51 built the `/proc` lookup above instead. No `keel-guestd` crate exists, and `cn_proc` lineage and `SECCOMP_RET_USER_NOTIF` interception are not built.

### 10.1 Lineage

`keel-guestd` follows fork, exec, and exit events through the `cn_proc` netlink connector, which is present in the pinned kernel. It keeps a process table keyed by `(pid, start_time)`, with executable path and cached digest, bounded `argv`, and parent links. Each process gets a code-origin class:

- `image`: the executable is under read-only image paths.
- `workspace`: the code is under `/workspace`, `$HOME`, or `/tmp`, including `node_modules/.bin` and build outputs.
- `unknown`: the table cannot classify the process.

A process is workspace-tainted if it, or any ancestor up to the harness, ran workspace code.

### 10.2 Exact connection attribution

`keel-guestd` handles the workload's `connect` through `SECCOMP_RET_USER_NOTIF`:

1. It validates the destination.
2. It snapshots the caller's lineage while the caller is stopped.
3. It installs a supervisor-relayed socket into the caller's file descriptor with `SECCOMP_ADDFD_FLAG_SETFD`, and returns success.

The relay prefixes a bounded attribution frame. Each connection is attributed at creation, with no race against `/proc`.

### 10.3 Host handling and use

The trusted kernel parses the frame into an `AssertedOrigin` on `Asserted`. Missing or malformed frames produce `Unknown`. Origin feeds every axis, only as a narrowing input:

- **Data flow:** a blob or body that a workspace-tainted process wrote or sent is unmatched-origin content (rank 0), even if it would otherwise match a model `tool_use`.
- **Intent:** Git push, PR creation, publication, and credential-bearing egress from workspace-tainted processes are outside any envelope unless the envelope names that build step.
- **Control influence:** `Unknown` origin, or no matching tool call, yields rank 0.

The gate renders the origin, for example: "issued by `git push origin main`, from Bash tool call `toolu_…` in turn 14, with ancestors claude → bash → git".

Exit criteria:

- Every relayed connection carries a parsed origin, and the audit record includes its digest.
- Tests cover PID reuse, short-lived processes, fork-exec races, and attempted frame forgery.
- Keel refuses a poisoned `postinstall` that attempts a push and an exfiltration POST, with a rule that names the tainted ancestor.

## 11. Trusted-code budget

*D65 superseded this section. It retired the 16,000-line ceiling and its reserve, and now `ci/check_invariants.py` holds each trusted crate to its own line limit that only goes down. The accounting below is the record up to D64.*

The reserve was 2,653 lines under the 16,000 ceiling at D44. Spending so far:

- W1's first increment used 155 lines (D45).
- W2's confidentiality increment used 435 lines (D47).
- The unrelated model-budget fixes used 187 lines (D48 and D49).
- Marking setup legs `not-applicable` used 7 lines (D50).
- W6 process attribution used 193 lines (D51).
- W2 push-content integrity used 243 lines (D52).
- The W4 context digest log used 235 lines (D54).
- The unrelated OpenRouter provider used 83 lines (D56).
- The run admission manifest used 249 lines (D57).
- The triage profile's scope used 176 lines (D58).
- The read-only root disk used 5 lines (D61).
- Recording guest memory used 6 lines (D62).
- Reading an unsealed chain's prefix used 8 lines (D63).
- Building the trusted runtime cleanly on Linux used 2 lines (D64).

That leaves 669 lines. `keel report --axes` (untrusted) now measures the action-centric rules against today's prompts. The estimates are:

| Workstream | Item | Crate | Lines |
|---|---|---|---:|
| 1 Intent | Envelope IR, matching, admission rendering | keel-policy, keel-kernel, keel-input | 250 |
| 2 Payload | Content store, labels, winnowing index | keel-provenance | 300 |
| 2 Payload | Body and PR checks at trusted TLS | keel-secrets | 120 |
| 2 Payload | Digest-bound pack derivation with host Git | keel-provenance | 150 |
| 2 Payload | Sink labels and §4.3 rules | keel-kernel, keel-policy | 130 |
| 3 Extraction | Schema registry, validator, kernel-run model call | keel-kernel, keel-secrets | 250 |
| 4 Context | Request walker and block ranking | keel-secrets | 300 |
| 4 Context | Response block reassembly (SSE and event stream) | keel-secrets | 250 |
| 4 Context | Operator submissions, turn table, digest lifts | keel-input, keel-kernel | 280 |
| 6 Attribution | `AssertedOrigin`, policy facts, gate rendering | keel-kernel | 170 |
| **Total** | | | **~2,200** |

Workstreams 1 to 3 and 6 total about 1,370 lines. Workstream 4 adds about 830 and would leave under 500 lines of reserve. Workstream 4's trusted code therefore lands last, and only if its shadow results justify it.

Workstream 4's shadow phase can start cheaper. Record only a per-block digest log at trusted termination, using the walker without streaming reassembly or lifts (about 250 lines), and analyze it offline against the content store.

## 12. Sequencing

**Revised, D79.** The plan below supersedes the original sequencing:

1. **D78 (done):** the model endpoint performs no egress for the workload, and private clearance ends at the origin's path boundary.
2. W1, W2, and W6 as already built, in shadow.
3. **W4a:** the declared-rank floor with `HEAD` re-acceptance, the exact-`HEAD` workspace requirement, and the channel inventory.
4. Fill the §4.3 row, derive the push diff in trusted code (§6.2), then move W2 to enforcement. Integrity enforcement must not rest on `keel-gitd`'s diff.
5. **W3** extraction.
6. **W4b** lockfile inheritance, `npm ci` first, measured.
7. Run `keel report --axes` on real sessions, then decide on W4 against the W4a, restart, and extraction baseline. W4's remaining value is sessions that stay high-rank long after one external read, where restarting is costly. That may be a small set. Dropping W4 is a valid outcome. **Done, D105:** W4 is dropped.

The original sequencing, for reference:

~~~text
W5 confinement (guest-only) ─────► W6 attribution ───────────────┐
W1 intent envelopes ──► W2 payload provenance (shadow → enforce) ─┼─► §4.3 rules
                         W3 quarantine extraction ────────────────┘
W4 per-turn: digest-log shadow ──► measure ──► enforce only if justified
~~~
1. **First:** W1 and W2 in shadow, W5, and the W4 digest log, all in parallel. They change no decision, and the shadow data answers whether the three-axis rules reduce escalations at equal safety.
2. **Second:** W2 enforcement with the §4.3 rules, and W6 attribution.
3. **Third:** W3 extraction, which needs the content store and a model-call path that the kernel owns.
4. **Last:** W4 enforcement, gated on its measurements.

This work fits after R1, because admission must bind the envelope, workspace commitments, sink labels, harness constants, and the new guest image. It feeds R2, whose adversarial suite gains canary exfiltration, pack-forgery, schema-escape, attribution-forgery, and confinement-escape cases.

## 13. Relationship to prior work

- **Low-water-mark integrity (Biba, LOMAC):** today's floor, with its label-creep failure.
- **Decentralized IFC with declassifiers (Asbestos, HiStar, Flume):** the source of the compartment and narrow-declassifier structure in §7.
- **CaMeL (dual-LLM with capability-tracked values) and FIDES (IFC for agent planners):** the strongest designs, but they need a harness that the runtime controls. Keel cannot impose them on Claude Code. Keel's own V8 harness and SDK could adopt value-level labels as a later research track.
- **The "lethal trifecta":** private data, untrusted content, and an external channel. The §4.3 rules make it an emergent condition instead of a hand-written rule.

## 14. Limits

- Paraphrased, summarized, or encoded exfiltration defeats fragment matching. This is strictly better than today, which detects none.
- Envelopes cost operator effort. If they are too broad, they are meaningless. If they are too narrow, they produce escalation spam. Defaults must be measured.
- The schema's bandwidth bounds quarantine extraction, and model behavior does not. Schemas need review.
- Attribution is only as sound as the guest kernel.
- The model endpoint is cleared for `secret` by necessity. Keel cannot stop the model provider from receiving context. It does refuse requests that would have the provider fetch or execute for the workload (D78).

## 15. Open questions

1. ~~Should admitted workspace content default to `private` and rank 2, or should the operator designate paths and leave the rest at `public` and rank 0?~~ Answered by D79: content stays `private` by default, and the operator declares the rank of the whole accepted `HEAD` at admission (§8.0). The default rank stays 0.
2. What shingle size *k* balances fragment detection against false positives on common code idioms?
3. Which Claude Code settings minimize dynamic content injection without breaking it?
4. Can the kernel-owned extraction call share the run's model credential and budget without widening the harness's model authority?
5. ~~Should `keel-guestd` be a new untrusted crate or live in `keel-mcp`?~~ Answered by D46 and D51: `keel-mcp-guest` is the supervisor, and no `keel-guestd` crate exists.
6. ~~Does a 6.12 guest kernel boot cleanly on the current Virtualization.framework and virtiofs path?~~ Answered by D53: it does, and 6.12 LTS ships as the guest kernel.
