# Keel architecture

This document explains how Keel is built today and why. Planned components are called out explicitly and belong in the [roadmap](ROADMAP.md).

## 1. Design objective

Keel runs one AI coding or research workload. It assumes that the workload, its model, repository content, tool output, and network input may all be malicious.

The architecture separates two responsibilities:

1. **Untrusted execution** runs the harness, model-driven code, terminal rendering, and protocol adapters.
2. **Trusted mediation** decides whether sensitive actions may occur and performs the narrow subset that it allows.

The central rule is that an untrusted component may request authority but may not create it.

## 2. System overview

![Keel architecture: the workload runs in a microVM with no network device, or, on macOS only and with an explicit grant, in a lower-assurance host V8 sandbox. Untrusted relays carry its requests to the trusted Keel kernel, which approves or denies each effect, and trusted TLS termination adds a credential for one endpoint before the effect reaches an allowed host.](assets/keel-architecture.svg)

The diagram shows the path of one effect. The trust map below names the crates on each side of the boundary.

~~~text
                              host

  operator
     |
     | trusted keystrokes / approval
     v
  +---------------------+
  | keel-input          |
  +----------+----------+
             |
             v
  +------------------------------------------------------+
  | trusted kernel                                      |
  | structural checks -> provenance -> policy -> budget |
  |                    -> approval -> audit              |
  +------------+----------------------+------------------+
               |                      |
         action result          host relays (untrusted)
               |                      |
     +---------+---------+      +-----+------------------+
     | untrusted runtime |      | model / Git / MCP     |
     |                   |      | brokered transport     |
     | VZ / CH microVM   |      +------------------------+
     | or host Deno      |
     +---------+---------+
               |
        untrusted output
               |
               v
        keel-render / mux
~~~

The diagram is a trust map, not a process map. Some trusted crates are linked into one host process. Some untrusted functions run in separate processes or in the guest.

## 3. Trust boundary

### Trusted

Keel's intended trusted computing base includes:

- the local operator
- the host operating system and its VM mechanism, which is Apple Virtualization.framework on macOS, or KVM with Cloud Hypervisor and bubblewrap on Linux
- the six trusted Keel crates
- the pinned dependencies of those crates
- the runtime artifacts that the local setup and configuration admit
- the host mechanisms that protect process memory, files, and local IPC

### Treated as hostile

Keel does not trust:

- the model or agent
- Claude Code, Node, Deno, or another harness
- the guest operating system
- repository files and generated code
- web pages, model output, MCP responses, Git remotes, and tool output
- the launcher, the mux renderer, the policy translator, and the protocol relays, none of which may make authorization decisions
- text displayed inside the ordinary terminal

An untrusted component can still contain important correctness logic. "Untrusted" means that a bug or compromise in that component must not be enough to grant a protected action.

## 4. Trusted crates

Keel keeps the hand-written first-party trusted Rust surface small. CI holds each trusted crate to a line limit that only goes down. If a crate grows past its limit, CI fails until someone raises the limit and gives the reason in the commit. The trusted total, about 20,900 lines, sits under a hard ceiling of 30,000. CI fails when the crates total more than the ceiling, and also when the per-crate limits sum to more than it, so nobody can raise a limit past the ceiling (D98). The `tokei` count includes inline tests and trusted binaries as well as production library code.

| Crate | Responsibility |
| --- | --- |
| keel-kernel | Action lifecycle, structural validation, authorization ordering, budgets, session state |
| keel-policy | Typed policy decisions and Cedar evaluation |
| keel-provenance | Labels, read-set joins, floors, write inheritance, operator floor lifts |
| keel-audit | Authenticated hash-chained event records and verification |
| keel-secrets | Secret handles, sentinel replacement, scoped credential use, zeroization |
| keel-input | Secure-attention handling and trusted approval interaction |

The line limit makes the crates reviewable. It is not evidence that they are bug-free. Dependency versions are pinned, and CI checks the intended dependency boundary.

## 5. Untrusted crates

| Crate | Responsibility |
| --- | --- |
| keel-cli | Setup, doctor, command-line parsing, launcher orchestration, status and reports |
| keel-compile | Natural-language policy translation and differential compilation |
| keel-conn | Connection relay and TLS-facing protocol handling |
| keel-gitd | Git transport integration |
| keel-isolate | Virtualization and host-sandbox lifecycle |
| keel-mcp | MCP integration |
| keel-render | Launcher UI and bounded legacy stream compatibility |

The installed `keel-xterm-renderer` executable is built from the pinned `@xterm/headless` and serialize-addon modules. It is an untrusted, sandboxed display component. It is not a Rust crate, and it is not part of the trusted computing base.

These components cannot turn their own claims directly into authority. The trusted path reconstructs or checks every security-relevant request.

## 6. Action model

The guest side of a request is an **asserted action**, a description that an untrusted caller supplies. The trusted kernel adds the facts it can establish and produces a **stamped action**.

A protected action proceeds through this order:

~~~text
request
  -> parse and bound
  -> reconstruct trusted facts
  -> structural denial checks
  -> repeated-action loop check
  -> policy evaluation (hard `deny:` rules stop here)
  -> provenance minimum-rank check
  -> action budget reservation
  -> trusted approval when required
  -> perform through a narrow backend
  -> append authenticated audit event
  -> return bounded result
~~~

While stamping, the kernel also records whether the action falls inside the operator-admitted **task envelope**. The envelope covers the action's capabilities, its egress hosts, and any `push:ref:` and `pr:target:` branch scopes. The kernel writes the verdict to every audit record for the action. Every outside verdict stops the action. A push or pull request outside a declared branch scope adds `intent:push-ref` or `intent:pr-target`. A write (any method but `GET` or `HEAD`) to an admitted package registry adds `intent:registry-write` and needs rank 2, like a publish, because it publishes under whatever token it carries and a compressed upload hides its content from the payload check. npm's advisory lookups, which `npm audit` sends as `POST`, are exempt. The other outside verdicts coincide with an admission, host, or gate-required rule. Nothing is recorded in shadow (D124).

The order matters. An approval cannot make a structurally forbidden operation valid, and an allowed policy rule does not erase a provenance violation. Provenance runs after policy because an action's minimum rank depends on policy's verdict. Egress outside the admitted host set (policy's `intent:egress-host` violation) requires rank 2, and in-intent egress does not. A policy result therefore never removes a rank violation. It only determines which rank applies. Every stage that rejects an action records an audit event, including the loop check.

Typical protected actions include network connections, Git mutations, MCP calls, credential-bearing model requests, provenance floor changes, and high-impact filesystem or session operations.

## 7. Isolation profiles

### Claude Code microVM

Claude Code runs in a Virtualization.framework guest on macOS or in a Cloud Hypervisor (KVM) guest on Linux. Seatbelt or bubblewrap confines the host-side children. The guest has no ordinary NIC or DNS path. Keel communicates over a constrained host and guest channel, and it performs permitted external operations through host relays.

Booting from a prepared image does not make the guest trusted.

The Claude guest also carries a headless Chromium, driven by `agent-browser`. It provides an MCP server for the agent and a CLI for the operator, and the two share one browser (D60). Chromium runs inside the confinement described below, without Chromium's own sandbox (D59). It sends every request through the guest egress relay, and its background calls to Google services are disabled. Screenshots, downloads, and HAR files go to a self-ignoring `.keel-browser/` directory in the workspace.

By default, Keel shares the workspace over virtiofs read-write. To detonate untrusted code, use `--ephemeral-workspace`. It shares the workspace read-only and layers a tmpfs overlay inside the guest. The workload reads the files, but every write stays in guest RAM and never reaches the host. The run manifest records the choice.

Inside the guest, a second confinement layer wraps everything that the operator's terminal runs: tmux, the harness, and every tool it starts. Virtiofs presents the workspace as root-owned, so the workload keeps UID 0. It holds no capabilities and cannot regain any. Its bounding set is empty, `SECBIT_NOROOT` is locked, and `no_new_privs` is set. Three more mechanisms apply on top:

- **Landlock** permits reads everywhere but permits writes only to the workspace, `/tmp`, `/var/tmp`, `/root`, and terminal devices. On the 6.12 guest kernel (Landlock ABI 6), it also confines signals and abstract Unix sockets to the workload's own domain.
- **seccomp** refuses `AF_VSOCK`, packet, and raw IP sockets, namespace creation, mounts, `bpf`, `perf_event_open`, `io_uring`, `userfaultfd`, `ptrace`, module loading, and keyring calls.
- **A cgroup** bounds the process count.

The guest services are the Git, egress, and MCP relays and the terminal bridge. They bind as root and then drop to a separate service UID, so the workload can neither signal nor inspect them. The workload reaches the host only through those relays.

At boot, a confined child tries every forbidden operation and reports the result in the guest report. The host refuses to start the workload unless every layer holds. On an `x86_64` guest, the preflight also issues an x32 call and an `int 0x80` compat call from two children. The host refuses the guest unless `SIGSYS` killed both. A guest relay retries a failed `accept` instead of exiting, and it bridges at most 256 connections at once.

**Process attribution.** PID 1 in the guest is a Rust supervisor. It keeps root. The kernel delivers no signal to PID 1 from inside the guest unless PID 1 installs a handler, so the workload cannot kill it. When the Git, egress, or MCP relay accepts a connection, the relay asks the supervisor which process owns it. The supervisor finds the owner through `/proc/net/tcp` and the per-process file tables. It walks the owner's ancestry and marks every ancestor that runs code the workload could have written:

- an executable under the workspace, `/tmp`, `/var/tmp`, or `/root`
- any file under one of those roots that appears as an argument, which covers Git hooks and scripts with or without a suffix
- a build or package runner (make, npm, cargo, and others) started in one of those roots, or anything running from inside a `node_modules` there
- a process reparented to PID 1, which hides the ancestry that started it, other than Keel's own tmux server

Read-only system paths, such as the guest's bundled browser server, are not workspace code, because Landlock keeps the workload from writing them. A process that is workspace code when it execs keeps that mark, by process id and start time, whatever it later does to its argv. Keel's tmux server has one pane of its own, its first child. A command in any other pane, which the workload opened through the server, is workspace code.

The relay sends this mark ahead of its traffic as an origin frame. The host forwards the frame to the kernel. The kernel stamps it on the action as a **guest-reported** origin, audits it as `origin`, and shows it at the gate as "issued by". Nothing verifies the origin, so it can only narrow. A Git push or pull request from workspace code adds `origin:workspace-code` and reaches the gate.

This layer lives inside the VM boundary. A compromised workload needs a guest kernel exploit to get past it, but the layer does not replace the VM.

### V8 microVM

The V8 workload runs under Node inside the same class of microVM boundary. It uses an existing workspace and a JavaScript entry file. Sensitive effects still pass through the trusted action path.

Use this profile when isolation strength matters. It is the recommended V8 profile.

### V8 host sandbox

The lower-assurance profile runs a pinned Deno binary on the host, on macOS only. Linux refuses `v8-sandboxed`. The profile runs with:

- a cleaned environment
- bounded workspace access
- cached-only module behavior
- no general network permission
- access only to the local Keel proxy that brokered actions need, which requires a per-run credential

Deno checks `--allow-net` against a proxied request's destination. The profile therefore names the admitted hosts in addition to the proxy. The admitted hosts are the declared `egress:` grants, the model endpoint, and GitHub for its capabilities. The outer sandbox still allows outbound connections only to the proxy port, and the kernel still authorizes each request. Deno refuses a host outside the admitted set before the request can reach the trusted gate, so this profile cannot approve undeclared egress interactively.

The profile requires the explicit `isolation:v8-sandboxed` grant. Deno permissions reduce accidental and common direct access. A Deno or V8 escape reaches the host process boundary and not a microVM boundary.

See [V8 isolation](design/v8-isolation.md) for the detailed profile design.

## 8. Network and credentials

### Relay flow

The microVM has no general-purpose network interface. It sends network intent to a host relay. The relay does the following:

1. It validates the requested destination and operation.
2. It asks the trusted kernel for authorization.
3. It establishes an allowed connection.
4. It terminates or originates the relevant TLS session.
5. It substitutes a real credential only at the authorized boundary.
6. It accounts for bytes, requests, model tokens, and session constraints.
7. It records the result.

The workload sees a sentinel credential, not the real model or service secret.

### Model authentication

Keel supports three model authentication paths:

- an Anthropic API key that the host relay holds
- Amazon Bedrock credentials that Keel obtains on the host, with requests signed using SigV4
- an OpenRouter API key that the host relay holds, pinned to one operator-admitted model

Keel does not implement host Claude Code SSO import.

### Credential sources

Each credential comes from the trusted process environment. When the environment names none, it comes from a credential source that the operator stored in `~/.keel/sources.json`. A source is a command, such as a keyring lookup or `gh auth token` (D91). The file holds no secret. The trusted runtime runs the commands that the file names, so `keel-input` refuses the file unless all of these hold:

- The operator owns the file and its directory.
- Neither is a link, and neither is writable by group or others.
- The file lies outside the workspace.

`keel-secrets` resolves only the selected provider's source. It runs the command on a fixed search path with no terminal on its standard streams. Keel names the sources that a run reads at admission and in the manifest.

With a stored GitHub source, the operator does not spell out the Git credential scope. Admission reads the workspace's `origin` with trusted Git and accepts only `https://github.com/OWNER/REPO`. It shows the scope and binds the GitHub token to that repository's push endpoints for the run (D92).

### Task manifest and approval

Before a run with extra authority starts, the trusted terminal renders its task manifest. The manifest lists the declared push, PR, and private-issue-read capabilities, plus explicit egress hosts and registry hosts suggested from the workspace's manifests and lockfiles. Private issue reads use the distinct `github:read-private-issues` capability, and `pr:create` does not silently grant it. The operator must type `APPROVE`. Admitted registry traffic and ordinary feature-branch pushes do not prompt again. Pull requests and dangerous pushes remain bound to their exact action-level approval.

For undeclared egress, `A` approves only the current request, and the approval is consumed once. `G` explicitly accepts the displayed bounded host, port, and method grant, so repeated traffic does not need a full approval round trip. The grant expires after 15 minutes or 64 actions. It waives only the violation reasons that the operator saw, and only while the provenance floor is at least what it was at approval. If the agent reads lower-ranked content afterwards, the request returns to the gate. Credential-bearing and high-impact effects cannot create or use that reusable grant.

### HTTPS handling

For HTTPS, CONNECT and the guest-facing TLS handshake are local setup inside the terminating relay. They do not perform external DNS or TCP. The relay first decrypts and bounds the request, then authorizes the exact HTTP method, path, and body digest. It reads only an origin-form request target, which starts with `/`, not `//`, and has no fragment. Only then may trusted code resolve the admitted name, reject forbidden address classes, open the upstream socket, and substitute a scoped credential. This design keeps one user-visible request at one meaningful gate. It also prevents a generic CONNECT allowance from becoming a DNS or port-probing primitive.

### Egress handshake and timeouts

The egress broker uses a two-stage V2 handshake. The relay first receives and bounds a complete request. The trusted broker then acquires the serialized adjudication slot and returns `P` (pending) within the client's five-second machine timeout. A queued request has no `P` and no active human-decision clock. `P` grants nothing. It only proves that the broker is now adjudicating the request. The relay then waits up to five minutes for one terminal byte: `A` (allowed), `D` (denied), or `E` (trusted execution failed). The kernel's human-decision deadline is 4 minutes 45 seconds, so the kernel can close the gate and return `D` before the outer relay deadline. If the peer hangs up or the broker shuts down while the gate is pending, the decision is cancelled, and late input cannot start the effect or create a grant. This separation stops a legitimate human approval from looking like an unresponsive broker and tearing down the model connection.

A request frame must arrive whole within ten seconds, not only each read within half a second, so a client that drips bytes cannot hold a slot. At most 64 connections are being decided at once. Established bridges, such as keep-alive egress sessions, have their own bound of 512 and do not count against those slots.

### Model budgets

Model budgets use a kernel-owned reservation lifecycle. Keel does not treat a connection close as evidence that no provider work occurred. Authorization creates an `authorized-unsent` reservation. Trusted TLS custody marks it `send-attempted` immediately before the first upstream application byte. Keel releases a reservation in full only when it can prove the request never reached that point. A complete trusted usage record settles actual tokens and cost. A successful stream can end early after the provider's opening usage event. In that case Keel commits a trusted upper bound (`committed-observed`), which is the sum of three amounts, capped at the reservation:

- the exact input that the provider stated
- the bytes of text, thinking, and tool input already streamed, since a token is at least one byte
- a 4,096-token margin for output that the provider generated but has not yet delivered

Four cases commit the full conservative reservation: a failure before that event, a malformed or missing usage record, a non-success response, and any other ambiguous post-send outcome.

A model request whose input bound would pass the ceiling is refused at once (D104).

Model connections use a ten-minute upstream idle timeout, because a large request can take minutes to produce its first event. Other upstream connections keep ten seconds. Keel writes every terminal transition to the authenticated audit stream.

## 9. Policy

The trusted policy evaluator consumes a closed, typed action and explicit session facts. At authorization time it does not interpret arbitrary natural language.

The natural-language compiler is outside the trusted computing base:

~~~text
operator text
  -> untrusted translation
  -> closed intermediate representation
  -> Cedar policy
  -> Rego artifact
  -> Rust expectation
  -> differential checks
  -> explicit acceptance
  -> content-addressed policy artifact
~~~

This pipeline catches disagreement between generated representations, and it prevents an unreviewed draft from authorizing a run. It cannot prove that the source sentence expressed the operator's intended policy.

Review of repeated denials is scoped, not session-global. The kernel hashes a canonical action class and target into an opaque denial scope. Cedar sees only the recent behavioral-denial count for the scope that it is currently evaluating. The active window is 15 minutes. Operator, policy, and structural denials can contribute to the count. Resource outcomes do not contribute, such as provider failures, exhausted model budgets, and transport errors. Approving the `repeated-denials-same-scope` escalation clears behavioral history only for the exact reviewed scope. Cumulative denial totals remain audit statistics. They do not silently make unrelated Bedrock or GitHub traffic require approval.

## 10. Provenance

### Floors and ranks

Keel records ranks for classified results that cross a mediated boundary, and it keeps a scalar floor for the live broker. The guest can read the workspace directly, so production runs conservatively record `workspace://direct-exposure` at rank 0 during admission. A successful workspace write records the floor that was active when the write occurred, for same-broker write inheritance. A new broker does not import those unsigned write labels. It treats the directly exposed workspace conservatively at rank 0.

In `floor` mode, an action below its minimum rank escalates to the trusted gate. The default minimum-rank table is:

| Action shape | Minimum rank |
| --- | ---: |
| Force, default-branch, or manifest-touching Git push | 2 |
| Pull request or publication | 2 |
| Egress outside the admitted host set | 2 |
| In-intent egress and other local actions | 0 |

An `A` approval authorizes only the exact action shown. It does not change the floor. Raising the floor is a distinct, high-risk operator attestation against the live broker and its displayed read history. In an attached mux session, use `Ctrl-A`, `/floor-lift [1-3]`, Enter. Alternatively, run `keel floor lift SESSION [1-3]`, which submits the same request to that live session, and then complete the trusted challenge in the attached terminal. Both routes use the kernel's operator channel and the same audit chain as the action they affect. A lift vouches for the read history that it displayed. Keel denies the lift if the floor or its read history changed while the challenge was pending.

The default floor mode therefore prevents lower-ranked influence from driving a higher-ranked effect. The effect needs either an exact-action approval or an explicit operator floor lift. This addresses a common prompt-injection pattern:

~~~text
untrusted repository or network text
  -> influences the model
  -> model proposes a sensitive action
  -> provenance floor escalates the action
~~~

`gate-context` records the same floor and shows it at gates, but it does not add a minimum-rank violation. It is observability, not rank enforcement.

Between explicit live lifts, the floor only goes down. A later classified observation can lower it again. Keel writes `floor.json` at shutdown for status and continuity evidence. The session directory is unsigned and untrusted, so a new or continued run never imports that file as authorization. It begins again with the rank-0 direct-workspace observation.

### Payload provenance

Keel also enforces **payload provenance** (D81). At admission, trusted code indexes the committed `HEAD` tree with the hardened host Git, as winnowed fingerprints. Text blobs are private and credential-shaped paths are secret, unless the operator declares `workspace:public`. Keel scans every decrypted non-model request target and body against that index and judges it against its destination's clearance. The workspace's own GitHub origin may receive private content, the model endpoint may receive anything, and every other host may receive only public content. The kernel stamps the resulting `FlowVerdict` on the action and audits it as `flow`. A leak above clearance adds the `payload:flow` gate reason, and Keel denies admitted secret content outright (`deny:payload-secret`). The scan detects verbatim and escape-encoded copies. It does not detect paraphrase or compression.

### Push integrity

The kernel derives the integrity direction itself and checks it on pushes. The steps are:

1. `keel-gitd` hands over the exact receive-pack body.
2. The kernel binds the push permit to that body's digest.
3. The kernel indexes the pack with the hardened host Git, in a fresh repository. The repository's only other objects are a private bare copy of the admitted branch in the broker's own directory. The kernel reads only the objects that the copy lacks.
4. The body's own ref commands replace the relay's list.

The kernel derives force itself. A deletion, or an old commit that is not an ancestor of the new one, is a rewrite. It derives protected-path changes against admitted history, by comparing a new ref with the admitted `HEAD`. A body whose commands cannot all be read counts as force, default-branch, and manifest at once. The relay's flags can only raise these, and the gate shows the kernel's protected view, not the relay's diff.

On the default branch, every pushed file is protected. On other branches, manifests and CI paths are protected. A line there is unaccounted if the admitted `HEAD` does not commit it and the model did not write it in a tool call. An unaccounted line adds `payload:integrity`. A pack that does not resolve against the private copy is uninspectable, and it adds `payload:integrity` too. The kernel also judges pushed blobs for flow against the remote. A payload violation on an action outside the envelope, at a floor below 2, requires the typed challenge.

### Limits

Provenance is conservative metadata, not semantic understanding. Git author text is not authentication. The scalar is session-wide, so it cannot tell when content leaves the model's current context.

Per-turn provenance is not built. Simulated sessions showed that a finer floor would remove no prompt (D105), and the shadow digest log that measured it was removed (D124). Older audit chains still carry its `kernel.model-context` records, which the verifier reads like any other record.

## 11. Trusted input and rendering

### Untrusted terminal, trusted screen

The terminal renderer and the normal PTY are untrusted. They may display arbitrary text, including a fake approval prompt.

The sandboxed renderer terminates the guest's incremental terminal stream in the pinned `@xterm/headless` 6.0.0 model. It uses `@xterm/addon-serialize` 0.14.0 to emit bounded, length-prefixed complete snapshots. It adds no permanent chrome, so guest tmux still reserves the familiar one-row footer that lists the `Ctrl-A` commands. The footer is persistent discoverability, not authority. When a gate is pending, the renderer temporarily replaces the footer with a reverse-video approval notice, and trusted input changes the terminal title. The workload can imitate both, so they remain notification and not authority.

Terminal-generated replies, such as cursor-position reports, return to the guest as a separate bounded frame type. They never reach the operator terminal, and they cannot enter the trusted approval-input path.

Ctrl-] is the secure-attention key. In mux sessions, the trusted `Ctrl-A` command mode can emit the same event with `/approve` for terminals that intercept Ctrl-]. The key switches input to the trusted approval path, which renders the action from trusted data. Untrusted text on that screen, such as a diff or pull-request body, appears in a gutter bounded to 80 lines of 240 characters. The gutter stops that text from passing for the screen's own lines or scrolling the header away. A summary line beside the prompt restates the action. High-risk actions can require a challenge instead of a single-key approval.

During that takeover, the renderer continues updating its private screen while trusted input discards complete display snapshots. Resume clears the trusted view and requests one fresh snapshot. Keel replays no guest delta, and no terminal-sequence seam has to cross the trust boundary. Resize events update the guest PTY and the renderer viewport from the same dimensions.

### Approval decisions

Exact-action `A` approvals are:

- bound to the exact action
- short-lived
- single use
- recorded in the audit chain

When the trusted screen offers it, `G` is a separate decision that creates only the displayed host, port, and method grant. The grant expires after 15 minutes, 64 actions, or a drop in the floor. Credential-bearing and high-impact effects remain ineligible.

A pending gate also has a bounded lifecycle. When the 4-minute-45-second kernel deadline expires, the pending decision becomes inactive. The trusted input process clears its approval state and notification, and a later keypress cannot approve the expired action. The relay receives a terminal denial before its five-minute wait expires. A peer disconnect or broker shutdown cancels the same pending state immediately. The kernel rechecks cancellation before and after the executor, and it creates a grant only after successful execution. A disconnect cannot roll back an effect that had already begun.

The operator's decision does not hold the broker's state. The kernel runs every check up to the gate under the broker lock. It then releases the lock and waits holding only the gate's own lock, which serializes prompts. Meanwhile, traffic that needs no decision and in-flight model and response accounting continue. After the decision, the kernel re-derives the action's reasons against the session as it then stands. It refuses the approval if any reason was not on the operator's screen. For example, another request may have lowered the floor during the wait.

A run admitted with `--max-prompts N` or `--unattended` (N = 0) wraps the trusted gate in a `CappedGate` (D113). After N prompts, and for any scope that already carries `repeated-denials-same-scope`, the gate refuses with no prompt and reports `prompt-cap` as its authority. The kernel records that refusal as unavailable with a resource origin, so it adds to no repeated-behavior count. A floor lift is the operator's own request and is never capped. The cap only takes prompts away, so it needs no admission. The manifest records it and the admission screen lists it.

A pull request always needs the operator, except under `pr:draft` (D114). Then a draft PR to the workspace origin, from a branch this run pushed with no prompt, to a `pr:target:` base, with a bounded title and body whose links name only admitted hosts, and at most three per run, drops `admission:pr-create`, `kernel:gate-required`, and `kernel:minimum-rank`. The effect permit binds `draft`, so the request that leaves is the draft that was allowed. The launcher keeps `pr:draft` only for an origin that an anonymous read shows is private.

The persistent mux is a usability layer. Its tab UI and terminal painting do not make authorization decisions. The trusted supervisor accepts attachment input only from a peer in its controlling terminal's foreground process group. Background and terminal-less socket clients cannot enter secure-attention mode.

## 12. Audit and session state

### The audit chain

Each security-relevant decision produces a structured event. Keel chains the events and signs them with an in-memory per-run Ed25519 key. It persists only the public verification key and prints the audit and verifier paths at exit. The CLI can verify the chain or produce a report.

Before the runtime backend starts, trusted input records `kernel.run-admitted`. This record holds a canonical manifest of everything the run was admitted with, and the manifest's SHA-256. The manifest covers component and boot-artifact digests, policy, workspace state, authority and credential scopes, model terms, and run shape. A run whose manifest cannot be hashed or written does not start. The backend boots the private image copies that admission hashed. A same-user process can still race that copy, so the digests are strong evidence, not exclusive custody.

An `executed` action means that the kernel authorized it, not that it completed. What became of the action is a separate `kernel.reported-outcome` on the same action. The outcome is one of two reports:

- a Git relay's claim that a push completed or failed
- the trusted proxy's report that a request was `unsent` because the credential layer refused it after authorization, as when the request carried a sentinel for another host (D97)

### Verification and what the audit proves

The verifier reports a sealed complete stream separately from an authenticated but unsealed prefix. A partial final record, as a writer killed mid-record leaves, ends the authenticated prefix and is reported as truncated. The verifier names the retired signature format instead of treating it as generic corruption. Gate events state whether a trusted operator prompt was actually presented, and deny-only decisions do not count as prompt fatigue.

By default, an action commits to its exact target with a hash. The one exception is an egress gate the operator answered at a prompt (approve, grant, or deny): its event also records `gate_host`, the host and port with no path or query, so `keel report --approvals` can name hosts approved in every session (D109). A gated action whose every reason a standing grant could answer also records `want`: the grants, in normal form, that would have admitted it with no prompt (`egress:HOST`, `push:ref:refs/heads/BRANCH`, or `pr:create` with `pr:target:BASE`). Only names the grant parser accepts are written, and an action with any prompt-only or never reason records none (D111). A refusal the runtime makes on the operator's behalf (shutdown, a prompt already pending, untrusted input) is recorded as unavailable, not as an operator denial. A run admitted with `--record-targets` also writes each network action's method, host, port, and query-free path in plain text, through the same redactor, for incident response. Denial events also record the typed origin, the opaque canonical-scope digest, whether the denial counted toward repeated-behavior review, and the recent same-scope count. Model reservation events name their run-local reservation and terminal outcome (`released-unsent`, `settled-actual`, `committed-observed`, `committed-conservative`, or `overrun`). They record no response content.

The audit design provides local tamper evidence relative to the key and verifier. It is not remote attestation, and it cannot prove that a compromised host recorded reality. Every run that opens a chain ends with a signed teardown receipt, from its supervisor or from the run itself. A crashed supervisor leaves none, and crash recovery records are unsigned observations.

### Guest event stream

In a microVM run, the guest's PID 1 also streams its own account of the run over a dedicated vsock port. The stream carries process execs and exits from the kernel's process-events connector, file writes from fanotify on the workload's writable mounts, and tool calls that Claude Code's managed hooks send to a datagram socket that PID 1 owns. The VM backend (VZ or Cloud Hypervisor) stamps each bounded, validated line with host time. It appends the line to `guest-*.ndjson`, the one session file that the trusted launcher lets the untrusted runtime write. These events are guest claims. They are outside the audit chain, and they never reach a decision. `keel export` joins them with the authenticated audit chain into OpenTelemetry traces, and links each action to the tool call open when it began. `keel index` copies both into a disposable SQLite file for queries across sessions (D116). `keel report --html` writes a session's authenticated chains as one static page with no script, and refuses a chain that fails authentication (D127).

### Session state

Session state also records enforcement boundaries, provenance floors, budgets, runtime identity, and continuation metadata. The session directory is not a trusted namespace, so a new run does not use unsigned continuation metadata as authority. It starts with a conservative untrusted-workspace observation.

### Persisted formats

Every file Keel persists names its format version, and a file without one is version 1, as every v0.1.x file is. A reader refuses or skips a version it does not know rather than misread it (D120). The audit chain names its format in the signed fields of its first record, and the verifier reads it before checking that record. Readers of evidence (audit records, admission manifests, guest events, recovery records, `floor.json`) ignore fields they do not know: the fields are signed or advisory, and a report that knows them still sees them. Readers of authority-bearing input refuse an unknown field, because dropping a restriction a newer Keel added would grant more than the operator accepted. These are the policy and session-policy artifacts, the credential sources file, the install configuration, and the accepted-heads ledger, where an unreadable entry counts as no acceptance (D121). The teardown receipt also refuses unknown fields, because its signature covers a fixed field set.

An accepted policy keeps the Cedar schema text it was accepted under. Trusted `keel-policy` evaluates it under the built-in schema, and loads it only if that text is listed in `crates/trusted/keel-policy/policy/released-schemas.sha256`, so the schema can grow without invalidating accepted policies. A new context attribute must be optional (D119). `tests/compat/` holds artifacts from each release, and [`compat.rs`](../crates/untrusted/keel-cli/tests/compat.rs) requires the current build to read every one with the result that release gave.

## 13. Run lifecycle

A run goes through these steps:

1. Resolve configuration and pinned runtime artifacts.
2. Select an isolation profile, workspace, harness, policy, and provider.
3. Suggest registry hosts from manifests and lockfiles and obtain trusted task admission for the exact declared authority, including the exact model token ceiling. Values above the kernel defaults require admission. Lower values narrow authority.
4. Create session state, audit material, relays, and the isolation boundary.
5. Run the workload while mediating protected actions.
6. Detach, continue, or request a cooperative stop, according to the mux and run options. A persistent stop returns only after the supervisor's signed teardown receipt is durable. It reports an unmet check or a forced fallback as failure.
7. Close relays, write the terminal audit seal, finalize local evidence, and report audit locations.

Before step 5, trusted `keel-input` records `kernel.run-admitted`, a canonical manifest of what the run was admitted with, and refuses the run if it cannot ([`admission_manifest.rs`](../crates/trusted/keel-input/tests/admission_manifest.rs)). The backend boots the image copies that the manifest hashed, but a same-user process can race that copy. For a persistent session, the supervisor signs a teardown receipt after the seal. It uses a key that the chain's `kernel.run-teardown` record names, and the receipt binds the seal digest, its serve-side checks, and the digests of `floor.json` and `attach.exit` ([`serve_receipt.rs`](../crates/trusted/keel-input/tests/support/serve_receipt.rs)). Each run also records the host resources it creates in the chain. `keel recover` can then release exactly what a crashed run's authenticated record names, and it writes an unsigned recovery record ([`crash_recovery.rs`](../crates/trusted/keel-input/tests/support/crash_recovery.rs)).

## 14. Source layout

~~~text
crates/
  trusted/
    keel-audit/
    keel-input/
    keel-kernel/
    keel-policy/
    keel-provenance/
    keel-secrets/
  untrusted/
    keel-cli/
    keel-compile/
    keel-conn/
    keel-gitd/
    keel-isolate/
    keel-mcp/
    keel-render/
docs/
  design/
  examples/
ci/
~~~

The top-level planning records preserve project history. The local `.phase0` and `.phase1` directories, when present, contain generated development artifacts. They are not source documentation, and they are not part of the runtime trust boundary.

## 15. Invariants and verification

The repository checks in [`ci/check_invariants.py`](../ci/check_invariants.py) enforce the intended crate partition, the trusted-code line limits, the dependency restrictions, and the forbidden patterns:

| Invariant | Checks |
| --- | --- |
| I1 | Each trusted crate's first-party Rust stays within its line limit, and the total is reported |
| I2 | Every trusted crate root forbids unsafe code |
| I3 | Trusted crates do not depend on untrusted crates |
| I4 | Trusted direct dependencies match the per-crate allowlist in [`trusted-dependencies.toml`](../ci/trusted-dependencies.toml), and trusted code has no runtime-loading markers |
| I5 | `Stamped` has private fields and a compile-fail construction test |
| I6 | Only the offline compiler carries policy oracles, and no untrusted live decision path exists |
| I7 | Credential and signing-key types are opaque, non-serializable, and zeroized |
| I8 | Startup-validated channels require exactly one declared gate class |
| I9 | Only `keel-input` owns operator stdin, and the renderer rejects TTY inheritance |
| I10 | Policy bundles require matching caller, manifest, and content hashes |
| I11 | Every protected kernel state is rejected before policy and gate evaluation |
| I12 | Production Git invocations use hardened, non-interactive configuration |
| I13 | The broker's audit wrapper forwards every audit record the kernel can write |

To run the checks:

~~~sh
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
./ci/phase0.sh
~~~

These checks are necessary evidence for the architecture. They are not a formal proof of memory safety, policy correctness, hypervisor isolation, or end-to-end security.

## 16. Implemented versus planned

The table lists what is implemented today, with the tests that exercise each item. The headless end-to-end suite in [`ci/e2e.py`](../ci/e2e.py) and the manual runbook in [E2E](E2E.md) cover the same paths against a real VM.

| Capability | Evidence |
| --- | --- |
| VZ microVM execution for Claude and V8 workloads, with no ordinary guest networking | `hostile_curl_requests_cross_the_runtime_and_fail_closed` in [`relay.rs`](../crates/untrusted/keel-isolate/src/relay.rs) |
| Second confinement layer inside the guest: no capabilities, Landlock, seccomp, bounded cgroup | `confinement_preflight_requires_every_layer` in [`keel-mcp`](../crates/untrusted/keel-mcp/src/lib.rs) |
| Lower-assurance host V8 sandbox with an explicit grant | [`v8_runtime.rs`](../crates/untrusted/keel-isolate/tests/v8_runtime.rs), [`runtime_security.rs`](../crates/trusted/keel-input/tests/support/runtime_security.rs) |
| Trusted action stamping and structural denials | I5 and I11, and the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs) |
| Cedar policy enforcement | [`primary_scenario.rs`](../crates/trusted/keel-policy/tests/primary_scenario.rs), [`stateful_rules.rs`](../crates/trusted/keel-policy/tests/stateful_rules.rs), [`runtime_broker.rs`](../crates/trusted/keel-input/tests/runtime_broker.rs) |
| Provenance floors and inherited write labels | [`provenance_gate.rs`](../crates/trusted/keel-kernel/tests/provenance_gate.rs), [`push_provenance.rs`](../crates/trusted/keel-kernel/tests/push_provenance.rs), [`write_inheritance.rs`](../crates/trusted/keel-provenance/tests/write_inheritance.rs) |
| Guest process origin on MCP connections and pushes | `a_pull_request_carries_the_guest_origin_of_its_mcp_connection` in [`keel-mcp`](../crates/untrusted/keel-mcp/src/lib.rs) |
| Trusted approvals through secure attention, with exact `A` and bounded `G` | [`secure_attention.rs`](../crates/trusted/keel-input/tests/secure_attention.rs), [`egress_grant_scope.rs`](../crates/trusted/keel-kernel/tests/egress_grant_scope.rs) |
| Request, rate, cost, and loop constraints | [`model_budget.rs`](../crates/trusted/keel-kernel/tests/model_budget.rs), [`model_lifecycle.rs`](../crates/trusted/keel-secrets/tests/support/model_lifecycle.rs) |
| Credential-aware Anthropic, Bedrock, and OpenRouter relays | [`credential_scope.rs`](../crates/trusted/keel-secrets/tests/support/credential_scope.rs), [`openrouter.rs`](../crates/trusted/keel-secrets/tests/openrouter.rs), [`model_auth.rs`](../crates/trusted/keel-secrets/tests/model_auth.rs) |
| Operator-declared run scope (`--profile scoped`), including `--scope none` | [`scope.rs`](../crates/trusted/keel-provenance/tests/scope.rs), [`scoped_run.rs`](../crates/trusted/keel-input/tests/scoped_run.rs), [`scoped_provider.rs`](../crates/trusted/keel-input/tests/scoped_provider.rs) |
| Stored credential sources and the sources-file refusals | [`sources.rs`](../crates/trusted/keel-secrets/tests/support/sources.rs), [`credential_sources.rs`](../crates/trusted/keel-input/tests/support/credential_sources.rs), and the `credential-sources` E2E case |
| Canonical admission manifest recorded before the workload starts | [`admission_manifest.rs`](../crates/trusted/keel-input/tests/admission_manifest.rs) |
| Authenticated hash-chained audit records with a terminal seal | [`verification_status.rs`](../crates/trusted/keel-audit/tests/verification_status.rs) and the [`keel-audit`](../crates/trusted/keel-audit/src/lib.rs) unit tests |
| Checked teardown, signed stop receipt, and crash recovery from in-chain resource records | [`teardown.rs`](../crates/trusted/keel-input/tests/support/teardown.rs), [`run_teardown.rs`](../crates/trusted/keel-audit/tests/run_teardown.rs), [`serve_receipt.rs`](../crates/trusted/keel-input/tests/support/serve_receipt.rs), [`crash_recovery.rs`](../crates/trusted/keel-input/tests/support/crash_recovery.rs) |
| Persistent mux sessions | [`mux_command.rs`](../crates/trusted/keel-input/tests/mux_command.rs), [`session_runtime.rs`](../crates/trusted/keel-input/tests/support/session_runtime.rs), [`session_status.rs`](../crates/trusted/keel-input/tests/session_status.rs) |
| Differential natural-language policy compilation and artifact acceptance | `draft_is_differentially_verified_and_hash_bound` in [`keel-compile`](../crates/untrusted/keel-compile/src/policy.rs), and I10 |

Planned:

- exclusive custody of the staged boot images (a same-user process can race the copy)
- a receipt from a crashed supervisor
- host V8 on Linux, ARM64 Linux on real hardware, and live-model runs in CI
- a distributed evaluation and reinforcement-learning substrate
- stronger packaging, release reproducibility, and evaluation evidence

See the [threat model](THREAT-MODEL.md) for the security consequences and the [roadmap](ROADMAP.md) for future work.
