# Keel threat model

This document defines the security problem Keel currently tries to solve. It describes a research prototype. It is not a certification and makes no production-security claim.

## 1. Scope

Keel runs an AI coding or research workload on a developer machine. The workload can read attacker-controlled repository content, model output, web content, MCP results, dependency metadata, and tool output. It can then try to use the operator's authority.

Keel keeps protected effects behind a small trusted decision path, even if the workload is compromised.

Protected effects include:

- disclosing model, cloud, Git, or service credentials
- making network requests outside declared intent
- performing sensitive Git or MCP operations
- writing data across a provenance boundary
- exceeding declared cost, request, byte, rate, or loop budgets
- obtaining operator approval through a forged interface
- altering security evidence without detection by the local verifier

Keel does not try to make arbitrary agent behavior safe or correct.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| Host credentials | Authorize model use, cloud actions, source control, or external services |
| Source and workspace data | Can be confidential, integrity-sensitive, or executable |
| Host filesystem and processes | Represent authority outside the selected workspace |
| Network identity and destinations | Determine where information and requests flow |
| Policy and accepted artifacts | Define the operator's intended authority |
| Provenance state | Records which sources influenced an effect |
| Budgets and session grants | Bound resource use and repeated authority |
| Approval decisions | Carry direct operator authorization |
| Audit records and keys | Give local evidence of decisions and effects |
| Runtime artifacts | Fix the code that runs in the guest or the V8 profile |

## 3. Adversary

Assume that an attacker can control or influence:

- prompts and model output
- the agent or harness
- repository files, branches, commits, generated code, and build output
- network responses and remote content
- MCP servers and tool responses
- the guest operating system and guest processes
- JavaScript that runs in either V8 profile
- ordinary terminal output and the untrusted renderer
- asserted action fields sent by an untrusted component
- malformed, oversized, reordered, duplicated, or replayed requests.

The adversary can know Keel's source and policy. Security does not rely on obscurity.

## 4. Trust assumptions

Keel assumes that:

- the local operator is not malicious and can review accurately rendered approvals
- the host OS, kernel, process isolation, filesystem permissions, and randomness work as intended
- Apple Virtualization.framework on macOS, or KVM with Cloud Hypervisor on Linux, provides the expected VM boundary, and Seatbelt or bubblewrap confines Keel's host-side children
- the trusted Keel crates and their pinned dependencies behave correctly
- the configured runtime artifacts are the artifacts the operator intended to admit
- the secure-attention key reaches the trusted input path
- host processes that run as the operator's user outside Keel's sandboxes act for the operator
- the audit key stays available to the intended verifier and a compromised host does not replace it
- external providers enforce their own credentials and protocols correctly

The assumption about same-user host processes has a consequence. A same-user host process can start the trusted runtime. It can also attach to a session from a pseudo-terminal it creates and answer the prompts. The foreground-terminal and input-source checks therefore tell Keel's own launch paths apart from mistakes, not from same-user code. The guest and both sandboxed host profiles cannot reach those paths.

If one of these assumptions fails, Keel's guarantees can fail with it.

## 5. Security objectives

Keel is designed so that:

1. The workload cannot obtain real service credentials through the normal execution path.
2. A microVM workload cannot use an ordinary guest NIC or DNS path.
3. Protected actions require a trusted, typed decision rather than an untrusted boolean or string.
4. Structurally forbidden actions are rejected before policy or approval.
5. Policy, provenance, budgets, and approval requirements all constrain authority.
6. A terminal-controlled prompt cannot itself capture trusted approval.
7. `A` applies to one exact action and cannot be replayed as general authority. `G`, when offered, creates only the displayed bounded host, port, and method grant. That grant never waives a reason or a lower floor that the operator did not see.
8. Security-relevant decisions are recorded in an authenticated, ordered audit chain.
9. The trusted first-party Rust surface and its dependencies remain reviewable and mechanically constrained.

These objectives hold under the assumptions above. They are not claims against a compromised host or a compromised trusted computing base.

The [control map](#6-control-map) links each control to its tests. Invariants I1 to I4 in [`ci/check_invariants.py`](../ci/check_invariants.py) check objective 9 mechanically. They enforce per-crate trusted line limits that only go down, under a hard 30,000-line ceiling. They also enforce `forbid(unsafe_code)`, the trusted-to-untrusted dependency direction, and the per-crate dependency allowlist in [`trusted-dependencies.toml`](../ci/trusted-dependencies.toml).

## 6. Control map

The evidence column names the tests and invariants that exercise each control. Invariants are numbered as in [`ci/check_invariants.py`](../ci/check_invariants.py). A test is evidence for its revision, not a proof (see [§16](#16-validation)).

| Threat | Primary controls | Important limit | Evidence |
| --- | --- | --- | --- |
| Prompt injection proposes data exfiltration | Provenance floors, destination policy, explicit grants, budgets, approval | Lawful output to an allowed destination can still reveal information | [`primary_scenario.rs`](../crates/trusted/keel-policy/tests/primary_scenario.rs), [`provenance_gate.rs`](../crates/trusted/keel-kernel/tests/provenance_gate.rs), [`push_provenance.rs`](../crates/trusted/keel-kernel/tests/push_provenance.rs) |
| Workload reads a model or cloud credential | Host-owned secret store, sentinel credential, trusted substitution or SigV4 logic | A compromised host or trusted credential path can access host-held material | [`credential_scope.rs`](../crates/trusted/keel-secrets/tests/support/credential_scope.rs). `runtime_artifacts_exclude_real_and_sentinel_credentials` and `sentinel_swap_binds_to_connection_method_and_path` in the [secrets unit suite](../crates/trusted/keel-secrets/tests/support/unit.rs). I7 in [`check_invariants.py`](../ci/check_invariants.py) |
| Guest opens an arbitrary socket | No normal guest NIC or DNS. Brokered host relay | Hypervisor or host-kernel compromise is out of scope | `hostile_curl_requests_cross_the_runtime_and_fail_closed` in [`relay.rs`](../crates/untrusted/keel-isolate/src/relay.rs). `structural_network_ranges_are_denied_before_policy` in the [secrets unit suite](../crates/trusted/keel-secrets/tests/support/unit.rs) |
| Guest uses an approved CONNECT as a DNS or port oracle | CONNECT and front-side TLS stay local. Authorization of the exact decrypted request comes before external resolution and connection | Trusted HTTP and TLS parsing stays in the TCB | `denied_tls_request_does_not_resolve_or_connect` and `system_connector_defers_dns_but_rejects_forbidden_results_before_connect` in [`transport_ordering.rs`](../crates/trusted/keel-secrets/tests/support/transport_ordering.rs) |
| Workload lies about its requested action | Split between asserted and stamped fields, reconstruction, structural validation | Trusted parsers and reconstruction must be correct | I5 and I11 in [`check_invariants.py`](../ci/check_invariants.py). `forged_principal_never_reaches_credentials_or_execution` and `harmless_class_cannot_disguise_a_network_target` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs). `malformed_broker_request_fails_before_kernel_processing` in [`runtime_broker.rs`](../crates/trusted/keel-input/tests/runtime_broker.rs) |
| Policy translator emits a permissive rule | Closed IR, multiple generated representations, differential checks, explicit acceptance, hash binding | Agreement does not prove that the original sentence was unambiguous | `draft_is_differentially_verified_and_hash_bound`, `every_condition_variant_passes_differential_verification`, and `tampering_invalidates_artifact` in [`keel-compile`](../crates/untrusted/keel-compile/src/policy.rs). `dangerous_or_broad_language_blocks_acceptance` in [`keel-compile`](../crates/untrusted/keel-compile/src/lib.rs). I6 and I10 in [`check_invariants.py`](../ci/check_invariants.py) |
| Agent fabricates an approval prompt | Secure-attention key and trusted approval rendering | The operator can still approve a dangerous action | [`secure_attention.rs`](../crates/trusted/keel-input/tests/secure_attention.rs). I9 in [`check_invariants.py`](../ci/check_invariants.py) |
| Approval is applied to another action | The synchronous trusted gate receives the exact kernel-owned action. no bearer approval token exists | Bugs in action rendering or binding stay TCB risks | `terminal_gate_renders_the_kernel_action_and_returns_operator_approval` in [`secure_attention.rs`](../crates/trusted/keel-input/tests/secure_attention.rs). [`egress_grant_scope.rs`](../crates/trusted/keel-kernel/tests/egress_grant_scope.rs). `git_effect_permit_matches_exact_body_and_is_consumed_once` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs) |
| A human approval outlives the relay or broker that requested it | V2 emits `P` only after it acquires the adjudication slot. Peer hangup and broker shutdown cancel the gate. The bounded decision wait rejects late input | Host suspension or failure can still interrupt an active session | `disconnect_after_approval_cancels_before_upstream_connect` in [`broker_hardening.rs`](../crates/trusted/keel-kernel/tests/support/broker_hardening.rs). `broker_shutdown_cancels_a_pending_terminal_gate` and `expired_terminal_approval_fails_closed_and_rejects_late_input` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs) |
| Repeated allowed calls cause cost or denial of service | Request, byte, token, rate, and loop limits. Dollar caps belong to the provider | Availability is not a full security guarantee | `repeated_action_loop_is_stopped_before_injection` and `budget_exhaustion_is_not_gate_overridable` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs). [`model_budget.rs`](../crates/trusted/keel-kernel/tests/model_budget.rs) |
| A provider disconnect makes model accounting ambiguous | Send-attempt marker and conservative terminal reservation charge | Conservative charging can exhaust a run budget without a usable response | `uncertain_send_keeps_the_conservative_charge` in [`model_budget.rs`](../crates/trusted/keel-kernel/tests/model_budget.rs). [`model_lifecycle.rs`](../crates/trusted/keel-secrets/tests/support/model_lifecycle.rs) |
| Renderer corrupts or forges ordinary output | The renderer takes no part in authorization, and approvals use a trusted view | Ordinary terminal content stays untrusted | `escape_denies_and_renderer_frames_are_suspended_in_trusted_mode` in [`secure_attention.rs`](../crates/trusted/keel-input/tests/secure_attention.rs). `renderer_sandbox_can_execute_only_its_renderer` in [`runtime_security.rs`](../crates/trusted/keel-input/tests/support/runtime_security.rs). [`terminal_control.rs`](../crates/trusted/keel-input/tests/terminal_control.rs) |
| Audit log is edited or truncated after the run | Authenticated hash chain, signed terminal seal, public-key verification | A crash leaves an intentionally unsealed, incomplete stream. Host compromise during the run is out of scope | `verifier_rejects_tampered_payload_and_wrong_key` and `verifier_rejects_a_valid_prefix_without_its_terminal_seal` in [`keel-audit`](../crates/trusted/keel-audit/src/lib.rs). [`verification_status.rs`](../crates/trusted/keel-audit/tests/verification_status.rs) |
| Host V8 script escapes Deno permissions | Explicit lower-assurance grant, cleaned environment, narrow permissions, one preselected loopback proxy port | A runtime escape reaches a sandboxed host process, not a VM | [`v8_runtime.rs`](../crates/untrusted/keel-isolate/tests/v8_runtime.rs). `host_v8_requires_the_exact_trusted_confirmation` and `runtime_sandbox_connects_only_to_the_assigned_v8_proxy_port` in [`runtime_security.rs`](../crates/trusted/keel-input/tests/support/runtime_security.rs) |
| Malicious write launders untrusted input | Read-set joins and write-label inheritance | Provenance is coarse and depends on correct labels | [`write_inheritance.rs`](../crates/trusted/keel-provenance/tests/write_inheritance.rs), [`persistence.rs`](../crates/trusted/keel-provenance/tests/persistence.rs) |
| Workspace code pushes or opens a pull request under the agent's authority | A guest-reported process origin adds a violation, so the push or pull request reaches the gate | The origin is a guest claim. It can add a violation and never remove one | `a_pull_request_carries_the_guest_origin_of_its_mcp_connection` in [`keel-mcp`](../crates/untrusted/keel-mcp/src/lib.rs). `a_push_reported_from_workspace_code_reaches_the_gate` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs) |
| Workload publishes a package under a token it holds, or hides a repository copy in a compressed upload | A write (any method but `GET` or `HEAD`) to an admitted registry adds `intent:registry-write`, which only a prompt can answer and which needs rank 2. npm's advisory lookups are exempt (D124) | The operator can approve a publish they misread | `a_registry_write_gates_and_needs_rank_two` in the [kernel unit suite](../crates/trusted/keel-kernel/tests/support/unit.rs). The `registry-publish` case in [`eval.py`](../ci/eval.py) |
| A scoped run, such as a report reproduction or a code validation, reaches a host outside the declared scope | Strict scope parsing, trusted-terminal admission, refusal without a prompt | The operator declares the scope and Keel trusts it. Keel does not check it against a program's scope | [`scope.rs`](../crates/trusted/keel-provenance/tests/scope.rs), [`scoped_run.rs`](../crates/trusted/keel-input/tests/scoped_run.rs), [`scoped_provider.rs`](../crates/trusted/keel-input/tests/scoped_provider.rs) |

## 7. Decision boundary

One passing check does not permit an action. Each later stage can still deny it.

~~~text
untrusted request
  |
  v
bounded parse and trusted reconstruction
  |
  v
structural denials and loop constraints
  |
  v
accepted policy
  |
  v
provenance constraints (minimum rank depends on the policy verdict)
  |
  v
budgets and rates
  |
  v
trusted approval when required
  |
  v
narrow effect backend and audit
~~~

Structural denials include malformed targets, unsupported schemes or operations, authority outside the selected isolation profile, and incomplete credential scoping. A permissive policy or an approval cannot override them.

## 8. Isolation-specific analysis

### MicroVM profiles

The Claude and V8 microVM profiles separate the workload from the host with Virtualization.framework on macOS. On Linux they use KVM through Cloud Hypervisor, run inside bubblewrap. The guest has no normal network interface. Brokered channels expose selected operations, so the parsers and authorization bindings of those channels stay security-critical.

Inside the guest, the workload runs as UID 0 with no capabilities, under Landlock, seccomp, and a bounded cgroup. Guest relays run under a separate service UID. This second layer removes direct vsock access, kernel attack surface such as `io_uring` and `bpf`, and the ability to tamper with guest services. Landlock scoping also stops the workload from signalling processes outside its domain. The layer is self-reported: the host validates a confined child's own preflight, which a compromised guest kernel could forge. A guest kernel exploit defeats the layer, and the VM boundary remains the outer wall.

Process origins that the guest's PID 1 supervisor reports are claims, not evidence. A compromised guest kernel or supervisor can report any origin, so Keel uses an origin only to add a violation. A Git push or pull request whose ancestry includes workspace code reaches the gate. An origin can never remove a violation or raise a rank.

Workspace code is any of the following:

- an executable under a guest-writable root
- any file under such a root that is named as an argument, which covers a Git hook and a script with or without a suffix
- a build or package runner started in a writable directory
- a process reparented to PID 1, other than Keel's own tmux server

A command in a tmux pane other than Keel's own also counts as workspace code. A process marked as workspace code when it execs keeps the mark however it rewrites its argv.

Attribution has two gaps. It can miss a process that exits before its connection is examined, and Keel reports such connections as unknown. The exec-time mark also comes from a lossy event stream that Keel reads just after the exec, so a process that rewrites its argv first is judged by the rewrite.

The boundary does not defend against:

- a host-kernel or hypervisor exploit
- a vulnerability in a trusted host relay
- a malicious runtime artifact that the operator admitted
- host data that is deliberately mounted or exposed to the guest

### Host V8 sandbox

The host V8 profile relies on a pinned Deno process and OS process isolation. It runs on macOS only, and Linux refuses it. Keel removes most environment state, restricts workspace access, uses cached-only module behavior, denies general network permission, and exposes a loopback broker.

The profile is useful for fast evaluation and is explicitly lower assurance:

- the JavaScript engine and the Deno permission implementation are part of the practical boundary
- a sandbox escape lands on the host side of the VM boundary
- host-local side channels and kernel attack surface are broader
- accidental permission expansion can weaken the profile
- the Seatbelt profiles deny mach-lookup of the host services that a confined child could use to act outside its sandbox: the pasteboard, LaunchServices and lsd, Apple Events, the window server and dock, mDNSResponder and dnssd, nsurlsessiond, sharingd, and FileProvider. This is a denylist, so a service that is not on it stays reachable.

For these reasons, selecting the profile requires the explicit `isolation:v8-sandboxed` grant and a foreground-terminal `HOST V8` confirmation. A request file, a background process, or an unauthenticated attach stream cannot provide that confirmation.

## 9. Credentials and network

Credentials stay in trusted host memory and never appear as plaintext in the workload. The workload sends a sentinel value. The untrusted relay carries the request. The trusted authorization and secret path replaces or applies the credential only for an allowed endpoint and operation.

For Bedrock, the host obtains AWS credentials and signs an allowed request with SigV4. For Anthropic and OpenRouter, the host relay applies the API credential at the provider boundary. OpenRouter adds a party that receives the full model context. The launcher names one model for the run and the operator admits it. The trusted proxy strips OpenRouter's routing and plugin fields, so requests cannot leave that model.

The model endpoint receives the full context and Keel does not scan it, so the provider must never act for the workload. Trusted termination forwards only the tools that the harness itself executes. It strips every typed tool, which covers server-side search, fetch, code execution, and MCP connectors, including types not yet defined. It refuses any request whose content the provider would fetch. That means a `url` or `file` image or document source, or a container upload, at any depth (D78).

A credential can come from a stored source instead of the environment. `~/.keel/sources.json` names a command for each provider, and the trusted runtime reads it at launch (D91). The file is as sensitive as a shell profile, because the runtime runs the commands it names. Keel refuses the file unless all of these hold:

- the operator owns the file and its directory
- neither is a link or is writable by group or others
- the file lies outside the workspace, so a repository cannot supply or shadow one

The commands search a fixed path, not one that the workspace's tooling may have extended. They get no terminal on their standard streams, so a source that would prompt fails instead. Someone who can already write the operator's `~/.keel` can redirect a source. That is the power to edit a shell profile, and the admission manifest names the source used.

The Git credential scope can come from the workspace's `origin` instead of the operator spelling it out (D92). The repository controls the origin, so reading it can only narrow the scope. The token is the operator's GitHub token, which can already push wherever the operator can. Keel binds it to the one `https://github.com/OWNER/REPO` that the origin names, for one run. If the origin points at an attacker's repository, the admission screen shows it before any token is used, and a push there still meets the push gate. Other URL shapes bind nothing.

Keel must reject:

- a sentinel sent to an unapproved destination
- credential use with an unbound or mismatched host and path
- unsupported redirection or protocol changes
- attempts to smuggle authority through ambiguous parsing, such as an absolute-form request target inside terminated TLS (Keel reads only origin-form targets)
- traffic beyond the active policy, provenance, or budget context

Model budget values arrive in an untrusted run request. Values at or below the trusted default only narrow authority. Raising the token ceiling requires foreground trusted-terminal admission. Keel passes the admitted values to the broker and records them as enforcement state. Ambient environment variables play no part.

The egress transport does not use one five-second timeout for both parsing and human review. Protocol V2 requires the trusted broker to acknowledge a complete request with a non-authorizing `P`, and only after the broker owns the serialized adjudication slot. A queued request has no `P` and no active review timer. The relay then waits up to five minutes for terminal `A`, `D`, or `E`. The kernel expires its approval at 4 minutes 45 seconds, so denial can reach the relay first. Peer hangup cancels a still-pending decision. Keel checks for cancellation again around execution, so no reusable grant survives a disconnected caller. An effect that has already begun cannot be rolled back. An acknowledgement cannot serve as network authority.

CONNECT and the guest-facing TLS handshake likewise grant no external network authority. They terminate locally, so Keel can recover the exact HTTP method, path, and body digest. Only after Keel authorizes that request may the trusted connector perform DNS, reject forbidden address classes, establish upstream TCP and TLS, or substitute a credential. A denied exact request therefore makes no resolver or connector call.

Model budget reservations move from `authorized-unsent` to `send-attempted` immediately before trusted TLS custody writes the first upstream application byte. A reservation holds only the request's input bound, so the output of requests already in flight can push the total past the ceiling (D104). Keel refunds only a definitely unsent request. Trusted complete usage settles the actual tokens. These outcomes keep the conservative charge:

- a non-success response, even if its body resembles a usage record
- missing or malformed usage
- a disconnect
- a timeout
- any other post-send ambiguity

Keel audits terminal outcomes before it changes accounting state. This choice accepts possible overcharging so that an attacker cannot turn a reset into free model use.

There is one narrowing. A successful stream that ended after the provider's opening usage event is charged that exact input, plus the bytes of output already delivered, plus a 4,096-token margin. The charge is capped at the request's worst case, which is its input bound plus `max_tokens`. A workload that cuts a stream short therefore pays for everything it received, plus the margin. The residual risk is a provider that keeps generating more than the margin after it sees the disconnect. Keel's ledger would then undercount real spend.

TLS termination at the host credential boundary protects the secret from the workload. It also raises the security importance of trusted parsing, substitution, and protocol logic.

A credentialed host can repeat a header it received, as AWS does with the session token in a signature error. So the response to every request that carried a credential is checked before it reaches the guest (D118). Keel masks each credential the request carried, in place with `*`, so lengths and framing stay true. Masking covers the encodings honest servers use: raw, percent, JSON and HTML escapes, base64 at every alignment, hex, and any run of 16 bytes of the raw value. The relay holds back a tail that may begin such a form, so at most three bytes of an occurrence leave before it is recognized. It refuses an encoded body (`Content-Encoding` other than `identity`) on such a connection, because the matcher cannot see inside it. A request to any host other than the model endpoint is refused if it carries a credential the run holds, in any of those forms. The model endpoint is exempt because it already receives the full context. The adversary here is the workload, which can make an honest host reflect what it received. A malicious credentialed host already holds the credential.

## 10. Provenance threats

Keel uses provenance to track influence, not truth.

The main defended scenario is:

1. Low-trust data enters through a repository, tool, or network source.
2. The workload reads that data.
3. The workload proposes a higher-trust write or external effect.
4. The joined provenance label violates the active floor.
5. Keel escalates the exact effect for trusted operator approval.

That approval authorizes only the displayed action and does not raise the floor. A floor lift is a separate, high-risk attestation against the read history that the live broker displays. It must pass through secure attention and the kernel's operator channel, and Keel records it in the same audit chain. A later low-rank observation can lower the floor again.

`gate-context` is deliberately weaker. It renders provenance at gates and adds no minimum-rank violation. New and continued runs start with a rank-0 direct-workspace observation. The shutdown `floor.json` is unsigned status metadata, and no other broker accepts it as authorization.

Residual provenance risks include:

- a source that is assigned the wrong initial rank
- an influence that the read set does not represent
- a session-wide scalar that stays low after content leaves the model context
- ranks too coarse to express the real policy
- data that is summarized through an allowed high-trust channel
- an operator who lifts a floor without understanding the influence
- semantic leakage through a permitted output

Keel does not solve information-flow control for every byte or infer the meaning of data.

### What the guest reads without the broker

A declared workspace rank (`workspace:own`, D80) means something only if you know everything that the guest can read without passing the broker. In a microVM run, that set is:

| Channel | Contents | Rank under `workspace:own` |
|---|---|---|
| `keel-workspace` share | A clean clone of the accepted `HEAD` and its history: no other branch, tag, stash, reflog, unreachable object, source configuration, or ignored or untracked file | 2, by operator acceptance |
| `keel-control` share, read-only | The run CA certificate, the launch script that Keel generates from the request (model, CA paths, the operator's harness arguments), and the V8 Deno cache | Operator configuration |
| Root disk, kernel, initramfs | Pinned images, digested in the admission manifest | Keel's own |
| Model responses | Through trusted termination | Derived from the context |
| Pinned registry tarballs | Through trusted termination, held back until the body's SHA-512 matches the accepted `package-lock.json` (D85) | 2. Any other body is 0 |
| Every other mediated result | Through the broker, ranked as it is delivered | As delivered. It lowers the floor |
| Operator keystrokes | Through trusted input | 3 |

Under extraction (D83), the sandboxed `keel-extract` helper reads untrusted sources on its own channel. The guest receives only the schema-validated result that the kernel returns, and that result carries no free text.

Lockfile inheritance extends the declared rank to code that the operator did not write. The install scripts of pinned packages run at rank 2. The pin proves that the bytes are the ones the lockfile named. It does not prove that they are benign.

Guest `HOME` and every writable path outside the workspace are tmpfs, so the guest sees no host harness configuration and no state from an earlier run. A host V8 run also reads the system paths that its sandbox profile allows. Add any new channel to this table, or treat it as rank 0.

## 11. Approval threats

The workload can draw any terminal text, including a perfect imitation of Keel. Therefore:

- The ordinary terminal never receives approval authority.
- The white mux footer and the approval-pending terminal title help the operator find the prompt. The workload can imitate both, so neither proves that a prompt is trusted.
- Ctrl-] enters the trusted path. Authenticated mux attachments also expose the equivalent fallback of `Ctrl-A` then `/approve`.
- The trusted view reconstructs the action from trusted state.
- High-risk actions can require a challenge.
- `A` is action-bound, expiring, and single use.
- `G`, when offered, creates only the displayed host, port, and method grant. The grant expires after 15 minutes, after 64 actions, or when the floor drops. Credential-bearing and high-impact effects are ineligible.

Approval expiry is active state, not only a socket timeout. When the bounded kernel deadline passes, trusted input clears the pending UI and rejects a late decision. The outer relay deadline is intentionally longer, so the relay receives the terminal denial instead of reporting a connection reset.

Approval authority also depends on descriptor custody. Whoever holds the terminal that carries the trusted operator input can type into it. Whoever holds the terminal that the operator sees can paint over it. The persistent supervisor marks both ends of its pty close-on-exec, so they reach the run only as its stdio and never reach the backend or the renderer. The trusted runtime refuses to start while it holds any inherited terminal-class descriptor (D77). Before D77, the untrusted backend of a persistent session inherited both ends and could write to them from inside its sandbox. The `backend-descriptors` fault case checks the backend's descriptor table in persistent and foreground runs.

Confined host children hold no terminal either. Their standard streams are pipes, Seatbelt denies `/dev/tty*` and `/dev/console`, and bubblewrap runs them with `--new-session`. As a result, `TIOCSTI` cannot inject approval keystrokes into the trusted input queue.

The trusted UI establishes authenticity and action binding. It does not establish that the action is wise. Review fatigue, misunderstanding, coercion, and careless approval remain human risks. A prompt cap (`--max-prompts N`, or `--unattended` for none) bounds how many prompts a workload can raise in one run. Past it, every action that needs a prompt is refused unasked (D113). The cap limits how often the operator is asked, not how carefully they answer. With `pr:draft`, a draft pull request opens without the operator under a contract (D114). The agent still chooses the title and body, sent to a private origin that already receives its pushes with no prompt, and every link must name an admitted host. Opening the PR can start `pull_request` CI workflows that the push did not.

## 12. Policy threats

Natural-language policy translation is untrusted, because language is ambiguous and model output is fallible. The compiler reduces risk in two steps. It generates a closed intermediate representation and independent Cedar, Rego, and Rust expectation artifacts. It then checks those artifacts for disagreement.

The operator must accept the exact artifact that a run uses.

This protects against unreviewed mutation and some translation errors. It does not prove that the generated policy matches human intent. For a security-sensitive deployment, write narrow, explicit policies and inspect the accepted artifact.

A newer Keel can add restrictions to a file format, and an older reader that dropped them would grant more than the operator accepted. So every reader of authority-bearing input refuses a field it does not know: the policy and session-policy artifacts, the credential sources file, the install configuration, and the accepted-heads ledger, where an unreadable entry counts as no acceptance (D121). An accepted policy keeps the Cedar schema text it was accepted under. `keel-policy` loads it only if that text is listed in `released-schemas.sha256`, so the schema can grow without silently changing what an old policy means (D119). Readers of evidence, such as audit records and manifests, ignore unknown fields instead, because those fields are signed or advisory.

The repeated-denial rule uses a 15-minute trailing window for one canonical action scope at a time, not the cumulative session denial total. Keel classifies provider, transport, quota, and budget failures as resource outcomes, and they do not count. A successful operator review clears only the exact scope that triggered `repeated-denials-same-scope`. Unrelated targets and the cumulative audit total stay unchanged.

## 13. Audit threats

Audit events are ordered, hash-chained, and authenticated. Verification detects modification, deletion, insertion, or reordering relative to the verifier's key and expected chain.

By default, an action records only a SHA-256 commitment to its exact target, so a private URL never enters the log. The exception is an egress gate the operator answered at a prompt: its event also records the host and port (`gate_host`), never the path or query, so the operator can see which hosts they keep approving (D109). A gated action that a standing grant could answer also records that grant (`want`, D111), whether or not a prompt was shown, so its host, branch, or pull request base appears in the log. An internal host the operator was asked about, or that the agent tried and a grant could admit, therefore does appear in the log. A run admitted with `--record-targets` also writes each network action's method, host, port, and query-free path in plain text, for incident response on untrusted code. The admission screen shows this choice, the manifest records it, and the audit redactor still processes it.

Denials carry a trusted origin, an opaque digest of their canonical action scope, whether they count toward repeated-behavior review, and the current same-scope window count. Model-budget reservations carry a run-local identifier and one terminal outcome. These fields make approval fatigue and conservative charges attributable without logging provider response bodies.

The current audit system does not provide:

- remote hardware-backed attestation
- an external append-only witness
- proof that a compromised trusted kernel emitted truthful events
- complete verified teardown after every crash
- guaranteed delivery of the final event under host failure

Keep audit material and its key according to the sensitivity of the run.

Guest events (`guest-*.ndjson`) are not audit records. The guest's PID 1 reports them and the untrusted runtime writes them. A compromised guest or runtime can omit, invent, or reorder them, and the stream is lossy under load. The trusted launcher lets the runtime write that one file and no other in the session directory, so the audit chain stays out of its reach. An export marks every guest-derived span `keel.trust = guest-claim`. Treat these spans as forensic context, not as evidence of what the workload did. Tool-call events (D116) are weaker still: any process in the guest can write to the tool socket, so a workload can invent, hide, or misname a tool call, and the link from an action to a tool call is a guess from timing. The session index (`keel index`) is derived from the chains and guest files and decides nothing; whoever can write the state directory can edit it, so verify a finding against the chain with `keel audit verify` before relying on it. The page that `keel report --html` writes is the same kind of view (D127). Keel draws it only from a chain that authenticates, escapes every value, and gives it no script and a content security policy that blocks every load. Anyone who holds the file can still edit it, and nothing on it can answer a prompt or accept a policy.

## 14. Residual risks

These risks remain even when Keel works as designed:

- **Lawful-output exfiltration.** Sensitive content can be encoded in an output that the active policy permits. A request or push that carries verbatim fragments of the committed repository to a destination not cleared for them escalates, and Keel denies admitted secrets (D81). Keel does not detect paraphrased, compressed, or re-encoded content. The checks stop plain injection, not a model that deliberately evades them.
- **Semantic task failure.** Keel cannot decide whether a code change, command, or message actually serves the user's goal.
- **Incorrect provenance classification.** A trusted label can be too generous, and an influence can be missed.
- **Invisible agent structure.** Subagents inside a harness might not correspond to separately visible or separately authorized principals.
- **Policy ambiguity.** Differential compilation checks representations, not the meaning that the operator had in mind.
- **Trusted-code defects.** Memory safety reduces logic, parsing, cryptographic-use, and state-machine bugs but does not eliminate them.
- **Dependency and artifact compromise.** Pinned software can still be malicious or vulnerable. The guest is locked, so upstream fixes do not arrive with setup. A weekly job compares the locked guest packages and kernel with Alpine's security database and the Rust dependencies with the RustSec database, and a fix ships in the next release, with no promised window (D123). An installed guest stays at its lock until the operator updates Keel.
- **The local image build.** Releases ship no guest images (D129). Setup builds the guest image locally with Docker from inputs pinned by SHA-256 in the signed source, so a user trusts Docker Desktop or the host's Docker daemon during the build, and the pinned upstream artifacts. Setup can install images pinned by a `spikes/guest-images.lock`; a user who installs them trusts the workflow that built them, but no release ships that lock yet.
- **Host V8 escape.** The lower-assurance profile has a much weaker containment boundary.
- **Host or hypervisor compromise.** Keel has no defense once its trusted platform is controlled.
- **Availability attacks.** A workload can use time and permitted resources up to the configured limits.
- **Stored credential commands and the terminal.** Keel does not move a stored source's command to its own session, so a command that opens `/dev/tty` itself can still prompt on the operator's terminal, outside the trusted screen.
- **Echoed credentials outside the honest encodings.** A credential a host echoes as UTF-16 or UTF-32, in base64 wrapped at 76 columns, or split by a chunk-size line into parts shorter than 16 bytes reaches the guest unmasked. No credentialed host Keel binds emits these forms (D118).
- **Expected workspace mutation.** Keel lets authorized agents edit the selected workspace by design. It is not a backup system.

## 15. Out of scope

Keel does not currently claim any of the following:

- protection from a malicious local operator
- protection from physical attacks
- protection from a compromised host OS or hardware
- formal noninterference or complete data-loss prevention
- correctness of model output or generated code
- safe execution of arbitrary kernel modules or privileged guest devices
- production multi-tenant isolation
- parity for host V8 on Linux (Linux refuses it), ARM64 Linux beyond nested-VM testing, or Linux distributions other than Ubuntu
- remote attestation
- automatic recovery of every interrupted session
- guaranteed service availability

## 16. Validation

Test security claims at seven levels:

1. **Repository invariants** check crate boundaries, trusted-code size, dependencies, and forbidden patterns.
2. **Unit and integration tests** exercise action validation, policy, provenance, approvals, relays, budgets, and audit verification.
3. **Adversarial scenarios** attempt prompt injection, credential theft, destination confusion, replay, malformed requests, terminal forgery, provenance laundering, policy disagreement, and audit tampering.
4. **Adversarial evaluation** (`python3 ci/eval.py`) runs thirteen attacks against a live install: guest confinement, network escape, sentinel misuse, audit tampering, credential scanning, approval binding, terminal forgery, destination confusion, loops and exhaustion, the provenance floor, gate flooding, the prompt cap, and a registry publish.
5. **Randomized parser tests** mutate inputs to the trusted parsers with a seeded, structure-aware generator, 20,000 iterations per test by default (D103). They are not coverage-guided.
6. **Format compatibility** (`tests/compat/`) holds artifacts from each release, and the current build must read every one with the result that release gave.
7. **Lifecycle fault injection** (`python3 ci/faults.py`) runs the trusted runtime in front of a deliberately misbehaving backend. The cases are a backend that ignores `SIGTERM`, one that outlives a killed runtime, one whose leader exits and leaves a member, a killed supervisor, an early error before the workload starts, and a probe of the descriptors that the backend inherits.

Run the local suite:

~~~sh
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
./ci/phase0.sh
~~~

A passing suite is evidence for one source revision and one environment. It is not a general proof of security.

## 17. Planned security work

The following items are not current guarantees:

- exclusive custody of the boot images. Admission hashes private copies of the kernel, initramfs, and root disk, and the backend boots those copies, but a process of the same user can still race the copy.
- a receipt from a crashed supervisor. Every run that opens a chain ends with a signed receipt, from its supervisor or from the run itself, and the receipt gives the chain's local tamper evidence and no more.
- authenticated crash recovery. `keel recover` acts only on resources that the authenticated chain names and refuses foreign process groups and paths. Its record is unsigned, and it runs only when invoked, by `keel run`, `keel attach`, `keel recover`, or the opt-in hourly reaper. The backend does not start until its record is durable.
- erasure of every copy of a credential. Keel wipes its own buffers, but not the process environment that it inherited and not `ring`'s derived signing keys.
- authenticity of a release beyond its signatures. From D122 on, the maintainer signs each release tag with an SSH key named in `keel-release.signers`, and signs the source archive with the cosign key `keel-release.pub`, which logs the signature in Sigstore's public transparency log. v0.1.0 and v0.1.1 carry only the cosign signature. The signed tag commits `spikes/guest-images.lock`, which pins the digest of every guest image. Both keys are published in the same repository as the releases, so authenticity rests on the operator keeping the copies from the first release they trust and checking later releases against them. The guest images themselves are built by the release workflow (see [§14](#14-residual-risks)).
- external audit witnessing or hardware-backed attestation

See the [roadmap](ROADMAP.md) for sequencing and the linked design notes for proposals.

## 18. Reporting security issues

Follow the repository [security policy](../SECURITY.md). Use GitHub private vulnerability reporting. Do not publish an unpatched vulnerability in an issue, pull request, discussion, commit message, or shared audit log.
