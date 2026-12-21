---
title: Architecture
description: How Keel splits untrusted execution from trusted mediation, and how one action travels from the agent to the network.
---

Keel rests on one rule: an untrusted component may ask for authority, but it
cannot create it. Everything the agent touches is untrusted. A small set of
trusted crates on the host decides each sensitive action and performs the
narrow part it allows.

For the full design, with every check and its test, read
[the architecture document](https://github.com/sand339/keel/blob/main/docs/ARCHITECTURE.md)
in the repository.

## Two sides of the boundary

![The workload runs in a microVM with no network device. Untrusted relays carry its requests to the trusted Keel kernel, which approves or denies each effect. Trusted TLS termination adds a credential for one endpoint before the effect reaches an allowed host.](/keel/doc-assets/docs-assets-keel-architecture.svg)

Keel treats these as hostile: the model, Claude Code or any other harness, the
guest operating system, the repository, web pages, MCP responses, and tool
output. Keel's own launcher, terminal renderer, policy translator, and network
relays are untrusted too. They carry traffic and draw screens, and a bug in any
of them must not be enough to grant an action.

The trusted side is six Rust crates:

| Crate | Decides or holds |
| --- | --- |
| `keel-kernel` | The order of checks for each action, structural refusals, budgets, and session state |
| `keel-policy` | Typed policy decisions, evaluated with Cedar |
| `keel-provenance` | Which sources influenced the session, and the floor that follows from them |
| `keel-secrets` | Credentials, and the one place a real credential replaces a sentinel |
| `keel-input` | The secure-attention key, the approval screen, and run admission |
| `keel-audit` | The signed, hash-chained record of every decision |

Together they are about 20,900 lines. CI holds each crate to a line limit that
can only go down, under a hard ceiling of 30,000 lines for all six. CI also
forbids `unsafe` code in them, keeps them from depending on untrusted crates,
and checks each third-party dependency against an allowlist. A small trusted
surface is not proof of correctness. It is what makes a review of the whole
thing possible.

## The life of one action

The agent never performs a sensitive action itself. It describes one, and the
kernel decides. The description from the guest is the **asserted action**. The
kernel rebuilds it from facts it can check, such as the decrypted request or
the exact Git pack, and produces the **stamped action**. Only the stamped
action is judged.

```text
request from the guest
	-> parse and bound
	-> rebuild the trusted facts
	-> structural refusals
	-> repeated-action loop check
	-> policy, where deny: rules stop the action
	-> provenance minimum rank
	-> budget reservation
	-> trusted approval, when needed
	-> perform through a narrow backend
	-> append to the audit chain
```

The order is the point. An approval cannot make a structurally forbidden action
valid. A policy that allows an action does not erase a provenance violation.
Provenance runs after policy because the rank an action needs depends on the
policy verdict: egress to a host you did not admit needs a higher rank than
egress to one you did. Every stage that refuses an action writes an audit
record.

While it stamps the action, the kernel also checks it against the **task
envelope**: the capabilities, hosts, and branch scopes you admitted at launch.
An action outside the envelope goes to the trusted gate.

## Inside the microVM

The guest is an Alpine Linux VM under Virtualization.framework on macOS, or
under Cloud Hypervisor on KVM on Linux. Seatbelt on macOS and bubblewrap on
Linux confine the host processes that run the VM. The guest has no network
interface and no DNS. Its only way out is a set of relays for Git, HTTPS, and
MCP that speak to the host over vsock.

Inside the VM, a second layer wraps everything your terminal runs:

- The workload holds no capabilities and cannot regain any.
- Landlock limits writes to the workspace and temporary directories.
- seccomp blocks vsock, raw sockets, namespaces, mounts, `bpf`, `io_uring`,
  `ptrace`, and module loading.
- A cgroup bounds the number of processes.

At boot, a confined child tries each forbidden operation, and the host refuses
to start the workload unless every one fails. A guest kernel exploit defeats
this layer. The VM remains the outer wall.

The guest supervisor also reports which process opened each relay connection.
If a push or pull request comes from code in the workspace, such as a Git hook
or an install script, the action goes to the gate. Keel treats that report as a
claim from the guest. It can add a reason to ask you and can never remove one.

## Credentials and the network

The workload holds a sentinel in place of each credential. When the agent makes
an HTTPS request, the host relay terminates TLS locally. This gives the kernel
the exact method, path, and body to judge. Only after the kernel allows that
request does trusted code resolve the host, refuse private and link-local
addresses, open the upstream connection, and swap the sentinel for the real
credential. The credential is bound to one host and path. A denied request
makes no DNS lookup and no connection.

For Bedrock, the host signs each allowed request with SigV4, and the AWS
credentials stay on the host. On the way back, Keel masks any credential that
the host echoes in its response, so an error page cannot hand a token to the
guest.

Model requests have a token budget. Keel reserves each request's input size
before sending it, settles the real count from the provider's usage record, and
keeps the conservative charge when the outcome is ambiguous. A disconnect
therefore never turns into free model use.

## Provenance

Keel tracks which sources have influenced the session with a single floor.
Every source that crosses a mediated boundary gets a rank from 0 to 3:

| Rank | Class | What carries it today |
| --- | --- | --- |
| 0 | Untrusted content | An unknown repository, a web page, an issue, an MCP result, a registry response, any tool output |
| 1 | Agent-derived | Output from an earlier agent step that Keel can attribute. No source produces it in current runs. You reach it only by lifting the floor to 1 |
| 2 | Operator data | A repository you declared your own with `workspace:own`, and packages pinned by its lockfile |
| 3 | Trusted instruction | Your keystrokes, captured by the trusted input path |

A run starts at rank 0, because the guest can read the workspace directly. With
`workspace:own` it starts at rank 2. The floor is the lowest rank the session
has read, and it only goes down. A force push, a push to the default branch or
to a manifest, a pull request, a registry write, and egress to an unadmitted
host each need rank 2. Below that, the action goes to the gate. Approving it
allows that one action and leaves the floor where it is. Raising the floor is a
separate step that you take on the trusted screen against the read history it
shows.

Two checks look at content as well as influence:

- **Payload provenance.** At admission, Keel fingerprints the committed
  repository. It scans every outgoing request for verbatim copies, and checks
  each copy against what the destination may receive. Your repository's own
  origin may receive private content. Other hosts receive public content only,
  and secret files never leave the run.
- **Push integrity.** For each push, the kernel reads the exact Git pack itself.
  It works out whether the push is a force push or touches the default branch,
  manifests, or CI files. A line in a protected file that the agent did not
  write in a tool call sends the push to the gate.

Provenance tracks influence, not meaning. It catches the common
prompt-injection pattern, where untrusted text steers the agent into a
sensitive action. It does not catch a paraphrase or a compressed copy.

## The trusted screen

The ordinary terminal is untrusted. A sandboxed renderer draws the guest's
output, and the workload can draw anything there, including a perfect copy of
an approval prompt.

`Ctrl-]` is the secure-attention key. It switches input to `keel-input`, which
draws the pending action from the kernel's record. While that screen is up,
guest output is discarded. `A` approves one exact action, once. `G` creates a
grant for one host, port, and method that expires after 15 minutes or 64
requests, and ends early if the floor drops. Credential-bearing and high-impact
actions cannot use a grant. After you answer, the kernel recomputes the
action's reasons. If a reason appeared that you did not see, the approval is
refused.

## The record

Before the workload starts, Keel writes an admission manifest as the first
audit record. It lists the digests of the guest images, the policy, the
workspace state, the credential scopes, and the model terms. A run whose
manifest cannot be written does not start.

Each decision after that is a record in a hash chain, signed with a per-run
Ed25519 key that lives only in memory. Keel keeps only the public key. At the
end, Keel seals the chain, and a persistent session also writes a signed
teardown receipt. `keel audit verify` tells a sealed, complete chain apart from
a valid prefix whose run crashed.

The chain is local tamper evidence. It is not remote attestation, and it cannot
prove that a compromised host recorded the truth.

## Usability trade-offs

Where security and convenience conflict, Keel picks security and tries to win
back the convenience another way. These are the costs you will notice, and what
Keel offers against each one.

**Prompts after the agent reads outside content.** One untrusted read lowers
the floor for the whole session. After the agent opens an issue or a web page,
a push or pull request that was routine needs you. A finer floor that tracked
each model turn looked like the fix. Simulated sessions showed it would have
removed no prompts, so Keel did not build it. Keel reduces prompts in other
ways:

- `workspace:own` starts your own repository at rank 2.
- `--schemas` lets the agent read an issue or a page through a helper that
  returns only typed fields, so the floor stays up.
- `keel report --approvals` turns the prompts you keep answering into a policy.
- `pr:draft` opens draft pull requests to a private repository with no prompt.

**No model answers prompts for you.** A reviewer model could approve routine
actions, but it would read the same hostile text the agent read. Keel admits
routine actions ahead of time with grants and policy instead. Each grant is a
rule you can read.

**A deliberate approval gesture.** Approving takes `Ctrl-]` and a key, not an
inline yes or no. The workload can draw an inline prompt. It cannot draw the
trusted screen. A grant from `G` lasts 15 minutes or 64 requests, so you answer
again during long sessions.

**Only HTTP, HTTPS, and Git leave the VM.** The guest has no network device.
SSH, UDP, database protocols, and WebSockets do not work. Git remotes must be
`https://github.com/OWNER/REPO`.

**Credentials work only where they are bound.** A tool in the guest that
expects a real token, such as an authenticated CLI, finds only a sentinel, and
the sentinel works only on the endpoint Keel bound it to. A request that
carries a credential the run holds, to any host but the model endpoint, is
refused.

**Your own repository arrives as a clean clone.** Under `workspace:own`, the
guest sees the committed `HEAD` and nothing else: no untracked files, no
`node_modules`, no other branches. You fetch the agent's commits back with Git.
Under `--ephemeral-workspace`, writes vanish when the run ends.

**The payload check can be strict.** Keel treats every committed text file as
private unless you declare `workspace:public`. Pasting a snippet of your code
into an issue on another host goes to the gate, even when the code is public.

**Unattended runs stop short.** Under `--unattended`, anything that would need
a prompt is refused. The run fails at that point instead of waiting.

**Setup and resources.** A first setup takes about 7 minutes. After the first
run, a workload's first command starts one to two seconds after launch. Workspace VMs get 2 GiB of memory by
default, and `--memory` raises it.

**Narrow support.** Keel runs Claude Code as its agent, uses one model provider
per run, and supports Apple silicon macOS and Ubuntu on x86_64.
