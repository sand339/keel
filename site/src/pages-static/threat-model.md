---
title: Threat model
description: What Keel defends against, what it assumes, and the risks that remain when it works as designed.
---

Keel assumes the agent is compromised. It does not try to make the agent
behave. It tries to keep your credentials, your network, your repositories, and
your approvals out of the agent's reach, even after the agent has read
something hostile.

This page summarizes the model. The
[full threat model](https://github.com/sand339/keel/blob/main/docs/THREAT-MODEL.md)
in the repository links every control to the tests that exercise it.

## What Keel protects

Keel guards a set of effects that an agent could use against you:

- disclosing a model, cloud, Git, or service credential
- making a network request outside what you declared
- pushing, opening a pull request, or calling an MCP tool you did not intend
- carrying data from an untrusted source into a higher-trust write
- running past the token, request, byte, or rate budgets of the run
- getting your approval through a forged prompt
- changing the audit record without the verifier noticing

## Who the adversary is

Assume the attacker controls or influences any of these:

- the prompts and the model's output
- the agent and its harness
- the repository: files, branches, commits, and build output
- web pages, network responses, and package metadata
- MCP servers and tool results
- the guest operating system and every process in it
- the text in the ordinary terminal
- any field an untrusted component sends, and malformed, oversized,
  reordered, or replayed requests

The attacker can read Keel's source and your policy. Security does not depend
on keeping either secret.

## What Keel assumes

Keel's guarantees hold only while these hold:

- You are not malicious, and you read the approval screen.
- The host operating system, its process isolation, and its randomness work.
- The hypervisor holds: Virtualization.framework on macOS, or KVM with Cloud
  Hypervisor on Linux. Seatbelt or bubblewrap confines Keel's host processes.
- The six trusted crates and their pinned dependencies behave correctly.
- The guest images are the ones you meant to admit.
- The secure-attention key reaches Keel's trusted input.
- Other processes that run as your user, outside Keel's sandboxes, act for
  you.
- The provider at the other end of a credential enforces it.

The assumption about same-user processes matters. A process running as you
outside Keel can start a session or attach to one and answer its prompts. The
guest and Keel's sandboxed host processes cannot.

## What Keel guarantees

Under those assumptions:

1. The workload cannot obtain a real credential through its normal path.
2. A microVM workload has no network interface and no DNS.
3. A protected action needs a typed decision from trusted code, never a flag
   the workload sends.
4. Structurally forbidden actions are refused before policy or approval runs.
5. Policy, provenance, budgets, and approval all limit what an action may do.
6. A prompt drawn in the terminal cannot capture an approval.
7. `A` approves one exact action, once. `G` creates only the grant it shows,
   and never waives a reason you did not see.
8. Every decision is recorded in an authenticated, ordered audit chain.
9. The trusted code stays small enough to review, and CI enforces its limits.

## The threats, and what stops each one

| Threat | What stops it | What it does not stop |
| --- | --- | --- |
| An injected instruction tries to send data out | Destination policy, provenance floors, payload checks, budgets, and approval | Data hidden in output your policy allows |
| The workload reads a credential | Credentials stay on the host. The guest holds a sentinel that is swapped only for one bound endpoint | A compromised host |
| The guest opens its own socket | The VM has no network device. Every byte goes through a host relay | A hypervisor or host-kernel exploit |
| The workload lies about the action it wants | The kernel rebuilds the action from facts it checks itself | A bug in trusted parsing |
| An approved CONNECT is used to probe hosts | TLS terminates locally. DNS and the upstream connection wait until the exact request is allowed | A bug in trusted HTTP or TLS code |
| The agent draws a fake approval prompt | Only the secure-attention key reaches the trusted screen | You approving a harmful action that was shown accurately |
| An approval is replayed on another action | `A` is bound to the exact action and used once | A bug in how the action is rendered |
| Workspace code pushes under the agent's authority | A push or pull request from a hook or script goes to the gate | A process that exits before Keel examines its connection |
| The agent publishes a package under a token it holds | Every write to a package registry needs a prompt, and rank 2 | You approving a publish you misread |
| A policy translator writes a permissive rule | Three generated forms must agree, and you accept the exact hash | A sentence that was ambiguous to begin with |
| The audit log is edited after the run | A signed hash chain with a signed seal | A host compromised during the run |
| A scoped run reaches outside its target | Hosts outside the scope are refused without a prompt | A scope you declared too broadly |
| A host V8 script escapes Deno | An explicit lower-assurance grant, a narrow environment, and one loopback proxy port | The escape lands on your host, not in a VM |

## How Keel treats prompt injection

Keel does not try to detect injected text. It tracks where influence came
from:

1. Untrusted content enters, through the repository, a tool, or the network.
2. The agent reads it, and the session floor drops.
3. The agent proposes a sensitive effect, such as a push or a pull request.
4. The effect needs a higher rank than the floor, so Keel stops it at the gate.

Your approval allows that one effect and leaves the floor down. Raising the
floor is a separate decision on the trusted screen, recorded in the same
chain.

For your own repository, `workspace:own` starts the session at rank 2 by
declaring that you trust its committed `HEAD`. The guest then works in a clean
clone of that `HEAD`. Packages pinned by its lockfile keep that rank, so their
install scripts run with it. A pin proves the bytes match the lockfile, not
that they are safe.

## Risks that remain

These remain even when Keel works as designed:

- **Output your policy allows.** Keel stops verbatim copies of your repository
  and denies secret files. It does not detect paraphrased, compressed, or
  re-encoded content. A model that sets out to evade the check can.
- **Wrong actions you approve.** The trusted screen proves that what you see is
  what will happen. It does not judge whether it is wise.
- **Coarse provenance.** One floor covers the whole session, so it stays low
  after untrusted content has left the model's context. A source can also be
  ranked too generously.
- **Ambiguous policy.** The compiler checks that its outputs agree with each
  other, not that they match what you meant.
- **Defects in trusted code.** Rust removes memory-safety bugs, not logic or
  parsing bugs.
- **Compromised dependencies and images.** Pinned software can still be
  malicious. Releases ship no guest images, so setup builds them with Docker
  from pinned inputs, and you trust Docker during that build.
- **The host V8 sandbox.** Its boundary is Deno and OS process isolation, far
  weaker than a VM.
- **Echoed credentials in unusual encodings.** Response masking covers the
  encodings honest servers use. A credential echoed as UTF-16, or split into
  pieces shorter than 16 bytes, reaches the guest unmasked.
- **Your workspace.** An agent you authorize can edit the workspace. Keel is not
  a backup.

## Out of scope

Keel makes no claim about:

- a malicious operator, or physical access to the machine
- a compromised host operating system, hypervisor, or hardware
- complete data-loss prevention or formal noninterference
- whether the model's output or generated code is correct
- multi-tenant or production isolation
- remote attestation
- the host V8 sandbox on Linux, which Keel refuses, and Linux distributions
  other than Ubuntu

## Report a vulnerability

Follow the [security policy](https://github.com/sand339/keel/blob/main/SECURITY.md).
Report privately. Do not open a public issue for a vulnerability.
