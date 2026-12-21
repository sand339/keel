---
title: Overview
description: What Keel is, the problem it addresses, and how one run works.
---

Keel runs an AI coding agent on your machine inside a security boundary that
the agent cannot talk its way out of. The agent works in a microVM with no
network device. Your credentials, the decision on each sensitive action, and
the record of the run stay on the host, outside the VM.

Keel is a research prototype for one person on one machine. It runs on Apple
silicon macOS and on Ubuntu Linux with KVM.

## The problem: an agent acts with your authority

A coding agent reads a lot of text that you did not write: the repository, its
issues, web pages, package metadata, and tool output. Any of that text can
carry instructions. If the agent follows them, it acts with everything you gave
it: your API keys, your GitHub token, your network, and your filesystem.

A container or a sandbox narrows what the process can touch. It does not
answer the questions that matter once the agent has read something hostile:

- May this process send this data to this destination?
- Did untrusted input shape the push it is about to make?
- Is the approval prompt on the screen real, or did the agent draw it?
- Can the agent use a credential without holding it?
- Can you check afterwards what the boundary allowed?

Keel answers each of these outside the workload, in a small trusted kernel on
the host.

## How a run works

![The workload runs in a microVM with no network device. Untrusted relays carry its requests to the trusted Keel kernel, which approves or denies each effect. Trusted TLS termination adds a credential for one endpoint before the effect reaches an allowed host.](/keel/doc-assets/docs-assets-keel-architecture.svg)

The agent proposes an action, such as an HTTPS request, a Git push, or a pull
request. A relay on the host carries the proposal to the trusted kernel, and
the kernel decides it in a fixed order:

1. It rebuilds the action from facts it can check itself, and ignores what the
   workload claims about it.
2. It refuses anything structurally forbidden, such as a private address or a
   host outside a scoped run.
3. It applies your policy, then the provenance check, then the budgets.
4. If the action still needs a person, it asks you on a trusted screen.
5. It performs the allowed action through a narrow backend, and adds a
   credential only for the one endpoint the action is bound to.
6. It records the decision in a signed audit chain.

The relays carry traffic and never grant authority of their own. A bug in a
relay, the launcher, or the terminal renderer is a bug, not a way around the
kernel.

## What a run leaves behind

Keel writes a signed record for every action it decides. The record names
the action and its destination, the decision and who made it, the rules that
applied, and the process chain that asked for it. It also names the grant that
would have allowed the action without a prompt, and it holds the hash of the
record before it. The record below, trimmed to those fields, is from a real
session in which the operator denied a request to `example.com`:

```json
{
	"seq": 38,
	"previous_hash": "9d6778dcc0465e91da87eb4e86c1a032b9b5f99b5a114d21abf5679490618e7c",
	"payload": {
		"event": "kernel.action",
		"fields": {
			"action_class": "egress",
			"gate_host": "example.com:443",
			"gate_decision": "deny",
			"gate_authority": "operator",
			"prompt_presented": "true",
			"rules": "[\"intent:egress-host\",\"admission:egress\",\"kernel:minimum-rank\"]",
			"origin": "curl -sI https://example.com <- bash -c ... <- claude --bare ... <- tmux ...",
			"flow": "clean",
			"gate_floor": "0",
			"want": "[\"egress:example.com\"]"
		}
	},
	"record_hash": "d6fc12f8aeafc6cff9fba9ca07f688e3ce8fe16e9201e835bc486fa2614f9e17"
}
```

- `rules` says why the request needed a person: the host was outside the
  run's intent, and the session's provenance floor was 0.
- `origin` is the process chain that opened the connection, as the guest
  reported it.
- `want` is the grant that would have admitted the request with no prompt.
  `keel report --approvals` collects these across sessions.
- `previous_hash` links the record to the one before it. Each record is signed
  with a key that existed only in memory during the run.

At the end of the run, anyone with the public key can check the whole chain:

```text
$ keel audit verify audit-46050-18f22e61b1b6f480-0.ndjson audit-46050-18f22e61b1b6f480-0.key
VERIFIED AND SEALED — 68 audit records
```

To read the whole run instead of one record, `keel report --html` writes it as
one static page.

## Where the workload runs

Keel has three isolation profiles. All three use the same kernel, policy,
budgets, and audit chain. They differ in where the code runs, so they differ in
how strong the boundary is.

| Profile | Runs | Boundary |
| --- | --- | --- |
| Claude Code, microVM | Claude Code in the guest | A VM with no network device: Virtualization.framework on macOS, Cloud Hypervisor inside bubblewrap on Linux |
| V8 script, microVM | A JavaScript file under Node in the guest | The same VM boundary |
| V8 script, host sandbox | A JavaScript file under a pinned Deno on the host, macOS only | Deno permissions and OS process isolation. Lower assurance, and it needs an explicit grant |

The Claude guest is an Alpine Linux image with Claude Code, a headless Chromium
that the agent drives through MCP, and build toolchains: gcc, make, npm, pip,
Rust, and Go. Package registries are reached through Keel's proxy like any
other host.

## How Keel differs from a sandbox

A sandbox, such as a container, bubblewrap, Seatbelt, or a harness's own
sandbox mode, decides what a process can reach. You write the rules before the
run: these paths, these domains. Keel uses the same mechanisms as its bottom
layer. The microVM, Landlock, and seccomp are sandboxing. What Keel adds sits
above them, and it decides each effect as it happens.

| Question | A sandbox | Keel |
| --- | --- | --- |
| Where does the credential live? | Inside, if the agent needs it. Anything the process runs can read it and use it wherever the network rules allow | On the host. The guest holds a sentinel, swapped for the real value only on the one endpoint it is bound to |
| What does a network rule cover? | A domain. Allowing `github.com` allows any request to it: a push to another repository, a gist, an issue comment | The exact method, path, and body, after TLS ends on the host. A copy of your repository bound for a host not cleared for it is stopped |
| Does the rule depend on what the agent read? | No. The rules are fixed for the run | Yes. After the agent reads untrusted content, a push or pull request that was routine needs you |
| Does it matter which process asked? | No | A push started by a Git hook or an install script goes to the gate |
| Who draws the approval prompt? | Usually the agent's own interface, in the same terminal the agent writes to | A trusted screen the workload cannot draw on or type into |
| What is left afterwards? | Logs, if you set them up | A signed audit chain, with what the run was admitted with and a teardown receipt |

A sandbox is enough when the agent holds no credential, needs no network, and
you will throw the result away. Keel is for the case a sandbox handles poorly:
an agent that must read untrusted content and also push, call APIs, or install
packages with your authority.

Keel costs more than a sandbox. Each run boots a VM, in one to two seconds after the first,
and setup builds or downloads guest images. Prompts that a broad allowlist
would have skipped still appear until a policy admits them. Keel is also a
research prototype, while container runtimes have years of hardening behind
them.

## What Keel decides for you

Keel sorts each sensitive effect into one of three outcomes.

| Refused outright | Sent to you for approval | Recorded |
| --- | --- | --- |
| A credential reaching the guest | Egress to a host you did not admit | Every action, in the signed audit chain |
| Guest networking, and loopback, link-local, and private destinations | Pushes and pull requests outside a branch scope, or started by code in the workspace | The verdicts behind each decision |
| Secret files of the repository leaving the run | Actions that need a higher provenance rank than the session has | What the run was admitted with, before it starts |
| Your `deny:` rules, and anything outside a scoped run | Private repository content headed somewhere not cleared for it | A signed teardown receipt at the end |
| Approval prompts drawn by the workload | Writes to an admitted package registry | |

An accepted policy can admit the routine cases ahead of time, so the prompts
that remain are the ones worth reading. [Using Keel](/keel/usage/) shows how to
turn the prompts you answered into a policy.

## What Keel does not do

Keel does not judge whether an action is wise. If it shows you an action
accurately and you approve it, the action happens. Some other limits apply:

- The payload check finds verbatim copies of your repository in outgoing
  requests. It does not find paraphrased, compressed, or re-encoded content.
- Output that your policy allows can still carry information out.
- A compromised host, hypervisor, or trusted dependency defeats the boundary.
- The host V8 sandbox is a host process. An escape from Deno lands on your
  machine, not in a VM.

The [threat model](/keel/threat-model/) lists every assumption and residual
risk.

## Status

Keel is a research prototype. Use it for research, evaluation, and local work,
not for production or shared hosting. It supports Apple silicon macOS and
Ubuntu 24.04 or later on x86_64. ARM64 Linux is tested only in a nested VM.

Each release is signed source. Setup builds the host side and the guest images. See the
[releases page](https://github.com/sand339/keel/releases). To report a
vulnerability, follow the
[security policy](https://github.com/sand339/keel/blob/main/SECURITY.md).
