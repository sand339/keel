# V8 isolation modes

Keel supports two V8 execution modes in addition to its existing agent VM:

| Mode | Command | Boundary | Assurance |
|---|---|---|---|
| `vm-v8` | `keel run --isolation vm-v8 v8 SCRIPT` | Node and V8 inside the existing microVM | Strong, and recommended |
| `v8-sandboxed` | `keel run --isolation v8-sandboxed --allow isolation:v8-sandboxed v8 SCRIPT` | Deno permissions on the host | Lower, and an explicit opt-in |

`v8-sandboxed` runs only on macOS. On Linux, trusted input refuses it before
it asks for confirmation, because no Linux confinement adapter exists for host
V8 yet (D86). On Linux, use `vm-v8`. The launcher still lists the profile
there.

Plain `vm` remains the default for Claude and other full harnesses. Keel never
changes modes after a failure, so a failed VM boot cannot become a host V8
run.

## Terminal launcher

Bare `keel mux` presents all three runtime profiles before workspace selection:

```text
Claude Code — microVM
V8 script — microVM
V8 script — host sandbox [lower assurance]
```

A V8 selection requires an existing Git worktree. The launcher then asks for a
relative `.js`, `.mjs`, or `.cjs` entry file. The display-only renderer bounds
the input for usability. The CLI independently canonicalizes the path, requires
a real file inside the selected worktree, and reconstructs the exact `v8`
harness and isolation mode. Active V8 mux tabs carry `V8/VM` or `V8/host` in
their label.

The launcher does not grant authority. To select the host profile, you still
need `--allow isolation:v8-sandboxed` or an accepted policy that contains that
capability. The trusted input process performs the same admission check that it
performs for a direct command.

## Why there are two modes

V8 starts much faster than a complete agent environment boots. That makes it
useful for small evaluators, deterministic transformations, policy fixtures,
and JavaScript agent loops that need a narrow API. When V8 runs directly on the
host, it does not contain a workload as well as a VM does.

`vm-v8` keeps the main Keel claim. Assume that the JavaScript engine and the
workload are fully compromised, then contain them below the language runtime.
Node's permission model removes unnecessary file and process access, and the
VM is the boundary that carries the weight.

`v8-sandboxed` makes a different claim. Deno's V8 isolate and permission model
are a semi-trusted core, and an engine escape may become host code execution.
The mode makes sense only when the operator accepts that trade for startup
speed.

## Admission and downgrade prevention

The serialized run request includes one of `vm`, `vm-v8`, or `v8-sandboxed`.
Both the untrusted CLI and the trusted input process validate it:

- `vm-v8` and `v8-sandboxed` accept only the `v8` harness,
- a `v8` harness cannot run under plain `vm`,
- `v8-sandboxed` requires the exact
  `isolation:v8-sandboxed` capability,
- unknown values fail closed,
- no backend fallback exists.

The grant can be supplied directly or by an accepted policy:

```text
For this session, allow the v8-sandboxed isolation mode.
```

The policy compiler normalizes that sentence to the closed capability
`isolation:v8-sandboxed`. The accepted artifact and the run request bind the
grant, and the trusted runtime rechecks it before it starts the untrusted
backend. Capabilities appear in the enforcement-state audit record, so a
reviewer can see later that the run used the weaker mode.

## `vm-v8` implementation

The guest image installs Alpine's Node 24 package (24.22.1 in the lock). Node embeds V8. It
runs the selected workspace script with these permissions:

- `--permission` (Node 24 removed the `--experimental-permission` spelling),
- read access to the workspace, public run CA, and preloaded Keel SDK,
- write access only to the workspace,
- no child-process, worker, native-addon, or host filesystem permission.

The launch script verifies `KEEL_ISOLATION=vm-v8` before it invokes Node. The
SDK is preloaded as `globalThis.Keel`, so a script can use it without loading a
package:

```js
console.log(process.versions.v8);
const response = await Keel.fetch("https://docs.rs/");
console.log(response.status);
```

The guest still has no network device, route, DNS resolver, or real credential.
`Keel.fetch` connects only to the guest's loopback proxy. The request then
takes the normal path:

```text
JavaScript
  -> guest loopback proxy
  -> VSOCK
  -> untrusted connection classifier
  -> trusted kernel policy and gate
  -> trusted TLS and credential injector
  -> upstream
```

Node is not part of the trusted Rust budget. The microVM threat model already
assumes that Node is compromised.

## `v8-sandboxed` implementation

Setup downloads Deno 2.9.7 for Apple silicon and verifies the release archive
against its pinned SHA-256 digest. The host runtime then takes these steps:

1. canonicalizes the entry script and requires it to be inside the Git
   workspace,
2. creates a mode-0700 temporary control directory.
3. writes only the public run CA, import map, wrapper, and Deno cache there.
4. starts a loopback-only HTTP proxy.
5. clears the inherited environment.
6. passes a narrow set of non-secret model placeholders and proxy variables.
7. runs Deno with no prompt, no project configuration, cached-only module
   resolution, workspace-only file permissions, and network access only to that
   loopback proxy,
8. waits for proxy workers and removes the control directory when the script
   exits.

The wrapper installs the same `globalThis.Keel` surface as the VM mode. The
host SDK uses `Deno.createHttpClient` with Keel's public run CA and loopback
proxy. Deno permissions stop JavaScript from opening a direct public socket.
The proxy presents the destination to the same trusted broker protocol that the
VM relay uses. If the broker is missing, the proxy returns HTTP 403.

The runtime does not pass API keys, AWS keys, GitHub tokens, or Git
authorization values to Deno. The trusted process removes them before it starts
the runtime, and the host launcher also starts Deno with an empty environment.

## Common SDK

Both modes expose:

```js
Keel.fetch(input, init)
Keel.modelHeaders(headers?)
```

`Keel.fetch` supports HTTP and HTTPS through the broker. `modelHeaders` returns
the non-secret placeholder that the trusted model proxy expects. The proxy
replaces or signs the placeholder only for the admitted model endpoint. Scripts
may also use ordinary local JavaScript APIs within the permissions listed
above.

The SDK is convenience code outside the TCB. It cannot grant a destination.
The trusted broker resolves the host, checks structural network denials,
evaluates policy and provenance, performs any approval, injects credentials,
and audits the action.

## Security boundaries

### What both modes preserve

- the trusted input path and `Ctrl-]` approval,
- exact-host egress intent and structural private-network denials,
- trusted DNS resolution and TLS termination,
- sentinel credentials and trusted injection,
- policy, provenance, budgets, and audit,
- a canonical Git worktree requirement,
- explicit, serialized mode selection.

### What `v8-sandboxed` weakens

- a V8 or Deno sandbox escape can reach the host process,
- the host kernel, not a VM boundary, must contain the resulting process,
- denial of service against the local runtime is easier,
- Deno joins the semi-trusted review surface even though it is outside the
  first-party Rust TCB count.

Because of these weaknesses, the host mode requires an explicit grant and is
never the default. Do not use it for hostile native dependencies, shell-heavy
coding agents, or workloads whose evaluation assumes VM containment.

## Reproducibility and supply chain

`spikes/fetch-deno.sh` holds the host Deno archive URL, version, and SHA-256.
The VM's Node build comes from the pinned Alpine image and repository that
`spikes/build-phase1-image.sh` uses. After assembly, the script hashes the
complete root filesystem and initramfs. Neither mode downloads JavaScript
modules at run time. Deno uses `--cached-only`, and Node has no package
installation path.

## Tests

Tests cover the implementation at five levels:

1. CLI tests verify defaults, accepted pairs of mode and harness, and the
   explicit host-mode grant.
2. Trusted admission tests parse raw JSON and reject forged or downgraded
   requests independently of the CLI.
3. Runtime tests verify that a missing broker fails closed, that Deno receives
   bounded permissions, and that unrelated host environment values do not
   cross.
4. Launcher tests verify profile navigation, bounded entry paths, nested result
   framing, and independent CLI path and capability validation.
5. Image and live smoke tests run the pinned engine in each backend, verify
   workspace writes, and exercise a denied host-file read.

The broader workspace suite and `ci/check_invariants.py` still apply. The only
new trusted code is bounded request validation in `keel-input`. Changes to the
engine, launcher, SDK, proxy, image, and policy compiler stay outside the
trusted crate set.

## Choosing a mode

Use `vm-v8` for untrusted inputs, third-party code, security evaluation, and
anything that may later gain more tools. Use `v8-sandboxed` for small,
source-controlled scripts, but only when measured VM startup dominates the work
and you accept the lower assurance. Use plain `vm` for full terminal agents
such as Claude Code.
