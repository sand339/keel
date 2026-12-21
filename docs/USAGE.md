# Using Keel

This guide walks through the supported local workflow. You install Keel, configure one model provider, start a session, respond to trusted approval prompts, and inspect the resulting evidence.

Keel is a research prototype. It runs on Apple silicon macOS and on Ubuntu 24.04 or later with KVM. On Ubuntu the supported architecture is x86_64, and ARM64 is tested only in a nested VM. The host V8 sandbox runs only on macOS.

## 1. Prerequisites

On macOS, install or provide:

- An Apple silicon Mac.
- Xcode Command Line Tools.
- Docker Desktop, running during guest-image setup.
- `cpio`, `curl`, `git`, `gzip`, Python 3, `shasum`, and `tar`.
- The Rust toolchain that `rust-toolchain.toml` selects.

On Ubuntu, install or provide:

- An x86_64 host with KVM (`/dev/kvm`) and your user in the `kvm` group. ARM64 also works, but only a nested VM has tested it.
- Docker, running during guest-image setup, with your user in the `docker` group.
- bubblewrap at `/usr/bin/bwrap`, which confines Keel's host-side children.
- The Rust toolchain that `rust-toolchain.toml` selects, a C toolchain, `pkg-config`, and the libseccomp and libcap-ng headers. These build virtiofsd.
- `curl`, `git`, `gzip`, Python 3, `sha256sum`, and `tar`.

On Ubuntu 24.04, run:

~~~sh
sudo apt-get install -y build-essential pkg-config bubblewrap docker.io \
    libseccomp-dev libcap-ng-dev
sudo usermod -aG kvm,docker "$USER"    # then log in again
~~~

Ubuntu 23.10 and later restrict the user namespaces that bubblewrap needs. `keel doctor` detects this and prints the one-line `sudo` fix.

On either platform, you also need an Anthropic API key, an OpenRouter key, or usable Amazon Bedrock credentials.

The GitHub CLI is optional. Keel uses it only when a GitHub MCP or GitHub authentication flow needs it.

## 2. Build and install

From the repository root, run:

~~~sh
cargo run -p keel-cli --bin keel -- setup
keel doctor
~~~

Setup builds Keel and prepares the pinned runtime artifacts, including the xterm-headless renderer. It installs a launcher at `~/.local/bin/keel` by default. It also downloads the pinned Alpine `linux-virt` 6.12 guest kernel, checks its digest, and unpacks the kernel and modules. On ARM64, setup extracts the raw kernel image from Alpine's EFI wrapper. On x86_64, the host boots the bzImage as is. Doctor checks that the configured kernel, initramfs, guest root disk, V8 runtime, terminal renderer, relay binaries, policy artifacts, and local platform requirements are usable.

If `~/.local/bin` is not already on `PATH`, add it:

~~~sh
export PATH="$HOME/.local/bin:$PATH"
~~~

To override where setup installs things, set any of these:

~~~sh
export KEEL_INSTALL_DIR="$HOME/sandboxes/keel"
export KEEL_BIN_DIR="$HOME/bin"
export KEEL_CONFIG="$HOME/.keel/config.json"
~~~

Setup builds from the checkout that the running `keel` was built from, wherever you run it. The directory you run it in plays no part. To build from another checkout, set `KEEL_SOURCE_DIR`. Setup builds the guest images with Docker. Releases ship no prebuilt images (D129). Setup downloads images only when the checkout has a `spikes/guest-images.lock` that applies to it, and checks each one. `keel setup --build-images` always builds them and reports whether the build reproduced the pinned images.

If you change guest components, trusted relays, the V8 runtime, the launcher, or the terminal renderer, rerun setup. Already-running sessions keep the renderer executable they started with, so start a new session after setup.

## 3. Configure model access

Keel supports one model provider per run. Credentials stay on the host and the trusted connection relay uses them. The workload receives only a sentinel credential.

### Anthropic API

~~~sh
export ANTHROPIC_API_KEY='...'
~~~

Keel does not import host Claude Code SSO. Being logged in to Claude Code on the host therefore does not satisfy the model credential check.

### Amazon Bedrock with AWS SSO

First refresh the selected AWS profile:

~~~sh
aws sso login --profile PROFILE
~~~

Then tell Keel how to obtain short-lived credentials:

~~~sh
export KEEL_MODEL_PROVIDER=bedrock
export AWS_REGION=us-west-2
export KEEL_AWS_CREDENTIAL_PROCESS='aws configure export-credentials --profile PROFILE --format process'
~~~

`KEEL_AWS_CREDENTIAL_PROCESS` can be any local command that prints the standard AWS credential-process JSON. Keel runs it on the host and signs requests with the returned credentials (SigV4). Do not place AWS credentials inside the workspace or the guest.

Keel accepts any Bedrock region and any model identifier in the `invoke` path. The region comes from `AWS_REGION` and never from the guest. Base (`anthropic.*`), US cross-region (`us.anthropic.*`), and global (`global.anthropic.*`) inference-profile IDs all work.

### OpenRouter

~~~sh
export OPENROUTER_API_KEY='sk-or-...'
keel mux --auth openrouter --model anthropic/claude-sonnet-4.6
~~~

`--model` takes an OpenRouter model ID (`PROVIDER/MODEL`). Non-Anthropic models work, but Claude Code supports them on a best-effort basis. The admission screen shows the model the run is pinned to, and you must admit it. Keel pins every harness model slot, including background and subagent requests, to that model. It strips OpenRouter's routing, fallback, and plugin fields.

Keel refuses auto-routing models and `:online` variants. An auto-routing model picks its own model. An `:online` variant has OpenRouter fetch web content into the context. Only the Claude harness is supported.

When both providers are configured, select one explicitly:

~~~sh
keel run --auth bedrock --provenance floor claude
keel run --auth api-key --provenance floor claude
~~~

After you configure credentials, run `keel doctor`. A warning that no model credential is set means live Claude requests fail, even if the runtime itself can start.

### Guided setup

~~~sh
keel init
~~~

`keel init` checks the host as `keel doctor` does. Then, for each model provider you want, it asks where the credential should come from. It offers what the host has: the macOS Keychain. On Linux it offers a desktop keyring (`secret-tool`), `pass`, 1Password, or Bitwarden. It also offers an environment variable, or any command that prints the key. It then offers your `gh` login for pushes and the GitHub tools, shows the file it would write, and writes it only when you confirm.

- Keel never reads or stores a key. To store one, `init` runs the keyring's own tool (`security add-generic-password`, `secret-tool store`, `pass insert`), which asks for the key itself.
- `init` runs each chosen command once, the way a run runs it, and discards its output. A source that is locked or misspelled is reported now, with its unlock step.
- You can rerun it. It shows what is configured and changes only what you choose.
- If the sources directory lets group or others write to it, as a default Ubuntu account creates `~/.keel`, writing the file also removes that access. `init` says so before you confirm.
- It offers the hourly crash-recovery job, and then a first session. The first session runs a script in the V8 microVM, in Keel's own throwaway workspace (`~/.keel/init-demo`), that makes two requests. You approve one with `Ctrl-]` then `A` and deny the other with `Ctrl-]` then Escape. The session calls no model, reads no stored credential, and touches no repository.

For scripts, record sources without prompts:

~~~sh
keel init --set api-key='pass show keel/anthropic' \
          --set bedrock='aws configure export-credentials --profile work --format process' \
          --region us-west-2 --default api-key \
          --github 'gh auth token --hostname github.com'
~~~

`--model PROVIDER=MODEL` records a provider's default model. Flags record exactly what you give them. Keel tests nothing and runs no session.

### Credential sources instead of environment variables

`keel init` writes the file this section describes, and you can also edit it by hand. You do not need to export a key in every shell. `~/.keel/sources.json` tells the trusted runtime where to fetch each credential when a run starts. It names commands and never holds a secret:

~~~json
{
  "version": 1,
  "providers": {
    "api-key": {"source": {"kind": "process", "command": "/usr/bin/security find-generic-password -w -s keel-anthropic"}},
    "bedrock": {
      "source": {"kind": "process", "command": "aws configure export-credentials --profile work --format process"},
      "region": "us-west-2"
    },
    "openrouter": {
      "source": {"kind": "process", "command": "pass show keel/openrouter"},
      "hint": "unlock with `pass show keel/openrouter` first",
      "model": "anthropic/claude-sonnet-4.6"
    }
  },
  "default": "api-key",
  "github": {"source": {"kind": "process", "command": "gh auth token --hostname github.com"}}
}
~~~

A source has one of two kinds:

| Kind | Field | What the runtime does |
|---|---|---|
| `process` | `command` | Runs the command through `/bin/sh -c`. What the command prints is the credential. |
| `env` | `variable` | Reads the variable, as without a sources file. |

A keyring or password manager is a `process` source, so the command you admit is the command that runs:

| Store | Command |
|---|---|
| macOS Keychain | `/usr/bin/security find-generic-password -w -s keel-anthropic` |
| Linux desktop keyring | `secret-tool lookup keel anthropic` |
| `pass` | `pass show keel/anthropic` |
| `systemd-creds` | `systemd-creds decrypt ~/.keel/anthropic.cred -` |
| 1Password | `op read op://Private/keel-anthropic/credential` |
| GitHub CLI | `gh auth token --hostname github.com` |
| Anthropic sign-in (`ant auth login`) | `ant auth print-credentials --access-token` |

To store a macOS Keychain item once, run `security add-generic-password -s keel-anthropic -a "$USER" -w`. The `api-key` provider also takes an Anthropic access token (`sk-ant-oat01-…`), from `ant auth login` or from workload identity federation in CI. The trusted proxy sends an access token as `authorization: Bearer`, whichever header the harness used, and refuses a request that brings its own `authorization` header. The runtime reads the token once, when the run starts, so a run that outlasts the token's lifetime gets authentication errors. For Bedrock, a `process` source prints the AWS credential-process JSON, and the runtime runs it again when the session it printed lapses. An `env` source names a Bedrock bearer token.

These rules apply:

- The names that `--auth` takes key the providers. A run resolves only the source of the provider it selected. Without `--auth`, a run uses the only configured provider, then `default`, and otherwise asks.
- The environment keeps priority. `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, the Bedrock variables, `GH_TOKEN`, and `AWS_REGION` override the stored entry for their provider, so an existing setup behaves as before.
- The runtime runs the commands this file names. It therefore refuses the file, and the run, unless you own the file and its directory, neither is a symbolic link, neither is writable by group or others, and both lie outside the workspace. `KEEL_SOURCES=PATH` names another file under the same rules.
- Commands find their program on `/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin`, not on your `PATH`. Give an absolute path for a tool installed elsewhere.
- Commands run with no terminal on their standard streams, without `GPG_TTY` or `SSH_ASKPASS`, and with a one-minute deadline. A source that needs unlocking therefore fails, and Keel refuses the run with the entry's `hint`. A command that opens `/dev/tty` itself can still prompt, so avoid such commands.
- A GitHub source that fails does not stop a run. The run has no GitHub token.
- The admission screen and the admission manifest (`authority.credential_sources`) name each stored source that a run reads. `keel doctor` lists the stored sources by kind without running them.

### GitHub MCP

Authenticate the GitHub CLI on the host:

~~~sh
gh auth login
~~~

Alternatively, provide `GH_TOKEN` in the host environment. The trusted relay owns the real token. Keel does not copy it into the workload.

### Authenticated Git push

If you have a GitHub source in `~/.keel/sources.json` (see above), you need nothing else. For a run that declares a push, the trusted runtime reads the workspace's `origin` at admission. It binds your GitHub token to that one repository for that run. These conditions apply:

- The origin must be spelled `https://github.com/OWNER/REPO`, with or without `.git`. An SSH remote, another host, a URL with embedded credentials, a port, a query, or a fragment is not a scope.
- The admission screen shows the scope before Keel uses any token (`Git credential scope, from origin: github.com/OWNER/REPO.git`). An origin that points somewhere unexpected is therefore visible.
- If the origin is not such a URL, the run still starts and holds no push credential. The admission screen says so (`Git credential: none; …`).
- If the GitHub source yields no token (`gh` is missing or signed out), the run also starts with no push credential. Keel reads the token after admission, so the screen still shows the scope. The admission manifest's `authority.credential_scopes` then lists no `github.com` entry, and a push fails at the remote as unauthenticated.
- Keel does not derive GitHub Enterprise hosts. Use the variables below.
- The same scope identifies the repository for `github:read-private-issues`.

To set the scope by hand instead, for another host or without a sources file, provide all three variables or none of them. They take priority over a derived scope:

~~~sh
export KEEL_GIT_AUTHORIZATION='Basic ...'
export KEEL_GIT_CREDENTIAL_HOST='github.com'
export KEEL_GIT_CREDENTIAL_PATH='/OWNER/REPOSITORY.git'
~~~

The host and path restrict where Keel may attach the credential. Keel attaches it only to two requests for the selected repository. The first is the `git-receive-pack` advertisement GET. The second is the later authorized `git-receive-pack` POST. Upload-pack and every other repository path remain unauthenticated. The advertisement GET is a smart-HTTP protocol preflight, not a typed push authorization. Keel admits and audits its exact method, repository path, and host through inspected egress. The later POST still requires the separately authorized push action.

Authenticated private issue reads require their own visible authority:

~~~sh
keel mux --allow github:read-private-issues
~~~

When you admit that capability and the credential scope is a GitHub repository, its exact `owner/repository` scopes authenticated `gh_issue_read` requests. `pr:create` does not imply private issue-read authority. The private-issue capability does not imply PR creation. Reads of other repositories remain anonymous. Prefer short-lived, narrowly scoped credentials.

## 4. Start a session

The normal entry point is:

~~~sh
keel mux
~~~

The launcher presents three profiles:

| Launcher choice | What it runs | Workspace rule |
| --- | --- | --- |
| Claude Code — microVM | Claude Code in the guest | New or existing workspace |
| V8 script — microVM | Node and V8 in the guest | Existing workspace and entry file |
| V8 script — host sandbox | Pinned Deno on the host, macOS only | Existing workspace and entry file |

The guest runs under Virtualization.framework on macOS and under Cloud Hypervisor inside bubblewrap on Linux.

To use an existing directory, navigate to it and choose **Use this directory**. For a V8 profile, enter a JavaScript path relative to that directory, such as:

~~~text
docs/examples/v8-smoke.mjs
~~~

To start in a particular workspace:

~~~sh
keel mux --workspace /path/to/project
~~~

Pass Keel run options before a double dash and harness arguments after it:

~~~sh
keel mux --cpus 4 --provenance floor -- --verbose
~~~

To set the cumulative model token ceiling for one run:

~~~sh
keel mux --model-token-budget 5000000
~~~

The default is 20,000,000 total tokens. A ceiling above the default expands authority, so it appears on the trusted task-admission screen for explicit approval. A lower ceiling is safe narrowing. Every task admission screen shows the exact ceiling the broker enforces. Keel does not cap dollar spend. Set that limit with your provider (AWS Budgets, Anthropic workspace spend limits, OpenRouter key limits), which knows the real price.

Before each model request, Keel holds the request-body byte length as an upper bound on its input tokens. It refuses the request if the hold would pass the ceiling. Trusted response usage then settles the actual count. Keel does not hold output in advance, so a run can pass its ceiling by the output of requests already in flight.

The hold is refundable only while the request is provably `authorized-unsent`. Immediately before the first upstream application byte, Keel marks the request `send-attempted`. A complete usage record from a successful response settles actual usage. In these cases Keel instead commits the conservative charge (the input bound plus the full `max_tokens`) and does not treat the request as free:

- an ambiguous post-send timeout or disconnect
- a malformed or missing usage record
- a non-success provider response

A usage-shaped body does not turn a non-success response into a refund. The authenticated audit records each terminal reservation outcome.

### Direct Claude run

~~~sh
keel run --provenance floor claude
~~~

### V8 in the microVM

This is the recommended V8 mode:

~~~sh
keel run --isolation vm-v8 v8 docs/examples/v8-smoke.mjs
~~~

The entry file must be a `.js`, `.mjs`, or `.cjs` file within the selected workspace.

### A shell script in the microVM

~~~sh
keel run shell build-and-test.sh     # a script in the workspace
keel run shell                       # an interactive shell in the guest
~~~

The `shell` harness runs bash as the workload. It has the same confinement and the same brokered network, Git, and credential channels as any other harness. It calls no model, so it needs no model credential. Use it to run a build or a script you do not trust inside the boundary. It is also the attacker that the security evaluation runs (`python3 ci/eval.py`): a script with everything a compromised agent would have.

### V8 in the host sandbox

The host mode is deliberately lower assurance, and Keel never selects it silently. It runs only on macOS, and Linux refuses it. Grant it explicitly:

~~~sh
keel mux --allow isolation:v8-sandboxed
~~~

Or run it directly:

~~~sh
keel run --isolation v8-sandboxed --allow isolation:v8-sandboxed v8 docs/examples/v8-smoke.mjs
~~~

The pinned Deno process starts with a cleaned environment, restricted file access, and no general network access. Only the Keel loopback proxy is available to it. A Deno `NotCapable` error is an expected denial when a script attempts an undeclared read, write, environment, subprocess, or network operation.

The trusted terminal also asks you to type `HOST V8` before launch. The flag in the request is not sufficient by itself. In a persistent mux, the confirmation must come from the foreground terminal attachment that the trusted supervisor accepted.

Do not add a broad Deno permission merely to make an untrusted script pass. Decide whether the operation belongs in the workspace, behind the trusted broker, or outside the workload.

## 5. Grant capabilities

Capabilities are explicit run intent. A capability does not bypass structural checks, provenance constraints, budgets, policy, or required approval.

Example:

~~~sh
keel run --allow egress:api.anthropic.com --allow push:branch --provenance floor claude
~~~

The lower-assurance host V8 profile additionally requires:

~~~text
isolation:v8-sandboxed
~~~

Prefer the narrowest host, path, operation, and duration that the task requires.

Branch scopes narrow Git and pull-request authority:

~~~sh
keel run --allow push:ref:refs/heads/feature/* \
  --allow pr:create --allow pr:target:main claude
~~~

- `push:ref:refs/heads/PATTERN` admits pushes only to matching branches. A trailing `*` matches any suffix. The scope implies push authority. Naming the default branch exactly is the only way to place a default-branch push inside the task envelope, and such a push still needs its usual challenge.
- `pr:target:BRANCH` limits pull requests to that base branch and requires `pr:create`.

To let the agent open draft pull requests with no prompt, add `pr:draft`:

~~~sh
keel run --allow push:ref:refs/heads/agent/* \
  --allow pr:create --allow pr:target:main --allow pr:draft claude
~~~

A pull request then opens unasked only while every clause of a contract holds. Otherwise it prompts as before, and the screen names the clause that failed (`pr:draft-contract`):

1. It goes to the workspace's `origin`, from a plain branch of it, not `owner:branch`.
2. This run pushed that branch, the relay reported that the push landed, and no push to it in this run needed a prompt.
3. Its base is a `pr:target:` branch.
4. It is a draft. The request that reaches GitHub must say so too, because Keel binds the exact request body.
5. The title is at most 256 bytes and the body at most 4 KiB. They hold no image (`![`), no raw HTML (`<`), and no `&`, because GitHub fetches an image when someone opens the page and decodes character references into URLs. Every other link names `github.com` or a host the run admitted, `http:` and `https:` are followed by `//`, and a bare `www.` link names an admitted host. A link Keel cannot read for certain, such as one with `@`, `%`, or `:` after the host, fails this clause.
6. The run has opened fewer than three such drafts. A draft takes its slot when Keel allows it, even if GitHub then refuses it.

`pr:draft` needs `pr:create` and a `pr:target:` branch. It works only for a private origin. Before the run starts, the launcher reads the origin's branches with no credential, from outside the workspace so that its Git configuration cannot redirect the read. Only the launcher checks this; trusted code cannot see visibility, so `pr:draft` on a public origin you admit yourself is your decision. If GitHub answers, the repository is public, and the launcher drops `pr:draft` and says so. It drops it too when it cannot tell, and for a run admitted with `workspace:public`. A public repository shows a PR body to everyone, so there every PR keeps its prompt.

Opening a pull request can start the repository's `pull_request` CI workflows, which a push alone might not start. A draft does not stop them. A push that changes CI configuration or a dependency manifest still prompts, and the admission screen states this risk. Marking a draft ready and merging it happen outside Keel.

To admit a package registry, name it:

~~~sh
keel run --allow registry:pypi --allow registry:npm claude
~~~

The launcher expands the name into that registry's hosts, and the admission screen lists each one. Keel holds every registry host to reads (`GET` and `HEAD`), so an admitted registry cannot be used to publish. A request with any other method raises `intent:registry-write` and needs your approval at rank 2, like a publish. npm's advisory lookups, which `npm audit` sends as `POST`, are exempt.

| Name | Hosts | Suggested when the workspace has |
| --- | --- | --- |
| `cargo` | crates.io, index.crates.io, static.crates.io | `Cargo.lock`, `Cargo.toml` |
| `npm` | registry.npmjs.org, registry.yarnpkg.com | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json` |
| `pypi` | pypi.org, files.pythonhosted.org | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements.txt`, `pyproject.toml`, `setup.py`, `setup.cfg` |
| `go` | proxy.golang.org, sum.golang.org | `go.sum`, `go.mod` |
| `rubygems` | rubygems.org, index.rubygems.org | `Gemfile.lock`, `Gemfile` |
| `maven` | repo.maven.apache.org, repo1.maven.org | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| `gradle` | plugins.gradle.org, plugins-artifacts.gradle.org, services.gradle.org, downloads.gradle.org | `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts` |
| `nuget` | api.nuget.org | `packages.config`, `Directory.Packages.props`, `nuget.config`, `*.csproj`, `*.fsproj`, `*.vbproj`, `*.sln` |
| `packagist` | repo.packagist.org | `composer.json`, `composer.lock` |
| `hex` | repo.hex.pm | `mix.exs`, `mix.lock` |

When the workspace has one of those files, the launcher suggests the registry without being asked. A suggestion is only a suggestion: the admission screen shows the hosts, and you admit them or not. The launcher looks at the root and up to four directory levels below it. It does not follow symlinks. It skips hidden directories, directories that hold other projects' code (`node_modules`, `vendor`, `venv`, `__pycache__`, `deps`, `_build`, `Pods`), and cache directories marked with `CACHEDIR.TAG`, such as Cargo's `target/`. It stops after 20,000 entries. A manifest it does not reach needs `--allow registry:NAME`.

Admitting a registry lets the agent fetch any package from it without a prompt, including after it has read untrusted content. That brings code in. It is a poor channel for sending data out: registries do not show package owners who fetched what, and at most a package's public download count moves. A package that the lockfile does not pin lowers the floor as usual, so a later dangerous push still gates. Fetches from elsewhere still prompt. Examples are an install script that downloads a binary from GitHub, or Composer downloading a package archive from GitHub.

To declare a public repository, so Keel does not treat its committed content as confidential, run:

~~~sh
keel run --allow workspace:public claude
~~~

Keel does not refuse a push or pull request outside its declared scope outright. The action reaches the trusted gate as an exact action the operator can approve. Every action's audit record carries an `intent` field. Its value is `inside`, `not-applicable`, or the reason the action falls outside the admitted task, such as `default-branch`, `force-or-delete`, `registry-write`, or `egress-host`. Every outside value stops the action: the branch scopes and registry writes raise their own rules, and the others coincide with an admission, host, or gate-required rule.

Requests from the microVM also carry an `origin` field. It names the guest process that opened the connection and its ancestry, for example `curl -s ... <- bash -c ... <- claude`. The trusted gate shows the same line as "issued by (guest-reported)". A `workspace-code:` prefix and a `*` mark code the workload could have written. That code includes:

- a workspace script, with or without a suffix
- a Git hook
- a build runner (make, npm, cargo…) started in a writable directory
- a package's install hook
- a process reparented to PID 1
- a tmux pane the workload opened

A Git push or pull request from workspace code always reaches the gate. The origin comes from guest code, so Keel uses it only to add prompts and never to skip one.

A push that adds lines to a protected place carries an `integrity` field. Protected places are dependency manifests, CI configuration such as `.github/workflows/`, and every file of a default-branch push. The field has one of three values:

- `accounted:N` means the model wrote every added line in this session.
- `unaccounted:U/N` means `U` lines came from somewhere else, such as a build, an install hook, or a download.
- `uninspectable` means the diff was too large or binary.

Unaccounted or uninspectable lines raise `payload:integrity`, so the push reaches the gate, which shows the count.

Each decrypted non-model request also carries a `flow` field. Its value is `clean`, `cleared:N`, or a leak such as `private-to-public:N`. `N` counts fingerprints of the repository's committed content found in the request target or body. At admission, Keel indexes the `HEAD` tree as private, and credential-shaped files such as `.env*` and `*.pem` as secret. Keel clears the workspace's own GitHub origin for private content and the model endpoint for everything. Private content headed to a destination not cleared for it raises `payload:flow`, so the request reaches the gate. Secret content leaving is refused (`deny:payload-secret`). The check detects verbatim copies, not paraphrased, compressed, or re-encoded content.

### Declare your own repository

By default the workspace is rank 0, because the guest reads it directly. The provenance floor therefore sits at 0 and every rank-2 action escalates. If you own a repository and trust its committed state, declare it:

~~~sh
keel run --allow workspace:own claude
~~~

The trusted admission screen shows the `HEAD` it would accept. It also shows how that `HEAD` relates to the last one you accepted for this workspace: a first acceptance, unchanged, a number of new commits, or diverged history. The screen does not show commit messages, because an earlier run may have written them. Review new commits with Git before you type `APPROVE`. Keel discards input typed before the screen appears.

The guest then works in a clean clone of that `HEAD` in the session directory. It sees no other branch, stash, untracked file, or ignored file (such as `node_modules`). The floor starts at rank 2 and drops only when content arrives from outside, such as a web page, an MCP result, or an issue. To reset the floor, start a new run. Keel does not modify your working directory. When the run ends, Keel prints how to fetch the agent's commits:

~~~sh
git fetch ~/.keel/sessions/SESSION/workspace HEAD:keel/SESSION
~~~

A committed `package-lock.json` (lockfile version 2 or 3) extends this to installs. Each package that the lockfile pins by `https` URL and `sha512` integrity keeps rank 2 when fetched, and admission shows how many there are:

~~~sh
keel run --allow workspace:own --allow egress:registry.npmjs.org claude
~~~

Run `npm ci --no-audit --no-fund` in the guest. Keel holds back each pinned tarball until it has hashed the whole body, and only then delivers it. Anything else lowers the floor as before: a body that differs from the pin, an unpinned package, registry metadata, or the audit endpoint. `npm install` fetches metadata, so use `npm ci`. Install scripts of pinned packages run at rank 2, so pin only dependencies you are willing to run with that authority.

### Read untrusted content without lowering the floor

A raw issue or web page lowers the floor. Extraction reads the content for the agent and hands back only the fields that an admitted schema allows. Write a schema bundle:

~~~json
[{"version": 1, "name": "issue-triage", "fields": {
  "kind": {"enum": ["bug", "feature", "question"]},
  "severity": {"enum": ["low", "medium", "high"]},
  "files": {"list": {"item": {"path": true}, "max": 8}}
}}]
~~~

Field types are `enum`, bounded `integer`, `boolean`, `path` (a file in the committed tree), `issue`, and `list` of those. There is no free text. Run with the bundle:

~~~sh
keel run --schemas schemas.json --allow workspace:own claude
~~~

The admission screen lists each schema and its bandwidth in bits. The agent then calls the `keel_extract` tool with `issue:N`, `pull:N`, or `url:https://HOST/PATH` and a schema name. A small model reads the source in a separate, credential-free helper. The agent receives only the validated fields, and the floor does not drop. The fetch is still an egress effect, so an unadmitted host asks for approval.

## 6. Use a policy

Keel can compile a constrained natural-language policy outside the trusted computing base. Compilation produces a draft, and a draft cannot authorize a run until you accept it. The compiler asks Claude Code on the host to translate the text. `claude` must therefore be installed and signed in on the host, or `KEEL_POLICY_TRANSLATOR` must name another translator. Runs themselves need no host Claude Code.

Compile from a file:

~~~sh
keel policy compile POLICY.md --output .keel/policy.draft.json
~~~

Or compile a short policy:

~~~sh
keel policy compile --text "Allow HTTPS to api.anthropic.com and require approval for Git push." --output .keel/policy.draft.json
~~~

Inspect and compare the generated policy:

~~~sh
keel policy show .keel/policy.draft.json
keel policy diff .keel/old-policy.json .keel/policy.draft.json
~~~

Accept the exact reviewed artifact, and name the hash its review printed. Keel refuses a draft that was rewritten since you read it, because it has another hash:

~~~sh
keel policy accept .keel/policy.draft.json --hash HASH --output .keel/policy.json
~~~

Use it:

~~~sh
keel mux --policy .keel/policy.json
~~~

Acceptance also records the artifact's content hash in a host ledger under `~/.keel/accepted-policies/` (or `$KEEL_STATE_DIR/accepted-policies/`). A run refuses any artifact whose hash is not in that ledger. The artifact usually lives in the guest-writable workspace, and anything that can edit it can recompute its own status and hash. If you accepted an artifact before the ledger existed, or on another host, run `keel policy accept` on it again after review. Use the hash that `keel policy show` prints.

The compiler emits a closed intermediate representation and differential policy artifacts. Acceptance binds the reviewed artifact by hash. It does not prove that ambiguous natural language expressed the operator's intent.

A policy can admit a registry by name as well, for example "allow installing Python dependencies from PyPI". The compiled artifact records the registry's exact hosts, not its name, so the hash you accept covers the hosts. A later Keel with a different host list cannot widen an accepted policy.

The repository-scoped grants are `push:branch`, `pr:create`, the branch scopes `push:ref:refs/heads/PATTERN` and `pr:target:BRANCH`, `pr:draft`, and the independent `github:read-private-issues`. Each requires an exact GitHub `owner/name` repository in the accepted artifact. Branch scopes keep their case, because Git ref names are case sensitive.

## 7. Respond to an approval

When an action needs approval, the untrusted terminal shows a notice:

~~~text
KEEL APPROVAL PENDING - Ctrl-] or Ctrl-A /approve
~~~

Press `Ctrl-]` to enter the trusted approval view. In mux sessions, if the terminal intercepts `Ctrl-]`, press `Ctrl-A`, enter `/approve`, and press Enter. Review the action, destination, provenance, budget impact, and reason.

Text that came from the workload, such as a pull-request body or a diff, is drawn behind a `│` gutter and cut off at 80 lines of 240 characters. It therefore cannot pass for the trusted screen's own lines. Every other line of the action, such as a request path, is cut at 320 characters and says how much it left out. Your answer still applies to the whole action. The line beside the prompt, `this decides action N (CLASS): …`, restates what your key decides.

- Press `A` to approve only the exact displayed action once.
- When the trusted screen offers it, press `G` to create the displayed grant for that exact host and port. The grant expires after 15 minutes or 64 actions.
- Complete the displayed challenge for a high-risk approval.
- Press Escape to deny or leave trusted mode.

An `A` approval is bound to the displayed action and is consumed once. `G` is available only for eligible routine egress. Credential-bearing and high-impact effects cannot create or use a reusable grant. Text drawn inside the ordinary workload terminal is not a trusted approval prompt.

For HTTPS, Keel does not ask you to approve a generic CONNECT and then ask again for the useful request. CONNECT and the front-side TLS handshake stay local to Keel. The trusted screen shows the decrypted HTTP method and path. No external DNS lookup or TCP connection occurs until you allow that exact request.

The broker acknowledgement and the human decision have separate deadlines. A complete egress request must receive a non-authorizing pending acknowledgement within the client's five-second machine window. The broker emits that `P` only after it acquires its serialized adjudication slot. A queued request has no `P` and no active human-decision clock. After `P`, the relay waits up to five minutes for the trusted decision. Keel expires the trusted gate slightly earlier, at 4 minutes 45 seconds. It then clears the pending UI, rejects late approval input, and returns a denial before the relay's outer deadline. If the relay disconnects, Keel cancels its pending gate and cannot execute the action or leave behind a grant. If a prompt expires, ask the agent to retry the action instead of approving the stale screen.

Keel refuses some requests without a prompt, because no answer could make them useful. Consider a host with no dot that you did not admit with `--allow egress:NAME`, such as `files` from an agent's unquoted `curl` glob. Keel refuses it as `kernel:single-label-host`, since no public DNS name is a single label.

Two more refuse without a prompt. A request to the model host on a path that is not a model call, such as a provider's file or control API, is refused as `egress:model-endpoint`. A model request over the run's token ceiling is refused as `kernel:model-budget`. Every `deny:` rule refuses the same way.

Repeated-denial prompts are scoped to the same canonical action target within a 15-minute window. Provider disconnects and budget or quota failures are resource outcomes and do not contribute. Approving a repeated-denial review clears only that exact scope. It does not reset cumulative audit statistics or approve unrelated destinations.

### Capping prompts

To bound how often a run can stop for you, give it a prompt cap:

~~~sh
keel run --max-prompts 5 claude      # five prompts, then refusals
keel run --unattended claude         # no prompts at all
~~~

After the cap is used, every action that would need a prompt is refused with none, as if no one were at the terminal. `--unattended` is `--max-prompts 0`: only what the run admitted at launch or in its policy goes through. Under a cap, a scope you have already denied three times in the window is refused without spending a prompt, so a loop cannot drain the cap. A floor lift you ask for (`keel floor lift`, `/floor-lift`) is your own request, so it is never capped. The audit records each capped refusal with `gate_authority` `prompt-cap`. These are not your denials, so they do not count toward repeated-denial review. The admission screen and the manifest show the cap. To find grants that would remove the prompts a capped run kept hitting, run `keel report --approvals` over its sessions.

## 8. Use the persistent mux

Keel mux keeps sessions available across terminal detachment.

Claude Code owns the normal full-screen display. Keel's sandboxed renderer feeds its PTY bytes through a pinned xterm-headless model and emits complete snapshots. The guest mux reserves one white footer row that keeps the available `Ctrl-A` commands visible. That footer is display-only and is not a trusted approval surface. While an approval is pending, the untrusted renderer replaces the bottom row with the notice above. To open the actual trusted approval view, press `Ctrl-]`, or press `Ctrl-A`, enter `/approve`, and press Enter.

To enter mux command mode, press `Ctrl-A`. Then use one of these commands:

| Command | Effect |
| --- | --- |
| /approve | Enter the trusted approval view when an action is pending |
| /floor-lift [rank] | Request a gated lift of the live provenance floor. The rank defaults to 3. |
| /new | Start another session tab |
| /tab | Switch tabs |
| /close | Close the current tab |
| /resume | Resume a known session |
| /detach | Leave the mux without stopping sessions |
| /redraw | Repaint the display |

To leave command mode, press `Ctrl-A` again or Escape.

For the raw terminal path, keep a session alive explicitly:

~~~sh
keel run --keep-alive --cpus 4 --provenance floor claude
~~~

Then attach or stop it:

~~~sh
keel attach SESSION
keel stop SESSION
~~~

Closing the terminal window of an attached session detaches it, the same as `Ctrl-A /detach`. The session keeps running until you stop it, its workload exits, or the idle timeout ends it.

Persistent attachment accepts approvals only from a foreground terminal peer that the trusted supervisor authenticated. Keel rejects background, terminal-less, and raw socket clients before their input reaches the session.

`keel stop` requests cooperative shutdown. It returns only after the session supervisor has done all of these:

- sealed the run's audit
- ended the runtime's process group
- removed its socket, pid, and request files
- checked that each is gone
- written a signed teardown receipt (`audit-*.receipt.json`) beside the chain

It prints the receipt path and names any unmet check. It exits nonzero if a check is unmet or the stop needed a forced timeout. If you run it again after the session has stopped, it reports the latest receipt.

A detached session that produces no output for 12 hours stops itself the same way, with `idle` as the receipt's stop reason. A pending approval that nobody is attached to answer counts as idle. You can change the limit per session, or disable it with `0`:

~~~sh
keel run --keep-alive --idle-timeout 4 claude    # hours, 0 to 720
~~~

## 9. Provenance modes and floors

The default provenance floor records the lowest-ranked classified influence in the live broker. The guest can read the workspace directly, so a production run starts conservatively at rank 0. An action that requires a higher rank opens the trusted gate. Approving that action does not raise the floor.

Run with the floor model:

~~~sh
keel run --provenance floor claude
~~~

The compatibility mode still records and displays provenance at gates, but it does not enforce minimum ranks:

~~~sh
keel run --provenance gate-context claude
~~~

To inspect the last floor snapshot written when a session shut down:

~~~sh
keel floor show SESSION
~~~

To raise the floor of a running session, keep that session attached, press `Ctrl-A`, enter `/floor-lift 2`, and press Enter. Keel then opens the trusted challenge showing the read history you are vouching for. If you omit the rank, Keel requests rank 3.

You can submit the same request from another foreground terminal:

~~~sh
keel floor lift SESSION
keel floor lift SESSION 2
~~~

The trusted challenge still appears in the terminal attached to `SESSION`, and a detached session refuses the request. The requested rank must be from 1 through 3 and higher than the current live floor. A lift changes only that broker's live trust epoch and is recorded in its audit chain. A later classified observation can lower the floor again.

`floor.json` is a non-authoritative status snapshot. Editing it cannot authorize a run, and `floor lift` no longer edits it directly.

## 10. Scoped runs

`--profile scoped` confines a run to the hosts you declare. It has two common uses.

- **Reproducing a report** against its target, with the target's hosts as the scope:

  ~~~sh
  keel mux --profile scoped --scope '*.target.example' --scope api.target.example:8443 \
      --exclude admin.target.example
  keel mux --profile scoped --scope-file target-scope.txt
  keel mux --profile scoped --report report.md     # proposes the report's URL hosts
  ~~~

- **Validating a finding in code**, in the repository as the workspace, with no outside host at all, or only the package registries a build needs:

  ~~~sh
  keel mux --workspace ~/src/app --profile scoped --scope none
  keel mux --workspace ~/src/app --profile scoped --scope registry.npmjs.org
  ~~~

  The application can run inside the guest. The agent, the browser, or you can reach it on `localhost`, which never leaves the VM.

These rules apply to scopes:

- `*.host` matches subdomains only. List the apex `host` on its own.
- A rule without a port matches 443 and 80.
- `--exclude` always wins.
- `none` admits no host beyond the run's own and cannot be combined with other rules.
- A scope file has one rule per line, `!rule` for exclusions, and `#` for comments.

The admission screen lists the normalized rules, and the run starts only after you admit them. Check a proposed scope carefully, because it includes every host the report links to, including documentation links. Keel refuses everything outside the scope and the run's own hosts (the model endpoint, for example) without a prompt. The audit records each refusal as `kernel:out-of-scope`.

Scoped runs use only approved model providers, by default Anthropic and Bedrock. To narrow the list, set `KEEL_SCOPED_PROVIDERS=bedrock`.

### The guest browser

Every Claude session has a headless Chromium driven by `agent-browser`. The agent uses it as the `browser` MCP server. You can ask Claude to "open https://app.target.example and screenshot the login page", or you can allow the server ahead of time with `--allowedTools mcp__browser`.

You can drive the same browser yourself from a guest shell, without the agent. For example, open a new mux tab (`Ctrl-A /tab`) and run:

~~~sh
agent-browser open https://app.target.example/login
agent-browser snapshot -i              # interactive elements, with @refs
agent-browser fill @e2 'test-user'     # fill a field by ref
agent-browser click @e4
agent-browser screenshot               # saved under .keel-browser/screenshots
agent-browser network har start .keel-browser/har/repro.har
agent-browser network requests         # requests with status codes
agent-browser network har stop
agent-browser console                  # page console output
~~~

The agent and the CLI share one browser, so you can log in and then hand the page to the agent, or the reverse. Screenshots, downloads, and HAR files land in `.keel-browser/` in your workspace, visible on the host immediately. The directory ignores itself, so Git never sees it. Keel creates it only when the browser is first used.

- **Traffic and scope.** Its traffic goes through Keel like everything else, so a run's scope applies to it.
- **Background traffic.** Keel turns off Chromium's own background calls to Google, so they cause no prompts.
- **Protocols.** The proxy speaks HTTP/1.1 and does not relay WebSockets. The upgrade response reaches the page, then the connection closes at the first frame. Pages that depend on WebSockets will not work fully.
- **Disabled features.** `agent-browser chat`, its cloud providers, and WebMCP are not usable. The first two need credentials that the guest never holds. Keel switches WebMCP off because it would surface tools that the page defines. Downloaded files land in `.keel-browser/downloads` on the host, so treat them as hostile.

### Building software in the guest

The guest has `gcc`, `make`, `npm`, `pip`, Rust (`rustc`, `cargo`), and Go. They run inside the guest's confinement:

- **Where builds write.** Writes are allowed only to the workspace, `/tmp`, `/var/tmp`, and `/root`. Build outputs in the workspace persist, and the host sees them. Anything else is gone when the VM stops. Cargo and Go keep their caches under `/root`.
- **Python packages.** System site-packages are read-only, so use a virtual environment, for example `python3 -m venv .venv`.
- **Fetching dependencies.** Admit the registry by name, for example `--allow registry:pypi`, or let Keel suggest it from the workspace's manifest. See [Grant capabilities](#5-grant-capabilities). Other hosts prompt like any other egress. The tools already trust the run's certificate.
- **Memory.** Workspace VMs get 2 GiB. A heavy build can ask for more with `--memory 8` (GiB), alongside `--cpus N`.

## 11. Inspect a session

To show the session's state, admission manifest, and recorded boundary state, run:

~~~sh
keel status SESSION
~~~

The `state` field has these values:

- `active` while the trusted runtime is still writing the chain.
- `closed` once the chain is sealed.
- `closed-unclean` when the chain is sealed but a teardown check is unmet.
- `stale`, `recovered`, or `recovered-unclean` when the chain is unsealed and its runtime is gone.

`teardown` summarizes the run's in-chain teardown record. `receipt` summarizes the persistent-session supervisor's signed receipt, verified against the key the chain names. It also reports whether `floor.json` or `attach.exit` changed since teardown. A receipt that does not verify makes `keel status` fail, as an edited chain does. A chain left unsealed by a crash is `stale` until you recover it:

~~~sh
keel recover SESSION
~~~

Recovery reads the crashed run's authenticated chain. It ends the recorded backend process group if that group is still running, and it removes the run's scratch and broker directories. It then writes an unsigned `audit-*.recovery.json` that describes what it found. It refuses to signal a group that contains anything other than Keel components, and it refuses to remove a path the run did not name. Status then reports `recovered` or `recovered-unclean`, and `keel doctor` lists sessions still awaiting recovery.

Before they start, `keel run` and `keel attach` also recover every crashed session whose chain has not changed for 15 minutes. They print one line if they did. The grace period keeps a fresh crash's scratch directory for inspection. To change the grace period, set `KEEL_RECOVERY_GRACE_MINUTES`. To disable automatic recovery, set `KEEL_AUTO_RECOVER=off`. To recover every crashed session now, run `keel recover --all`.

To recover sessions even when you do not use Keel again, install the opt-in reaper. It runs `keel recover --all` hourly, through launchd on macOS and a systemd user timer on Linux:

~~~sh
keel setup --install-reaper
keel setup --remove-reaper
~~~

`admitted` summarizes the run's admission manifest: harness, model, provider, guest kernel, policy bundle, and manifest digest. The full manifest is the `kernel.run-admitted` record at the start of the audit chain.

To check against a particular audit file:

~~~sh
keel status SESSION --audit /path/to/audit.ndjson
~~~

To verify an audit chain directly:

~~~sh
keel audit verify /path/to/audit.ndjson /path/to/audit.key
~~~

A successful completed run prints `VERIFIED AND SEALED`. A live or crashed stream whose available prefix authenticates prints `VERIFIED PREFIX — SESSION UNSEALED` and exits nonzero. Keel reports retired 32-byte MAC streams as legacy, not as current Ed25519 evidence.

To generate a report:

~~~sh
keel report /path/to/audit.ndjson /path/to/audit.key
~~~

To compare today's prompts with the action-centric rules:

~~~sh
keel report --axes            # every finished session
keel report --axes SESSION    # selected sessions
~~~

For each finished, sealed session, the report shows how many effects Keel judged and how many prompted you. It also shows what the action-centric rules would have done, based on the recorded `intent` and `flow` verdicts:

- **allow:** inside intent, clean flow.
- **prompt:** outside intent, private content leaving, or another policy rule.
- **deny:** secret content leaving.

It lists each prompt the new rules would have avoided or added. It does not count budget refusals and connection-setup legs, and it skips running sessions until they seal. Every verdict now decides, so on a current session the two agree. A difference points at an older session or a rule that drifted.

A floor section shows where each session's floor started, where it ended, which sources lowered it, and how many gates the floor raised. The floor starts at the declared rank of an accepted `HEAD`, or at 0 for an exposed workspace. A floor-only gate is one that the floor raised with no other reason. It is the most a more precise floor could remove, and the measure for whether per-turn provenance is worth building.

To find prompts you could admit at launch instead, run:

~~~sh
keel report --approvals            # every finished session
keel report --approvals SESSION    # selected sessions
~~~

It groups every prompt you answered by the grant that would have removed it: an egress host, a pushed branch, or a pull request base. Grants you approved in two or more sessions and never denied come with the `--allow` that would admit them:

- An egress host is suggested as its registry (`registry:pypi`) when it has one, otherwise as `egress:HOST`.
- A push is suggested as `push:branch` with `push:ref:refs/heads/BRANCH`. A branch below a `/` is counted as its prefix, so `agent/fix-1` and `agent/fix-2` together suggest `push:ref:refs/heads/agent/*`.
- A pull request is suggested as `pr:create` with `pr:target:BASE`.

Some prompts no grant can answer, such as a request carrying content the agent read from a file (`payload:flow`) or a push that changes a protected path (`kernel:gate-required`). The report counts those by reason and never suggests a grant for them. It also counts approvals given after the agent had read untrusted content. An admitted grant needs no prompt then either, so check those before you admit it. A session does not record which repository it pushed to, so check that push and pull request suggestions come from the repository you mean. Egress prompts answered before Keel recorded hosts are counted as unnamed.

Nothing you approve carries over to the next session on its own. To keep the suggestions, write them into a policy draft, then review and accept it like any other policy:

~~~sh
keel report --approvals --draft-policy .keel/approvals.draft.json
keel report --approvals --policy .keel/policy.json --draft-policy .keel/policy.draft.json
keel policy accept .keel/policy.draft.json --hash HASH --output .keel/policy.json
~~~

The first form starts a new policy that grants only the suggestions. When they include a push or a pull request, the policy is scoped to the GitHub `origin` of the current directory, so run it from the workspace. A host of one label, `localhost`, or an IP literal is left out: only a launch flag admits those. With `--policy`, the draft keeps every grant and rule of that policy, adds the suggestions, and appends a line to its source text saying what was added and why. The draft gets its own hash, so it needs its own acceptance. Keel refuses to write the draft over the policy it extends, and that policy stays in force until you accept the draft and run with it. When the policy already grants every suggestion, no draft is written. A policy with no repository cannot take a push or pull request suggestion.

To see which grants of a policy your runs use, run:

~~~sh
keel report --grants --policy .keel/policy.json
~~~

For each grant that admits actions (hosts, pushes, pull requests), it counts the sessions that admitted it and the ones that used it. Keel records `used` on each action a grant let through with no prompt, naming the grant, never the path. A grant is stale when none of the last 12 sessions that admitted it used it, or when no session used it for 30 days. To draft the policy without its stale grants, add `--drop-stale` to the approvals draft:

~~~sh
keel report --approvals --policy .keel/policy.json --draft-policy .keel/policy.draft.json --drop-stale
~~~

The draft says in its source text which grants it removed and why, and needs its own acceptance. Sessions from before Keel recorded used grants are not counted. Grants that admit no action, such as `deny:force-push`, are listed as not measured.

### Recording request targets

By default the audit log commits to each action's target with a hash, which keeps private hosts and URLs out of the record. The one exception is an egress prompt you answered: its record also names `host:port`, never the path or query, so `keel report --approvals` can name it. A gated action that a standing grant could admit also names that grant (`egress:HOST`, a pushed branch, or a pull request base), whether or not you saw a prompt. To investigate untrusted code, add `--record-targets`. Each network action then also writes its method, host, port, and query-free path in readable form:

~~~sh
keel run --profile scoped --scope none --record-targets claude -p '...'
~~~

The admission screen lists `record-targets:` and the manifest records the choice. Targets still pass through the secret redactor. Pair the flag with `--scope none` to see exactly which hosts refused code tried to reach.

### Detonating untrusted code (ephemeral workspace)

By default the workspace is shared read-write, so what the workload writes lands on the host. To run something you do not trust, add `--ephemeral-workspace`. Keel shares the workspace read-only and layers a tmpfs overlay on top inside the VM. The workload reads the files, but every write stays in guest RAM and vanishes at shutdown. Keel never modifies the host directory.

~~~sh
keel run --ephemeral-workspace --profile scoped --scope none claude -p '...'
~~~

For a first-look detonation, pair it with `--scope none` (no outside host) and `--record-targets` (readable refused hosts). Writes still cost guest memory, so raise `--memory` for a workload that writes a lot. The run manifest records `ephemeral_workspace`, so the audit evidence states whether writes could reach the host.

### Guest events and OpenTelemetry export

In a microVM run, the guest's PID 1 reports what happens inside the VM. It reports every process exec and exit, with its executable, leading arguments, working directory, and parent. It also reports every file closed after writing on the workload's writable mounts (`/workspace`, `/tmp`, `/root`, `/var/tmp`). Claude Code's tool hooks report each tool call's start and end, with the tool's name and a short summary of its target: a command line, a path, a URL, or a pattern, cut to 480 bytes, with any run of 32 or more token characters replaced by `[masked]`. Tool input bodies and tool output are never reported. The host stamps each event with its own clock and writes it to `guest-*.ndjson` beside the run's audit chain. These events are the guest's claims, not audited records. They are not hash-chained or signed, they decide nothing, and a compromised guest could report anything.

`keel export` turns sessions into OpenTelemetry traces (OTLP/JSON):

~~~sh
keel export SESSION > trace.json                    # to standard output
keel export SESSION --out trace.json
keel export SESSION --otlp http://localhost:4318    # to an OTLP/HTTP collector
~~~

It authenticates each audit chain first and records whether the chain was sealed. Each run is one trace:

- `keel.run`, the root span, carries the admission manifest's harness, isolation, provider, model, and profile. Floor changes and enforcement state appear as events.
- `keel.action CLASS` spans cover each mediated action, including the operator's decision time. They are errors when the action is denied.
- `keel.model.request` spans carry each model request's reserved and actual usage.
- `guest.process NAME` spans form the guest's process tree, with file writes as events. They carry `keel.trust = guest-claim`.
- `keel.tool-call NAME` spans cover each tool call the harness reported. An action span that began while a tool call was open carries `keel.tool_call` and `keel.tool_call.id`, and links to that span. The link is a guest claim, so it is a link and not a parent.

Only `http://` collectors are supported. To forward elsewhere, run a local OpenTelemetry Collector.

### Read a session as a page

`keel report --html` writes a session's audit chains as one HTML file that you open in a browser:

~~~sh
keel report --html SESSION --out report.html
keel report --html SESSION OTHER_SESSION > report.html
~~~

For each chain, the page shows these things:

- whether the chain is authenticated and sealed
- what the run was admitted with: harness, model, admitted hosts, capabilities, credential scopes, policy, and workspace
- each prompt, with its decision, who decided, how long it waited, the rules that stopped it, the process that asked, and the grant that would admit it
- each action refused without a prompt
- the boundaries the kernel reported in force when the run started
- every action, in a section you expand, and the run's provenance changes and teardown checks

After the chains, a Prompt rate section counts how often the named sessions stopped for a person: the mean and median prompts per session, how many sessions had none, and how many prompts the grants under Policy would have removed. It groups the prompts by the rules that stopped them, most frequent first, so you can see which cause to fix. It counts a session only when all of its chains are sealed. Name a week of sessions to measure your prompt rate:

~~~sh
keel report --html $(ls ~/.keel/sessions) --out week.html
~~~

A Policy section then counts the prompts of all the named sessions the way `keel report --approvals` does. It lists the grants you approved in two or more sessions and never denied, with the `--allow` that admits them, the grants approved in one session only, the grants you denied, and the reasons no grant answers. When there is a suggestion, it prints the commands that draft and accept the policy. The page changes no policy. Name two or more sessions to see suggestions:

~~~sh
keel report --html SESSION OTHER_SESSION --out report.html
~~~

Keel authenticates each chain before it draws anything, and it refuses a chain that fails, as `keel audit verify` does. A Not drawn section names each refused chain, and the prompt rate leaves out its session. If no named chain authenticates, the command fails and writes no page. The page loads nothing. It has no script, and its content security policy forbids scripts, external styles, images, and fonts. Every value from the chain is escaped, because the guest influences some of them, such as the process chain behind a request.

The page is a view, not the record. Anyone who holds the file can edit it, so check the chain itself with `keel audit verify` before you rely on what the page says. An action that was not gated names its destination only by hash, unless the run used `--record-targets`. Guest events are not shown. Approvals stay in the terminal: nothing on the page can answer a prompt or accept a policy.

### Session index

`keel index` builds `~/.keel/index.sqlite` from every session's authenticated audit chains and guest events. `keel query` runs one read-only SQL statement against it and prints tab-separated rows:

~~~sh
keel index
keel query "SELECT host, count(*) FROM contacted_hosts WHERE day BETWEEN '2026-12-01' AND '2026-12-31' GROUP BY host"
keel query "SELECT at_ms, class, outcome, host, tool_name FROM actions WHERE gate_decision IS NOT NULL"
~~~

The tables are `sessions` (one row per chain, with the manifest's harness, provider, model, isolation, and build), `records` (every record, with its fields as JSON for `json_extract`), `actions` (one row per action record), and `tool_calls`. The view `contacted_hosts` lists executed egress actions with a named host. A host is named only when a grant admitted it (`used`), it was gated with a grant that would admit it (`want`), or the operator saw it on a prompt. Other executed egress, such as the model endpoint, is recorded only as a hash, and `keel index` counts it. Chains from builds before D111 and D115 name few hosts.

The index holds only what the chains and guest files already hold. Only the verified prefix of each chain is indexed, and chains that do not authenticate are skipped and counted. Each `keel index` rebuilds the file from nothing. Deleting it changes no decision and no verification result. The `tool_calls` table and the `tool_call_id` and `tool_name` columns are guest claims.

The `keel report` output separates gate decisions from prompts a human could actually see. It also shows automatic deny-only decisions, prompt share by rule, decision latency, and how many older records required a conservative legacy inference.

Runs that request extra egress or Git authority first show `KEEL TASK ADMISSION`. Review the listed capabilities and hosts, and type `APPROVE` once. During a later off-manifest egress prompt, press `A` for this action only, or `G` for the reusable scope printed on the trusted screen.

Keel prints the audit and key paths when a run exits. Treat the key as sensitive evidence material. Verification establishes that the local chain matches its key. It is not remote attestation and does not prove the host was uncompromised.

## 12. Reuse connections and continue work

Connection reuse can reduce setup overhead:

~~~sh
keel run --provenance floor --reuse-connections claude
~~~

To continue a prior Keel session's identity and directory:

~~~sh
keel run --continue SESSION --provenance floor claude
~~~

The new run joins the session's directory, so its audit chain and receipt sit beside the earlier ones. The guest's own state does not carry over. Each VM starts from the read-only image, so Claude Code begins a new conversation. Put anything the next run needs in the workspace.

Continuation does not import authority from the unsigned `floor.json`. The new broker starts at rank 0 because the workspace is directly exposed. Old approvals, grants, and lifts are not reusable authorizations. The stored history remains evidence for inspection only.

## 13. Common errors

### No model credential is set

Configure `ANTHROPIC_API_KEY`, the Bedrock variables, or a credential source in section 3. Keel does not currently consume host Claude Code SSO.

### Credential too short to mask

A run that prints `HOST credential is under 8 bytes, too short for the audit to mask` was given a placeholder or truncated credential. Keel masks every credential in the audit record, and it cannot mask a value that short without rewriting unrelated text, so it refuses the run. No real credential is that short. Use a placeholder of 8 or more characters for a run that calls no model.

### Credential sources refused

A run that prints `credential sources PATH refused` names the reason. The file or its directory is a link, is owned by another user, is writable by group or others (run `chmod go-w` on both), lies inside the workspace, or does not parse. `keel doctor` reports the same before a run does.

### V8 workloads require an existing workspace with an entry file

Choose **Existing directory**, select **Use this directory**, and provide a relative `.js`, `.mjs`, or `.cjs` entry path.

### v8-sandboxed isolation requires an explicit grant

Start the launcher with:

~~~sh
keel mux --allow isolation:v8-sandboxed
~~~

Or add the same grant to a direct run.

### Deno reports NotCapable

The host sandbox blocked an operation. For example, reading `/etc/shadow` should fail. Keep the denial unless that exact access is part of the intended design. Do not respond by granting broad host access.

### The guest workload confinement preflight failed

The guest kernel or image did not apply every confinement layer: capability removal, Landlock, seccomp, or the workload cgroup. Rerun `keel setup` to rebuild the guest image. `keel doctor` reports whether the installed guest kernel supports Landlock scoping. Keel refuses to start an unconfined workload rather than falling back.

### A tool fails inside the guest with "Operation not permitted"

The guest workload has no capabilities and runs under a seccomp filter. By design, tools that need namespaces, mounts, `ptrace`, `io_uring`, raw sockets, or kernel modules do not work in the guest. Examples are container runtimes, `strace`, `gdb`, and `ping`. Keel also refuses writes outside the workspace, `/tmp`, `/var/tmp`, and `/root`.

### keel stop says the supervisor is gone without a teardown receipt

The session's supervisor died, so nothing checked its teardown, and its run's backend may still be running. Run `keel recover SESSION`, then `keel status SESSION`, which should report `recovered`.

### keel stop reports teardown incomplete

A teardown check failed. The message names the check and the receipt path. A `runtime-group still has members` check means a process outlived both `SIGTERM` and `SIGKILL`. Before you start another session in the same workspace, find the process with `ps -A -o pid,pgid,comm | awk '$2 == PGID'`.

### keel doctor warns that crashed sessions await recovery

A trusted runtime was killed, or the host crashed, before the run sealed its audit. Doctor prints how many sessions are affected and the three most recent. `keel status SESSION` reports each as `stale`. Run `keel recover SESSION` for each. Recovery refuses a process group with non-Keel members, and a `recovered-unclean` status names it.

### KEEL_KERNEL or KEEL_INITRAMFS is not set

Run `keel setup`, then `keel doctor`. Use the installed launcher so it can load the generated configuration.

### The guest kernel download fails with 404

Alpine removes superseded kernel packages from its CDN. Check the new kernel's configuration and boot it. Then bump the version, release, and digest together in `spikes/fetch-guest-kernel.sh`, and rerun `keel setup`.

### A locked guest package download fails

Setup reports `cannot download locked package`. Alpine has replaced that version, usually with a security update. Run `spikes/lock-guest-packages.sh` and review the diff of `spikes/guest-packages.lock`. Then rerun `keel setup` and `keel doctor`.

### Linking fails with "tapi error: malformed file ... unknown architecture"

The newest macOS SDK on the machine lists link targets that the installed Command Line Tools linker does not recognise. This happens when a beta SDK sits beside older tools, because `xcrun` picks the newest SDK. Point builds at an SDK that matches the linker, for example:

~~~sh
export SDKROOT=$(xcrun --sdk macosx26.5 --show-sdk-path)
~~~

Or update the Command Line Tools to the release that ships the newer SDK.

### The first session after setup is slow

The first VM run of a fresh install can take a few minutes. Later runs boot in seconds. In the clean-clone walkthrough, the first run took about five minutes while the machine was also compiling, and every later run took two to three seconds. Measured on a quiet machine, a run reaches its first command in a median 1.2 seconds on an M4 Pro Mac and 1.9 seconds on a Linux cloud VM, as [evaluation results](EVALUATION.md#startup) shows. Let the first run finish rather than interrupting it.

### Docker is unavailable during setup

Start Docker Desktop on macOS, or the Docker service on Linux, and rerun `keel setup`. Keel uses Docker to build the guest artifacts, not as the runtime isolation boundary.

### Git credential configuration is incomplete

Set all three `KEEL_GIT_*` variables or unset all three. If you have a GitHub source in `~/.keel/sources.json` and set none of the three, Keel derives the scope from the workspace's origin.

### Terminal output contains literal escape sequences or diagonal spacing

Rerun setup so `~/.local/bin/keel` uses the current renderer, then start a new session. In a current session, press `Ctrl-A` and run `/redraw` to request a fresh canonical snapshot. `Ctrl-L` remains a guest-application redraw command, but it is not part of Keel's normal repair path. Current builds terminate incremental guest output in the sandboxed xterm-headless model. They paint replayable complete snapshots instead of forwarding guest cursor deltas directly.

### Connection dropped while an approval is pending

Start a new session from a current build. Egress broker V2 acknowledges the parsed request only after it acquires its serialized adjudication slot. It then keeps the relay open for the bounded human-decision window. Older V1 clients treated the short machine timeout as the whole authorization timeout.

Enter the trusted view with `Ctrl-]`, or with `Ctrl-A`, `/approve`, Enter. If the 4-minute-45-second trusted gate has expired, its UI is cleared and Keel rejects a late decision. Retry the original action. If the requesting relay disconnects during review, Keel cancels that prompt without executing the action or creating a grant.

A disconnect after provider transmission is different, because the provider may already have done billable work:

- **After the opening usage event:** If the stream had already reported its input, Keel charges that input plus the output streamed so far and a 4,096-token margin. It records the charge as `committed-observed`.
- **Before it:** Keel charges the input bound plus the full `max_tokens`. It records the charge as `committed-conservative`.

### Every model request fails with 403 after the agent printed its environment

The agent's credential variables hold sentinels, not your key. If the agent prints them, for example with `env`, a sentinel enters its conversation, and each later model request carries it in the request body. Keel substitutes your real credential only for a sentinel that is the whole value of an authentication header. It refuses a request that has a sentinel anywhere else, because substituting there would send your key to wherever the body goes. The conversation cannot drop the sentinel, so start a new session. `--continue` works too, because Claude Code starts a new conversation in each run.

### The harness reports "Keel: this run's model token budget is exhausted"

The run used its token ceiling, and the audit shows `kernel:model-budget` denials. Keel answers these requests with a 400 that names the budget, so the harness stops instead of retrying. Start a new session with a higher ceiling, which you approve at task admission, for example `--model-token-budget 40000000`. Other refused requests still get a generic "403 Keel refused this request".

## 14. Contributor checks

Before you publish a change, run:

~~~sh
./ci/phase0.sh    # fmt, clippy, tests, invariants, pre-push guard test, cargo-deny
~~~

The CI script also enforces trusted-code size and dependency constraints. See [Architecture](ARCHITECTURE.md) for the crate boundary and [Threat model](THREAT-MODEL.md) for what those checks do and do not establish.
