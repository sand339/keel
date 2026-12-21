---
title: Command reference
description: Every keel command, its options, and what each one does.
---

This page lists every `keel` command and option. `keel` with no arguments, or with an unknown command, prints the same synopsis. A check in the repository fails when an option in that synopsis is missing from this page.

Keel options go before the harness. Everything after the harness name, or after `--`, goes to the harness unchanged.

## Setup and health

### keel setup

~~~sh
keel setup [--build-images]
keel setup --image-inputs
keel setup --install-reaper | --remove-reaper
~~~

Builds Keel from the checkout the running `keel` was built from, prepares the pinned guest kernel, images, renderer, and relays, and installs the launcher.

| Option | Effect |
| --- | --- |
| `--build-images` | Builds the guest images with Docker even when `spikes/guest-images.lock` pins them, and reports whether the build reproduced the pinned images. Releases ship no lock, so setup always builds. |
| `--image-inputs` | Prints the SHA-256 of the guest image build's inputs, the value a release lock pins. Installs nothing. |
| `--install-reaper` | Installs an hourly job that runs `keel recover --all`: launchd on macOS, a systemd user timer on Linux. |
| `--remove-reaper` | Removes that job. |

### keel init

~~~sh
keel init [--set PROVIDER=COMMAND]... [--model PROVIDER=MODEL]... [--region REGION] [--github COMMAND] [--default PROVIDER]
~~~

With no options, checks the host and asks, for each model provider, where its credential comes from, then writes `~/.keel/sources.json` after you confirm. With options, records exactly what you give it, tests nothing, and runs no session.

| Option | Effect |
| --- | --- |
| `--set PROVIDER=COMMAND` | Records a command that prints the provider's credential. `PROVIDER` is `api-key`, `bedrock`, or `openrouter`. Repeatable. |
| `--model PROVIDER=MODEL` | Records the provider's default model. Repeatable. |
| `--region REGION` | Records the Bedrock region. |
| `--github COMMAND` | Records a command that prints a GitHub token, for pushes and the GitHub tools. |
| `--default PROVIDER` | Records the provider a run uses when it names none. |

### keel doctor

~~~sh
keel doctor
~~~

Checks the kernel, initramfs, guest root disk, V8 runtime, renderer, relays, policy artifacts, credential sources (by kind, without running them), and platform requirements. Lists crashed sessions that await recovery.

## Run a session

### keel mux

~~~sh
keel mux [--workspace PATH] [RUN_OPTIONS] [-- CLAUDE_ARGS...]
~~~

Opens the start screen, then runs Claude Code in a persistent session with tabs. Takes every `keel run` option. The harness is always Claude Code, so Claude's own arguments go after `--`.

| Option | Effect |
| --- | --- |
| `--workspace PATH` | Starts in this workspace and skips the start screen's directory choice. |

### keel run

~~~sh
keel run [RUN_OPTIONS] HARNESS [ARGS...]
~~~

Runs one harness in the boundary in this terminal. The run ends when the harness exits, unless `--keep-alive` is set.

| Option | Value | Default | Effect |
| --- | --- | --- | --- |
| `--allow CAPABILITY` | a [capability](#capabilities) | none | Admits the capability at task admission. Repeatable. |
| `--policy POLICY.json` | an accepted policy | none | Runs under the policy. Keel refuses an artifact whose hash `keel policy accept` did not record. Once only. |
| `--isolation MODE` | `vm`, `vm-v8`, `v8-sandboxed` | `vm` | Where the workload runs. `vm-v8` runs V8 in the microVM. `v8-sandboxed` runs Deno on the host, macOS only, and also needs `--allow isolation:v8-sandboxed` and a typed `HOST V8`. |
| `--provenance MODE` | `floor`, `gate-context` | `floor` | `floor` enforces minimum provenance ranks. `gate-context` only shows provenance at gates. |
| `--cpus N` | 1 to 64 | 2 | Guest CPUs. |
| `--memory GIB` | 1 to 64 | 2 | Guest memory in GiB. |
| `--model MODEL` | a model ID | the provider's default | Model the harness calls. |
| `--auth PROVIDER` | `api-key`, `bedrock`, `openrouter` | the only configured provider, then `default`, then a question | Model provider for the run. |
| `--model-token-budget N` | tokens, more than 0 | 20,000,000 | Total model token ceiling. A ceiling above the default appears on the admission screen for approval. Once only. |
| `--max-prompts N` | 0 to 10,000 | no cap | After `N` prompts, refuses every action that would prompt. |
| `--unattended` | | | Same as `--max-prompts 0`. |
| `--keep-alive` | | | Keeps the session running after you detach. Requires a real terminal. |
| `--idle-timeout HOURS` | 0 to 720 | 12 | Stops a detached session after this long with no output. `0` disables it. |
| `--continue SESSION` | a session ID | | Joins an earlier session's directory and identity. The guest starts fresh, and no earlier approval carries over. |
| `--ephemeral-workspace` | | | Shares the workspace read-only under a tmpfs overlay, so nothing the workload writes reaches the host. |
| `--record-targets` | | | Records each action's target in the audit, not just its hash. |
| `--reuse-connections` | | | Lets the relays reuse upstream connections. |
| `--schemas BUNDLE.json` | a schema bundle | none | Admits extraction schemas for the `keel_extract` tool. |
| `--profile scoped` | `scoped` | | Confines the run to the declared scope. Needs one of `--scope`, `--scope-file`, or `--report`. |
| `--scope RULE` | `host`, `*.host`, `host:port`, or `none` | | A host the scoped run may reach. Repeatable. `none` admits no host beyond the run's own. |
| `--scope-file FILE` | a file | | One rule per line, `!rule` to exclude, `#` for comments. |
| `--report REPORT` | a file | | Proposes a scope from the hosts of the URLs in the report. |
| `--exclude RULE` | a rule | | Removes hosts from the scope. Always wins. Repeatable. |

#### Harnesses

| Harness | Runs | Needs |
| --- | --- | --- |
| `claude` | Claude Code in the microVM | a model credential |
| `v8 ENTRY.mjs` | Node and V8 in the microVM with `--isolation vm-v8`, or Deno on the host with `--isolation v8-sandboxed` | an existing workspace and an entry file (`.js`, `.mjs`, `.cjs`) in it |
| `shell [SCRIPT]` | bash in the microVM: the script, or an interactive shell | no model credential |

#### Capabilities

| Capability | Admits |
| --- | --- |
| `egress:HOST` | Requests to `HOST`. |
| `registry:NAME` | Reads (`GET`, `HEAD`) from a package registry's hosts: `cargo`, `npm`, `pypi`, `go`, `rubygems`, `maven`, `gradle`, `nuget`, `packagist`, `hex`. |
| `push:branch` | Git pushes to non-default branches. |
| `push:ref:refs/heads/PATTERN` | Pushes only to matching branches. A trailing `*` matches any suffix. Implies push authority. |
| `pr:create` | Opening pull requests. |
| `pr:target:BRANCH` | Pull requests only into `BRANCH`. Needs `pr:create`. |
| `pr:draft` | Draft pull requests with no prompt while every clause of the draft contract holds. Needs `pr:create` and a `pr:target:`. Private origins only. |
| `github:read-private-issues` | Reading the origin's private issues through the GitHub tools. |
| `deny:force-push` | Refuses force pushes with no prompt. |
| `isolation:v8-sandboxed` | The host V8 profile. |
| `workspace:public` | Declares the repository public, so its committed content is not treated as confidential. |
| `workspace:own` | Declares that you trust the repository's committed `HEAD`. The guest works in a clean clone of it, and the floor starts at 2. |

A capability never bypasses structural checks, provenance, budgets, policy, or a required approval.

## Persistent sessions

### keel attach

~~~sh
keel attach SESSION
~~~

Reattaches this terminal to a `--keep-alive` or mux session. Only a foreground terminal can attach.

### keel stop

~~~sh
keel stop SESSION
~~~

Stops the session in order and returns after its audit is sealed, its processes have ended, its files are removed, and its signed teardown receipt is written. Prints the receipt path. Exits nonzero when a teardown check is unmet. A second stop reports the existing receipt.

### keel floor

~~~sh
keel floor show SESSION [--state FLOOR.json]
keel floor lift SESSION [RANK]
~~~

| Form | Effect |
| --- | --- |
| `show SESSION` | Prints the last floor snapshot. The snapshot is status only and authorizes nothing. |
| `show SESSION --state FLOOR.json` | Reads the snapshot from another file. |
| `lift SESSION [RANK]` | Asks to raise a running session's live floor to `RANK`, 1 to 3, default 3. The trusted challenge appears in the attached terminal. A detached session refuses. |

## Crashes and recovery

### keel recover

~~~sh
keel recover SESSION | --all
~~~

Releases what a crashed run's authenticated chain names: its backend process group, scratch, and broker directories. Writes an `audit-*.recovery.json`. `--all` recovers every crashed session.

### keel status

~~~sh
keel status SESSION [--audit AUDIT.ndjson]
~~~

Prints the session's state (`active`, `closed`, `closed-unclean`, `stale`, `recovered`, `recovered-unclean`), admission summary, teardown record, and receipt. Fails when the chain or receipt does not verify.

| Option | Effect |
| --- | --- |
| `--audit AUDIT.ndjson` | Checks this chain instead of the session's latest. |

## Policy

### keel policy

~~~sh
keel policy compile POLICY.md --output DRAFT.json [--translation RESULT.json]
keel policy compile --text TEXT --output DRAFT.json [--translation RESULT.json]
keel policy accept DRAFT.json --hash HASH --output POLICY.json
keel policy show POLICY.json
keel policy diff OLD.json NEW.json
~~~

| Form | Effect |
| --- | --- |
| `compile POLICY.md` | Translates a natural-language policy into a draft. Calls Claude Code on the host unless `KEEL_POLICY_TRANSLATOR` names another translator. A draft authorizes nothing. |
| `compile --text TEXT` | The same, from text on the command line. |
| `--output DRAFT.json` | Where the draft goes. Required. |
| `--translation RESULT.json` | Uses a saved translation instead of calling a translator. |
| `accept DRAFT.json --hash HASH --output POLICY.json` | Accepts the draft whose hash you reviewed and records the hash in `~/.keel/accepted-policies/`. Refuses a draft with any other hash. |
| `show POLICY.json` | Prints the artifact, its rules, and its hash. |
| `diff OLD.json NEW.json` | Prints what changed between two artifacts. |

## Audit and reports

### keel audit verify

~~~sh
keel audit verify AUDIT.ndjson RUN_KEY_FILE
~~~

Verifies a chain. Prints `VERIFIED AND SEALED` for a completed run. An authentic but unsealed chain prints `VERIFIED PREFIX — SESSION UNSEALED` and exits nonzero.

### keel report

~~~sh
keel report AUDIT.ndjson RUN_KEY_FILE [AUDIT.ndjson RUN_KEY_FILE ...]
keel report --axes [SESSION ...]
keel report --approvals [--draft-policy OUT [--policy EXISTING [--drop-stale]]] [SESSION ...]
keel report --grants --policy POLICY [SESSION ...]
keel report --html SESSION [SESSION ...] [--out FILE]
~~~

With no `SESSION`, the `--axes` and `--approvals` forms cover every finished session.

| Form or option | Effect |
| --- | --- |
| `AUDIT.ndjson RUN_KEY_FILE` | Summarizes the chains' gate decisions, prompts by rule, and decision latency. |
| `--axes` | Compares each session's prompts with the action-centric rules, and shows where each floor started and ended. |
| `--approvals` | Groups answered prompts by the grant that would have removed them, and suggests the `--allow` for grants approved in two or more sessions and never denied. |
| `--draft-policy OUT` | With `--approvals`, writes the suggestions as a policy draft. |
| `--policy EXISTING` | With `--draft-policy`, extends that policy instead of starting a new one. |
| `--drop-stale` | With `--policy`, leaves the policy's stale grants out of the draft. |
| `--grants --policy POLICY` | Counts, for each grant of the policy, the sessions that admitted it and the ones that used it, and marks stale grants. |
| `--html` | Writes the sessions as one static page: each chain, a prompt rate, and policy suggestions. |
| `--out FILE` | With `--html`, writes the page to `FILE` instead of standard output. |

### keel export

~~~sh
keel export SESSION [SESSION ...] [--out FILE] [--otlp URL]
~~~

Writes the sessions as OpenTelemetry traces (OTLP/JSON) to standard output.

| Option | Effect |
| --- | --- |
| `--out FILE` | Writes the traces to `FILE`. |
| `--otlp URL` | Sends them to an OTLP/HTTP collector. `http://` only. |

### keel index

~~~sh
keel index
~~~

Rebuilds `~/.keel/index.sqlite` from every session's authenticated chains and guest events. Skips and counts chains that do not authenticate. The index decides nothing.

### keel query

~~~sh
keel query SQL
~~~

Runs one read-only SQL statement against the index and prints tab-separated rows. Tables: `sessions`, `records`, `actions`, `tool_calls`. View: `contacted_hosts`.

## In a session

### Approval keys

| Key | Effect |
| --- | --- |
| `Ctrl-]` | Opens the trusted approval view. |
| `A` | Approves the displayed action once. |
| `G` | Creates the displayed grant, when offered: that host and port, for 15 minutes or 64 actions. |
| the challenge code, then Enter | Approves a high-risk action that shows a typed challenge. |
| Escape | Denies, or leaves the trusted view. |

### Mux commands

Press `Ctrl-A`, type the command, and press Enter.

| Command | Effect |
| --- | --- |
| `/new` | Opens a session in a new tab. |
| `/tab` | Switches tab. |
| `/close` | Closes the current tab. |
| `/resume` | Resumes a known session. |
| `/detach` | Leaves the mux without stopping sessions. Closing the terminal window does the same. |
| `/approve` | Opens the trusted approval view, for terminals that intercept `Ctrl-]`. |
| `/floor-lift [RANK]` | Asks to raise the live floor. |
| `/redraw` | Repaints the display. |

## Environment variables

| Variable | Effect |
| --- | --- |
| `KEEL_CONFIG` | Path of the config file. Default `~/.keel/config.json`. |
| `KEEL_INSTALL_DIR` | Where `keel setup` installs. |
| `KEEL_BIN_DIR` | Where `keel setup` puts the launcher. Default `~/.local/bin`. |
| `KEEL_SOURCE_DIR` | Checkout that `keel setup` builds from. |
| `KEEL_STATE_DIR` | Directory for sessions, the accepted-policy ledger, and the index. Default `~/.keel`. |
| `KEEL_SOURCES` | Credential sources file. Default `~/.keel/sources.json`. |
| `KEEL_POLICY_TRANSLATOR` | Translator that `keel policy compile` runs instead of Claude Code. |
| `KEEL_SCOPED_PROVIDERS` | Model providers a scoped run may use. Default Anthropic and Bedrock. |
| `KEEL_RECOVERY_GRACE_MINUTES` | How long a crashed session's chain must be unchanged before `keel run` and `keel attach` recover it. Default 15. |
| `KEEL_AUTO_RECOVER=off` | Turns off that automatic recovery. |
| `KEEL_MODEL_PROVIDER`, `KEEL_AWS_CREDENTIAL_PROCESS` | Select Bedrock and the command that prints AWS credentials. |
| `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `AWS_REGION`, `GH_TOKEN` | Credentials and region. Each overrides its stored source. |

## Files

| Path | Holds |
| --- | --- |
| `~/.keel/sessions/SESSION/` | A session's audit chains (`audit-*.ndjson`), keys, receipts, guest events, and floor snapshot. |
| `~/.keel/sources.json` | Where each credential comes from. Names commands, never secrets. |
| `~/.keel/config.json` | Paths of the installed kernel, images, and runtime. |
| `~/.keel/accepted-policies/` | Hashes of the policies you accepted. |
| `~/.keel/index.sqlite` | The session index. Derived, safe to delete. |
