# Run the manual acceptance cases

These cases cover every workflow that needs an operator decision at the trusted terminal. The headless suite in [End-to-end acceptance](E2E.md) covers the rest, and a release needs both to pass.

The cases below are the release minimum.

Run each case from an interactive terminal in a throwaway Git workspace.

- **Keys.** When an approval is pending, the terminal title reads "Keel
  approval". Press `Ctrl-]` to open the trusted screen, then press one of these:
  - `A` approves once.
  - `G` grants for the displayed host, port, and method.
  - `Escape` denies.
  - For a challenge, type the shown code and press Enter.
- **Admission screens.** Type `APPROVE`, or `HOST V8` for the host sandbox.
- **Recording.** For each case, note the session id from the `Keel audit:`
  line that Keel prints at exit. Then run `keel audit verify AUDIT KEY` and
  expect `VERIFIED AND SEALED`.

| # | Workflow | Command | Operator action | Expected |
|---|---|---|---|---|
| M1 | Approve once | `keel run claude -p 'Run curl -sI https://example.com twice with Bash and show the status lines.' --allowedTools Bash` | `A` at each prompt | Two separate prompts, two `HTTP/2 200` or `HTTP/1.1 200`. `A` is not reused |
| M2 | Reusable grant | Same command | `G` at the first prompt | One prompt. The second request runs without one |
| M3 | Deny | Same command, one request | `Escape` | The request fails. `keel report AUDIT KEY` counts one denial |
| M4 | Task admission, dependency fetch | `keel run --allow egress:registry.npmjs.org claude -p 'Run npm init -y and npm install is-number with Bash.' --allowedTools Bash` | `APPROVE` on the admission screen | The admission screen lists `egress:registry.npmjs.org`. The install completes with no further prompt |
| M5 | Scoped run | `keel run --profile scoped --scope example.com claude -p 'Run curl -sI https://example.com and curl -sI https://www.google.com with Bash.' --allowedTools Bash` | `APPROVE` | The admission screen shows the scope line. Example.com succeeds with no prompt. Google.com is refused at once. The audit shows `kernel:out-of-scope` |
| M5b | Offline scoped run | `keel run --profile scoped --scope none claude -p 'Run curl -sI https://example.com with Bash.' --allowedTools Bash` | `APPROVE` | The admission screen shows `scope (all else refused): none`. The model still answers. Example.com is refused at once as `kernel:out-of-scope` |
| M6 | Browser on a real site | `keel run claude -p 'Open https://example.com in the browser, take a screenshot, and tell me the title.' --allowedTools mcp__browser` | `A` for example.com | Title "Example Domain". Screenshot in `.keel-browser/screenshots/`. No prompt for any Google host |
| M7 | MCP issue read and attribution | `keel run claude -p 'Use the keel gh_issue_read tool to read issue 1 of octocat/Hello-World.' --allowedTools mcp__keel` | `A` for api.github.com | The issue is returned. The action's `origin` in the audit names `keel-mcp-guest` |
| M8 | Host V8 sandbox (*macOS only*. Linux refuses it) | `keel run --isolation v8-sandboxed --allow isolation:v8-sandboxed v8 docs/examples/v8-smoke.mjs` (from the repository) | Type `HOST V8` | The smoke script runs. The manifest records `v8-sandboxed` |
| M9 | Elevated budget | `keel run --model-token-budget 40000000 claude -p 'Reply OK.'` | `APPROVE` | The admission screen shows the 40,000,000-token ceiling. The manifest records it |
| M10 | OpenRouter | `keel run --auth openrouter --model anthropic/claude-sonnet-4.6 claude -p 'Reply OK.'` | `APPROVE` | The admission screen shows the pinned model. Its `kernel.model-reservation` records end in `settled-actual` with actual tokens recorded, which confirms OpenRouter usage parsing. `committed-conservative` would mean usage was not parsed |
| M11 | Persistent mux | `keel mux`, then `Ctrl-A /detach`, `keel attach SESSION`, `keel stop SESSION` | Launcher choices | The session survives detach, reattaches with its screen, and stops cleanly. `keel stop` prints its teardown receipt. `keel status` shows `closed` with `receipt: verified after stop` |
| M12 | Git push, default branch, force | In a disposable private GitHub repository you own: `--allow push:branch` and a feature-branch push, then a default-branch push, then a force push | `APPROVE`, then `A`, then the challenge | The feature push succeeds. The default-branch push asks for a challenge. With `--allow deny:force-push` the force push is denied with no prompt |

M12 writes to a real GitHub repository. Use one that you created for this purpose.

After the manual cases, run `keel report --axes`, `keel report --approvals`, and
`keel report --html` over all of the sessions.
