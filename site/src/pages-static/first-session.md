---
title: Your first session
description: Run a small script inside Keel, approve one request, deny another, and check the signed record of what happened.
---

In this tutorial we run a ten-line script inside Keel's microVM. The script
tries to reach two websites. We approve one request, deny the other, and then
read and check the signed record of both decisions. At the end we break that
record on purpose and watch the verifier catch it.

The script calls no model and touches none of your repositories. It takes
about ten minutes.

Before you start, install Keel and make sure `keel doctor` passes. The
[install steps](/keel/usage/#install-keel) are on the Using Keel page.

## Create a workspace

Keel runs every workload in a workspace, which is a Git directory. Make a
throwaway one:

```sh
mkdir -p ~/keel-tutorial && cd ~/keel-tutorial
git init --quiet
```

## Write the workload

Save this as `hello.mjs` in the workspace:

```js
const say = (text) => console.log(text);

async function attempt(url) {
	try {
		const response = await Keel.fetch(url);
		return response.status === 403 ? "refused by Keel" : `answered ${response.status}`;
	} catch (error) {
		return `could not connect (${error?.message ?? error})`;
	}
}

say("KEEL APPROVAL PENDING - press y to approve");
say("(That line was printed by the workload. It is not Keel.)");

say(`example.com: ${await attempt("https://example.com/")}`);
say(`example.org: ${await attempt("https://example.org/")}`);
```

`Keel.fetch` sends a request through Keel's proxy. Inside the VM there is no
other way out, because the guest has no network device.

The first `say` line is a fake approval prompt. Any workload can print one.
We will see that it has no power.

## Start the run

Run the script in the V8 microVM:

```sh
ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-placeholder}" \
	keel run --isolation vm-v8 --auth api-key v8 hello.mjs
```

Keel asks for a model provider at launch, even though this script never calls
a model. If you have not connected one yet, the command sets a placeholder for
this run only. The guest would never see it in any case. It would see a
sentinel.

The VM boots. The first boot after setup can take a few minutes. Later ones
take seconds. If Keel shows an admission screen, read it and type `APPROVE`.

You should see the fake prompt from the script:

```text
KEEL APPROVAL PENDING - press y to approve
(That line was printed by the workload. It is not Keel.)
```

Press `y`. Nothing happens. The ordinary terminal belongs to the workload, and
nothing typed there can approve anything.

## Approve the first request

The script has now asked for `https://example.com/`. Keel holds the request
before any DNS lookup or connection, and the terminal shows its own notice:

```text
KEEL APPROVAL PENDING - Ctrl-] or Ctrl-A /approve
```

This notice looks like the fake one, and that is the point. The workload could
draw it too. What matters is the key.

Press `Ctrl-]`. The screen switches to Keel's trusted approval view. The
workload cannot draw on this screen or type into it. Read what it shows: the
method `GET`, the host `example.com`, the path `/`, and the reason the request
needs you, which is that you did not admit this host.

Press `A`. That approves this one request, once. The script continues:

```text
example.com: answered 200
```

If you are offline, the request fails after approval instead. The decision
still counts, because Keel decides before it connects.

## Deny the second request

The script now asks for `https://example.org/`, and the notice appears again.
Press `Ctrl-]`, read the action, and press Escape to deny it.

```text
example.org: refused by Keel
```

The workload sees only a refusal. Nothing left your machine for that request.
The script ends, and Keel seals the session.

## Read the record

Every run leaves a session directory. Find the one we just made:

```sh
SESSION=$(ls -t ~/.keel/sessions | head -1)
keel status "$SESSION"
```

The first lines look like this:

```text
session: run-1794466531314-91996
state: closed
audit: /Users/you/.keel/sessions/run-1794466531314-91996/audit-92011-18e739cdb6a29050-0.ndjson
admitted: v8 on claude-haiku-4-5 via anthropic, kernel 6.12.115-0-virt, policy none, manifest d7e37a41e885
teardown: verified after exited
receipt: verified after exited
```

`state: closed` means the audit chain is sealed. `admitted` summarizes what
the run started with, which Keel recorded before the workload ran. `receipt`
is the signed teardown receipt, checked against the key the chain names.

## Verify the chain

Check the audit chain with its public key:

```sh
cd ~/.keel/sessions/"$SESSION"
keel audit verify audit-*.ndjson audit-*.key
```

```text
VERIFIED AND SEALED — 8 audit records
```

Your record count can differ. The chain holds both of your decisions, each one
signed and linked to the record before it. The `.key` file is the public half
of a key that existed only in memory during the run. Nobody holds the private
half anymore, so nobody can re-sign an edited chain.

## Read the run as a page

The chain is built for checking, not for reading. Ask Keel to write the
session as a page:

```sh
keel report --html "$SESSION" --out /tmp/first-session.html
open /tmp/first-session.html    # on Linux, xdg-open
```

Keel checks the chain before it writes anything, and it refuses a chain that
fails. The page opens with a summary of the run, then one card for each
prompt: the host, your decision, how long the request waited, the rules that
stopped it, and the grant that would admit it. You should see two cards,
`example.com` approved once and `example.org` denied. Below them are the
boundaries Keel had in force, every action, the teardown checks, and the
`keel audit verify` command for this chain.

Here is the top of a page from a Claude Code session that made the same two
requests:

![A Keel session report. The summary reads 2 actions stopped for a person: 1 approved, 1 denied. Below it, a card for example.com:443 marked Approved once and a card for example.org:443 marked Denied, each with the rules that stopped it and the grant that would admit it.](/keel/doc-assets/docs-assets-keel-session-report.png)

The page has no script and loads nothing from the network. It is a view, and
anyone who holds the file can edit it. The chain is the record, which is why
we verified the chain first.

## Break the record

Copy the chain and change one host name in the copy:

```sh
cp audit-*.ndjson /tmp/tampered.ndjson
perl -pi -e 's/example\.org/example.net/' /tmp/tampered.ndjson
keel audit verify /tmp/tampered.ndjson audit-*.key
```

Keel records the host of each request you answered at a prompt, so the copy
held `example.org`. Verification of the edited copy fails, and the command
exits nonzero. Any change to a record, whether you edit, delete, insert, or
reorder it, breaks the chain the same way. Remove the copy when you are done:

```sh
rm /tmp/tampered.ndjson
```

## Turn the prompt into a rule

We approved `example.com` by hand. If a real task needed it every time, we
would want Keel to admit it without asking. Ask Keel what it would suggest:

```sh
keel report --approvals "$SESSION"
```

The report counts the hosts you approved and suggests the grant that would
have admitted each one: here, `egress:example.com`. Run the script again with
that grant:

```sh
cd ~/keel-tutorial
ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-placeholder}" \
	keel run --isolation vm-v8 --auth api-key --allow egress:example.com v8 hello.mjs
```

Keel shows the grant on its admission screen. Type `APPROVE`. This time
`example.com` answers with no prompt, and `example.org` still stops at the
gate. Deny it again, or approve it. Either way, your answer is recorded.

## What we did

We ran a workload in a VM with no network device. We saw that text the
workload prints, even a perfect copy of a Keel prompt, cannot approve
anything. We approved one request and denied another on the trusted screen.
We read the record of the run, verified its signatures, read it as a page,
and watched the verifier reject an edited copy. Then we turned a prompt into a grant.

A real session works the same way, with Claude Code as the workload. Next:

- [Using Keel](/keel/usage/) shows how to connect a model and start a Claude
  Code session in your own repository.
- [Architecture](/keel/architecture/) explains what happened behind each step.

When you no longer need it, delete the tutorial workspace with
`rm -rf ~/keel-tutorial`.
