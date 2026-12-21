# Design note: Bedrock and SigV4 model providers

> **Status: both tracks are built. The signed path (Track B) is verified live on macOS.**
> The E2E suite and manual acceptance admit Claude through Bedrock with an Identity
> Center credential process. Both pass, streaming model turns included, and both sign
> with `SigV4`. This note does not record a live bearer-token (Track A) run. The rest
> of this banner and the sections below are the note as written before those runs.
> §5 steps 1–4 are implemented and D16 is taken (§6). Track B is implemented under
> D17, which raised the total cap 12,000 → 12,700 with no donor. That is the budget
> decision this note insisted on, decided the other way (§6.1). Identity Center
> arrived with it, through a `credential_process` command and not through any SSO
> code in the TCB. Every wire fact below is documentation-derived and has never met a
> real Bedrock response. That covers the eventstream framing, the usage field names,
> the tariffs, and now the canonical path encoding. The first live run is the test.
> The one exception is the `SigV4` key-derivation chain, which reproduces AWS's
> published `get-vanilla` vector exactly.
>
> **Current state.** The paragraph above is historical, and the live runs have since
> happened (see the first line of this banner). The tariff table (§3.2) is gone, because
> D104 replaced dollar budgets with a token ceiling. The credential custody that runs
> today is the `credential_process` form in "As built" under §4.1, and the static
> environment form below is the fallback.

---

## 1. Why this is the one deferral that tightens the boundary

Every other entry under "Deliberately deferred" erodes something. This one does the
opposite. Today the guest holds a scoped sentinel. The sentinel is a non-secret string
that only works through `keel-secrets`, but it is still a credential-shaped object the
guest can present. A signing proxy removes even that. The guest holds nothing, because
what travels upstream is a signature over a payload the guest never sees in final form.
The sentinel swap becomes unnecessary and no longer only sufficient.

The work waits because it is a project, and the reason it is a project is
uncomfortable: it makes the request sanitizer load-bearing.

Hold on to the asymmetry. Under the sentinel swap, a wrong swap scope refuses the request at swap
time. A check that runs after sanitization, and independently of it, catches the scope
mismatch. Under SigV4 there is no second check. The signature covers the payload hash,
so `keel-secrets` signs whatever the sanitizer produced. Suppose a sanitizer bug leaves
`mcp_servers` in the body. Today Anthropic rejects that request or a scope mismatch
catches it. Tomorrow it becomes a *validly signed* request for exactly the wrong thing.
The strip list stops being defence in depth and becomes the boundary.

That is acceptable, but only if you test the sanitizer as a boundary and not as a
filter. §5 covers that.

---

## 2. Two tracks, and they are not the same size

`ROADMAP.md` already says to try the bearer token first. The two tracks compare like
this:

| | Track A: `AWS_BEARER_TOKEN_BEDROCK` | Track B: SigV4 signing |
|---|---|---|
| Credential shape | `Authorization: Bearer …`, a plain header | derived signing key, four HMAC rounds |
| Sentinel swap | works verbatim | replaced entirely |
| Sanitizer role | unchanged (defence in depth) | **load-bearing** |
| New trusted deps | none | `ring` into `keel-secrets` |
| Guest holds | a sentinel | nothing |
| Estimated net trusted LOC | 250–350 | 600–800 |
| Actual | ~294 | ~550 |

Two rows aged differently. "Guest holds: nothing" understated the good news. Signing
does not substitute a secret, so Keel *discards* the sentinel header. The guest ends up
holding a string that authenticates nowhere, not a scoped one that works through the
broker. "New trusted deps: `ring` into `keel-secrets`" read as a cost and was nearly
free. `keel-audit` and `keel-kernel` already carry the same pinned version, so the
allowlist gained a caller and no code.

Both tracks share the expensive half, and it is not the credential.

**Bedrock streams `application/vnd.amazon.eventstream`, not SSE.** §8.3 settles the
budget reservation from trusted parsing of the response `usage`. Point the original
machinery at an eventstream and it finds nothing to read. That failed in the worst
available direction: the guest got its tokens while the reservation had no explicit
terminal outcome. The current lifecycle closes that ambiguity with a conservative
charge. Even so, you need a trusted eventstream decoder, and Claude Code streams by
default, so no flag is needed to reach this path.

The shared work is therefore the decoder, the second host, and the tariff table. That
work alone buys a working second provider with Track A. **Do Track A first, ship it,
and let it prove the decoder in production before Track B touches signing.**

---

## 3. Shared work (both tracks)

### 3.1 Second model host

Today `sanitize_model_request` admits exactly `POST /v1/messages` on
`api.anthropic.com:443` (`crates/trusted/keel-secrets/src/lib.rs`). Bedrock differs in
three ways at once:

- The host is regional: `bedrock-runtime.{region}.amazonaws.com`.
- The path carries the model: `/model/{modelId}/invoke` and
  `/model/{modelId}/invoke-with-response-stream`.
- The body carries `anthropic_version: bedrock-2023-05-31` and **no `model` field**.

Generalize the admitted set to a small closed table of `(host pattern, method,
path shape)` rather than growing an `if`. The region must come from trusted
configuration and never from the guest's request. A guest-chosen region is a
guest-chosen endpoint, and otherwise `{region}` is a wildcard in a hostname.
Everything outside the table is denied before any upstream application bytes, as now.

The strip list applies unchanged. It covers `mcp_servers`, `container`, and the
server-side `web_search`, `web_fetch`, `computer`, `bash`, and `text_editor` tool
types. Verify that the Bedrock body shape does not reintroduce a stripped key under a
different name. If it does, the table entry says so explicitly.

### 3.2 Tariff table

§8.3's pinned tariffs are keyed on a model identifier read from the body. On Bedrock
the identifier is in the *path*, it is region-qualified, and pricing is per region. The
table therefore doubles in the awkward direction: the key becomes `(region, model)`
instead of `model`. Unknown identifiers must keep failing closed. An unpinned tariff is
an unbounded charge. The likeliest new failure is "unknown" arriving from a path
segment, since path parsing is now the source of the key.

Cross-region and global inference profile ids (`us.anthropic.…` and
`global.anthropic.…`) are distinct keys from the base id. Keep the prefix as part of
the key and do not strip it as noise. This holds even while the current pinned table
uses the same conservative family tariff for all three forms.

### 3.3 Eventstream decoder (the expensive part)

The framing is fixed-width and self-describing: total length, headers length, prelude
CRC32, headers, payload, message CRC32.

**Do not verify the CRCs.** The stream arrives over TLS from an endpoint `keel-secrets`
itself authenticated. The CRCs defend against corruption and not against an adversary,
and no adversary is positioned to benefit. Skipping them saves a dependency and about
30 lines of table. The trusted allowlist has no CRC32 crate, and adding one for this is
not defensible. **Do** fail closed on any framing inconsistency. Examples are a
declared length that overruns the buffer, a headers length larger than the message, and
a payload that is not valid UTF-8 JSON where a JSON event is expected. An inconsistent
frame means the decoder's model of the stream is wrong, and a settlement computed from
a stream you are mis-parsing is worse than no settlement.

Usage lands in `amazon-bedrock-invocationMetrics` (`inputTokenCount`,
`outputTokenCount`) on the terminal message. Non-streaming `invoke` also returns the
`X-Amzn-Bedrock-Input-Token-Count` and `-Output-Token-Count` response headers.
**Verify both against a live call before you build the settlement path on either.**
This is the one fact in this note taken from documentation and not from this codebase,
and the budget's correctness depends on it.

Settlement semantics are unchanged from §8.3. Missing or malformed usage fails closed
and retains the conservative charge. A stream that ends early after the send boundary
never terminates as a release, because a closed connection is not evidence that the
provider did no work. It terminates as `committed-conservative`. The exception is a
stream whose complete event-stream frames already included the opening usage event.
That stream terminates as `committed-observed`, charged at the stated input plus
streamed output and a fixed margin (D48).

---

## 4. Track B only: signing

### 4.1 Credential custody

*Current: the "As built (D17)" paragraph below describes what runs. The text before it is the original design and stays for the record.*

The trusted runtime takes `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, an optional
`AWS_SESSION_TOKEN`, and a configured region from its environment, exactly as it takes
`ANTHROPIC_API_KEY` today. It removes them before any untrusted process starts.

**Do not implement the SSO credential chain.** Reading `~/.aws/sso/cache/*.json`,
exchanging for STS credentials, and refreshing is a second project inside this one. It
also puts trusted code in the business of parsing files that the operator's other tools
write. The operator exports credentials (`aws configure export-credentials`) and Keel
treats them as opaque. The consequence is stated plainly: **temporary credentials
expire mid-run and Keel cannot refresh them.** The run must fail closed with an error
that names expiry as the cause, not a generic 403 surfaced from upstream. The operator
then refreshes and resumes with `--continue`. D5's "only the kernel refreshes" is
satisfied vacuously, because nobody refreshes.

**As built (D17): the first sentence held and the consequence did not have to.** No SSO
code entered the TCB. Keel reads no cache file, calls no portal, and implements no STS
exchange. What changed is that Keel now treats
`aws configure export-credentials --format process` as a *command Keel may re-run*, not
as a thing the operator runs once by hand. `KEEL_AWS_CREDENTIAL_PROCESS` names it. `keel-secrets` parses the four-field
`credential_process` JSON, notes the expiry, and re-runs the command when within 120s
of that expiry. That is ~40 lines, and it buys rotation across an Identity Center
session's hourly role credentials. The AWS CLI already knows how to refresh and was
already installed. The paragraph above was right that Keel should not learn SSO. It was
wrong that not learning SSO means not refreshing.

Static credentials remain exactly as described. The environment does not say when a
session token expires, so Keel cannot tell a long-lived key from a session that lapses
in five minutes, and that shape still fails mid-run. `keel doctor` names it and points
at the credential-process form. The error on expiry still needs to name expiry and not
surface a 403. For the static shape, that is the open item in §7.

D5's "only the kernel refreshes" is now satisfied non-vacuously and in the stronger
sense. Refresh happens in the trusted process, and the untrusted children have all five
`AWS_*` and `KEEL_AWS_*` variables scrubbed, so nothing else could refresh even if it
knew how.

I7 applies to more than the secret key. AWS4 derivation is
`kSecret → kDate → kRegion → kService → kSigning`. Every intermediate is key material,
and every one must be opaque, non-serializable, and zeroized. The obvious bug is a
derived key held in a plain `Vec<u8>` for the duration of a session because caching it
by date seemed thrifty.

Audit redaction currently covers sentinel and real forms. Signatures are not
secret, but the `Authorization` header contains the key id in clear. Redact it with the
same machinery.

### 4.2 Dependency

`ring` enters `keel-secrets`'s I4 allowlist for HMAC-SHA256 and SHA-256. The argument
for the cost is cheap. `ring` is already a direct dependency of `keel-audit`,
`keel-kernel`, and `keel-policy`, so this adds a review edge and no review surface. It
is still a review event, and `ci/trusted-dependencies.toml` gets a comment that
explains it.

### 4.3 Tests as a boundary, not a filter

Canonical-request construction is where SigV4 implementations go wrong. AWS publishes
canonical vectors. Use them and do not hand-roll expected strings.

The asymmetry in §1 demands one test above the others. **For every entry on the strip
list, assert that the signed payload hash is the hash of the sanitized body and not of
the body as received.** Prove it by construction: sign, then verify the hash against an
independently sanitized copy. Do not assert that the stripped key is absent from a
request that was never signed. A sanitizer test that passes on an unsigned path proves
nothing about the signed one.

---

## 5. Sequencing

1. ~~**Eventstream decoder, standalone, against recorded frames.**~~ **Done.** It has no
   networking and no signing. It fails closed on truncation, overrun, and early end.
   This piece carries the budget, so it landed first and alone. It spent 238 of the 294
   lines §6 had to work with, which is why D16 came before step 4 and not after it.
2. ~~**Tariff table keyed on `(region, model)`**~~ **Done.** Keys come from the path.
   An unknown region or model fails closed.
3. ~~**Admitted-endpoint table** generalized~~ **Done.** Anthropic's single entry is
   unchanged, and its existing tests are untouched as a regression fence. Implementing
   it found one correction: the endpoint table matches on *host only*. Folding the port
   and forbidden-IP checks into it would have turned a forbidden-IP `api.anthropic.com`
   request into "not a model host", and Keel would have forwarded it unsanitized. Those
   checks stay in the sanitizer.
4. ~~**Track A end to end**~~ **Done, unverified.** It uses the bearer token, the
   existing swap, and `CLAUDE_CODE_USE_BEDROCK=1` in the guest. A run uses one provider.
   The trusted process makes the selection, only the selected host joins the egress
   allowlist, and the credential the run did not select is left unbound. Both untrusted
   children have the four `AWS_*` variables scrubbed. Still to do: run it for a week so
   the decoder gets real traffic.
5. ~~**D16**~~ **Taken** (§6), with a different donor than this note proposed.
6. ~~**Track B**: signing, credential custody, the hash-of-sanitized-body tests,
   sentinel removed from the guest for this provider.~~ **Done, partly unverified,
   funded by D17** (§6.1). Signing, `credential_process` refresh, and the discard of the
   guest's sentinel header are built. The key derivation is pinned to AWS's published
   vector. §4.3's hash-of-sanitized-body test is written the way it asked: it
   recomputes the signature over both bodies and requires the sanitized one. The test
   therefore fails on a request that signs the original bytes *and* on one that sends
   them. The property holds by construction. Signing happens inside
   `CredentialVault::inject`, which runs on the bytes `rebuild_http_request` produced
   from the sanitized body, so no ordering lets the signature cover anything else. Keel
   drops the guest's own `x-amz-content-sha256` and does not forward it. Not done:
   canonical path encoding against a live endpoint.

The exit criterion for the whole effort has two parts. First, a live Bedrock streaming
run whose audit chain settles every reservation, verified with `keel audit verify`.
Second, a deliberate mid-stream disconnect that records and retains a conservative
terminal charge and neither leaks nor refunds its reservation.

---

## 6. D16: the budget, which was the actual blocker

`keel-secrets` had **294 lines of headroom** (2,406 / 2,700). The decoder alone spent
238 of them. That settled the question this section was hedging: Track A does not fit
without a reallocation.

**What this note proposed:** take 200 from `keel-policy` (1,000 → 800, actual 750) and
100 from `keel-audit` (900 → 800, actual 673). The reasons were that the Rego
differential oracle is deferred to Phase 3 and the audit chain is complete.

**What Keel actually took, and why it differs.** The proposed donors would have left
`keel-policy` with 50 lines of headroom and `keel-audit` with 63. This note's own text
called that "effectively frozen." Freezing two crates to fund a third is not
displacement. It is accretion with extra steps. `keel-input` was the honest donor, with
322 lines of surplus against a trusted input path that is *finished* and not merely
quiet.

| Crate | Before | D16 | Actual | Argument |
|---|---|---|---|---|
| `keel-input` | 2,000 | 1,800 | 1,678 | Raw tty, gate, and approval channel are complete |
| `keel-secrets` | 2,700 | 2,900 | 2,781 | Second provider and the eventstream decoder |
| total | 12,000 | 12,000 | | unchanged, as D14 requires |

**Read the finding as a result and not as an obstacle.** A second model provider cost
200 lines of the trusted set's slack, and it bought utility and not safety.
`keel-secrets` now has 119 lines of headroom. Track B's estimate of 600–800 does not
fit behind that at any donor. The choice it forces is the *only* remaining question:
raise the 12,000, which is a charter change against §2's claim that the cap forces
displacement, or do not support signing. Answer it before you write any of Track B, not
halfway through.

**Revisit trigger (from `ROADMAP.md`, unchanged):** a Bedrock-only account, or a
deployment that forbids first-party Anthropic keys.

### 6.1 D17: the question above, answered "raise it"

§6 framed the choice as raising the 12,000 or not supporting signing. The operator
chose signing. `keel-secrets` went 2,900 → 3,600 (3,581 actual) and the total went
12,000 → 12,700, **with no donor.**

| Crate | Before | D17 | Actual | Argument |
|---|---|---|---|---|
| `keel-secrets` | 2,900 | 3,600 | 3,581 | `SigV4` signing, credential refresh, canonicalization |
| total | 12,000 | 12,700 | 11,797 | raised, no crate could pay |

Two points about that cost are worth keeping straight.

**The estimate was good and the framing was not.** The note predicted 600–800 and Keel
spent ~550. §6 erred by treating "does not fit" as a conclusion and not as a question
for whoever owns the thesis. It also proposed the wrong escape. Freezing `keel-policy`
and `keel-audit` at their actuals to manufacture 300 lines would have produced the same
total growth, with the extra property that two finished crates could no longer be
touched. Its own words for that were "accretion with extra steps," and they applied to
itself.

**What the cap actually buys, restated honestly.** It does not buy a number that never
moves, because the number moved. It buys a rule that moving it costs a written decision
that names what was bought and why nothing could pay. `ARCHITECTURE.md` §2 previously
claimed the cap "forces displacement instead of accretion." That claim was true of the
per-crate mechanism and false of the total, and the text has been corrected and not
left as the more flattering version.

The `ring` line item, priced here as a cost, was close to free. `keel-audit` and
`keel-kernel` already carry the same pinned version, so the I4 allowlist gained a
caller and the reviewable surface gained nothing.

---

## 7. Open questions

- Does `invoke-with-response-stream` ever omit `invocationMetrics`, on an error
  mid-stream or on a throttle? If so, that path must commit the reservation
  conservatively and audit the terminal outcome. It must not infer a refund from the
  missing metrics.
- Does Claude Code's Bedrock mode call anything beyond `invoke` and
  `invoke-with-response-stream`? A control-plane probe here has the same shape as the
  auto-mode problem. Keel refuses it by design, and the only question is whether the
  harness tolerates the refusal.
- ~~Bedrock's `anthropic_version` is a wire contract Keel would now assert. Where does
  a version mismatch surface?~~ **Answered by construction.** The sanitizer rejects any
  value other than `bedrock-2023-05-31`. A mismatch is therefore a local refusal that
  names the contract, and not an upstream 400 that the harness reports as a network
  failure.
- The eventstream decoder does not check either CRC. The bytes arrived over a TLS
  session this crate authenticated, and no CRC implementation is on the I4 dependency
  allowlist. Every *framing* disagreement still fails closed. Revisit the trade if a
  live run ever shows a corrupt frame that the framing checks admit. A real Bedrock
  stream could prove this note wrong cheaply in exactly this place.
- Is `AWS_BEARER_TOKEN_BEDROCK` available in every deployment that would want this? Or
  is Track A unavailable exactly where Bedrock is mandated?
- **Canonical path encoding is the unverified half of signing, and it is unverified in
  the worst way.** A signature mismatch upstream is a single opaque 403 that says
  nothing about which input was wrong. A path-encoding bug is therefore
  indistinguishable from a bad key, a clock skew, or a wrong region. The model id
  carries a colon, which a harness may send raw or as `%3A`. Keel normalises both to
  `%3A` and refuses every other escape. If the first live run returns a 403, instrument
  this first. The cheap instrument is to log the canonical request locally and diff it
  against the one from `aws --debug`.
- **Resolved (KSR-058, `fae77d3`):** the redactor is now one shared set. The secret
  key, the session token, and every credential a later refresh obtains join it before
  Keel uses them. The original concern follows.
  **§4.1's audit-redaction requirement is not met for the signed path.** Keel builds
  the redactor once at connector construction from a fixed list. A refreshed session
  token did not exist then, so you cannot add rotating credentials to the redactor
  without making the redaction set mutable. A mutable set is TCB and puts a lock on the
  audit writer's path. Nothing writes request headers into an audit record today, so
  the exposure is currently zero and not merely small. That is a property of what the
  audit payloads happen to contain and not a guarantee. Anyone who adds a header to an
  audit record needs to resolve this first.
- ~~Is the `credential_process` expiry format read correctly?~~ **It was not, and the
  first real output caught it.** The parser accepted an RFC 3339 `Z` suffix only, which
  is what the format's documentation shows. `aws configure export-credentials --format
  process` writes `+00:00`. An unreadable `Expiration` is an error and not a warning,
  so every signed run with `KEEL_AWS_CREDENTIAL_PROCESS` set would have been refused at
  the command line before a VM booted. That fails closed, loudly, and is completely
  unusable. The parser now applies offsets and no longer refuses them, bounded at
  ±14:00. The transferable point is not the bug. Running the real command and reading
  its keys found it, and every remaining item in this list has the same shape and has
  not had that treatment. A documentation-derived wire assumption is a hypothesis.
- Does a 401 or 403 from a model host still read as a generic upstream refusal? It
  should name credential expiry and invalidate the cached credentials so the next
  request refreshes. With `credential_process` configured, the 120s margin makes this
  rare. With static session credentials it is the expected failure and still surfaces
  badly.
