# Compatibility corpus

Artifacts written by each Keel release, built from its tag and run on a
throwaway workspace. `crates/untrusted/keel-cli/tests/compat.rs` checks that
the current build reads every one with the result the release itself gave:
each audit chain verifies with the same record count and seal state, each
receipt verifies against its chain, and each accepted policy loads with the
hash it was accepted under, in both the untrusted loader and the trusted
runtime.

Each release directory holds one session per e2e case (`audit.ndjson`, its
public verification key `audit.pub`, and `receipt.json` or `recovery.json`),
an accepted `policy.json`, and `expected.json`, which records what that
release's `keel audit verify` printed and the hashes `keel policy accept`
wrote.

A release adds its directory here before it is tagged. Never edit an
artifact: the chains are signed, and the point is that old bytes keep
working. The rules are in ARCHITECTURE §12, "Persisted formats".
