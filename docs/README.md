# Keel documentation

This directory holds the public documentation for Keel. The five documents below are the normative starting point for users and reviewers.

## Start here

1. [Project overview](../README.md) says what Keel is, gives its current status, and has a minimal quick start.
2. [Usage](USAGE.md) covers how to install, configure, run, approve, inspect, and troubleshoot sessions.
3. [Architecture](ARCHITECTURE.md) describes the trusted and untrusted components, the isolation profiles, and the action path.
4. [Threat model](THREAT-MODEL.md) lists assets, adversaries, security objectives, assumptions, and residual risks.
5. [Roadmap](ROADMAP.md) lists future work and the conditions that make each item complete.

When documents disagree, the current source and tests take precedence. Architecture and threat-model claims describe implemented behavior unless the text labels them as planned.

## Repository policies

- [Security policy](../SECURITY.md) explains how to report vulnerabilities privately and what support exists today.
- [Contributing](../CONTRIBUTING.md) covers the development workflow, trust-boundary rules, tests, and review expectations.
- [Apache License 2.0](../LICENSE) sets the terms for use, modification, and distribution.
- [Third-party notices](../THIRD_PARTY_NOTICES.md) attribute the embedded
  renderer dependencies and the components that setup downloads.
- [Pinned artifacts](ARTIFACTS.md) lists every downloaded artifact, its source
  and pin, and how to update it.
- [End-to-end acceptance](E2E.md) describes the headless suite, the adversarial
  evaluation, lifecycle fault injection, and the evidence bundle.
- [Evaluation results](EVALUATION.md) reports one run of every harness and
  measurement, with its environment, limits, and the steps to reproduce it.
- [Run the manual acceptance cases](E2E-RUNBOOK.md) is the release-minimum
  runbook for operator decisions.
- [Security review results](SECURITY-REVIEW.md) lists the findings from the
  security reviews and their remediation status.

## Design notes

Design notes explain individual mechanisms in more detail. They help contributors and security reviewers. They do not replace the architecture or the threat model.

### Implemented foundations

- [Natural-language policy compiler](design/policy-compiler.md)
- [V8 isolation modes](design/v8-isolation.md)
- [Amazon Bedrock SigV4 relay](design/bedrock-sigv4.md)
- [Linux KVM and Cloud Hypervisor backend](design/linux-platform-support.md)
- [Canonical run admission and verified teardown](design/run-admission-and-verified-teardown.md)

### Planned or exploratory work

- [Action-centric provenance, guest confinement, and process attribution](design/guest-confinement-attribution-and-turn-provenance.md) (W1 to W3, W4a, and W4b implemented; W4 dropped, D105)

The status a design note states can lag the implementation. The [roadmap](ROADMAP.md) is the public list of unfinished commitments.

## Examples

- [V8 smoke workload](examples/v8-smoke.mjs)

The smoke workload runs unchanged on both paths: Keel's Node-based microVM path and its Deno-based host sandbox path.

## Project history and maintainer material

The following documents preserve design history and implementation context. They are not current user documentation, and they make no promises:

- [Decision log](DECISIONS.md)

Historical milestone language can describe an earlier repository state. For current behavior, use the primary documents above. For future work, use the roadmap.
