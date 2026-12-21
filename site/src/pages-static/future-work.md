---
title: Future work
description: The larger pieces of work planned after v1.0 and what each would change.
---

The larger items of planned work are listed below.

## Guest images built with Nix

Build the guest images with Nix instead of Alpine packages, so that anyone can
rebuild any release and get byte-identical images.

## More coding agents

Keel is built for running Claude Code in the guest today. The boundary is meant to work with any
agent. Support for more coding agents is planned.

## A reviewer for routine approvals

Keel already removes prompts in deterministic ways:
grants at admission, registries admitted by name, the reusable `G` grant, and
policies drafted from past approvals.

A reviewer model could clear some of the prompts that remain. An initial design of a reviewer was scored offline against recorded approvals and attack cases. It is not yet built, because the `G` grant already removes most of the
prompts it would. It will be reconsidered when real usage shows prompts that the
deterministic mechanisms cannot remove. It would run in shadow mode first,
recording what it would decide without deciding.

## Other planned work

- WebSocket and HTTP/2 relay, after the proxy has checked the upgrade request.
- Prompt-injection scenarios driven by a live model, beside the scripted
  attacker.
- A VM boot on macOS in CI, which GitHub's hosted runners do not offer.
- Advisory tracking for the pinned artifacts outside the Alpine locks, such as
  Cloud Hypervisor, virtiofsd, and Deno.
- A software bill of materials, and prebuilt, notarized host binaries.
