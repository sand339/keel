# Security policy

Keel is a research prototype that executes potentially hostile AI workloads. Read the [threat model](docs/THREAT-MODEL.md) before you treat unexpected behavior as a vulnerability.

Keel is not yet a production security product. Its current limitations are documented. A bypass of a stated security objective still matters, so report it privately.

## Supported versions

| Version | Security support |
| --- | --- |
| The latest 1.x release | Fixes ship in the next 1.x release |
| Current default branch | Best-effort fixes |
| v0.1.x, older 1.x releases, forks, and locally modified builds | Not supported |
| Unreleased roadmap or design-note behavior | Not implemented and therefore not supported |

Releases are signed source. To take a fix, check out the new release tag, verify it, and rerun `keel setup`. Keel makes no promise of patch releases for older versions. An older release also stops setting up once Alpine drops a package version it pins.

## Guest and dependency patches

The guest image's Alpine packages and kernel are pinned, so a fix published
upstream does not reach a Keel guest until the pins move. Keel checks the
pins against Alpine's security database and the Rust dependencies against
RustSec every week, and refreshes the guest package locks when they are
behind. A fix that lands this way ships in the next release. Keel promises no
window between an upstream fix and that release. The steps are in
[Pinned artifacts](docs/ARTIFACTS.md#guest-patch-cadence).

Between releases, run `python3 ci/guest_advisories.py` in a checkout to see
which locked guest packages have a published fix.

## Report a vulnerability

To report a vulnerability, use GitHub's private vulnerability reporting:

1. Open this repository's **Security** tab.
2. Select **Advisories**.
3. Choose **Report a vulnerability**.

Don't include vulnerability details in a public issue, pull request, discussion, commit message, or shared audit log.

If private vulnerability reporting is unavailable, open a public issue that contains only a request for a private reporting channel. Don't identify the affected component or include reproduction details in that issue.

## What to include

Provide enough information to reproduce and assess the issue:

- The affected commit, branch, or release.
- The host OS and version (macOS or Ubuntu), the hardware architecture, the VMM
  (Virtualization.framework or Cloud Hypervisor), and the Keel isolation profile.
- Whether the workload used the microVM or the host V8 sandbox.
- The security decision you expected and the result you observed.
- Minimal reproduction steps or a proof of concept.
- The relevant policy, capabilities, provenance mode, and provider.
- Redacted audit events, logs, or screenshots.
- Whether the issue exposed real credentials or third-party systems.
- Any suggested mitigation or disclosure deadline.

Never send live API keys, AWS credentials, Git credentials, unredacted secrets, or private repository contents. Replace them with synthetic values.

## Security-sensitive findings

These examples are partial. Report any of these:

- An escape from a Keel microVM into the host.
- An escape from the bubblewrap confinement of Keel's host-side children on Linux.
- A host V8 sandbox escape or undeclared host access.
- Credential disclosure to the workload.
- Arbitrary egress that bypasses the trusted authorization path.
- A bypass of policy, provenance, capability, budget, or structural denial.
- A forged or replayed trusted approval.
- Confusion between an asserted action and trusted stamped facts.
- A downgrade from a stronger isolation profile to a weaker one.
- Audit-chain forgery or undetected modification under the documented assumptions.
- A trusted crate that depends on untrusted code or delegates authority to it.
- Unsafe parsing that changes the destination, method, path, principal, or authorized effect.

These are generally not vulnerabilities, unless they contradict a documented claim:

- Harmful model output without a boundary bypass.
- An operator approving an accurately displayed dangerous action.
- Exfiltration through output that policy explicitly allows.
- Denial of service within configured resource limits.
- A failure to protect against a compromised host OS, hypervisor, trusted dependency, or admitted runtime artifact.
- Limitations already listed in the threat model.
- Setup, usability, or rendering defects with no security impact.

When you are unsure, report privately and let the maintainers classify the issue.

## Response process

This is a best-effort research project. Maintainers aim to:

- Acknowledge a complete report within three business days.
- Provide an initial assessment within fourteen days.
- Keep the reporter informed when the assessment changes materially.
- Coordinate a fix and a disclosure date according to severity and exploitability.
- Credit the reporter when the reporter asks and crediting is safe.

These are targets, not a service-level agreement.

Maintainers can ask for more evidence, create a private fork, prepare a coordinated patch, request a CVE, or publish an advisory. They can close a report as out of scope when it relies on assumptions that Keel explicitly does not make.

## Disclosure

Allow a reasonable remediation period before you disclose publicly. After a fix or a coordinated disclosure date, the project can publish:

- The affected versions or commits.
- The impact and prerequisites.
- The violated security objective.
- Remediation and upgrade instructions.
- Credit and a timeline.
- Any changes to the threat model.

## Safe-harbor intent

Good-faith research is welcome when it:

- Targets systems and data that you own or have explicit permission to test.
- Avoids privacy violations, service disruption, persistence, and unnecessary data access.
- Uses the minimum access needed to demonstrate the issue.
- Stops and reports when it encounters real secrets or third-party data.
- Complies with applicable law.

The project cannot authorize testing against third-party providers, repositories, accounts, or infrastructure.
