// The documents the site publishes, and where each one goes. A document
// that is not listed here is not on the site; a link to it points at the
// repository instead.
export const REPOSITORY = 'https://github.com/sand339/keel';

export const PAGES = [
	{ group: 'Start here', source: 'README.md', slug: 'overview', title: 'Overview' },
	{ group: 'Start here', source: 'docs/USAGE.md', slug: 'usage' },
	{ group: 'Security', source: 'docs/THREAT-MODEL.md', slug: 'threat-model', title: 'Threat model' },
	{ group: 'Security', source: 'docs/SECURITY-REVIEW.md', slug: 'security-review' },
	{ group: 'Security', source: 'SECURITY.md', slug: 'security-policy', title: 'Reporting a vulnerability' },
	{ group: 'Design', source: 'docs/ARCHITECTURE.md', slug: 'architecture', title: 'Architecture' },
	{ group: 'Design', source: 'docs/DECISIONS.md', slug: 'decisions', title: 'Decisions' },
	{
		group: 'Design',
		source: 'docs/design/run-admission-and-verified-teardown.md',
		slug: 'design/run-admission-and-verified-teardown',
		title: 'Run admission and teardown',
	},
	{
		group: 'Design',
		source: 'docs/design/guest-confinement-attribution-and-turn-provenance.md',
		slug: 'design/guest-confinement-attribution-and-turn-provenance',
		title: 'Guest confinement and provenance',
	},
	{ group: 'Design', source: 'docs/design/policy-compiler.md', slug: 'design/policy-compiler', title: 'Policy compiler' },
	{ group: 'Design', source: 'docs/design/v8-isolation.md', slug: 'design/v8-isolation', title: 'V8 isolation modes' },
	{ group: 'Design', source: 'docs/design/bedrock-sigv4.md', slug: 'design/bedrock-sigv4', title: 'Bedrock and SigV4' },
	{
		group: 'Design',
		source: 'docs/design/linux-platform-support.md',
		slug: 'design/linux-platform-support',
		title: 'Linux support',
	},
	{ group: 'Project', source: 'docs/ROADMAP.md', slug: 'roadmap', title: 'Roadmap' },
	{ group: 'Project', source: 'docs/E2E.md', slug: 'acceptance' },
	{ group: 'Project', source: 'docs/E2E-RUNBOOK.md', slug: 'acceptance-runbook', title: 'Manual acceptance runbook' },
	{ group: 'Project', source: 'docs/ARTIFACTS.md', slug: 'artifacts' },
	{ group: 'Project', source: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing' },
];

/** The sidebar, in the order the pages are listed. */
export function sidebar() {
	const groups = [];
	for (const page of PAGES) {
		let group = groups.find((entry) => entry.label === page.group);
		if (!group) {
			group = { label: page.group, items: [] };
			groups.push(group);
		}
		group.items.push({ slug: page.slug });
	}
	return groups;
}
