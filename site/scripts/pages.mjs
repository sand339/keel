// The site's pages. Each one is written for the site and lives in
// src/pages-static. The repository's documents stay on GitHub, and the pages
// link to them for full reference.
export const REPOSITORY = 'https://github.com/sand339/keel';

export const PAGES = [
	{ slug: 'overview', title: 'Overview' },
	{ slug: 'usage', title: 'Installation and getting started', group: 'Using Keel' },
	{ slug: 'first-session', title: 'Your first session', group: 'Using Keel' },
	{ slug: 'reference', title: 'Command reference', group: 'Using Keel' },
	{ slug: 'architecture', title: 'Architecture' },
	{ slug: 'threat-model', title: 'Threat model' },
	{ slug: 'future-work', title: 'Future work' },
];

// Files the pages show, copied from the public tree so that nothing private
// can reach the site.
export const ASSETS = ['docs/assets/keel-architecture.svg', 'docs/assets/keel-session-report.png'];

/** The sidebar, in the order the pages are listed. Pages that name a group
 * sit together under that group's heading. */
export function sidebar() {
	const items = [];
	for (const page of PAGES) {
		const link = { label: page.title, slug: page.slug };
		if (!page.group) {
			items.push(link);
			continue;
		}
		let group = items.find((item) => item.label === page.group && item.items);
		if (!group) {
			group = { label: page.group, items: [] };
			items.push(group);
		}
		group.items.push(link);
	}
	return items;
}
