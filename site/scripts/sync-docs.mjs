// Builds the site's content directory from the pages in src/pages-static,
// and copies the files they show from the repository's public tree.
//
// In a checkout that holds private documents (one where
// ci/public-snapshot.py exists) the public tree is built from HEAD first,
// exactly as a release publishes it: what is not in a public snapshot cannot
// reach the site. `--source DIR` names a tree to read instead.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ASSETS, PAGES } from './pages.mjs';

const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CHECKOUT = path.resolve(SITE, '..');
const CONTENT = path.join(SITE, 'src', 'content', 'docs');
const ASSETS_DIR = path.join(SITE, 'public', 'doc-assets');

function publicTree() {
	const named = process.argv.indexOf('--source');
	if (named !== -1) return path.resolve(process.argv[named + 1]);
	const snapshot = path.join(CHECKOUT, 'ci', 'public-snapshot.py');
	if (!existsSync(snapshot)) return CHECKOUT;
	const tree = execFileSync('python3', [snapshot, 'HEAD'], { cwd: CHECKOUT, encoding: 'utf8' }).trim();
	const directory = mkdtempSync(path.join(tmpdir(), 'keel-site-'));
	const archive = execFileSync('git', ['-C', CHECKOUT, 'archive', '--format=tar', tree], {
		maxBuffer: 1 << 30,
	});
	execFileSync('tar', ['-x', '-C', directory], { input: archive });
	return directory;
}

const source = publicTree();
const problems = [];

rmSync(CONTENT, { recursive: true, force: true });
rmSync(ASSETS_DIR, { recursive: true, force: true });
mkdirSync(CONTENT, { recursive: true });
cpSync(path.join(SITE, 'src', 'pages-static'), CONTENT, { recursive: true });

for (const page of PAGES) {
	if (![".md", ".mdx"].some((ext) => existsSync(path.join(CONTENT, `${page.slug}${ext}`)))) {
		problems.push(`${page.slug}: listed in scripts/pages.mjs but not in src/pages-static`);
	}
}

// Every site URL a page links to must name a page or a listed asset.
const known = new Set([
	'/keel/',
	...PAGES.map((page) => `/keel/${page.slug}/`),
	...ASSETS.map((asset) => `/keel/doc-assets/${asset.replaceAll('/', '-')}`),
]);
for (const name of readdirSync(CONTENT)) {
	const text = readFileSync(path.join(CONTENT, name), 'utf8');
	for (const [, target] of text.matchAll(/(?:\]\(|href=["']?|link: )(\/keel\/[^)\s"'#]*)/g)) {
		if (!known.has(target)) problems.push(`${name}: link \`${target}\` names no page or asset`);
	}
}

mkdirSync(ASSETS_DIR, { recursive: true });
for (const asset of ASSETS) {
	const file = path.join(source, asset);
	if (!existsSync(file)) {
		problems.push(`${asset}: listed in scripts/pages.mjs but not in the public tree`);
		continue;
	}
	cpSync(file, path.join(ASSETS_DIR, asset.replaceAll('/', '-')));
}

if (source !== CHECKOUT && !process.argv.includes('--source')) rmSync(source, { recursive: true, force: true });
if (problems.length) {
	for (const problem of problems) console.error(`sync-docs: ${problem}`);
	process.exit(1);
}
console.log(`sync-docs: ${PAGES.length} pages, ${ASSETS.length} assets from the public tree`);
