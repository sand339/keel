// Copies the repository's public documents into the site's content
// directory, so the site has no second copy of any of them to drift.
//
// The source is the public tree. In a checkout that holds private documents
// (one where ci/public-snapshot.py exists) the public tree is built from HEAD
// first, exactly as a release publishes it, and the site is made from that:
// what is not in a public snapshot cannot reach the site. `--source DIR`
// names a tree to read instead.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PAGES, REPOSITORY } from './pages.mjs';

const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CHECKOUT = path.resolve(SITE, '..');
const CONTENT = path.join(SITE, 'src', 'content', 'docs');
const ASSETS = path.join(SITE, 'public', 'doc-assets');
const BASE = '/keel';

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
const bySource = new Map(PAGES.map((page) => [page.source, page]));
const problems = [];

/** Where a relative link in `from` should point on the site. */
function rewrite(target, from, image) {
	if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(target)) return target;
	const [file, fragment] = target.split('#');
	const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(from), file));
	if (resolved.startsWith('..')) {
		problems.push(`${from}: link \`${target}\` leaves the repository`);
		return target;
	}
	const hash = fragment ? `#${fragment}` : '';
	const page = bySource.get(resolved);
	if (page) return `${BASE}/${page.slug}/${hash}`;
	const absolute = path.join(source, resolved);
	if (!existsSync(absolute)) {
		problems.push(`${from}: link \`${target}\` names nothing in the public tree`);
		return target;
	}
	if (image) {
		const name = resolved.replaceAll('/', '-');
		mkdirSync(ASSETS, { recursive: true });
		cpSync(absolute, path.join(ASSETS, name));
		return `${BASE}/doc-assets/${name}`;
	}
	const kind = statSync(absolute).isDirectory() ? 'tree' : 'blob';
	return `${REPOSITORY}/${kind}/main/${resolved}${hash}`;
}

/** Rewrites the links of everything outside fenced code. */
function relink(markdown, from) {
	let fence = null;
	const out = [];
	let prose = [];
	const flush = () => {
		if (!prose.length) return;
		out.push(
			prose
				.join('\n')
				.replace(/(!?)\[([^\]]*)\]\(\s*([^)\s]+)(\s+"[^"]*")?\s*\)/g, (_, bang, text, target, title) => {
					return `${bang}[${text}](${rewrite(target, from, bang === '!')}${title ?? ''})`;
				})
				.replace(/(<img\b[^>]*\bsrc=")([^"]+)(")/g, (_, before, target, after) => {
					return `${before}${rewrite(target, from, true)}${after}`;
				}),
		);
		prose = [];
	};
	for (const line of markdown.split('\n')) {
		const mark = line.match(/^\s*(```+|~~~+)/);
		if (fence) {
			out.push(line);
			if (mark && mark[1].startsWith(fence)) fence = null;
		} else if (mark) {
			flush();
			fence = mark[1];
			out.push(line);
		} else {
			prose.push(line);
		}
	}
	flush();
	return out.join('\n');
}

rmSync(CONTENT, { recursive: true, force: true });
rmSync(ASSETS, { recursive: true, force: true });
mkdirSync(CONTENT, { recursive: true });
cpSync(path.join(SITE, 'src', 'pages-static'), CONTENT, { recursive: true });

for (const page of PAGES) {
	const file = path.join(source, page.source);
	if (!existsSync(file)) {
		problems.push(`${page.source}: listed in scripts/pages.mjs but not in the public tree`);
		continue;
	}
	let markdown = readFileSync(file, 'utf8');
	// The snapshot has already dropped these; a tree named by hand may not have.
	markdown = markdown.replace(/<!-- private-only -->[\s\S]*?<!-- \/private-only -->\n?/g, '');
	const heading = markdown.match(/^# (.+)\n/);
	const title = page.title ?? heading?.[1] ?? page.slug;
	if (heading) markdown = markdown.replace(heading[0], '');
	const front = [
		'---',
		`title: ${JSON.stringify(title)}`,
		`editUrl: ${REPOSITORY}/blob/main/${page.source}`,
		'---',
		'',
	].join('\n');
	const destination = path.join(CONTENT, `${page.slug}.md`);
	mkdirSync(path.dirname(destination), { recursive: true });
	writeFileSync(destination, front + relink(markdown, page.source));
}

if (source !== CHECKOUT && !process.argv.includes('--source')) rmSync(source, { recursive: true, force: true });
if (problems.length) {
	for (const problem of problems) console.error(`sync-docs: ${problem}`);
	process.exit(1);
}
console.log(`sync-docs: ${PAGES.length} documents from the public tree`);
