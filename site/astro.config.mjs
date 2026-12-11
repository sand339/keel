// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { REPOSITORY, sidebar } from './scripts/pages.mjs';

export default defineConfig({
	site: 'https://sand339.github.io',
	base: '/keel',
	integrations: [
		starlight({
			title: 'Keel',
			description: 'A local security boundary for AI coding agents.',
			social: [{ icon: 'github', label: 'GitHub', href: REPOSITORY }],
			sidebar: sidebar(),
			lastUpdated: false,
			pagination: false,
		}),
	],
});
