// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { sidebar } from './scripts/pages.mjs';

export default defineConfig({
	site: 'https://sand339.github.io',
	base: '/keel',
	integrations: [
		starlight({
			title: 'Keel',
			description: 'A local security boundary for AI coding agents.',
			customCss: ['./src/styles/header.css'],
			sidebar: sidebar(),
			lastUpdated: false,
			pagination: false,
			components: {
				Search: './src/components/Search.astro',
				ThemeSelect: './src/components/ThemeSelect.astro',
			},
		}),
	],
});
