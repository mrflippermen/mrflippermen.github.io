import { buildImages } from './scripts/images.mjs';
import { defineConfig } from 'astro/config';

// https://astro.build/config
export default defineConfig({
    site: 'https://mrflippermen.github.io',
    base: '/',
    output: 'static',

    // Sitemap disabled — @astrojs/sitemap crashes with i18n routing in this version.
    // Re-enable after upgrading: npm update @astrojs/sitemap
    integrations: [{ name: 'responsive-art', hooks: { 'astro:build:done': buildImages } }],

    i18n: {
        defaultLocale: "es",
        locales: ["es", "en"],
        routing: {
            prefixDefaultLocale: true,
            strategy: 'pathname'
        }
    },

    markdown: {
        // Article layouts supply the page title. Keep Markdown headings below it.
        remarkPlugins: [() => (tree) => {
            if (tree.children.some(node => node.type === 'heading' && node.depth === 1)) {
                for (const node of tree.children) {
                    if (node.type === 'heading') node.depth = Math.min(6, node.depth + 1);
                }
            }
        }],
        shikiConfig: {
            theme: 'github-dark',
            wrap: true,
        },
    },

    // Vite optimization for production builds
    vite: {
        build: {
            cssCodeSplit: true,
            minify: 'esbuild',
            rollupOptions: {
                output: {
                    manualChunks: undefined,
                }
            }
        }
    },
});
