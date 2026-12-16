import { resolve } from 'node:path'
import { defineConfig, type Plugin } from 'vite'

// Static marketing site: deploy dist/ to any static host (GitHub Pages, Cloudflare Pages, S3, Netlify).
//
// Every URL comes from the environment so forks and custom domains need no code change.
// The Pages workflow derives them from the repository; locally the defaults below apply.
//   VITE_SITE_URL  absolute URL the site is served at, with trailing slash (canonical links, sitemap, social cards)
//   VITE_REPO_URL  source repository
//   VITE_IMAGE     container image shown in install commands
const env = process.env
env.VITE_SITE_URL = (env.VITE_SITE_URL || 'http://localhost:4173/').replace(/\/?$/, '/')
env.VITE_REPO_URL ||= 'https://github.com/Karthik-099/holdfast'
env.VITE_IMAGE ||= 'ghcr.io/karthik-099/holdfast'
const site = env.VITE_SITE_URL

const pages = ['', 'integrations.html'] // indexable pages, in sitemap order

// robots.txt and sitemap.xml need absolute URLs, so they are generated at build time.
function seoFiles(): Plugin {
  return {
    name: 'seo-files',
    generateBundle() {
      const today = new Date().toISOString().slice(0, 10)
      this.emitFile({ type: 'asset', fileName: 'robots.txt', source: `User-agent: *\nAllow: /\n\nSitemap: ${site}sitemap.xml\n` })
      this.emitFile({
        type: 'asset',
        fileName: 'sitemap.xml',
        source: `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${pages
          .map(p => `  <url><loc>${site}${p}</loc><lastmod>${today}</lastmod></url>`)
          .join('\n')}\n</urlset>\n`,
      })
    },
  }
}

export default defineConfig({
  base: './', // relative asset URLs: works at a domain root and under /<repo>/ on GitHub Pages
  plugins: [seoFiles()],
  build: {
    chunkSizeWarningLimit: 700, // three.js scene chunk, loaded lazily after first paint
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, 'index.html'),
        integrations: resolve(import.meta.dirname, 'integrations.html'),
        notfound: resolve(import.meta.dirname, '404.html'),
      },
    },
  },
})
