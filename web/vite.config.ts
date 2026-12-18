import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

// The console renders attack payloads and agent replies, which are hostile by design, so the built page
// allows only its own scripts and styles: an injected <script> or inline handler never runs.
// React's style={{}} props go through the CSSOM, which style-src does not restrict.
// frame-ancestors cannot be set from a <meta> tag; holdfast-server sends it (and this policy) as a header.
const csp = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ')

// build only: the dev server injects inline scripts (React Refresh), which this policy would block
const cspMeta: Plugin = {
  name: 'holdfast-csp',
  apply: 'build',
  transformIndexHtml: () => [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: csp }, injectTo: 'head-prepend' }],
}

// dev: UI on :5173, API proxied to a local holdfast-server; prod: the server serves dist/ itself
export default defineConfig({
  plugins: [react(), cspMeta],
  base: process.env.VITE_DEMO ? './' : '/', // the demo is hosted under a sub-path of the marketing site
  server: { proxy: { '/api': 'http://127.0.0.1:8080' } },
})
