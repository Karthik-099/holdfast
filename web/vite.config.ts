import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// dev: UI on :5173, API proxied to a local holdfast-server; prod: the server serves dist/ itself
export default defineConfig({
  plugins: [react()],
  base: process.env.VITE_DEMO ? './' : '/', // the demo is hosted under a sub-path of the marketing site
  server: { proxy: { '/api': 'http://127.0.0.1:8080' } },
})
