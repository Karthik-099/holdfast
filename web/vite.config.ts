import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// dev: UI on :5173, API proxied to a local holdfast-server; prod: the server serves dist/ itself
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8080' } },
})
