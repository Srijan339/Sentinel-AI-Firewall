import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// No secrets here, ever. The browser talks only to the TokenVeil backend,
// and the backend holds every provider key.
// TOKENVEIL_BACKEND_URL; the old SENTINEL_BACKEND_URL still works (deprecated).
const BACKEND_URL =
  process.env.TOKENVEIL_BACKEND_URL ?? process.env.SENTINEL_BACKEND_URL ?? 'http://localhost:8000'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/health': BACKEND_URL,
      '/api': BACKEND_URL,
      '/v1': BACKEND_URL,
    },
  },
})
