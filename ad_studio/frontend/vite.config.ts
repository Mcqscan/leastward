/**
 * Intention:
 *   Vite config of the ad_studio frontend (React + TypeScript), a client of
 *   the ad_studio backend API.
 *
 * Implementation details:
 *   - in dev, `/api/*` is proxied to the backend with the `/api` prefix
 *     stripped (`/api/health` -> `http://127.0.0.1:8000/health`), so the
 *     browser sees one origin and the backend needs no CORS setup.
 *   - backend URL from `AD_STUDIO_BACKEND_URL`, default 127.0.0.1:8000.
 *
 * Usage tips:
 *   pnpm dev                                   # with the backend running
 *   AD_STUDIO_BACKEND_URL=http://127.0.0.1:9000 pnpm dev
 */
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const backendUrl = process.env.AD_STUDIO_BACKEND_URL ?? 'http://127.0.0.1:8000'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: backendUrl,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})
