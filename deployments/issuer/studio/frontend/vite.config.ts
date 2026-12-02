/**
 * Intention:
 *   Vite config of the Leastward consent page (React + TypeScript), served
 *   by the issuer at `/consent` and talking to its consent API.
 *
 * Implementation details:
 *   - `base: '/consent/'`: the build (`dist/`) references its assets under
 *     `/consent/`, where the issuer serves them (`LW_ISSUER_STUDIO_DIR`).
 *   - in dev, `/consent/api/*` is proxied to the issuer, so the page and
 *     the API share one origin. Cookies ignore ports, so the issuer's
 *     session cookie (set on `localhost` during login) reaches the dev
 *     server too. The issuer accepts POSTs only with its own `Origin`: the
 *     proxy rewrites it (dev only).
 *   - issuer URL from `LW_ISSUER_URL`, default `http://localhost:8200` (the
 *     dev environment's `public_url`).
 *
 * Usage tips:
 *   pnpm dev                       # then open http://localhost:5173/consent/?request=<id>
 *   LW_ISSUER_URL=http://localhost:9200 pnpm dev
 *   pnpm build                     # dist/, for LW_ISSUER_STUDIO_DIR
 */
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const issuerUrl = process.env.LW_ISSUER_URL ?? 'http://localhost:8200'

// https://vite.dev/config/
export default defineConfig({
  base: '/consent/',
  plugins: [react()],
  server: {
    proxy: {
      '/consent/api': {
        target: issuerUrl,
        headers: { origin: new URL(issuerUrl).origin },
      },
    },
  },
})
