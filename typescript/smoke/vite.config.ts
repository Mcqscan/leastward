/**
 * Vite build of the browser smoke test: the page of `browser/`, built to
 * `dist/browser`, for browsers with top-level `await` (the `browser` entry
 * of `@leastward/core` needs it).
 *
 * @module
 */

import { defineConfig } from "vite";

export default defineConfig({
  root: "browser",
  build: {
    outDir: "../dist/browser",
    emptyOutDir: true,
    target: "es2022",
    // one chunk of the MCP SDK's client and server: a test page, not an app
    chunkSizeWarningLimit: 2048,
  },
});
