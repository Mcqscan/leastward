/**
 * Smoke test for Cloudflare Workers: a Worker whose `fetch` runs the check
 * of `smoke.ts` and answers its outcome as JSON, 200 when it passed.
 * wrangler bundles it, `@leastward/core` through its `workerd` entry (the
 * module imported as a `.wasm` file); `scripts/workerd.ts` runs it in
 * `wrangler dev` (local workerd) and reads the answer.
 *
 * @module
 */

import { runSmoke } from "./smoke.ts";

export default {
  async fetch(): Promise<Response> {
    try {
      const checkList = await runSmoke();
      return Response.json({ runtime: navigator.userAgent, checkList });
    } catch (error) {
      const message = error instanceof Error ? (error.stack ?? error.message) : String(error);
      return Response.json({ runtime: navigator.userAgent, error: message }, { status: 500 });
    }
  },
};
