/**
 * Runs the Workers smoke test: starts the Worker of `worker.ts` in local
 * workerd with wrangler's `startWorker` (what `wrangler dev` runs, without
 * watching files; nothing is deployed), requests it, prints the outcome,
 * then stops it. A failed outcome fails the run.
 *
 * Usage, from typescript/smoke, once the packed packages are installed:
 *   pnpm workerd
 *
 * @module
 */

import { unstable_startWorker } from "wrangler";

const worker = await unstable_startWorker({
  config: "wrangler.jsonc",
  dev: { watch: false, inspector: false, server: { hostname: "127.0.0.1", port: 0 } },
});
try {
  await worker.ready;
  const response = await worker.fetch("http://example.com/");
  const outcome = await response.json() as { runtime: string; checkList?: string[];
    error?: string };
  if (response.status !== 200 || outcome.checkList === undefined) {
    throw new Error(`smoke test failed in workerd:\n${outcome.error}`);
  }
  console.log(`${outcome.runtime} (wrangler dev): passed ${outcome.checkList.join(", ")}`);
} finally {
  await worker.dispose();
}
