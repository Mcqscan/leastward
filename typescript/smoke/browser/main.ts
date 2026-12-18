/**
 * Smoke test for browsers: the page runs the check of `smoke.ts` and
 * writes its outcome in `#result`, `data-status` `passed` or `failed`.
 * Vite bundles it, `@leastward/core` through its `browser` entry (the
 * module fetched from its URL, top-level `await`); `scripts/browser.ts`
 * opens the built page in Chromium.
 *
 * @module
 */

import { runSmoke } from "../smoke.ts";

const output = document.querySelector("#result") as HTMLElement;
try {
  const checkList = await runSmoke();
  output.textContent = `passed ${checkList.join(", ")}`;
  output.dataset["status"] = "passed";
} catch (error) {
  output.textContent = error instanceof Error ? (error.stack ?? error.message) : String(error);
  output.dataset["status"] = "failed";
}
