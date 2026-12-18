/**
 * Runs the browser smoke test: builds the page with Vite, serves the build
 * with Vite's preview server, opens it in headless Chromium through
 * Playwright and waits for the outcome the page writes. The page's console
 * errors are printed; a failed or missing outcome fails the run.
 *
 * Usage, from typescript/smoke, once the packed packages are installed and
 * Chromium is (`pnpm exec playwright install chromium`):
 *   pnpm browser
 *
 * @module
 */

import { chromium } from "playwright";
import { build, preview } from "vite";

const TIMEOUT = 60_000;

await build({ logLevel: "warn" });
const server = await preview({ preview: { port: 0, host: "127.0.0.1" }, logLevel: "warn" });
const url = server.resolvedUrls?.local[0];
if (url === undefined) {
  throw new Error("the preview server gave no URL");
}

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  page.on("console", (message) => {
    if (message.type() === "error") {
      console.error(`console: ${message.text()}`);
    }
  });
  page.on("pageerror", (error) => console.error(`page error: ${error.message}`));
  await page.goto(url);

  const result = page.locator("#result[data-status]");
  await result.waitFor({ timeout: TIMEOUT });
  const status = await result.getAttribute("data-status");
  const text = await result.textContent();
  if (status !== "passed") {
    throw new Error(`smoke test failed in the browser:\n${text}`);
  }
  console.log(`Chromium ${browser.version()}: ${text}`);
} finally {
  await browser.close();
  await server.close();
}
