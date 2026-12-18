/**
 * Smoke test for Node, Deno and Bun: the in-process check of `smoke.ts`,
 * then the same server behind `toNodeHandler` of `@leastward/mcp/node` on
 * a `node:http` server of the runtime, called over the loopback. Prints
 * the runtime and the steps passed; an uncaught error fails the run.
 *
 * Usage, from typescript/smoke, once the packed packages are installed
 * (`pnpm run pack && pnpm install`):
 *   pnpm node | pnpm deno | pnpm bun
 *
 * @module
 */

import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { toNodeHandler } from "@leastward/mcp/node";

import { checkServer, createHandler, getChildToken, runSmoke } from "./smoke.ts";

function getRuntime(): string {
  const global = globalThis as { Deno?: { version: { deno: string } }; Bun?: { version: string } };
  if (global.Deno !== undefined) {
    return `Deno ${global.Deno.version.deno}`;
  }
  if (global.Bun !== undefined) {
    return `Bun ${global.Bun.version}`;
  }
  return `Node ${process.version}`;
}

async function checkNodeHttp(): Promise<void> {
  const eventList: string[] = [];
  const handler = createHandler(eventList);
  const server = createServer(toNodeHandler(handler));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  try {
    await checkServer(`http://127.0.0.1:${port}/mcp`, fetch, getChildToken(), eventList);
  } finally {
    await handler.close();
    server.close();
  }
}

const checkList = await runSmoke();
await checkNodeHttp();
checkList.push("node:http");
console.log(`${getRuntime()}: passed ${checkList.join(", ")}`);
