/**
 * The smoke check of the packed packages, the same in every runtime: what
 * breaks there is packaging (the `exports` conditions, the `files` list,
 * the WebAssembly module loaded next to the code), which the tests in Node
 * on the sources do not see.
 *
 * It verifies the token of the profile's vector
 * `verification/recent_among_versions` (tool `tool` of server `example`, no
 * expiry, so that the real clock serves), in both text forms, decides a
 * call, appends a caveat block (a fresh key from the runtime's random
 * source), then serves an `McpServer` through `@leastward/mcp` in-process
 * and answers `tools/list` and `tools/call` to the SDK's client. Each step
 * throws on a wrong result.
 *
 * Imported by `run.ts` (Node, Deno, Bun), `browser/main.ts` (Chromium) and
 * `worker.ts` (workerd).
 *
 * @module
 */

import {
  compileCaveatBlock,
  compressToken,
  decideCall,
  PublicKey,
  type ToolPolicy,
  type TrustedIssuer,
  verifyToken,
} from "@leastward/core";
import { getVerifiedToken, ServerAuthorization } from "@leastward/mcp";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { fromJsonSchema, McpServer } from "@modelcontextprotocol/server";

import KEYS from "../../spec/vectors/keys.json" with { type: "json" };
import VECTOR from "../../spec/vectors/verification/recent_among_versions.json" with {
  type: "json",
};

export const RESOURCE = "https://mcp.example.com/mcp";
const VERSION = "2026-07-28";
const SCHEMA = { type: "object", properties: { count: { type: "integer" } } };
const POLICY_LIST: ToolPolicy[] = [{ server: "example", tool: "tool",
  constraints: [{ type: "at_most", path: ["count"], max: 10 }] }];

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
}

const ISSUER: TrustedIssuer = {
  name: "vectors",
  rootKeyId: null,
  publicKey: PublicKey.fromBytes(hexToBytes(KEYS.public_key), "ed25519"),
  servers: ["example"],
};

function check(condition: boolean, message: string): asserts condition {
  if (!condition) {
    throw new Error(`smoke check failed: ${message}`);
  }
}

/** The vector's token narrowed to `count` at most 10, as text; checks the core on the way. */
function checkCore(checkList: string[]): string {
  const verified = verifyToken(VECTOR.input.token, [ISSUER], { server: "example",
    resource: RESOURCE });
  check(verified.issuer.name === "vectors" && verified.expiresAt === null, "verified token");
  const compressed = verifyToken(compressToken(verified.token), [ISSUER], { server: "example" });
  check(compressed.token.revocationIds.join() === verified.token.revocationIds.join(),
    "compressed form");
  checkList.push("verify");

  const decision = decideCall(verified.token, "example", "tool", { count: 20 }, SCHEMA, RESOURCE);
  check(decision.isAllowed, `call allowed, got ${decision.cause}`);
  checkList.push("decide");

  const block = compileCaveatBlock(POLICY_LIST,
    [{ server: "example", tool: "tool", schema: SCHEMA }],
    { blockIndex: verified.token.blockCount() });
  const child = verifyToken(verified.token.append(block).toBase64(), [ISSUER],
    { server: "example", resource: RESOURCE }).token;
  check(child.blockCount() === 2, "child token of two blocks");
  const denied = decideCall(child, "example", "tool", { count: 20 }, SCHEMA, RESOURCE);
  check(denied.cause === "checks" && /`count`/.test(denied.reason ?? ""),
    `call denied by the block, got ${denied.cause}: ${denied.reason}`);
  check(decideCall(child, "example", "tool", { count: 5 }, SCHEMA, RESOURCE).isAllowed,
    "call within the block allowed");
  checkList.push("append");
  return child.toBase64();
}

/** A server with the token's tool and one it does not grant. */
function buildServer(): McpServer {
  const server = new McpServer({ name: "example", version: "1.0.0" });
  server.registerTool("tool", { description: "Counts.", inputSchema: fromJsonSchema(SCHEMA) },
    (args, ctx) => ({ content: [{ type: "text", text: JSON.stringify({ args,
      blocks: getVerifiedToken(ctx)?.token.blockCount() ?? null }) }] }));
  server.registerTool("hidden", { description: "Not granted.",
    inputSchema: fromJsonSchema({ type: "object" }) }, () => ({ content: [] }));
  return server;
}

/** The authorization of the smoke server, its audit events kept in `eventList`. */
export function buildAuthorization(eventList: string[]): ServerAuthorization {
  return new ServerAuthorization({
    server: "example",
    resource: RESOURCE,
    authorizationServer: "https://issuer.example.com",
    issuers: [ISSUER],
    auditSink: (event) => eventList.push(event),
  });
}

/** A handler of the smoke server, for `fetch` in-process or behind `toNodeHandler`. */
export function createHandler(eventList: string[]) {
  return buildAuthorization(eventList).createHandler(buildServer);
}

function getText(result: { content?: unknown }): string {
  return (result.content as { text?: string }[] | undefined)?.[0]?.text ?? "";
}

/**
 * Lists and calls the tools through the SDK's client, at `url` with
 * `fetch`: the child token lists `tool` alone, with its bound, runs a call
 * within it and refuses one past it.
 */
export async function checkServer(
  url: string,
  fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>,
  token: string,
  eventList: readonly string[],
): Promise<void> {
  const client = new Client({ name: "smoke", version: "1.0.0" },
    { versionNegotiation: { mode: { pin: VERSION } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), {
    fetch, requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    const { tools } = await client.listTools();
    check(tools.map((tool) => tool.name).join() === "tool", "listing of the granted tool");
    const count = (tools[0]?.inputSchema.properties as Record<string, { maximum?: unknown }>)
      ["count"];
    check(count?.maximum === 10, "listing annotated with the block's bound");

    const allowed = await client.callTool({ name: "tool", arguments: { count: 5 } });
    check(allowed.isError !== true && getText(allowed) === '{"args":{"count":5},"blocks":2}',
      `allowed call run, got ${getText(allowed)}`);
    const denied = await client.callTool({ name: "tool", arguments: { count: 20 } });
    check(denied.isError === true && getText(denied).startsWith("call denied by token: "),
      `denied call refused, got ${getText(denied)}`);
  } finally {
    await client.close();
  }

  const decisionList = eventList.map((event) => JSON.parse(event) as Record<string, unknown>)
    .filter((event) => event["event"] === "call_decided").map((event) => event["decision"]);
  check(decisionList.join() === "allow,deny", "call_decided events");
}

/** Runs the whole check in-process; returns the names of the steps passed. */
export async function runSmoke(): Promise<string[]> {
  const checkList: string[] = [];
  const childToken = checkCore(checkList);

  const eventList: string[] = [];
  const handler = createHandler(eventList);
  try {
    await checkServer(RESOURCE, (input, init) => handler.fetch(new Request(input, init)),
      childToken, eventList);
  } finally {
    await handler.close();
  }
  checkList.push("middleware");
  return checkList;
}

/** The child token alone, for the HTTP check of `run.ts`. */
export function getChildToken(): string {
  return checkCore([]);
}
