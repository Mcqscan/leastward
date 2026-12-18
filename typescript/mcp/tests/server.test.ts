/**
 * Tests of the embedded mode: an `McpServer` behind
 * `ServerAuthorization.createHandler`, called by the SDK's client (protocol
 * revision 2026-07-28) and by hand-written requests, with the token of the
 * profile's vector `listing/other_tool_constraints` (tools `tool` and
 * `other`, `other` only with `text` "x"), whose expiry is 2026-12-01: the
 * clock is frozen before it, and moved past it for an expired token.
 *
 * Run from typescript/mcp, once `@leastward/core` is built:
 *   pnpm test
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it, mock } from "node:test";

import { PublicKey, type TrustedIssuer } from "@leastward/core";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { fromJsonSchema, McpServer, Server } from "@modelcontextprotocol/server";

import {
  getVerifiedToken,
  ServerAuthorization,
  type ServerAuthorizationOptions,
} from "../src/index.ts";
import { toNodeHandler } from "../src/node.ts";

const VECTOR_DIR = new URL("../../../spec/vectors/", import.meta.url);
const RESOURCE = "https://mcp.example.com/mcp";
const VERSION = "2026-07-28";

interface ToolInput {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

function loadInput(family: string, name: string): Record<string, unknown> {
  const text = readFileSync(new URL(`${family}/${name}.json`, VECTOR_DIR), "utf8");
  return (JSON.parse(text) as { input: Record<string, unknown> }).input;
}

const KEYS = JSON.parse(readFileSync(new URL("keys.json", VECTOR_DIR), "utf8")) as {
  public_key: string;
};
const LISTING_INPUT = loadInput("listing", "other_tool_constraints");
const LISTING_TOKEN = LISTING_INPUT["token"] as string;
const TOOL_LIST = LISTING_INPUT["tools"] as ToolInput[];

const ISSUER: TrustedIssuer = {
  name: "vectors",
  rootKeyId: null,
  publicKey: PublicKey.fromBytes(Buffer.from(KEYS.public_key, "hex"), "ed25519"),
  servers: ["example"],
};

/** A server with the vector's two tools and a third the tokens do not grant. */
function buildServer(): McpServer {
  const server = new McpServer({ name: "example", version: "1.0.0" });
  for (const tool of [...TOOL_LIST, { name: "hidden", description: "Not granted.",
    inputSchema: { type: "object" } }]) {
    server.registerTool(tool.name, { description: tool.description,
      inputSchema: fromJsonSchema(tool.inputSchema) }, (args, ctx) => {
      const verified = getVerifiedToken(ctx);
      return { content: [{ type: "text", text: JSON.stringify({ tool: tool.name, args,
        user: verified?.user ?? null }) }] };
    });
  }
  server.registerPrompt("greeting", { description: "A prompt." }, () => ({
    messages: [{ role: "user", content: { type: "text", text: "hello" } }],
  }));
  return server;
}

function setUp(options: Partial<ServerAuthorizationOptions> = {}) {
  const eventList: Record<string, unknown>[] = [];
  const authorization = new ServerAuthorization({
    server: "example",
    resource: RESOURCE,
    authorizationServer: "https://issuer.example.com",
    issuers: [ISSUER],
    auditSink: (event) => eventList.push(JSON.parse(event) as Record<string, unknown>),
    ...options,
  });
  const handler = authorization.createHandler(buildServer);
  return { authorization, handler, eventList };
}

async function connect(
  handler: { fetch: (request: Request) => Promise<Response> },
  token: string,
): Promise<Client> {
  const client = new Client({ name: "tests", version: "1.0.0" },
    { versionNegotiation: { mode: { pin: VERSION } } });
  const fetch = (input: string | URL | Request, init?: RequestInit) =>
    handler.fetch(new Request(input, init));
  await client.connect(new StreamableHTTPClientTransport(new URL(RESOURCE), {
    fetch, requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  return client;
}

/** A request as the SDK's client writes it, the body given as text. */
function buildRequest(method: string, body: string, headers: Record<string, string> = {}) {
  return new Request(RESOURCE, {
    method: "POST",
    headers: {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "Mcp-Method": method,
      "Mcp-Protocol-Version": VERSION,
      Authorization: `Bearer ${LISTING_TOKEN}`,
      ...headers,
    },
    body,
  });
}

const NOW = new Date("2026-11-20T00:00:00Z");

const META = JSON.stringify({ "io.modelcontextprotocol/protocolVersion": VERSION,
  "io.modelcontextprotocol/clientInfo": { name: "tests", version: "1.0.0" },
  "io.modelcontextprotocol/clientCapabilities": {} });

function getText(result: { content?: unknown }): string {
  return (result.content as { text: string }[])[0]?.text ?? "";
}

before(() => {
  mock.timers.enable({ apis: ["Date"], now: NOW });
});

after(() => {
  mock.timers.reset();
});

describe("metadata and routing", () => {
  it("serves the protected resource metadata", async () => {
    const { authorization, handler } = setUp();
    assert.equal(authorization.metadataUrl,
      "https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
    const response = await handler.fetch(new Request(authorization.metadataUrl));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { resource: RESOURCE,
      authorization_servers: ["https://issuer.example.com"] });

    const post = await handler.fetch(new Request(authorization.metadataUrl, { method: "POST" }));
    assert.equal(post.status, 405);
  });

  it("answers 404 off the endpoint", async () => {
    const { handler } = setUp();
    const response = await handler.fetch(new Request("https://mcp.example.com/other"));
    assert.equal(response.status, 404);
  });
});

describe("tokens", () => {
  it("challenges a request without token", async () => {
    const { handler, eventList } = setUp();
    const request = buildRequest("tools/list", "{}");
    request.headers.delete("Authorization");
    const response = await handler.fetch(request);
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("WWW-Authenticate"), 'Bearer resource_metadata='
      + '"https://mcp.example.com/.well-known/oauth-protected-resource/mcp"');
    assert.deepEqual(eventList, []);
  });

  it("refuses an expired token with its reason", async () => {
    const { handler, eventList } = setUp();
    mock.timers.setTime(Date.parse("2027-01-01T00:00:00Z"));
    let response: Response;
    try {
      response = await handler.fetch(buildRequest("tools/list", "{}"));
    } finally {
      mock.timers.setTime(NOW.getTime());
    }
    assert.equal(response.status, 401);
    const challenge = response.headers.get("WWW-Authenticate") ?? "";
    assert.match(challenge, /error="invalid_token", error_description="[^"]*expired/);
    assert.equal(eventList.length, 1);
    assert.equal(eventList[0]?.["event"], "token_rejected");
    assert.equal(eventList[0]?.["class"], "expired");
  });

  it("refuses a token of an untrusted issuer", async () => {
    const issuer = { ...ISSUER, servers: ["elsewhere"] };
    const { handler } = setUp({ issuers: [issuer] });
    const response = await handler.fetch(buildRequest("tools/list", "{}"));
    assert.equal(response.status, 401);
  });

  it("refuses a token past the block limit before its signature", async () => {
    const { handler, eventList } = setUp({ tokenMaxBlocks: 4 });
    const token = loadInput("verification", "blocks_past_limit")["token"] as string;
    const response = await handler.fetch(buildRequest("tools/list", "{}",
      { Authorization: `Bearer ${token}` }));
    assert.equal(response.status, 401);
    assert.match(response.headers.get("WWW-Authenticate") ?? "", /error="invalid_token"/);
    assert.equal(eventList.length, 1);
    assert.equal(eventList[0]?.["class"], "too_costly");
    assert.equal(eventList[0]?.["token"], undefined);
  });

  for (const tokenMaxBlocks of [0, -1, 1.5, Number.NaN]) {
    it(`refuses a block limit of ${tokenMaxBlocks}`, () => {
      assert.throws(() => setUp({ tokenMaxBlocks }), TypeError);
    });
  }

  it("refuses two Authorization headers", async () => {
    const { handler } = setUp();
    const request = buildRequest("tools/list", "{}");
    request.headers.append("Authorization", `Bearer ${LISTING_TOKEN}`);
    const response = await handler.fetch(request);
    assert.equal(response.status, 401);
  });

  it("refuses two Authorization headers on Node", async () => {
    const { handler } = setUp();
    const server = createServer(toNodeHandler(handler));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const status = await new Promise<number | undefined>((resolve, reject) => {
        const request = httpRequest({ host: "127.0.0.1", port, path: "/mcp", method: "POST",
          headers: [
            "Host", "mcp.example.com",
            "Content-Type", "application/json",
            "Authorization", `Bearer ${LISTING_TOKEN}`,
            "Authorization", `Bearer ${LISTING_TOKEN}`,
          ] }, (response) => {
          response.resume();
          resolve(response.statusCode);
        });
        request.on("error", reject);
        request.end("{}");
      });
      assert.equal(status, 401);
    } finally {
      server.close();
    }
  });
});

describe("listing", () => {
  it("lists the granted tools with the token's constraints", async () => {
    const { handler, eventList } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((tool) => tool.name), ["tool", "other"]);
    assert.match(tools[1]?.description ?? "", /`text`: equal to "x"/);
    assert.deepEqual(tools[1]?.inputSchema, { type: "object",
      properties: { text: { type: "string", const: "x" } }, required: ["text"] });

    const listing = eventList.find((event) => event["event"] === "listing_served");
    assert.deepEqual(listing?.["tools"], ["tool", "other"]);
    await client.close();
  });

  it("reduces the discovered capabilities to tools", async () => {
    const { handler } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    assert.deepEqual(client.getServerCapabilities(), { tools: {} });
    await client.close();
  });

  it("shows the tools unchanged without annotations", async () => {
    const { handler } = setUp({ listing: { description: false, keywords: false } });
    const client = await connect(handler, LISTING_TOKEN);
    const { tools } = await client.listTools();
    assert.equal(tools[1]?.description, "Does other things.");
    await client.close();
  });
});

describe("calls", () => {
  it("runs an allowed call with the verified token", async () => {
    const { handler, eventList } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    const result = await client.callTool({ name: "other", arguments: { text: "x" } });
    assert.equal(result.isError, undefined);
    assert.deepEqual(JSON.parse(getText(result)), { tool: "other", args: { text: "x" },
      user: "alice" });

    const decided = eventList.find((event) => event["event"] === "call_decided");
    assert.equal(decided?.["decision"], "allow");
    await client.close();
  });

  it("refuses a denied call with the reason", async () => {
    const { handler, eventList } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    const result = await client.callTool({ name: "other", arguments: { text: "y" } });
    assert.equal(result.isError, true);
    assert.match(getText(result), /^call denied by token: /);

    const decided = eventList.find((event) => event["event"] === "call_decided");
    assert.equal(decided?.["decision"], "deny");
    await client.close();
  });

  it("refuses invalid arguments before authorizing them", async () => {
    const { handler } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    const result = await client.callTool({ name: "tool", arguments: {} });
    assert.equal(result.isError, true);
    assert.match(getText(result), /^invalid arguments: /);
    await client.close();
  });

  it("answers a tool the token does not grant as unknown", async () => {
    const { handler } = setUp();
    const client = await connect(handler, LISTING_TOKEN);
    await assert.rejects(client.callTool({ name: "hidden", arguments: {} }),
      { code: -32602, message: /Unknown tool: hidden/ });
    await client.close();
  });

  it("keeps the numbers as received", async () => {
    // JSON.parse reads 9007199254740993 as 9007199254740992; past 2^53 an
    // integer is out of the range of the checks either way (profile
    // section 4.5), the event keeps its digits
    const textList: string[] = [];
    const { handler } = setUp({ auditSink: (event) => textList.push(event),
      auditArguments: true });
    const body = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"tool",`
      + `"arguments":{"text":"a","count":9007199254740993},"_meta":${META}}}`;
    const response = await handler.fetch(buildRequest("tools/call", body,
      { "Mcp-Name": "tool" }));
    assert.equal(response.status, 200);
    const { result } = await response.json() as { result: { content: { text: string }[] } };
    assert.match(result.content[0]?.text ?? "", /^call denied by token: .*`count` is out of/);
    assert.match(textList.find((text) => text.includes('"call_decided"')) ?? "",
      /"count":9007199254740993/);
  });

  it("refuses a call when the fail-closed audit sink fails", async () => {
    const { handler } = setUp({ auditSink: () => {
      throw new Error("sink down");
    }, auditFailClosed: true });
    const client = await connect(handler, LISTING_TOKEN);
    await assert.rejects(client.callTool({ name: "other", arguments: { text: "x" } }),
      { code: -32603, message: /could not be audited/ });
    await client.close();
  });
});

describe("requests", () => {
  it("refuses two members of one name", async () => {
    const { handler, eventList } = setUp();
    const body = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other",`
      + `"arguments":{"text":"x","text":"y"},"_meta":${META}}}`;
    const response = await handler.fetch(buildRequest("tools/call", body,
      { "Mcp-Name": "other" }));
    assert.equal(response.status, 400);
    const answer = await response.json() as { id: unknown; error: { code: number } };
    assert.equal(answer.id, null);
    assert.equal(answer.error.code, -32600);
    assert.equal(eventList[0]?.["event"], "request_rejected");
    assert.equal(eventList[0]?.["class"], "duplicate_name");
  });

  it("refuses tools/call params of the wrong shape", async () => {
    const { handler } = setUp();
    const body = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"other",`
      + `"arguments":[],"_meta":${META}}}`;
    const response = await handler.fetch(buildRequest("tools/call", body,
      { "Mcp-Name": "other" }));
    assert.equal(response.status, 400);
    const answer = await response.json() as { id: unknown; error: { code: number } };
    assert.deepEqual([answer.id, answer.error.code], [4, -32602]);
  });

  for (const method of ["prompts/list", "subscriptions/listen", "ping"]) {
    it(`refuses ${method}, a method it does not serve`, async () => {
      // the SDK answers subscriptions/listen before any middleware
      const { handler } = setUp();
      const body = `{"jsonrpc":"2.0","id":5,"method":"${method}","params":{"_meta":${META}}}`;
      const response = await handler.fetch(buildRequest(method, body));
      assert.equal(response.status, 404);
      const answer = await response.json() as { id: unknown; error: { code: number } };
      assert.deepEqual([answer.id, answer.error.code], [5, -32601]);
    });
  }

  it("refuses 2025 requests", async () => {
    const { handler } = setUp();
    const body = '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":'
      + '"2025-11-25","capabilities":{},"clientInfo":{"name":"tests","version":"1.0.0"}}}';
    const request = buildRequest("initialize", body);
    request.headers.delete("Mcp-Method");
    request.headers.delete("Mcp-Protocol-Version");
    const response = await handler.fetch(request);
    const answer = await response.json() as { error: { code: number } };
    assert.equal(answer.error.code, -32022);
  });
});

describe("protect", () => {
  it("refuses a low-level Server", () => {
    const { authorization } = setUp();
    assert.throws(() => authorization.protect(new Server({ name: "s", version: "1" })),
      TypeError);
  });

  it("refuses requests that did not pass the gate", async () => {
    const { authorization } = setUp();
    const server = authorization.protect(buildServer());
    const [clientTransport, serverTransport] = (await import("@modelcontextprotocol/server"))
      .InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    const client = new Client({ name: "tests", version: "1.0.0" });
    await client.connect(clientTransport);
    await assert.rejects(client.listTools(), { code: -32600 });
    await client.close();
  });
});
