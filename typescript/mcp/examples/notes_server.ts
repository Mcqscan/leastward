/**
 * A notes MCP server in embedded mode, on Node: it verifies the tokens of
 * one issuer, lists the tools they allow, decides each call itself and
 * keeps notes per user, the token's `user`, in memory.
 *
 * The server name is `notes` (the `mcp:server` value the issuer grants
 * tools under). Settings, all required but the port:
 * `NOTES_ISSUER_PUBLIC_KEY` the issuer's root public key
 * (`ed25519/<hex>`), `NOTES_RESOURCE_URI` the canonical URI clients reach
 * the endpoint at, `NOTES_AUTHORIZATION_SERVER` the issuer's URL,
 * `NOTES_PORT` (default 8300). Tokens without a root key id are accepted.
 * Applications import `@leastward/mcp` and `@leastward/mcp/node`; this
 * example imports the sources, to run without a build.
 *
 * Run from typescript/mcp, once `@leastward/core` is built:
 *   NOTES_ISSUER_PUBLIC_KEY=ed25519/<hex> NOTES_RESOURCE_URI=http://localhost:8300/mcp \
 *     NOTES_AUTHORIZATION_SERVER=http://localhost:8200 node examples/notes_server.ts
 */

import { createServer } from "node:http";

import { PublicKey } from "@leastward/core";
import { fromJsonSchema, McpServer, type ServerContext } from "@modelcontextprotocol/server";

import { getVerifiedToken, ServerAuthorization } from "../src/index.ts";
import { toNodeHandler } from "../src/node.ts";

interface Note {
  readonly id: number;
  readonly title: string;
  readonly content: string;
}

function getSetting(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is required`);
  }
  return value;
}

const noteListByUser = new Map<string, Note[]>();

/** The notes of the token's user; their first request creates a sample note. */
function getNoteList(ctx: ServerContext): Note[] {
  const user = getVerifiedToken(ctx)?.user ?? null;
  if (user === null) {
    throw new Error("the token names no user");
  }

  let noteList = noteListByUser.get(user);
  if (noteList === undefined) {
    noteList = [{ id: 1, title: "Welcome", content: `notes of user ${user}` }];
    noteListByUser.set(user, noteList);
  }
  return noteList;
}

function getResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value) }] };
}

/** The server of one request: `createHandler` calls it for each. */
function buildServer(): McpServer {
  const server = new McpServer({ name: "notes", version: "1.0.0" });
  server.registerTool("notes_list", {
    description: "List your notes (id and title), oldest first, at most `limit` of them.",
    inputSchema: fromJsonSchema<{ limit?: number }>({ type: "object",
      properties: { limit: { type: "integer", minimum: 1 } } }),
  }, (args, ctx) => getResult(getNoteList(ctx).slice(0, args.limit)
    .map((note) => ({ id: note.id, title: note.title }))));

  server.registerTool("notes_get", {
    description: "Get one of your notes by id.",
    inputSchema: fromJsonSchema<{ id: number }>({ type: "object",
      properties: { id: { type: "integer" } }, required: ["id"] }),
  }, (args, ctx) => getResult(getNoteList(ctx).find((note) => note.id === args.id) ?? null));

  server.registerTool("notes_create", {
    description: "Create a note; returns it.",
    inputSchema: fromJsonSchema<{ title: string; content: string }>({ type: "object",
      properties: { title: { type: "string" }, content: { type: "string" } },
      required: ["title", "content"] }),
  }, (args, ctx) => {
    const noteList = getNoteList(ctx);
    const note = { id: Math.max(0, ...noteList.map((each) => each.id)) + 1, ...args };
    noteList.push(note);
    return getResult(note);
  });
  return server;
}

const authorization = new ServerAuthorization({
  server: "notes",
  resource: getSetting("NOTES_RESOURCE_URI"),
  authorizationServer: getSetting("NOTES_AUTHORIZATION_SERVER"),
  issuers: [{ name: "issuer", publicKey: PublicKey.fromString(
    getSetting("NOTES_ISSUER_PUBLIC_KEY")), servers: ["notes"] }],
});
const port = Number(process.env["NOTES_PORT"] ?? "8300");
createServer(toNodeHandler(authorization.createHandler(buildServer))).listen(port, () => {
  console.log(`notes server at ${authorization.resource}, listening on port ${port}`);
});
