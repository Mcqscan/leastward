# @leastward/mcp

Leastward's embedded mode for MCP (Model Context Protocol) servers built with
the [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)
v2: the server authorizes its own tool calls, without a gateway in front of
it.

The server becomes the OAuth resource server of its tools, with the gateway's
behaviour: protected resource metadata naming the issuer, 401 for rejected
tokens with the reason, `tools/list` limited to the tools the token allows
(with its constraints shown in their descriptions and schemas), each call
decided before the tool runs (refusals as `isError` results with the reason),
other methods refused. Tool handlers get the verified token, hence the user to
serve data for. Decisions are those of
[`@leastward/core`](https://github.com/Mcqscan/leastward/blob/main/typescript/leastward/README.md),
the Rust core compiled to WebAssembly; the Python package's
`leastward.mcp_server` is the same mode for the MCP Python SDK.

## Install

```bash
npm install @leastward/mcp @leastward/core @modelcontextprotocol/server
npm install @modelcontextprotocol/node   # on Node: node:http, Express, Fastify
```

The SDK is a peer dependency, pinned to its minor version (`~2.6.0`): the
middleware hooks of the SDK it uses (`Protocol.use`) are experimental, and may
change in a minor release.

## Use

`ServerAuthorization.createHandler` takes the SDK's server factory, one
`McpServer` per request, and returns a web-standard handler (`fetch`):

```ts
import { PublicKey } from "@leastward/core";
import { getVerifiedToken, ServerAuthorization } from "@leastward/mcp";
import { toNodeHandler } from "@leastward/mcp/node";
import { McpServer } from "@modelcontextprotocol/server";
import { createServer } from "node:http";

const authorization = new ServerAuthorization({
  server: "notes",                              // the name the issuer grants tools under
  resource: "https://notes.example/mcp",        // canonical URI of the endpoint
  authorizationServer: "https://issuer.example", // in the metadata
  issuers: [{ name: "issuer", rootKeyId: 1, publicKey: PublicKey.fromString("ed25519/4cabc7..."),
    servers: ["notes"] }],
  // maxTime: time limit of each authorization in ms (200 by default)
  // tokenMaxBlocks: most blocks of a token, read before its signature (32 by default)
  // listing: { description, keywords, descriptionMaxLength }: constraints shown
  // auditSink, auditArguments, auditFailClosed: audit events
});

function buildServer(): McpServer {
  const server = new McpServer({ name: "notes", version: "1.0.0" });
  server.registerTool("notes_list", { description: "List your notes." }, (ctx) => {
    const user = getVerifiedToken(ctx)?.user;
    return { content: [{ type: "text", text: JSON.stringify(notesOf(user)) }] };
  });
  return server;
}

const handler = authorization.createHandler(buildServer);
createServer(toNodeHandler(handler)).listen(8300);
```

On Cloudflare Workers, Deno or Bun, export the handler itself
(`export default authorization.createHandler(buildServer)`). The handler
serves the metadata at `/.well-known/oauth-protected-resource<path>` and the
MCP endpoint at the path of `resource`; other paths get 404.
`examples/notes_server.ts` is a whole server.

The handler reads each request before the SDK: the token, then the body as the
profile reads it (section 4.6): two members of one name, nesting past the limit
and lone surrogates are refused, and the arguments reach the decision with
their numbers as received. On Node, use the `toNodeHandler` of
`@leastward/mcp/node`, which passes every `Authorization` header so that
several are refused (Node keeps only the first), and mount it without a JSON
body parser before it.

What each request gets:

| Request | Answer |
| --- | --- |
| no token | 401, `WWW-Authenticate: Bearer resource_metadata="..."` |
| a rejected token (malformed, untrusted, expired, for another endpoint) | 401 with `error="invalid_token"` and the reason |
| a body the profile refuses | 400, -32700, -32600 or -32602 |
| a 2025 revision | the SDK's -32022 (unsupported protocol version) |
| `server/discover` | the SDK's answer, capabilities reduced to `tools` |
| `tools/list` | the tools the token allows, with its constraints; all of them for a catalog token |
| `tools/call` of a tool not listed | -32602 (unknown tool) |
| `tools/call` refused (arguments invalid for the schema, or denied by the token) | an `isError` result with the reason |
| `tools/call` allowed | the tool's result |
| any other method | 404, -32601 |

Each listing, call decision, rejected token and refused body is an audit event
(profile chapter 10); without `auditSink`, each is written to `console.log` as
one line of JSON.

Tools with budgets in the token (`max_calls`, `total_at_most`) are refused:
the package keeps no ledger. The handler makes no Origin or Host checks: put
the SDK's `originValidationResponse` and `hostHeaderValidationResponse` in
front of it when browsers can reach the server.

## Build from source

From `typescript/`, once `@leastward/core` is built (see its README):

```bash
pnpm install
cd mcp
pnpm check        # tsc
pnpm test         # the middleware's tests
```

## License

Apache-2.0.
