# @leastward/core

Fine-grained authorization for AI agent tool calls, built on
[Biscuit](https://www.biscuitsec.org/) tokens.

An agent gets a token that says which MCP (Model Context Protocol) tools it may
call and with which arguments, e.g. "`query_orders` on `orders.b.com`, only for
`status` in {open, shipped}, `amount` at most 100". The MCP server or a gateway
checks each `tools/call` against the token before running it.

This package is the TypeScript binding of the reference implementation of the
[Leastward profile](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md):
the Rust core ([rust/leastward](https://github.com/Mcqscan/leastward/tree/main/rust/leastward))
compiled to WebAssembly. It decides exactly as the Rust core and the Python
package do, and passes the profile's vectors (`tests/vectors.test.ts`).

It covers the resource server's side: verifying a token, the tools it lists,
the decision on each call with the reason a refused agent reads, the budgets
an allowed call spends, the listing annotated with the token's constraints,
and the audit events. And the holder's side: narrowing a token for a
sub-agent with a caveat block compiled from policies, reading a token's blocks
back, the arguments a policy can constrain, and the compressed form of
tokens. And the grant block an issuer signs; the issuer itself (sign-in,
consent, OAuth) is the reference issuer of the repository.

## Install

```bash
npm install @leastward/core
```

It runs in Node 22 or later, Deno, Bun, Cloudflare Workers and browsers, from
one package: the `exports` conditions pick the entry point that loads the
WebAssembly module for each runtime.

| Runtime | Entry point | How the module loads |
| --- | --- | --- |
| Node, Deno, Bun | `node` | read from the package's files, at import |
| Cloudflare Workers (wrangler) | `workerd` | bundled by wrangler as a `.wasm` import |
| Browsers, bundlers (Vite) | `browser` | fetched from its URL, with a top-level `await` |

The module is 2.1 MB (0.7 MB compressed with gzip).

## Use

A server verifies the request's token, then decides each call:

```ts
import { decideCall, PublicKey, verifyAuthorization } from "@leastward/core";

const issuerList = [{
  name: "issuer",
  publicKey: PublicKey.fromString("ed25519/4cabc7..."),
  servers: ["orders.b.com"],
}];
const resource = "https://orders.b.com/mcp";

// the request's Authorization headers, each one an item; throws TokenError
// (HTTP 401) for a missing, invalid or expired token
const { token } = verifyAuthorization(authorizationList, issuerList, {
  server: "orders.b.com",
  resource,
  // maxBlocks: most blocks of a token, read before its signature (32 by default)
});

const decision = decideCall(token, "orders.b.com", "query_orders", args, tool.inputSchema,
  resource);
if (!decision.isAllowed) {
  // decision.reason is the message for the agent; cause "limit" means a
  // busy host (answer HTTP 503), not a refusal
}
```

`getListedToolSet` and `annotateToolList` answer `tools/list`: the tools the
token allows, with its constraints added to their descriptions and schemas.
An MCP server built with the MCP TypeScript SDK gets the whole of it, token,
listing, calls and audit events, from
[`@leastward/mcp`](https://github.com/Mcqscan/leastward/blob/main/typescript/mcp/README.md).
`buildCallDecided`, `buildListingServed`, `buildTokenRejected` and
`buildRequestRejected` write the audit events as JSON text.

A deployment with budgets passes `ledger: true` to `decideCall`: an allowed
call then carries `budgetEntries`, to spend in the ledger before the tool
runs. `getBudgetDenial` and `getLedgerUnavailableDenial` give the decision
when the ledger refuses.

### Narrow a token

A harness that holds a token narrows it for a sub-agent: it compiles
policies, in their JSON form, into a caveat block for the tools' input
schemas, and appends it. The child token allows only these tools, within
their constraints; the parent is unchanged.

```ts
import { Biscuit, compileCaveatBlock, compressToken, decompressToken } from "@leastward/core";

// the issuer hands out compressed tokens; either form reads
const token = Biscuit.fromBytes(decompressToken(text), rootKey);

const block = compileCaveatBlock(
  [{
    server: "orders.b.com",
    tool: "query_orders",
    constraints: [{ type: "one_of", path: ["status"], values: ["open", "shipped"] }],
  }],
  [{ server: "orders.b.com", tool: "query_orders", schema: tool.inputSchema }],
  { blockIndex: token.blockCount(), expiresAt: new Date(Date.now() + 3600_000) },
);
const child = compressToken(token.append(block));
```

A policy that does not compile on its tool's schema throws `PolicyError`,
whose message is short enough to give back to a model that wrote the policy.
`blockIndex`, the index the block will have, is required when a policy
declares a budget. `readToolPolicies` checks and normalizes policies without
compiling them; `buildBlockAppended` writes the holder's audit event.

`getArgumentList` lists the arguments of a tool's schema a constraint can
target, with the constraint types offered and suggested, for a planner or a
consent page that writes policies. `getBlockStatementList` and
`recognizeCheck` read a token's blocks back: each statement's constraint in
its JSON form, with its tool and argument path, or the kind of a fixed check.
`UnverifiedBiscuit` reads a token without its root key, to show it before it
is verified (`getStatementList` splits one block's Datalog).

### Issue a token

An issuer compiles the granted policies into the authority block, binds it
to the endpoint, and signs it with its root key:

```ts
import { compileGrantBlock, compressToken, getResourceCheck } from "@leastward/core";

const builder = compileGrantBlock(policies, schemas, { user: "alice", expiresAt });
builder.addCheck(getResourceCheck("https://orders.b.com/mcp"));
const text = compressToken(builder.build(rootKey));
```

### Exact arguments

`JSON.parse` rounds integers beyond 2^53, so the tool might run on a number
other than the one the token was checked against. Read the request body with
`readToolCall`: its `arguments` are a `JsonText` that keeps the numbers as
received, and `decideCall` accepts it as the arguments. `readToolCall` also
refuses bodies with two members of one name or lone surrogates, which
parsers read differently (`InvalidRequestError`). Values built in JavaScript
can carry large integers as `bigint`, and policies and checks read back
carry integers past 2^53 as `bigint` too. A `number` past 2^53 is read as
the integer it holds (`2 ** 60` as 1152921504606846976).

### Time

Times are `Date`s, the current time when left out. `maxTime`, the time limit
of each authorization, is in milliseconds, 200 by default; an authorization
stopped at it is `ServerBusyError` or the cause `limit`.

Note: Cloudflare Workers advance the clock only on I/O, so the time limit
never fires there; the CPU-time limit of the Worker bounds a costly token
instead.

Note: V8 compiles WebAssembly functions on their first call. The first
authorization in a process takes about 15 to 30 ms instead of 1 to 2 ms, and
can reach a small `maxTime`. Node's `--no-wasm-lazy-compilation` compiles the
whole module at load instead.

Note: a failure inside the core (a bug, never an expected refusal) traps the
WebAssembly instance: its message goes to `console.error`, and the process
should be restarted.

### Memory

Tokens, blocks, builders and keys (`Biscuit`, `UnverifiedBiscuit`,
`BlockBuilder`, `BiscuitBuilder`, `PublicKey`…) live in the WebAssembly
instance's memory. The garbage collector frees it once they are unreachable,
through finalizers that run when the event loop gets control: a server,
which yields between requests, needs nothing more.

Note: a long synchronous loop that makes many of these objects, such as
narrowing or verifying thousands of tokens without an `await`, frees none of
them before it ends, and can fill the instance's 4 GB. Call `free()` on each
object once it is no longer needed, or declare it with `using`.

## Build from source

Requires Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` at
the version of the `wasm-bindgen` crate in `Cargo.lock`, Node 22.18 or later
and pnpm. From `typescript/`:

```bash
pnpm install
cd leastward
pnpm build        # the WebAssembly module (release profile), then tsc
pnpm test         # the profile's vectors, the package's tests and its property tests
```

The property tests (`tests/properties.test.ts`, fast-check) run 100 times
each; `PROPERTY_RUNS=10000` runs them as the nightly long run does.

`typescript/smoke` runs the packed packages in each runtime: from there,
once both packages are built, `pnpm run pack` packs and unpacks them,
`pnpm install` installs them with the runtimes, then `pnpm node`, `pnpm
deno`, `pnpm bun`, `pnpm browser` (after `pnpm exec playwright install
chromium`) and `pnpm workerd` each run the smoke test.

`pnpm build:wasm:dev` builds the module quicker, unoptimized, for the tests.
`pnpm generate:types` rewrites `src/policy.ts` from the core's JSON Schema of
policies.

## License

Apache-2.0. The compression dictionary inside the WebAssembly module is part
of the Leastward profile, licensed under CC BY 4.0 (`spec/LICENSE`).
