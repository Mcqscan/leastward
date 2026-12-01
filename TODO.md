# TODO

Known issues, missing features and open design questions of the current
code, by subproject.

## Core library

- **Arguments taking one value or a list can't be constrained.** A tool
  argument that accepts either a single value or a list (`id: string |
  string[]`, Pydantic `Union[str, list[str]]`) can't be limited by any value
  constraint (`OneOf`, `AtMost`, `EmailInDomain`, `UrlHostIn`, ...). The
  compiler refuses scalar constraints on paths that also allow `object` or
  `array`, and Studio doesn't offer them. Such arguments are uncommon in tool
  schemas, but real. Possible fix, in a later profile version: a constraint
  meaning "the scalar, or each item, satisfies it", compiled like
  `AllItemsIn` for the array branch (which already compiles on such paths:
  it accepts a type set holding `array`, unlike `MaxItems`). Recipients sent
  as one comma-separated string are already covered by `EmailListInDomain`.

## Missing features

- **No JWT-bound mode.** An MCP server that already accepts access tokens
  (JWTs) from its own authorization server can't let agents narrow those
  tokens. Today AgentDiet only accepts tokens from its own issuer, which the
  server's operator would have to deploy as a new root of authority. The
  planned mode keeps the JWT as the source of rights (its scopes, mapped to
  tools by the operator) and adds a Biscuit that can only remove rights from
  it. The JWT is bound to the agent's key (`cnf` claim), and the Biscuit to
  the JWT, so neither can be used without the other.
- **No TypeScript binding.** Most agent harnesses and MCP servers are written
  in TypeScript, and they can't use AgentDiet: the Rust core has one
  binding, Python. TypeScript needs a WASM binding of the core, an MCP SDK
  middleware and attenuation for harnesses, tested against the vectors.
- **No MCP integration in Rust.** A Rust MCP server can call the core
  directly, but has to wire the authorization in itself: nothing plugs the
  core into the Rust MCP SDK (`rmcp`), as the embedded mode does for Python
  servers. The crate isn't published yet either.
- **No gateway plugin.** An operator who already runs an established
  gateway (agentgateway, Envoy, ContextForge) can't use AgentDiet without
  replacing it: the authorizer runs only in the reference gateway and in
  embedded servers, not behind another gateway's external authorization
  hook.
- **No budgets.** A token can't limit a tool across calls ("500 in total
  for `transfer`", "at most 3 calls"): every check reads one call only. The
  proposed design keeps the limit in the token, as a constraint holders can
  narrow, and the running count in a ledger shared by every checker of the
  same tools, keyed by the revocation id of the block that sets the budget,
  so that copies of a token share one count and a narrowed token also draws
  from its parent's budget. A checker without a ledger refuses budgeted
  tokens. Needs a new profile version and a ledger interface any store can
  implement (in memory, SQLite, Redis, PostgreSQL).

## Gateway and embedded servers

### Non-tool methods

- **Resources, prompts, completion and subscriptions can't be narrowed.** A
  token can only grant and constrain tools. The gateway refuses the other
  methods unless the server's config opts in to passthrough; with
  passthrough, any token listing at least one tool of the server can use
  them unrestricted, and attenuation cannot narrow them (a sub-agent limited
  to `query_orders(customer="alice")` could still read `orders://all`).
  Fixing it needs facts such as `mcp:method(...)`, a fact for the MCP
  resource URI, `mcp:prompt(name)`, and matching rights and caveats in the
  core library, in a later profile version. The resource fact needs a name
  other than `mcp:resource`, which is the audience fact (the called
  endpoint's canonical URI).

### Token lifecycle

- **No revocation.** In issuer mode, an issued token stays valid until it
  expires: the gateway and embedded servers check no revocation list. Option:
  a file of revoked revocation ids (`token.revocation_ids`), re-read on
  change. Only if a user of that mode asks; the JWT-bound mode would get
  revocation from the JWT.
- **No budgets.** A token can't cap cumulative use, such as total spending
  across calls: each call is authorized on its own. Budgets need server-side
  counters fed to the authorizer through `extra_fact_list`, and there is no
  fact format for them yet. A later profile version.

### Authorizer cost

Measured by `benchmarks/load` (results and findings in its README). Every
authorization is now estimated before Biscuit evaluates it and refused past
a fixed processing-time budget (`agentdiet::cost`); tokens with rules or
patterns outside the compiler's grammars are refused; compressed tokens decompress to 128 KiB
at most; the time limit (200 ms) is a safety net answered as a server error.

- **biscuit-auth's time limit.** It reads the clock between evaluation
  steps only, so it cannot stop one costly check midway; the estimate is
  the bound. To report upstream, with the recompilation of patterns at
  every evaluation.
- **Authorizations block the event loop.** While one request is authorized,
  the gateway or embedded server handles no other request, up to the
  processing-time budget (about 20 ms of work on the reference machine).
  They call the core on their event loop; the core releases the GIL, but
  that doesn't help a single loop. Offloading to threads (`anyio.to_thread`) frees the loop, but
  brings parallel load into one process.
- **The token is loaded several times per call.** Each authorization and
  each fact query (granted tools, catalog, user, compiler version) loads
  the whole token into a Biscuit authorizer (about 43 ns per byte). The
  token's part of the estimate already reads every block once; the queries
  could read from it. Reading a token for the estimate costs about 0.3 ms
  for a small token and 6 ms for one near the 128 KiB cap, paid on every
  request, even one whose token is then rejected.
- **`narrow_by` queries with Biscuit's default time limit.** The functions
  mode reads the granted functions through `AuthorizerBuilder().build()`,
  whose limit is 1 ms: on a busy host the query can stop and `narrow_by`
  raises. The Python `AuthorizerBuilder` has no way to set its limits; the
  core's fact queries use `AUTHORIZER_MAX_TIME`.

## Roadmap

Housekeeping that doesn't have to be done before the open source release.

- **Review file docstrings.** Many source files open with long docstrings
  that are probably bloated: trim them to what a reader of the file needs.
- **Validate the usage examples.** Run every usage example in the READMEs
  and docstrings, and check that its output matches what the text says to
  expect.
