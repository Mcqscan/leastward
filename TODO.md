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

Measured by `benchmarks/load` (results and findings in its README).

- **The time limit does not bound a hand-written block.** biscuit-auth
  reads the clock after each round of rule applications and between
  checks, never inside one check's join or one expression, so such a check
  runs to its end before the call is refused. 3000 `.matches()` in one
  check cost 110–160 ms per call, 20 000 (7 KB compressed, one header line)
  650 ms; a three-way join of 100 facts (1.2 KB) 450–600 ms, a five-way
  join of 40 facts (1 KB) 82 s. Any holder can append such a block. One
  call per second of the 3000 matches raises the other clients' p99
  latency through the gateway twelvefold; one per second of the join
  saturates the gateway. Fix: estimate the cost of the whole token before
  evaluating and refuse past a budget; report both gaps to biscuit-auth.
- **Verification evaluates the whole token.** `verify_token` finds expired
  and other-audience tokens by running every check of the token and
  reading which failed, so a costly token costs at verification already
  (983 ms for the 20 000 matches), and a call evaluates the token three
  times: verification, listing, call. A `tools/list` evaluates it once per
  tool after verification.
- **Two compiled blocks add up.** The compiler bounds each block's
  estimated cost, not the token's: a grant at the budget plus an
  attenuation at the budget takes about the whole time limit alone.
- **A listing stopped at the limit reads as an unknown tool.** `decide_call`
  reports it as `unknown_tool`, and the gateway answers `Unknown tool`.
- **Authorizations block the event loop.** While one request is authorized,
  the gateway or embedded server handles no other request, for the
  authorization's whole duration (which the time limit does not bound,
  above). They call the core on their event loop;
  the core releases the GIL, but that doesn't help a single loop. Offloading
  to threads (`anyio.to_thread`) frees the loop, but brings parallel load
  into one process (next item).
- **Valid calls are refused on a busy host.** Under load, calls that the
  token allows can be refused for exceeding the time limit, and the refusal
  text sends the agent the wrong way. The limit is wall time (biscuit-auth's
  `Instant`), not CPU time. A block near the compiler's cost budget (about
  10.5 ms alone on a development laptop) is refused once the host is
  loaded: none up to 8 threads on 12 logical cores, a few percent at 12
  threads, about 70% at 24; 37–70% from a single thread next to one busy
  process per CPU, and 37% from a single thread inside a CPU quota of half
  a CPU (containers with a CPU limit); on GitHub's Intel macOS runner it
  takes 19.2 ms unloaded. The refusal fails closed, but its text blames the call's size,
  so the agent retries smaller calls that would have passed. Options: reword
  it, tell a refusal well past the block's cost estimate apart, or CPU-time
  limits (a change in biscuit-auth).

## Roadmap

Housekeeping that doesn't have to be done before the open source release.

- **Review file docstrings.** Many source files open with long docstrings
  that are probably bloated: trim them to what a reader of the file needs.
- **Validate the usage examples.** Run every usage example in the READMEs
  and docstrings, and check that its output matches what the text says to
  expect.
