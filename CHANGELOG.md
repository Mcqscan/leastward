# Changelog

All notable changes to this repository are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/): one section per
release, newest first, and the changes not released yet under Unreleased.
The packages follow [Semantic Versioning](https://semver.org/) on their own;
each release names the version of the profile it implements, whose changes
are in [`spec/CHANGELOG.md`](spec/CHANGELOG.md). Until 1.0, any release can
change the APIs without keeping compatibility.
Within a release, changes are grouped by subproject, then by type (Added,
Changed, Removed, Fixed, Security). Each entry says what now behaves
differently and why it matters; the commits hold the implementation details.

## [Unreleased]

## [0.10.1] - 2026-12-20

Implementing profile 0.7.10, as 0.10.0. The Python packages of 0.10.0
never reached PyPI: its release run also passed the npm packages to the
PyPI upload, which refused them. 0.10.1 publishes them, with the other
packages at the same version; nothing else changed.

### Repository

#### Fixed

- The PyPI and TestPyPI uploads take only the wheels and the source
  distributions of the run, not the npm packages it also builds.

## [0.10.0] - 2026-12-20

Implementing profile 0.7.10: a limit on the number of blocks of a token,
read before any signature is verified. The core builds for WebAssembly,
and two TypeScript packages, `@leastward/core` and `@leastward/mcp`, come
with this version, their first on npm.

### rust/leastward

#### Added

- The core builds for `wasm32-unknown-unknown`: randomness and Biscuit's
  clock come from the JavaScript host, and the vectors runner runs under
  Node there too (`cargo test --test vectors --target
  wasm32-unknown-unknown`).

#### Fixed

- A time limit of an authorization near the largest `Duration` no longer
  panics: the limit is cut to about 136 years
  (`authorization::AUTHORIZER_MAX_TIME_LIMIT`). Under WebAssembly, where
  Biscuit's clock counts microseconds in 64 bits, a `maxTime` of about
  1.8e16 ms or more made `decideCall` trap instead of deciding.

#### Security

- Verification refuses a token of more blocks than a limit, 32 by default
  (`resource_server::DEFAULT_MAX_TOKEN_BLOCKS`), as `too_costly`, before it
  verifies any signature; `verify_token` and `verify_authorization` take
  the limit (`max_blocks`, None for the default). Any holder of a token,
  an expired one too, could append blocks signed with P-384 keys up to the
  size cap and make each verification take 0.6 s (1.2 s with a rule in the
  last block); signatures are verified before any other limit applies.

### python/leastward

#### Security

- `resource_server.verify_token` and `verify_authorization` take
  `max_blocks` (default `DEFAULT_MAX_TOKEN_BLOCKS`, 32): a token of more
  blocks is a `TokenError` of class `too_costly`, carrying no token, since
  no signature is verified. The token cache keys entries by the limit too.
  The embedded server takes `token_max_blocks`, and
  `functions.set_trusted_issuers` takes `max_blocks`.

### typescript/leastward

#### Added

- `@leastward/core`, the TypeScript package: the core compiled to
  WebAssembly, one package for Node, Deno, Bun, Cloudflare Workers and
  browsers. It covers the resource server's side, as the Python package's
  `resource_server` and `audit` modules: token verification, the tools a
  token grants and lists, the decision on a call with its reason and
  budget entries, the annotated listing, the reading of a `tools/call`
  body, and the audit events. Arguments keep their numbers exactly when
  read with `readToolCall`; the policy types are generated from the core's
  JSON Schema. It passes the profile's vectors of these operations.
- `@leastward/core` covers the holder's side too, as the Python package's
  `caveats` and `compression` modules: policies compiled into a caveat block
  and appended to a token (`compileCaveatBlock`, `Biscuit.append`), read and
  normalized from their JSON form (`readToolPolicies`), a token's blocks read
  back (`getBlockStatementList`, `recognizeCheck`), the argument list a
  planner writes policies from (`getArgumentList`), the compressed form of
  tokens, and the `block_appended` event. It passes the profile's vectors of
  compilation and decompilation, and those of refusals of caveat blocks.
- `@leastward/core` writes grant blocks, as the Python package's `caveats`
  does: `compileGrantBlock`, the audience check of `getResourceCheck`, and
  `BiscuitBuilder.build` with the root key; its vectors runner now checks
  the grant blocks of the compilation and refusal vectors too.
  `UnverifiedBiscuit` reads a token without its root key, `getStatementList`
  splits one block's Datalog, and `formatPath` writes an argument path as
  refusals do.
- `verifyToken` and `verifyAuthorization` take `maxBlocks`, the most blocks
  a token may hold (32 by default): a token of more is a `TokenError` of
  class `too_costly`, carrying no token, since no signature is verified.

### typescript/mcp

#### Added

- `@leastward/mcp`, the embedded mode for servers built with the MCP
  TypeScript SDK v2, as the Python package's `mcp_server` is for the MCP
  Python SDK: a `ServerAuthorization` wraps the SDK's `createMcpHandler`,
  publishes the protected resource metadata, verifies every request's token
  (401 with the reason), refuses bodies the profile refuses before the SDK
  reads them, lists only the tools the token allows with its constraints
  shown, decides each call on its arguments as received before the tool
  runs, refuses other methods and 2025 revisions, and emits the audit
  events. Tool handlers read the verified token with `getVerifiedToken`.
  `@leastward/mcp/node` serves it on Node and refuses several
  `Authorization` headers, which Node would reduce to the first. Budgeted
  tools are refused: the package keeps no ledger.
- `ServerAuthorization` takes `tokenMaxBlocks`, the most blocks a token may
  hold (32 by default); a token past it gets 401 as too costly, before its
  signature is verified.

### deployments/gateway

#### Security

- `token_max_blocks` (optional, default 32) is the most blocks a token may
  hold; a token past it gets 401 as too costly, before its signature is
  verified.

### website

#### Changed

- The playground runs on `@leastward/core` instead of a WebAssembly build of
  its own: the core is compiled to WebAssembly once for both, and the
  playground decides as the package does.

### Repository

#### Added

- CI: the TypeScript packages are packed and installed from their tarballs
  in Node, Deno, Bun, Chromium (a Vite build) and workerd (wrangler's local
  server), where each verifies a token, decides a call, appends a block and
  serves `tools/list` and `tools/call` through the middleware
  (`typescript/smoke`): the entry point each runtime takes and the
  WebAssembly module it loads are checked as users install them.
- Property tests of the TypeScript package's conversions between
  JavaScript values and the core (fast-check): values reach the core as the
  same JSON value or are refused with the package's errors, values the core
  returns go back in unchanged, parsed and exact arguments are decided
  alike, and no input traps the WebAssembly instance. 100 runs each in the
  tests, 10 000 in the nightly long run.
- A release tag also creates the version's GitHub release, marked latest,
  once the packages are on PyPI and crates.io; its notes are the version's
  section of this changelog (`scripts/release_notes.py`).

#### Changed

- The nightly fuzzing fails an input after 60 s instead of 10 s: a token at
  the symbol cap takes about 0.5 s to verify, about 30 s under the fuzzer's
  instrumentation, and failed as a timeout.

## [0.9.0] - 2026-12-17

Implementing profile 0.7.9: bounds on what a token and a call cost to
authorize, a stop at the time limit answered as a busy server rather than
a refusal, and a cache of verified tokens in the gateway, the embedded
server and the functions mode.

### rust/leastward

#### Added

- `resource_server::VerifiedToken` carries `expires_at`, the earliest date
  of the token's expiry checks, and `size`, its decompressed length, so a
  caller can keep verified tokens and check only their expiry;
  `resource_server::get_bearer_text` reads the token's text of a request's
  `Authorization` headers.

#### Changed

- Profile 0.7.9 (`audit::PROFILE_VERSION`, `emitter.profile` of audit
  events): the changes below; 789 vectors.
- Verification refuses a token past 128 KiB serialized, in either form
  (`compression::MAX_TOKEN_BYTES`, 1 MiB before, compressed form only) as
  malformed, and a token holding a rule or more than 4,096 symbols over its
  blocks (`resource_server::MAX_TOKEN_SYMBOLS`) as `too_costly`, before any
  authorizer is built on it: a holder could otherwise make every
  authorization spend seconds building the authorizer or running rules.
  Compiled tokens hold no rule and stay far below both caps.
- Verification refuses a token holding a block that is not compiler output
  (`decompiler::read_blocks`; class `unrecognized_lw_block`,
  `resource_server::UNRECOGNIZED_BLOCK_TEXT`), in place of the
  reserved-predicate check (`reserved_predicate` and
  `RESERVED_PREDICATE_TEXT` removed): what a hand-written block costs to
  evaluate has no bound, one pattern of seven bytes takes 100 ms to
  compile. Holders attenuate with `compile_caveat_block`; authorization
  still accepts any token.
- `resource_server::verify_token` and `verify_authorization` return a
  `VerifiedToken` (the token, its issuer's index and its pattern checks),
  and `authorize_call` and `decide_call` take those pattern checks
  (`None` reads them from the token). A call whose values make them cost
  more than `cost::MAX_AUTHORIZATION_COST` is denied with the new cause
  `cost` (`resource_server::COST_REASON`) before the authorizer runs: a
  check runs on every item a call sends before `max_items` refuses it
  (5,200 items took 0.7 s on a grant at the compiler's pattern cost bound).

- Run limits: the default time limit (`authorization::AUTHORIZER_MAX_TIME`)
  goes from 20 ms to 200 ms, and a stop there is no longer a refusal. A
  call stopped at it is a `Limit` decision with the new
  `resource_server::LIMIT_REASON` ("the server is too busy to authorize
  this call; try again later") to answer as a transient error, a listing or
  a query `ResourceError::Busy`: next to one busy thread, the load tests
  refused 43 to 70 % of the calls of compiled tokens at the compiler's
  pattern cost bound at 20 ms. A stop at the step limit refuses
  the token (`too_costly`) when the listing question reaches it, the call
  (cause `cost`) when only the call does.

### python/leastward

#### Added

- `resource_server.MAX_TOKEN_SYMBOLS`, `resource_server.UNRECOGNIZED_LW_BLOCK`
  and `resource_server.UNRECOGNIZED_BLOCK_TEXT`.
- `resource_server.ServerBusyError`, raised by listings and queries of the
  token stopped at the time limit; `decide_call` gives cause `LIMIT` with
  `LIMIT_REASON` for a call stopped there. Neither is a refusal: the
  embedded server answers JSON-RPC error -32603 with that text.
- Denial cause `resource_server.COST` and its reason `COST_REASON`: the
  `Biscuit` that `verify_token` returns carries its pattern checks, and
  `authorize_call` and `decide_call` deny a call whose values make them
  too costly, before the authorizer runs.
- `resource_server.TokenCache` and the `cache` parameter of `verify_token`
  and `verify_authorization`: a token verified before, for the same server
  name, resource URI and trusted issuers, is returned once its expiry is
  checked, without being read and verified again (milliseconds per request
  on grants of many tools). Keyed by the SHA-256 digest of the token's
  text, bounded by `max_size` bytes of decompressed tokens
  (`DEFAULT_TOKEN_CACHE_SIZE`, 4 MiB, about 70 MiB of memory), least
  recently used dropped first; refused tokens are never stored; another
  issuer dictionary empties it.
- Embedded mode: `ServerAuthorization(token_cache=True,
  token_cache_size=DEFAULT_TOKEN_CACHE_SIZE)`, on by default, so the
  middleware's second verification of each request is a lookup.
- Functions mode: `set_token_cache(enabled=True, size=...)`, a
  process-wide cache of verified token texts, on by default;
  `set_trusted_issuers` empties it.

#### Changed

- `ServerAuthorization` keeps a copy of the trusted issuers it is given;
  assigning `issuer_by_key_id_dict` replaces them and empties its token
  cache.

#### Removed

- `resource_server.RESERVED_PREDICATE` and `RESERVED_PREDICATE_TEXT`: such
  tokens are refused as `unrecognized_lw_block`.

### deployments/gateway

#### Added

- Configuration keys `token_cache` (default `true`) and `token_cache_size`
  (default 4 MiB): the gateway keeps the tokens it verified, one cache for
  every server, so a token seen before has only its expiry checked.

#### Changed

- An authorization stopped at the time limit (`authorizer_max_time_ms`, now
  200 by default) gets HTTP 503 with JSON-RPC error -32603 ("the server is
  too busy to authorize this call; try again later"), on `tools/list`,
  `tools/call` and passthrough, instead of a refusal telling the model to
  send fewer items: a busy host is no reason to change the call. A call
  whose values make the token's checks too costly is still a refusal
  (`isError` result).

## [0.8.1] - 2026-12-14

Implementing profile 0.7.8: the gateway and the issuer on PyPI
(`pip install leastward-gateway leastward-issuer`), the Rust core on
crates.io (`cargo add leastward`).

### rust/leastward

#### Added

- Published on crates.io as `leastward` with each release
  (`cargo add leastward`). Its crates.io page is a short overview with a
  Rust example (`README_CRATE.md`); `README.md` stays the development
  documentation. Its Rust API follows Semantic Versioning, as the other
  packages.

#### Fixed

- The Rust version required, the workspace's `rust-version`, is 1.88:
  it said 1.85, which its dependencies no longer build with (PyO3 0.30
  and the `time` crate need 1.88, the P-256 and P-384 crates 1.87). CI
  now builds the workspace with that version.

### python/leastward

#### Added

- Type stubs of the native module (`leastward/_core.pyi`), shipped in the
  wheel: the Biscuit classes of `leastward.biscuit` (`Biscuit`, `KeyPair`,
  `AuthorizerBuilder`...) now have signatures and types in IDEs and type
  checkers, as the package's `py.typed` marker promised. CI checks the
  stubs against the module with mypy's `stubtest`.

### deployments/gateway

#### Added

- Published on PyPI as `leastward-gateway` with each release
  (`pip install leastward-gateway`, then `lw-gateway`), requiring
  `leastward` of the same minor version. Its PyPI page is a short
  overview (`README_PYPI.md`); `README.md` stays the full documentation.

### deployments/issuer

#### Added

- Published on PyPI as `leastward-issuer` with each release
  (`pip install leastward-issuer`, then `lw-issuer`), requiring
  `leastward` of the same minor version. The consent page comes built into
  the package, with the licences of the libraries it bundles (React, MIT),
  and the issuer serves it when `LW_ISSUER_STUDIO_DIR` is not set; run from
  the sources, the issuer still needs that variable for the page.

### Repository

#### Changed

- The packages are at 0.8.1. The profile stays at 0.7.8.
- A release tag publishes the gateway and the issuer with `leastward`,
  and the crate to crates.io, under the same version; the gateway's and the
  issuer's tests run against the built wheels, and the crate is built from
  its package alone, before the upload.
- CI: the long run of the property tests and the fuzz targets runs every
  night on GitHub again, on `main`, when it changed what the tests cover;
  the repository being public, GitHub's runners cost nothing.

## [0.8.0] - 2026-12-14

First release on PyPI, implementing profile 0.7.8: `pip install leastward`.

### python/leastward

#### Added

- Published on PyPI: abi3 wheels for Python 3.11 and later (manylinux
  x86_64 and aarch64, musllinux x86_64, macOS arm64 and x86_64, Windows
  x86_64) and the source distribution, with their attestations. The
  package carries the repository's `LICENSE` and `NOTICE`, and
  `spec/LICENSE` (CC BY 4.0) for the compression dictionary built into
  it; project links and classifiers. Its PyPI page is a short overview
  (`README_PYPI.md`: install, examples, links); `README.md` stays the full
  documentation, with links that point to the repository, so they work
  outside it.

### Repository

#### Changed

- The packages are at 0.8.0. The profile stays at 0.7.8.
- A release tag publishes the Python package to PyPI through trusted
  publishing, once every wheel test passes and the maintainer approves the
  upload; the tag must name the package's version. A manual run of
  `release.yaml` (formerly `wheels.yaml`) can upload to TestPyPI, as
  `<version>.dev<run number>`, to check a release before tagging it.

## [0.7.8] - 2026-12-14

First public release, implementing profile 0.7.8. It is published as source
only: the Python package builds the Rust core into itself
(`uv sync --package leastward`).

### Repository

#### Changed

- The packages no longer carry the profile's version: they follow Semantic
  Versioning from 0.7.8, and each release names the profile version it
  implements. A release that fixes the code without changing the profile
  no longer needs a new profile version.
- This changelog has one section per release instead of one per day.
- CI: the long run of the property tests and the fuzz targets runs only by
  hand (a release is tagged on a commit whose code the nightly run has
  passed), and fuzzes the `blocks` target too; Hypothesis's example
  database and the fuzz corpora persist between runs in the GitHub Actions
  cache; the checks run on pull requests and on `main`, and a newer push to
  a pull request cancels the older run; a zizmor check of the workflows;
  Dependabot updates of the pinned GitHub Actions, for releases at least 7
  days old; GitHub's secret scanning leaves out the demo's made-up secrets.

## Before the first release

Until the first release, changes were recorded per day, and the packages
carried the profile's version.

## 2026-12-11

### rust/leastward

#### Changed

- Profile 0.7.7. Budget declarations state the block they count against,
  `lw:budget(I, S, T, PATH, MAX)`, and the budget step reads them from the
  facts of the authorization that allowed the call instead of decoding the
  token's bytes: a declaration derived by a rule, or written in a
  third-party block, now counts. A `lw:budget` fact of another number of
  terms, a block index naming no block or a negative limit denies the call
  (cause `budget`). `compile_caveat_block` takes `block_index`, required
  when the block declares a budget (refusal `block_index`).
- Ledger entries expire with the token's authority block, no longer with
  the earliest expiry of the blocks up to the declaring one; an entry of a
  token without expiry has none. Within a block, entries are listed
  `calls` first, then by path, no longer in the order written.
- Verification reads the expiry and audience checks with Biscuit's
  `Authorizer::dump()` instead of its snapshot.

#### Security

- Profile 0.7.6. Verification rejects a token whose authority block states
  any fact that only the authorizer states (`mcp:server`, `mcp:tool`,
  `time`, `mcp:projection`, `mcp:schema`, `mcp:resource`, `mcp:arg`,
  `mcp:arg_container`, `mcp:listing`), as a fact or a rule's head, as it
  rejected `lw:ledger`: visible to the checks of every block, such a fact
  passed the checks that holders append to narrow the token, silently. The
  text names the predicate (`token grant states mcp:tool, which only a
  server may; get a new token`), class `reserved_predicate`. The authority
  block is read from its rendered text, line by line.

#### Fixed

- Profile 0.7.5. A tool schema with a property whose name holds a lone
  surrogate and whose schema is not an object (a string, a number) now has a
  schema hash: the summary skips such a property, so its name never enters
  the hash. The core refused to hash the schema, which left the tool out of
  listings and failed every call to it, although the profile gives it a hash.
  Found by the `schema` fuzz target.

### python/leastward

#### Added

- `InMemoryLedger` and `SqliteLedger` take `retention`: how long the entry
  of a token without expiry is kept after its creation; without it, such
  entries are kept forever. The ledger conformance suite has
  `RETENTION_CASE_LIST`.

#### Changed

- `caveats.compile_caveat_block` takes `block_index`, the index the block
  will have in its token (`token.block_count()`), required when a policy
  holds a budget. `audit.append_caveat_block`, `narrow_to`, `narrow_by` and
  the holder's attenuator pass it. `decompiler.recognize_check` takes
  `block_index` (0 by default): a declaration reads back only in the block
  it states.

### deployments/gateway

#### Added

- `budget_ledger.retention_seconds`: how long the budget entry of a token
  without expiry is kept; without it, such entries are kept.

### deployments/issuer

#### Changed

- The consent caveat block is compiled for its index in the token, as its
  budget declarations now state it.

### Repository

#### Changed

- The packages carry the profile's version again: 0.7.8 for the Rust core,
  the Python package, the gateway, the issuer and the consent page, as the
  README's status says. They had stayed at 0.7.1 since profile 0.7.1.

## 2026-12-10

### rust/leastward

#### Security

- Profile 0.7.4. A token holding an expression of more than 128 operations
  (`MAX_EXPRESSION_OPS`, closure bodies included), in any block, is refused
  at verification before any of its checks is evaluated, class `too_costly`
  (HTTP 401 at the gateway and the embedded server). The compiler writes at
  most 23, but an expression a holder appends by hand had no bound, and
  every request with the token paid for its length.

#### Fixed

- Verification no longer panics on a token whose appended block holds a
  check of one predicate with an expression Biscuit cannot render (a binary
  operation without operands): the Python binding raised `InternalError`
  instead of verifying the token.

### integrations/pydantic_ai

#### Added

- Pydantic AI agents in code mode (`CodeMode` of `pydantic-ai-harness`),
  where the model writes a program that calls the tools from Monty's
  sandbox: a banking assistant over `@ward` functions, the token bound with
  `using(token)` around the run, and a notes assistant over an MCP server
  behind the gateway or in embedded mode, the token sent as a header. Each
  call the program makes is authorized as a direct call is, and the token
  never enters the sandbox. `report_refusals()` turns a refusal into a
  failed tool result: the program can catch it, and the model gets the
  reason and the calls that already ran, instead of the run ending or a
  retry being spent.

### Repository

#### Added

- A "Code mode" section in `integrations/README.md`: where each call of a
  program is authorized, the condition (tools run on the host, outside the
  sandbox), and where a gateway goes in front of a server exposing a single
  "run code" tool.

## 2026-12-04

### rust/leastward

#### Fixed

- Profile 0.7.3. A check holding a date literal before 1970 or after year
  9999 is unrecognised: it was read as a constraint, and the Python
  binding's `recognize_check` then raised `ValidationError` building it,
  where it never raises on any text.

## 2026-12-02

### python/leastward

#### Added

- `leastward.holder` (extra `leastward[client]`): the holder's work for an
  agent harness without an agent framework. `GatewayLogin` gets a server's
  token through the MCP authorization flow and keeps it in
  `~/.cache/leastward/tokens/`; `TokenAttenuator` verifies it with the
  issuer's keys, reads its server, fetches the tool schemas and appends
  caveat blocks for sub-agents with their audit events. Integrations other
  than Google ADK can now narrow tokens without importing ADK.

### integrations/google_adk

#### Changed

- The login and the attenuator moved to `leastward.holder`; `leastward_adk`
  keeps the ADK parts (toolsets, `make_header_provider`, sub-agent runs).
  Tokens are cached in `~/.cache/leastward/tokens/` instead of
  `~/.cache/leastward_adk/`, so a stored token is asked for again once, and
  the default audit emitter of the attenuator is named `leastward` instead
  of `leastward_adk`.

### Repository

#### Changed

- AgentDiet is renamed Leastward (formerly AgentDiet; the old name is
  crowded, the new one can be registered as a trademark). Every package,
  crate, module, path and text follows: `leastward`, `leastward-gateway`,
  `leastward-issuer` and the others; the Datalog prefix `lw:` instead of
  `ad:`; the environment variables `LW_*` instead of `AD_*` and
  `LEASTWARD_*` instead of `AGENTDIET_*`; the Docker services `lw-issuer`,
  `lw-gateway` and `lw-studio-frontend`, the compose project
  `leastward-demo` and the Keycloak realm `leastward`; the issuer's
  session cookie `lw_issuer_session`; the gateway's request ids `lw-<n>`.
  The functions mode's decorator is `@ward` (`WardFunction`,
  `AsyncWardFunction`, `BoundWardFunction`). The long tests' systemd unit
  is `leastward-long-tests`, its state in `~/.cache/leastward-long-tests`.
  Tokens of earlier versions are not read: profile 0.7.1.
- `.git-blame-ignore-revs` lists the rename's commits that replace names
  and re-sort imports, so blame shows the lines' earlier authors.

## 2026-12-01

### rust/agentdiet

#### Fixed

- Verification evaluates only the token's expiry and audience checks, not
  every check of the token: the others' failures do not count there, and
  they were evaluated again at the listing and the call.
- A listing authorization stopped at the time limit is a `limit` denial
  with its reason, not an unknown tool: the gateway answered such a call
  `Unknown tool`.
- The fact queries (granted tools, catalog access, user, compiler
  version) ran under Biscuit's default time limit of 1 ms and raised on a
  busy host; they now take the authorization's time limit.

#### Changed

- The argument list offers `total_at_most` on `integer` and `number`
  arguments, so consent pages and planners can propose a budget there.

### deployments/issuer

#### Added

- The consent page sets budgets: "total over calls at most" on a numeric
  argument, among its constraints, and "Limit calls" on each allowed tool
  (`max_calls`).

#### Changed

- The consent page's dry run counts budgets as for the token's first call:
  a budgeted tool is no longer refused for want of a ledger, and a single
  amount past its total is refused.

### demo

#### Changed

- The browser tests set a total and a call limit on the consent page, dry
  run them, and check that the third call of a tool limited to two is
  refused on each server.

## 2026-11-30

### python/agentdiet

#### Added

- Budget ledgers, `agentdiet.budgets`: the `Ledger` interface (one
  all-or-nothing `try_spend` per call), `InMemoryLedger` (one process),
  `SqliteLedger` (several processes on one host, totals kept across
  restarts), and `decide_and_spend`, which decides a call, spends its
  budgets before the tool runs and emits one `call_decided` with the final
  decision. A store that cannot answer raises `LedgerUnavailableError`,
  refused with cause `ledger_unavailable` rather than `budget`. Expired
  entries are deleted by `delete_expired(now)`. Other stores can be
  checked with `agentdiet.budgets.conformance`, plain functions any test
  runner can call.
- Budgets in the functions mode: `function.arg(...).total_at_most(max)`,
  `function.max_calls(max)`, and `set_ledger(ledger)` for the process.
  Without a ledger, budgeted functions are still refused.
- Budgets in the embedded mode: `ServerAuthorization(ledger=...)` spends a
  call's budgets before the tool runs and deletes expired entries every
  `ledger_cleanup_interval` (default one hour). Without a ledger, budgeted
  tools stay refused.
- `decide_and_spend_async`, for servers on an event loop: any store but
  `InMemoryLedger` is called in a worker thread, so an SQLite ledger never
  blocks other requests.

### rust/agentdiet

#### Fixed

- `compile_constraint` refused a `total_at_most` on a non-numeric argument
  only when compiling a whole block; compiled on its own (as the functions
  mode checks a constraint when it is built), it was accepted.

### deployments/gateway

#### Added

- Budgets: an optional `budget_ledger` (`{"type": "memory"}`, or
  `{"type": "sqlite", "path": ...}` for gateway processes of one host,
  totals kept across restarts) counts the tokens' budgets. An allowed call
  spends them before it is forwarded; an exhausted budget is a tool error
  with the totals (audit cause `budget`), a locked or unreachable ledger
  one asking to retry (`ledger_unavailable`). Expired entries are deleted
  every `cleanup_seconds`. Without the key, budgeted tools stay refused.

### integrations/google_adk

#### Changed

- The function agent's `transfer` has a total budget of 100 besides its
  per-call limit, and one message asks to split a transfer into smaller
  payments: the budget refuses the payments past the total.

### demo

#### Changed

- The gateway and `notes_embedded` count budgets in memory; the smoke test
  approves `notes_get` at most twice and checks that the third call is
  refused.

## 2026-11-27

### rust/agentdiet

#### Added

- Profile 0.7, budgets: `total_at_most` (the sum of a numeric argument
  over calls) and `max_calls` limit a tool across calls. The limit is
  compiled into the block as a declaration, `ad:budget(...)`, with a
  presence check that only an authorizer keeping a budget ledger passes;
  the running total is the authorizer's. `decide_call` and
  `authorize_call` take `has_ledger`, and an allowed call carries the
  budget entries it spends (`budget::get_entry_list`: key, amount, limit,
  expiry, in chain order); `get_budget_denial` writes the refusal of an
  exhausted one. Without a ledger, a budgeted tool is refused, never let
  through. A token whose grant states `ad:ledger` is rejected
  (`reserved_predicate`). Audit events carry `emitter.profile` `"0.7"`;
  741 vectors, with a new `budget` family.

#### Fixed

- Profile 0.6.2. Member names holding lone surrogates are compared by
  their UTF-16 code units: a body with the names `"\ud800"` and
  `"\udbff"` was refused as `duplicate_name` (both read as U+FFFD), and
  is now refused as `surrogate`; in lenient reading, the two members are
  no longer merged. Strings from Python with lone surrogates keep their
  code units too.
- Profile 0.6.2. A check whose value at a number path binary64 cannot
  hold (`$v == 9223372036854775807`, 9223372036854.775807 in real units)
  was read back as a constraint that compiles to another check; it is now
  unrecognised, as the round trip requires. Values with a fraction are
  read back as the nearest binary64, as their JSON form holds them.
  Audit events carry `emitter.profile` `"0.6.2"`; 680 vectors.

### python/agentdiet

#### Added

- `TotalAtMost` and `MaxCalls`; `rs.decide_call(..., has_ledger=True)`
  returns the `BudgetEntry`s a call spends, `rs.get_budget_denial` and
  `rs.get_ledger_unavailable_denial` the refusals, with the causes
  `budget` and `ledger_unavailable`. No ledger ships yet: a caller
  spends the entries itself.

## 2026-11-25

### rust/agentdiet

#### Added

- Fuzz targets for schema reading (`schema`), the projection
  (`projection`), reading blocks back (`decompiler`) and decimals of
  Python callers (`decimal`), seeded from the vectors by
  `fuzz/seed_corpus.py`. The nightly run fuzzes all six targets and fails
  on an allocation past 256 MB or an input taking over 10 s, as on a
  crash: the long-exponent abort and the schema blow-up below were of
  these kinds.

#### Changed

- Profile 0.6.1: a size budget for `$ref` expansions,
  `MAX_REF_EXPANSION_SIZE` = 100,000 JSON values inlined per schema,
  besides the 1,000 expansions. Within the count alone, a 200 KB schema
  whose definition is referenced a thousand times normalized to 2 million
  nodes: hashing it took 8.8 s and 1.9 GB, now 70 ms and 38 MB.
  Audit events carry `emitter.profile` `"0.6.1"`; 677 vectors.
- A tool's schema is normalized and hashed once per process (the last 256
  schemas are kept), instead of at every listing, call and recognized
  check.

#### Fixed

- A `Decimal` of a Python caller with a long exponent, as a bound or a
  constraint value (`AtMost(path=["amount"], max=Decimal("1E+999999999999"))`),
  aborted the process when the core wrote it without an exponent (an
  allocation of 1 TB). Bounds and values longer than 4,300 digits written
  out are refused (`PolicyError`); arguments are projected by value as
  before (`out_of_range`, `too_precise`) and quoted by their text.
- A `datetime` value (Python callers only) on a string argument without
  `format: date-time` compiled to a date term, which never equals the
  argument's string: an `Equals` denied every call, a `Forbid` was void. It
  is refused (`wrong_type`).
- Refusal messages of policies (the JSON form reader, the grammars, the
  compiler) quoted values, keys and paths in Rust's debug form
  (`unknown argument path: [Key("a"), Index(0)]`); they quote them as
  Python's `repr` does again, escaping the characters `str.isprintable`
  rejects (controls, format characters such as U+202E, non-ASCII spaces,
  unassigned code points), so invisible and bidirectional characters no
  longer reach the consent page or an agent's tool error as they are. A
  date bound that is not RFC 3339 is named in its message again.

### python/agentdiet

#### Added

- `agentdiet.InternalError`, an `Exception`: a defect of the native module
  (a Rust panic) raises it from any call. pyo3's `PanicException` is a
  `BaseException`, which the `except Exception` handlers written to deny
  on any error let through.

#### Changed

- The package is the Python binding of the Rust core (`rust/agentdiet`):
  the native module `agentdiet._core` is built by maturin, so installing
  from source needs a Rust toolchain. Decisions, compiled text, hashes,
  refusal and listing texts and compressed tokens are the same, pinned by
  the profile's vectors in Rust and through the binding.
- Biscuit tokens, keys and builders come from `agentdiet.biscuit`, under
  biscuit-python's names; the package no longer depends on `biscuit_auth`.
  Authorizations release the GIL.
- The constraint classes and `ToolPolicy` are generated from the core's
  JSON Schema (`agentdiet.caveats.models`). Their JSON Schema, which the ADK
  agents show the model, requires `type`, gives `constraints` as an array
  defaulting to `[]`, and describes paths, decimal bounds and date-time
  bounds as the core's schema does.
- Tuples among call arguments are arrays (they were refused); `int` keys
  are refused (they were turned into strings). `parse_request_body` raises
  a plain `ValueError` for a body that is not JSON.

#### Removed

- The `policy_list` argument of `tool_schema.authorize_call` and
  `authorize_listing`: no caller passed one, and the policies are the
  profile's.
- `agentdiet.caveats.policy_models` (`Constraint`, `ToolConstraintsModel`,
  `ToolPolicyModel`, `policy_list_to_json`): the generated classes replace
  them.

#### Fixed

- A `datetime` value of a constraint was read back as a date by its text
  anywhere in the policy, so a plain string with the same text in another
  constraint became a date term: `Forbid(path=["customer"],
  value="2026-01-01T00:00:00Z")` beside an `Equals` of that `datetime`
  let `customer = "2026-01-01T00:00:00Z"` through. Dates are read
  constraint by constraint.
- A naive `datetime`, one before 1970 or one with microseconds was kept as
  a string constraint; it is refused at construction (`unprojectable_value`,
  `sub_second_date_time`), `DateRange` bounds included.
- Constructing a constraint from a cyclic list, or one nested 50,000 deep,
  crashed the process; it is refused past 1,000 levels.
- Python code run by the binding while it reads a dict (a property of a
  trusted issuer, a `Decimal` or `datetime` subclass) could panic it by
  resizing the dict; an `Authorizer` used from another thread panicked
  (now pyo3's `RuntimeError`).
- A Biscuit term parameter nested deeper than 100 levels, or a cyclic list,
  overflowed the stack and killed the process; it raises `DataLogError`.
- Converting a Python value nested to the 1,000-level limit took 1.4 MiB of
  stack for lists, more than the threads of CPython on musl get (about
  900 KiB): it now takes about 560 KiB for lists and dicts alike.

### gateway

#### Fixed

- A session whose token's expiry could not be read crashed the session
  reaper, and with it every upstream connection while the process kept
  serving; the session is closed instead.
- An error while acquiring a session could leave its request counted, so
  the session was never closed as idle.

### issuer

#### Fixed

- An error while compressing a token at `/token` answers `server_error`
  instead of a bare 500; rights are computed before a request is bound to
  its user, so an error there leaves no half-bound request.

### Repository

#### Added

- `wheels.yaml` installs each of the six wheels on its own platform
  (Linux x86_64 and arm64, musllinux, macOS arm64 and x86_64, Windows),
  without the sources, and runs the library's tests against it.

#### Fixed

- The tests and generators read and write their files as UTF-8 whatever
  the locale: on Windows they read the vectors as cp1252.

## 2026-11-24

### python/agentdiet

#### Changed

- `ts.get_failed_check_list` and `ts.get_failed_check_detail_list` take
  the token and the authorizer's checks (`ts.get_authorizer_check_list()`
  gives those of `authorize_call` and `authorize_listing`);
  `rs.get_denial_reason` and `rs.get_failed_check_list` take the token.
  The parse uses them to tell failed checks from text in string literals
  (below).
- Profile 0.5.1: audit events carry `emitter.profile` `"0.5.1"`; 663
  vectors.

#### Fixed

- A decimal bound of more than 28 significant digits is refused instead
  of rounded: `{"type": "at_most", "max": "0.99999999999999999999999999999"}`
  on a number compiled to `1000000` and allowed `1`. Scaling now works on
  the decimal's digits, in no decimal context, for bounds and for
  `Decimal` arguments; such bounds are also written back and quoted
  without rounding.
- A date-time bound or value whose fraction is non-zero only past the
  microsecond (`12:00:00.0000001Z`) is refused (`sub_second_date_time`)
  instead of being truncated to whole seconds.
- A holder's string literal can no longer pass for a failed check of the
  authorizer or of an earlier block: a literal reading as an expired
  authorizer check made the call a 401 `token expired`, and put a forged
  entry in the `failed_checks` of the audit event. Entries are kept only
  in Biscuit's order and when the check they follow has its exact text.
  A holder can still forge entries of their own block or later ones,
  which only changes their own refusals.

## 2026-11-19

### python/agentdiet

#### Added

- `scripts/generate_vectors.py --compare <ref>`: a Markdown summary of how
  the vectors differ from those at a git ref (counts per family, renamed,
  added and removed cases, and each change of meaning with its old and new
  value; changes that only follow the compiled text or the tokens are
  counted), so that a pull request can say what a profile change does
  without listing hundreds of files.
- `Absent(path)` (`absent` in the JSON form): the argument must not be
  sent; an explicit `null` passes. A grant can now keep an optional argument
  the task never sets, such as the recipient of a scheduled transfer, from
  being added by an injected call. It applies to any declared argument and
  is not offered by `json_form.get_argument_list`.
- `UrlHostIn(..., default_scheme=...)` (`default_scheme` in the JSON form):
  also accepts a URL without a scheme (`www.example.com/page`), read as a
  URL of that scheme, which must be one of the schemes. Off by default.
  The default scheme is stored first among the schemes, so that the
  compiled pattern reads back with it.

#### Changed

- Profile 0.3: audit events carry `emitter.profile` `"0.3"`; 646 vectors.
- Profile 0.5, smaller tokens (a grant of 74 real tools: 30% plain, 18%
  compressed): every block binds its tools to their schemas in one check,
  `check if mcp:schema(S1, T1, H1) or ...`, which also denies the tools the
  block does not name, so caveat blocks no longer carry a tool allow-list;
  the schema hash is a byte array (`ts.get_schema_hash` returns `bytes`).
  Compiler 3 (`MIN_COMPILER_VERSION` 3: tokens of compiler 2 are refused as
  outdated), projection 2. The decompiler reads the binding check as
  `binding_list` (`tool_allow` and `schema_hash` are gone); refusal and
  listing texts are unchanged. `cv.get_binding_check` and
  `ts.is_allow_policy_matched` are new.
- The compressed form is version 2, `agentdiet-deflate-2.`, with a
  dictionary built from compiler 3's blocks; version 1 is no longer read.
  Audit events carry `emitter.profile` `"0.5"`; 655 vectors.

### benchmarks/overhead

#### Changed

- A dictionary of the compressed form is reported stale also when a fresh
  one compresses a small token (one or two tools or blocks) more than 10%
  better, not only on the mean over all tokens, which the large grids
  dominate and which hid an 18% loss on one-tool tokens.

### Repository

#### Added

- `.gitattributes`: the vectors, the overhead benchmark's results and the
  lock files are marked generated, and the AgentDojo schemas vendored, so
  GitHub collapses them in pull request diffs.

## 2026-11-17

### python/agentdiet

#### Added

- Audit events (`agentdiet.audit`): `token_issued`, `block_appended`,
  `listing_served`, `call_decided` and `token_rejected`, one JSON object
  each, keyed by the token's revocation ids, so a delegation chain and
  every decision on it can be read back from the events alone. Call
  arguments are hashed (SHA-256 of their RFC 8785 form) and copied only on
  request. Events go to a sink of the deployment's choice, by default one
  JSON line on the `agentdiet.audit` logger; a failing sink is logged, or
  refuses the request when the emitter is fail-closed.
  `audit.append_caveat_block` appends a block and records who it is for.
  A request with a verified token that cannot be read safely (duplicate
  member names, lone surrogates, bad params, headers that disagree with
  the body) is a `request_rejected` event: those are how parsers are made
  to disagree. `ts.InvalidRequestError` has a `code` for it.
- `rs.decide_call` takes the whole decision on a call as the gateway and
  the embedded server do (listing question, the deployment's validation,
  authorization) and returns a `CallDecision`. `CallDeniedError` says why
  in fields (`cause`, `failed_check_list`, `code`, `path_list`), and
  `TokenError` names its `rejection_class`.
- `ts.to_canonical_json`, RFC 8785: member names in UTF-16 order, numbers
  as ECMAScript writes them. Schema hashes are unchanged.
- The embedded server (`ServerAuthorization`) emits listing, call,
  rejection and invalid-params events: `audit_sink`, `audit_arguments`,
  `audit_fail_closed`.

#### Changed

- The raw Biscuit error of a denied call is logged at DEBUG (was INFO); the
  decision itself is the `call_decided` event. The embedded server's own
  decision and rejection log lines are gone.
- `json_form.constraint_to_json` writes `values` in the order refusals and
  listings use (booleans, numbers by value, strings by code point,
  date-times by time; `cv.sort_values`), not by their Python JSON text,
  which put 10 before 9 and could not be reproduced in another language.
  Audit events and constraints read back from blocks show it.

### gateway

#### Changed

- Listings, call decisions, token rejections and invalid requests are audit
  events instead of the `tools/call user=... server=... tool=...` log line, with the
  token's revocation ids and argument hashes. New settings:
  `audit_fail_closed` (refuse a request whose event could not be recorded,
  -32603) and `audit_arguments` per server (copy the arguments into the
  events); `create_app(config, audit_sink=...)` sends events elsewhere.

### issuer

#### Changed

- Each issued token, catalog tokens included, is a `token_issued` event
  (client, server, granted tools, approved policies, expiry, revocation
  ids) instead of the `issued token:` log line. `audit_fail_closed`
  answers `server_error` instead of a token whose event could not be
  recorded.

### integrations/google_adk

#### Changed

- Each block the attenuator appends is a `block_appended` event naming the
  sub-agent it is for.

### Repository

#### Added

- Chapter 10 of `spec/profile.md`, the audit events: kinds, common
  members, the members of each kind, the argument hash and what it does
  not hide, the rejection classes, delivery left to deployments; with its
  rationale. Section 2.6 spells out the canonical JSON.
- The `audit` vector family (42 cases, 612 in total): each kind of event,
  every denial cause an authorizer reaches, the token and request
  rejection classes of the profile, and the argument hash (member order by UTF-16 code units, numbers by binary64
  value, `null` beyond binary64).
- Version 0.1 of the profile is final: chapters 1 (scope, conformance by
  role, versions, the vector files), 9 (the issuer mode and its catalog
  tokens; the JWT-bound mode, specified but not yet part of conformance)
  and 11 (the JSON form of policies, the form they are written back in,
  and the argument list for planners, informative), the rest of the
  rationale and `spec/CHANGELOG.md`.
  From now on, any change to a vector or a normative rule makes a new
  profile version. 613 cases, with `compilation/set_string_order`.
- The READMEs point at the profile for what it specifies; statements it
  contradicted are fixed (container checks, sub-second bounds, date-time
  offsets, the issuer's grant block).

## 2026-11-16

### python/agentdiet

#### Added

- Every refusal of a policy carries an error code: `errors.PolicyError` (a
  `ValueError`; `json_form.PolicyFormatError` is one) has a `code` such as
  `unknown_path`, `untyped_argument`, `wrong_type` or
  `unprojectable_value` (`errors.CODE_LIST`), so the issuer, Studio and
  other implementations can tell the reasons apart without reading the
  message. Messages are unchanged.
- An argument that cannot be projected raises `ts.ProjectionError`, with a
  `code` (`wrong_type`, `too_precise`, `out_of_range`,
  `invalid_date_time`) and the argument's path.
- `rs.verify_token` takes an optional `now`, the time of its expiry check,
  so verification can be replayed or checked against vectors.
- `ts.parse_request_body` and `ts.read_call_params` read a request for an
  authorizer and raise `ts.InvalidRequestError` for what two parsers could
  read apart: an object with two members of the same name, a string or
  member name holding a lone UTF-16 surrogate, and `tools/call` params
  whose `arguments` is present but not an object (`null` included).
  `ts.get_fact_list` checks the arguments and the tool name again. Such a
  request is answered as an invalid request, never as a refusal.

#### Changed

- The projection checks the JSON type of every typed argument: a string
  under `integer`, a `null` under a type without `null`, or an object where
  an array is typed now makes the call unprojectable, refused before any
  check runs. Wrong-typed values used to reach the checks, where `Forbid`
  and `MaxItems` let them through; a server no longer needs to validate
  arguments against the `inputSchema` before authorizing (the gateway and
  the embedded server still do, for `enum` and `pattern`).
- An integral number on an argument without `number` in its type is
  projected as an integer whatever its JSON text (`5.0` as 5, like `5`),
  so implementations that read JSON numbers as doubles project the same.
  Integers must be within +-(2^53 - 1), the ones a double holds exactly;
  larger ones are refused, as arguments and as bounds or values.
- Date-times must be RFC 3339: a space separator, the basic format
  (`20260101T120000Z`), week dates, an offset without its colon or a comma
  before the fraction, all accepted until now, are refused; `t` and `z` in
  lower case are now accepted. Dates before 1970 are refused.
- A decimal string in the JSON form (`min`, `max`) is ASCII digits with an
  optional `-` and fraction only: `" 5 "`, `"1_0"`, `"1e3"`, `"NaN"` and
  non-ASCII digits used to be read by Python's `Decimal`.
- `json_form.constraint_to_json` writes a non-integral bound as a
  canonical decimal string (`"12.5"`; `"7.5"` for `"007.50"`), exact: as a
  JSON number, `9223372036854.775807` read back as `9223372036854.775`.
- Compiled blocks no longer hold the container rules (`reject if
  mcp:arg_container(path, $k)` beside every optional constraint and
  `Forbid`, and the item-container rule of `AllItemsIn` and of the string
  types on arrays): with the projection's type check, no container reaches
  a scalar path and they could never fire. Blocks are smaller, and the
  decompiler no longer reads the `container` and `item_container` kinds;
  in tokens compiled before, these rules now count as other checks in
  listings. The container rule of `MaxItems` (an object or array at index
  `max`) stays.
- A `type` holding a name outside the seven of JSON Schema (`"int"`,
  `["integer", "any"]`) makes the node untyped, in the projection, the
  compiler and the schema hash alike. With the type check, it refused every
  call carrying the argument.
- The reason given for a call with an argument that cannot be projected is
  one fixed text per cause, naming the argument (e.g. "argument rejected:
  `count` must be of type integer, as the tool's schema says"), instead of
  Python's exception text. A call where a check meets a value it cannot
  compare (a `null` against a bound) gets a reason of its own instead of
  "the token does not grant the tool".
- The compiler refuses a value (`Equals`, `OneOf`, `AllItemsIn`, `Forbid`)
  whose JSON type is not in the argument's type set: `Forbid(["count"],
  "0")` on an integer compiled to a check that never fired.
- `rs.get_user` returns a user only when it is a string: `user(5)` in an
  authority block read as `"5"`.
- The compiler refuses a date-time value with a fraction of a second in
  `Equals`, `OneOf`, `Forbid` and `AllItemsIn`, as it did for `DateRange`
  bounds: truncated to whole seconds, `Equals` also passed a call later in
  the same second. The code `sub_second_bound` is now
  `sub_second_date_time`.
- The compiler refuses a `Between` or `DateRange` whose lower bound is
  above the upper one, compared in projected units (code `empty_range`):
  it compiled to a check no call could pass.
- Path indexes must be integers from 0 to 2^53 - 1, the indexes the
  projection emits, in the JSON form and in the constructors: a negative
  index made a required constraint deny every call and an optional one
  restrict nothing.
- `compile_grant_block` refuses an empty policy list (`empty_block`), as
  `compile_caveat_block` does: the token would grant no tool. The issuer
  already refused to issue one.
- Listing descriptions and refusal reasons write UTC dates with `Z`
  (`2026-01-01T00:00:00Z`, was `+00:00`), as everywhere else, and a count
  of one in the singular ("at most 1 byte", "at most 1 item").
- In listings, a string type on an array argument is described as required
  when its array is ("(required)", was "(when present)", although the
  array was added to `required`), and "(every item)" is shown only when
  the argument is an array ("(for an array: every item)" was shown on
  every string argument). `describe` of the string types takes
  `is_array`.

- Refusal reasons and listing descriptions write numbers by their value,
  positionally: `2` for a JSON `2.0`, `0.00001` for `1e-05`, never an
  exponent. They used Python's rendering, which an implementation reading
  JSON numbers as doubles cannot reproduce.
- Values listed in "one of [...]" (reasons, descriptions) and in listing
  `enum` / `items.enum` are ordered booleans, numbers in numeric order,
  strings by code point, then date-times: `[9, 10]`, was `[10, 9]`.
- The cost of a block's patterns is counted in integer hundredths of a
  microsecond, so the sum is exact in every language:
  `cv.PATTERN_BASE_COST` (2800), `cv.PATTERN_CHARACTER_COST` (36) and
  `cv.MAX_PATTERN_COST` (1 000 000) replace the `_US` constants. A block
  whose costs add up to the budget exactly now compiles; in floating
  point the sum could round above it.

- A token bound to another endpoint is a token error (`token is for
  another server`, HTTP 401), found at verification as expiry is
  (`rs.verify_token` and `rs.verify_authorization` take the endpoint's
  `resource_uri`) and again at listings and calls. It used to list no
  tool and make every call an unknown tool, so the client never learned
  to get a new token.
- When several arguments cannot be projected, the one reported is the
  first in a fixed order (depth first, keys in code point order, a
  container before its items), not the first in the parser's member
  order, so the reason names the same argument in every implementation.
- `values` of `one_of` and `all_items_in` must be of one kind: strings,
  numbers or booleans (`json_form`; `invalid_parameter` for `OneOf` and
  `AllItemsIn`). A string mixed with a number used to compile, then fail
  in Biscuit, which holds one type of term per set.
  `cv.is_boolean_number_mix` is now `cv.has_mixed_kinds`.
- `AtMost`, `AtLeast` and `Between` need an argument typed `integer`
  and / or `number` only (`null` aside), and `DateRange` a `string`
  argument with `format: date-time` (`wrong_type`). On `["string",
  "integer"]`, a bound compiled and then denied every string with an
  evaluation error.
- In the JSON form, counts, path indexes and ports are integral JSON
  numbers read by value: `5.0` is 5, as a parser reading numbers as
  doubles sees it. Counts are at most 2^53 - 1 (`max_items` writes the
  index of its count), in the JSON form and in `MaxItems` and
  `MaxLength`.
- The parameter rule also refuses a lone UTF-16 surrogate in a string
  written into a block (`parameter_rule`).
- Refusal reasons for a missing required argument say "this token
  requires it" (was "this grant requires it", also for checks of an
  attenuation block). An item that is an object or an array, under a
  constraint on items, gets "`P[i]` must be a single value: ..." instead
  of Python's rendering of the object.
- The embedded server (`ServerAuthorization`) verifies the token's
  audience against its endpoint: a token bound to another endpoint is
  rejected (HTTP 401). `tools/call` params are read with
  `ts.read_call_params`: a lone surrogate in the tool name or the
  arguments, or `"arguments": null`, is -32602.

#### Fixed

- A recursive `$ref` behind a nullable union was expanded one level deeper
  than the plain `$ref` (`head.next.next`): the merged node's children
  were normalized twice, the second time without the references inlined
  in the union's branch. Branches now get references and unions only, and
  the merged node keeps the branch's references, so both forms give the
  same summary.
- A `$ref` pointer token with a `%` not followed by two hex digits
  (`%zz`) was kept as is, and percent-encoded bytes that are not UTF-8
  (`%ff`) were replaced with U+FFFD: such a token no longer resolves.
- A JSON number beyond binary64 (`1e400`) is `out_of_range` on any node;
  under `integer` it was refused as `wrong_type`.
- A lone surrogate in an argument raised `TypeError` inside biscuit.
- A boolean sub-schema (`"x": true` in `properties`) made the projection
  raise `AttributeError`; its leaves are now projected as untyped ones.
- An integer beyond the signed 64-bit range raised `TypeError` inside
  biscuit.
- `AllItemsIn` on a "one or many" argument (`string | string[]`) let a
  single string through unchecked; it now needs an argument typed `array`
  only (or nullable), like `MaxItems` and the string types on arrays.
- `$ref` pointers read `01`, `١` and `²` as array indexes (`²` raised
  `ValueError`); only ASCII digits without a leading zero index now.
- A date-time whose UTC instant falls outside years 1 to 9999
  (`9999-12-31T23:59:59-01:00`, `0001-01-01T00:00:00+01:00`) raised
  `OverflowError`, which `rs.authorize_call` did not catch; such a call is
  now refused as out of range, and such a `DateRange` bound is refused at
  compile time.
- A path index beyond the signed 64-bit range raised `TypeError` inside
  biscuit.
- The refusal reason of a call to a tool whose schema changed also
  explained the argument checks of the blocks compiled against the old
  schema, read in the new units: a bound of 100 on an integer read "at
  most 0.0001" once the argument was a number. Those checks are left out;
  the schema change is the reason.
- A date-time with offset minutes over 59 (`+05:60`) was accepted, read
  as the next hour; RFC 3339 allows minutes 00 to 59 only, and such a
  value is now unprojectable (`invalid_date_time`), like other offsets
  outside the grammar.
- `values` holding both a boolean and a number (`one_of` with `[1, true]`)
  silently lost one of them: a Python set merges `true` with `1`. The JSON
  form now refuses such a list (`json_form`), and `OneOf` and `AllItemsIn`
  refuse such a set (`invalid_parameter`).
- The refusal of an `AllItemsIn` on date-time items named the first item
  even when it was in the set: items are now compared as instants, so the
  reason names the first item outside the set.
- The decompiler read checks with values or bounds no compiler writes as
  constraints: a date bound with an integer bound became a `date_range`
  "between 2026-01-01T00:00:00Z and 5", and a string bound, a boolean
  bound, a `null` or an array value were read too. Values must be
  strings, integers, booleans or dates, sets non-empty, and bounds
  integers or dates of one kind; other checks are unrecognised.

### gateway

#### Changed

- A token bound to another endpoint gets HTTP 401 (`invalid_token`,
  "token is for another server") at every method, instead of an empty
  tool list and "unknown tool" errors.
- A body with two members of the same name is an invalid request (-32600;
  was a parse error, -32700), as is a string holding a lone UTF-16
  surrogate; `NaN` and `Infinity` stay parse errors. Both checks come from
  `ts.parse_request_body`.

### Repository

#### Added

- `spec/profile.md`, the profile's text, as a draft of version 0.1:
  vocabulary and encodings, schema reading (normalisation, argument
  summary, schema hash), the projection of a call, the constraints with
  their parameters, compiled conditions, grammars and cost model, grant
  and caveat blocks, authorization and listing, and reading blocks back
  for refusal reasons and listings, each rule naming the vectors that pin
  it. `spec/rationale.md` explains the choices it makes: the type check
  instead of validation, the ranges of numbers and dates, the parameter
  rule, the schema hash, blocks, and the texts for the agent.
- Vectors for the fixes and changes above (570 cases): offset minutes,
  value sets mixing booleans and numbers, a block exactly at the cost
  budget, numbers and value order in reasons and listings, date-time
  items in a refusal, a null under `equals`, and checks whose values,
  bounds or sets no compiler writes (read back as unrecognised); then a
  recursive reference behind a nullable union, invalid percent-encoding in
  pointers, which unprojectable argument is reported, invalid requests
  (duplicate names, lone surrogates, `null` arguments, given as the raw
  request text), `1e400`, sets of more than one kind, counts read by
  value, bounds on mixed type sets, `null` on nullable arrays, an object
  item in a refusal, and the audience as a token error.

#### Changed

- Version 0.1 of the profile stays open until its text is complete: the
  vectors added or changed today after the freeze are part of it, and
  `spec/vectors/VERSION` is unchanged.
- The vectors are frozen as version 0.1 (`spec/vectors/VERSION`): from
  now on, a change in a vector is a profile change and bumps the version.
- Authorization vectors of denied calls also pin what the resource server
  tells the caller: the refusal `reason`, or `token_error` for an expired
  token or one for another endpoint.
- Projection vectors of unprojectable calls pin the `path` of the value
  reported, not only its code; verification vectors give the endpoint
  (`resource`) the token is verified for.
- The vectors cover what no case exercised (511 cases, 465 before): the
  subdomain branches of the email and URL grammars at the label boundary
  (`evilexample.com`), `PathBeneath` on `/` and with `.`, empty and
  dot-started segments, the truncation of times to whole seconds (a call
  0.5 s after the expiry, a date 0.999 s past `before`), the scoping of
  checks to their tool and server, `mcp:arg`, `mcp:schema`,
  `mcp:projection` and `mcp:listing` facts in appended blocks, compiled
  text with non-ASCII characters, tabs, `.` and `/` in names, a duplicate
  policy, property names needing JSON
  escapes in the schema hash, and the listing and refusal lines of
  `Forbid`, `EmailListInDomain` and subdomains.
- The vectors pin the class of every rejection (the error code) and the
  code of every unprojectable call, which runners now compare. Compilation
  cases also say what each statement of the block reads back as, which
  replaces 62 decompilation cases cut from compiled blocks; decompilation
  keeps the fixed shapes, units without a schema and the checks that must
  not be recognised.
- A ninth family of vectors, `verification`, pins what a resource server
  reads from a token before any call: the compiler version and the expiry
  as token errors (an outdated compiler, a token without `ad:compiler`
  passing, expiry from any block, expiry before the compiler version),
  `catalog` and `catalog_index` from the authority block only, and the
  `user`. Signature checks and key trust stay out: they are Biscuit's and
  the deployment's.

## 2026-11-13

### python/agentdiet

#### Added

- Tokens are bound to the schemas they were compiled against. Each tool's
  `inputSchema` is summarised (`ts.get_argument_summary`: every argument
  path with its types and `format`) and hashed (`ts.get_schema_hash`); every
  compiled tool policy checks `mcp:schema(server, tool, hash)`, which
  authorizers add from the tool's current schema. Adding, removing or
  retyping an argument, or changing its `format`, now denies the tool's
  calls and listings until the token is reissued, instead of letting a
  bound compiled for a `number` be compared with an `integer`. Edits of
  descriptions, `enum`, `required` or bounds keep tokens valid. A call to a
  tool hidden only by this check is refused with "the schema of the tool
  ... changed since the token was issued; get a new token"
  (`rs.is_tool_listed`), not as an unknown tool.
- Authorizers add `mcp:projection(1)`, the version of the facts they emit,
  and every compiled block checks it: an authorizer older than a token
  denies instead of skipping the `reject if` checks on facts it does not
  emit.
- Calls and listings take an optional `now` (`ts.authorize_call`,
  `ts.authorize_listing`, `ts.get_fact_list` and the matching functions of
  `rs`), the time of their `time` fact, so a decision can be replayed or
  checked against vectors.
- `json_form.constraint_to_json`, the inverse of `constraint_from_json`, to
  show or compare a constraint read back from a block.

#### Changed

- The compiler refuses `"`, `\` and line breaks in every string it writes
  into a block (server and tool names, argument path steps, string values,
  the grant's `user`, the audience URI). Biscuit renders strings unescaped,
  so such a string made a block's text ambiguous: a check could go
  unrecognised in refusals, or a crafted value could read as several
  statements in listings. Compiled blocks now read back exactly.
- `ts.authorize_call` and `ts.authorize_listing` add the compiler version
  check themselves (`ts.get_compiler_check`, moved from `caveats` with
  `MIN_COMPILER_VERSION`), so a server written from the first README
  example is as strict as the gateway. `authorize_listing`,
  `rs.get_listed_tool_set` and `rs.may_use_passthrough` now take the tools'
  `inputSchema`s.
- The compiler is at version 2 and authorizers require it: tokens issued
  before this change are retired. `rs.verify_token` rejects a token whose
  authority block names an older compiler with "token compiled by an
  outdated issuer; get a new token" (HTTP 401 at the gateway, so clients
  sign in again).
- `json_form` refuses unknown keys in policies and constraints: a typo such
  as `"constriants"` or `"maximum"` used to drop a restriction silently.
- `json_form.get_argument_list` is derived from the argument summary; its
  output is unchanged.

#### Fixed

- An expiry with a UTC offset other than zero (`+02:00`) made compiling a
  block raise inside biscuit; it is now written in UTC.
- A decompiler test compared the `repr()` of sets and failed for some hash
  seeds.

### gateway

#### Changed

- Tools whose schema changed since a token was compiled are hidden from
  that token's `tools/list`, and a call to one is a tool error that says so
  and asks for a new token. Tokens of an older compiler get 401 with that
  reason in `error_description`.

### demo

#### Changed

- The smoke test also checks that a token of compiler version 1, signed
  with the demo issuer's key, is refused with 401 (with the reason through
  the gateway).

### Repository

#### Added

- Conformance vectors of the profile in `spec/vectors`, not yet frozen:
  one JSON file per case in eight families (schema normalization and hash,
  projection, compiled block text, compile-time refusals, authorization,
  reading checks back, listings, refusal reasons), signed with a public
  test key pair. `python/agentdiet/scripts/generate_vectors.py` writes them
  from a case list; `python/agentdiet/tests/test_vectors.py` checks them
  through the public API only, as a model for other implementations. The
  compiled text of every block is compared byte for byte, so a rendering
  change in Biscuit is caught.

#### Changed

- The folders follow a new layout, with the core library under a folder
  per language and the issuer and gateway as deployments: `framework` is
  now `python/agentdiet`, `gateway` and `issuer` are under `deployments/`,
  `studio` is under `deployments/issuer/` as the issuer's consent page, and
  `recipes` is now `integrations`. Package names,
  imports, commands and behaviour are unchanged; only paths are (`cd
  deployments/gateway && uv run pytest`, `cd integrations/google_adk`).
  Local checkouts need `uv sync --all-packages` once, and each
  integration's `.venv` is recreated on its next `uv` command.

## 2026-11-09

### framework

#### Added

- Typed string constraints: `EmailInDomain`, `EmailListInDomain` (several
  recipients in one comma-separated value), `UrlHostIn`, `PathBeneath`,
  `NamePrefix`, plus `MaxLength` (UTF-8 bytes) and `MaxItems`. A policy can
  now say "recipients in example.com" or "URLs on api.example.com" instead
  of listing every value. Each one compiles to a strict, anchored grammar
  that refuses what parsers disagree on (display names, user info in URLs,
  look-alike domains, `..` segments), and is tested against Python's
  `email`, `urllib.parse`, `posixpath` and a WHATWG URL parser. Domains are
  ASCII only (international ones in their `xn--` form). `PathBeneath`
  protects only if the server does not follow symlinks out of the
  directory.
- Regex cost budget: a block whose patterns could take more than about
  10 ms to check is refused at compile time, and arrays checked by a string
  type get an implicit `MaxItems(20)`, so one call cannot stall the
  authorizer (biscuit holds the GIL, so a slow check delays every request
  of the process).
- Refusal reasons: a denied call now says, per failed check, which block
  refused it (`issuer grant`, `attenuation block N`, `server`), what the
  argument must be and its value, e.g. `` `email` = "x@evil.com" is not one
  bare email address in example.com ``, instead of the raw Biscuit error,
  so the model knows what to change. A call that hits the time limit is
  told to send fewer items, an ungranted tool is named.
- JSON form: the new types, and per argument its `format`, `item_format`
  and `suggested_types` (from the format, the name, then the kind, each
  with its reason). `get_unconstrained_argument_list` names sensitive
  arguments a policy leaves unconstrained.
- `ServerAuthorization(authorizer_max_time=...)` for embedded servers
  (default 20 ms, was biscuit's 1 ms).
- Constraint-aware listing (`agentdiet.resource_server.listing`):
  `tools/list` shows the token's constraints on each listed tool, so the
  model's first call fits them instead of being refused. Each constraint is
  appended to the tool's description ("Limits of this token (calls outside
  them are refused):", one `describe()` line each), and the ones with an
  exact JSON Schema form are added to a copy of its `inputSchema`
  (`required`, `maximum`, `minimum`, `const`, `enum`, `maxItems`,
  `items.enum`), never stricter than the token, so a client that validates
  arguments does not refuse a call the token allows; dates and string
  classes stay in the description. Embedded servers take
  `listing_constraint_description`, `listing_constraint_keywords` (both on)
  and `listing_constraint_description_max_length` (600). With Claude Code,
  a token requiring `limit` at most 5 now gets a first call within it.
- Which blocks the listing reads: the issuer's, and appended blocks made of
  checks only (what the compiler writes). Any other block, and any check
  the framework did not compile, is not described: the listing says "this
  token has other checks that may refuse some calls" on every tool instead.
  A block's own facts can make its checks pass (`mcp:listing(true)`), and
  Biscuit prints strings without escaping them, so a string fact can pass
  for a whole check; reading blocks whose facts look harmless would show
  limits nothing enforces. Known limit: a string value inside a check can
  still carry a fake check, so a block written to deceive can be listed
  with other constraints than it enforces. Only the token's holder can
  write one, and it changes the listing its own agents see, never a
  decision.
- `to_schema_fragment()` on every constraint type, and
  `cv.get_resource_check(uri)` / `cv.is_resource_check`: the issuer's
  audience check as a shared shape.

#### Changed

- Grant blocks carry `ad:compiler(1)`, and listings and calls require it:
  tokens issued before this change are refused, and a future fix to the
  compiler can retire tokens compiled before it.
- `forbid` is no longer offered for strings: a variant of the value
  (letter case, spaces) bypasses it. It is still parsed.
- The decompiler recognizes the audience check (`check if
  mcp:resource(...)`): a refusal on it says "the token is for another
  server", and issued tokens no longer count as having unknown checks.

### gateway

#### Added

- `authorizer_max_time_ms` (optional, default 20): the time limit of one
  authorization.
- Constraint-aware listing: `tools/list` shows the token's constraints in
  each tool's description and `inputSchema` (see framework). Settings
  `listing_constraint_description`, `listing_constraint_keywords` (both
  default `true`; both `false` gives the previous listing) and
  `listing_constraint_description_max_length` (default 600). Catalog
  listings are unchanged; calls are still validated against the server's
  own schema.

#### Changed

- Refusals carry the new reasons; embedded servers give the same text.

### issuer

#### Changed

- The consent API's `compile` returns `{"datalog", "notices"}`: notices
  name sensitive arguments (recipients, URLs, paths, names) left
  unconstrained. The dry run authorizes as the resource servers do and
  returns the reason the agent would get.
- The audience check is written with `cv.get_resource_check` (same
  Datalog), so resource servers recognize it.

### studio

#### Added

- The constraint editor offers the new types, suggested ones first and
  marked with why, with one line of help per type (a warning for
  `path_beneath`); notices are listed next to Approve; the dry run shows
  each argument's format.

### recipes

#### Changed

- ADK attenuating agent: the planner is told to use the typed constraints
  when the user limits a domain, host, directory or prefix, and
  `spawn_sub_agent` returns and logs sensitive arguments left
  unconstrained. With Gemini, asked to share a note only within
  example.com, it granted `email_in_domain` and the token refused the
  outside address.

#### Fixed

- The delegating agent's live tests, broken since embedded mode (the agent
  has no `module.login`).

### demo

#### Added

- `notes_share(note_id, email)` on the three notes servers (a `writers`
  right) and an optional `url` on notes, to try the typed constraints.
- The smoke test and the SDK client browser test check the listed limit of
  `notes_list`; a live test checks that Claude Code's first `notes_list`
  call fits it.

## 2026-11-06

### Repository

#### Added

- `demo/notes_embedded` joins the uv workspace, and pre-commit checks that
  the lockfile of `recipes/mcp_server` (outside the workspace) is in sync
  with the framework, as for the ADK recipe.

### framework

#### Added

- Embedded mode (`agentdiet.mcp_server`, extra `agentdiet[server]`): an MCP
  server built with the MCP Python SDK can now verify AgentDiet tokens and
  authorize its own calls, without a gateway, with the same answers as the
  gateway. `ServerAuthorization` gives `MCPServer` its token verifier and
  auth settings (protected resource metadata naming the issuer, 401 for
  rejected tokens), and `protect(server)` lists only the tools a token
  allows, checks each call before the tool runs (refusals come back to the
  model with the reason), and refuses other methods and clients on older
  revisions. Tool handlers read the verified token with
  `get_verified_token()`, hence its `user`, so a server can serve each user
  their own data, which a gateway with one service credential cannot.
  Tokens are refused until `protect()` ran, so a server that forgets it
  fails closed. Differences from the gateway: a 401 does not give its
  reason, and a token expiring between verification and a call is refused
  as a call.
- `agentdiet.resource_server`: the verification of a presented token and the
  authorization of its calls, shared by the gateway and embedded servers
  (`TrustedIssuer`, `verify_token`, `verify_authorization`, listed tools,
  catalog access, `get_user`, `authorize_call`).

### gateway

#### Changed

- Token verification and call authorization now come from the framework
  (`agentdiet.resource_server`); `agentdiet_gateway.authorization` and
  `IssuerConfig` are gone (`TrustedIssuer` has the same fields). Behaviour
  is unchanged: a conformance suite now sends the same requests and tokens
  to the gateway and to an embedded server and expects the same answers.

### issuer

#### Added

- `resource_servers` in the configuration: embedded servers, by server
  name, with their `resource` URI and an optional `url` where the issuer
  reads their tools with a catalog token (else `tools_file`). Clients get
  tokens for them as for gateway servers.

#### Changed

- `gateway` is now optional: at least one of `gateway` and
  `resource_servers` is required. A resource URI under the gateway's
  pattern is refused, and a gateway server named like a resource server
  gets no tokens, so a URI or name never means two servers.
- `/authorize` now answers a `resource` that names no server with
  `invalid_target` and "resource names no known server" (was "resource is
  not a server of the gateway"), since a resource can be an embedded
  server.

### demo

#### Added

- `notes_embedded` at `http://localhost:8300/mcp`: the notes tools in
  embedded mode, with notes per user, listed by the issuer under
  `resource_servers`; `smoke_test.py --server notes_embedded` checks it end
  to end.

### recipes

#### Added

- `mcp_server`: a to-do MCP server with one list per user, in embedded
  mode, with its tests.

#### Changed

- The ADK agents now read the server's name from their root token (the
  `right(server, tool)` facts of its authority block) instead of the URL's
  `<server>` segment, so they also work with a server in embedded mode,
  whose URL carries no name. The delegating agent checks `subagents.json`
  against that name on its first delegation instead of at import.

## 2026-11-05

### gateway

#### Changed

- A lost connection to a server is now logged as one warning line, with
  the traceback at DEBUG only, so reconnections no longer flood the logs.

### demo

#### Added

- `notes_2025`: the notes server on protocol revision 2025-11-25 (`mcp`
  1.30, stateful), behind the gateway at `/notes_2025/mcp`, to try the
  gateway with an older server; `smoke_test.py --server notes_2025` checks
  it end to end. It stays outside the uv workspace (its `mcp` 1.x pin
  conflicts with the gateway's 2.x) and has its own lockfile.

## 2026-11-04

### gateway

#### Added

- The gateway now fronts MCP servers on revisions before 2026-07-28
  (2025-03-26, 2025-06-18, 2025-11-25, Streamable HTTP), with no change to
  them, so the many servers that have not moved yet can be used. Agents
  keep speaking 2026-07-28 to the gateway, and authorization does not
  change: same tokens, checks and tool lists.
  - `protocol_versions` per server lists the revisions accepted from it.
    The default (`["2026-07-28"]`) makes an older server fail the startup:
    a server is never downgraded silently. Mixing 2026-07-28 with older
    revisions, `2024-11-05` (HTTP+SSE) and unknown values are refused.
  - a control connection per older server (`initialize`, tool list, change
    notifications, ping) carries no agent request.
  - calls run in agent sessions that the gateway opens itself. By default
    each token has its own session (`session: "per_token"`), keyed by its
    revocation ids, so two users, or an agent and its attenuated sub-agent,
    never act on each other's server-side state, which the checks of a
    token do not cover; `"shared"` is an opt-in for servers that keep no
    state per session. Sessions close when their token expires or after
    `session_idle_seconds` idle, and are bounded per server
    (`max_sessions`, 503 beyond) and per user (`max_sessions_per_user`,
    the user's least recently used one is closed). A session the server
    dropped is opened again once.
  - each request is translated (gateway request id, no 2026-07-28 envelope
    or `Mcp-*` headers) and only its own response is relayed. Requests that
    the server sends to the client (sampling, elicitation, roots) are
    answered by the gateway, never relayed; a closed agent request sends
    `notifications/cancelled`.

### framework

#### Added

- `agentdiet.sessions.get_session_key(token)`: a key from the revocation
  ids of a token's blocks, so that a gateway can keep one server session
  per token, and an attenuated token gets its own.

## 2026-11-03

### Repository

#### Added

- The six repositories (framework, gateway, issuer, studio, recipes, demo)
  now live in this one, each imported with its history; the former
  repositories are archived.
- The Python projects (framework, gateway, issuer, demo notes server) now
  form one uv workspace with one `uv.lock` and one virtual environment, so
  they always run against the same dependency versions. Recipes stay
  outside it.
- Pull requests now start from a template (`.github/pull_request_template.md`)
  that asks for changes per subproject, breaking changes and new
  dependencies.
- pre-commit hooks now catch formatting slips, syntax errors in YAML / TOML /
  JSON, merge markers, large files, private keys and secrets (gitleaks), ruff
  findings and stale lockfiles before a commit; the framework, gateway and
  issuer tests and the Studio checks run before a push.
- `git blame` now skips the folder rename and the bulk import sorting.

#### Changed

- Subproject folders no longer carry the `ad_` prefix (`ad_gateway` →
  `gateway`, …).

### framework

#### Fixed

- Date-times with a non-UTC offset now work, as call arguments and as
  `DateRange` bounds. They are converted to the same instant in UTC; before,
  biscuit_auth rejected them, so such calls were denied and such caveats
  could not be compiled.
- `DateRange` bounds with sub-second precision are now rejected when the
  caveat is compiled, instead of being truncated to whole seconds, which
  loosened `after` bounds. This follows the "no silent rounding" rule of
  numeric bounds.

#### Security

- An object or array sent where a constraint expects a scalar now denies.
  Before, optional constraints (`required=False`) and `Forbid` only looked
  at a value at exactly the constrained path, so `{"amount": [20]}` passed
  "amount, if present, is at most 10", and `{"limit": []}` passed a lower
  bound that a lenient tool may read as 0. The projection now adds an
  `mcp:arg_container(path, kind)` fact per object or array, and compiled
  caveats reject containers at their path. `AllItemsIn` likewise denies an
  object in place of its array, and arrays or objects as items.
- Constraints on untyped paths, or on paths that also allow `object` /
  `array` (e.g. `string | string[]`), are now refused at compile time.
  What such a constraint means for a container there was undefined; Studio
  already left these paths out.

### recipes

#### Added

- The three ADK agents now have live tests against the running demo with a
  real Gemini model. They check that the gateway enforces each token and that
  every sub-agent token is the root token plus the blocks due. They are
  marked `live` and deselected by default.

## 2026-11-02

### gateway

#### Security

- Non-tool methods of a passthrough server (resources, prompts, …) are now
  forwarded only for tokens that list at least one tool of that server; other
  tokens get 404 with -32601. Before, a valid signature was enough, so a token
  issued for another server, a token whose caveats removed every tool, or a
  catalog token could read the server's resources and prompts.

### issuer

#### Security

- Anonymous visitors can no longer exhaust the issuer's memory or load the
  gateway through `/authorize`: at most 1000 requests may wait for a login
  (503 beyond), and the gateway's answers are cached for 60 s. A flood can
  still hold off new authorizations for up to 10 minutes.

### recipes

#### Changed

- The project is renamed from practices to recipes.

## 2026-10-30

### framework

#### Added

- Arguments typed by Pydantic as optional (`int | None`) or as nested models
  (`$ref` into `$defs`) can now be constrained and are offered to UIs;
  before, they counted as untyped. `tool_schema.normalize_schema` inlines
  local references and turns nullable unions into nullable types; real
  unions (`int | str`), external and recursive references stay untyped.
- An explicit `null` for a constrained argument now denies the call.

### gateway

#### Added

- Standard MCP clients now find the issuer by themselves: each server
  publishes OAuth protected resource metadata (RFC 9728) at
  `/.well-known/oauth-protected-resource/<server>/mcp`, and every 401 of an
  MCP endpoint points to it in `WWW-Authenticate`.
- Browser-based clients such as MCP Inspector can now read that metadata:
  it allows any origin (CORS, no credentials). MCP endpoints still refuse
  requests with an `Origin` header.

#### Changed

- **Breaking**: configs must now set `authorization_server`, the issuer
  identifier named in the metadata.

#### Fixed

- The gateway now reconnects to a server that dropped its connection, after
  5 s, and keeps serving the last known tools meanwhile. Before, one server
  restarting closed the connections to every server, and calls got 502 until
  the gateway was restarted.

### issuer

#### Added

- The issuer now serves the consent page (the built Studio) at `/consent`,
  from `AD_ISSUER_STUDIO_DIR`.
- MCP clients with an https client id no longer need to be registered: the
  issuer fetches, validates and caches their Client ID Metadata Document
  (CIMD). The fetch only reaches public addresses, with size and time limits,
  so client ids can't be used to probe the internal network. Pre-registered
  clients take precedence. New dependency: `httpcore`.
- Browser-based clients such as MCP Inspector can now run the OAuth flow:
  the metadata, `/jwks.json` and `/token` allow any origin (CORS, no
  credentials). The consent API and the login stay same-origin.
- `README.md`.

### studio

#### Changed

- Studio is now the issuer's consent page: the user sees which client asks
  for a token on which server, narrows the tools, constraints and lifetime
  (up to the operator's maximum), previews and dry-runs the result, then
  approves or denies.
- The consent header now names the host the authorization goes back to. For
  a client the operator did not register, it also names the metadata
  document's host and warns when the redirect goes to a local address, which
  any local program can claim.
- Approval is now refused while a constraint form holds values that were
  not added, so the user can't approve less than they think.

#### Removed

- Studio no longer signs or attenuates tokens: its backend, token tab and
  grant mode are gone. Their features moved to the issuer or were dropped.

### recipes

#### Changed

- The ADK agents now get their gateway token through the standard MCP
  authorization flow (sign-in and consent in the browser) and the issuer key
  from its JWKS. **Breaking**: `AD_BISCUIT_TOKEN` and `AD_ISSUER_PUBLIC_KEY`
  are no longer read.

### demo

#### Added

- The whole flow now runs with one `docker compose up`: Keycloak as identity
  provider (users alice and bob), the issuer with its consent page, the
  gateway, and a small notes MCP server that only accepts the gateway. Every
  secret is a made-up public value.
- `README.md` with component and token flow diagrams, and how to get a token
  by hand or with standard MCP clients.
- `scripts/smoke_test.py` now checks the running demo end to end, from
  discovery to allowed, refused and unapproved calls.
- MCP Inspector can now connect with the pre-registered client id
  `inspector`.

## 2026-10-29

### framework

#### Added

- Authorizers can now ask whether a tool is allowed whatever its arguments,
  to filter `tools/list`: `tool_schema.authorize_listing`. Caveat blocks hide
  the tools they remove; argument constraints don't hide a tool.
- Authorizers can now tell an expired token from a denied call, to answer
  401 instead of 403: `caveats.is_expiry_check` and
  `tool_schema.get_failed_check_list`. The result only chooses the error
  reported and never allows a call.
- Tokens can now name who they were issued to:
  `compile_grant_block(..., user=...)` adds `user(<user>)` to the authority
  block.

### gateway

#### Added

- Expired tokens now get 401 `invalid_token` on every method, also when the
  expiry comes from a delegated block, so clients know to get a new token.
- `tools/list` now shows only the tools the token allows, and a call to a
  hidden tool gets JSON-RPC -32602.
- Tokens can now be bound to one server: authorizations include the server's
  URI, `mcp:resource("<public_base_url>/<server>/mcp")`.
- Each `tools/call` decision is now logged with the user, server, tool and
  outcome.

#### Changed

- **Breaking**: configs must now set `public_base_url`, and only issuers
  flagged `"catalog": true` can sign catalog tokens; others get 403 on
  `GET /servers`.
- The `config` module is renamed `config_loader`.

### issuer

#### Added

- The issuer is the new root of authority, deployed beside the gateway. It
  holds the Ed25519 signing keys and publishes them at `/jwks.json`, reads
  tool schemas through the gateway, grants rights by IdP group, and issues
  tokens made of the user's rights (bound to one server, with an expiry) plus
  a caveat block with the user's choices. Each issued token is logged.
- MCP clients can now get a token through OAuth 2.1: authorization code with
  PKCE, `resource` naming the gateway server, loopback redirects for local
  clients.
- Users now sign in at the operator's identity provider (OpenID Connect);
  their groups decide their rights. New required config key
  `session_secret_env`.
- The consent page now has an API to show the request, compile, dry-run,
  approve or deny. It accepts only same-origin requests of the signed-in
  user with a CSRF token.

## 2026-10-26

### framework

#### Added

- Typed policy models (`agentdiet.caveats.policy_models`, `models` extra)
  let APIs and LLM agents validate policies they receive and expose them as
  a JSON schema; moved from Studio.
- `README.md`.

### gateway

#### Added

- The MCP gateway: the only entry point of one or several MCP servers. It
  verifies Biscuit tokens against the configured issuers' keys, authorizes
  each `tools/call` against the token's rights and caveats, and forwards
  allowed calls with its own credentials; tokens never reach the servers,
  which need no change. Example config included.
- Token bearers can now list the servers and their tools through
  `GET /servers` and `server/discover`.

### studio

#### Added

- Studio now reads its signing key from a local config file, and the tools
  through the gateway.

#### Removed

- The static bearer token for MCP servers: Studio now goes through the
  gateway.
- The policy models, moved to the framework.

### recipes

#### Added

- Google ADK recipe with three agents:
  - an agent calling the gateway's tools, with the Biscuit token only on the
    HTTP transport;
  - an agent delegating to sub-agents with pre-configured attenuation;
  - an agent where the model writes the policies that narrow its
    sub-agents' tokens.

## 2026-10-23

### studio

#### Added

- Tools can now come from live MCP servers, not only from a JSON file.

## 2026-10-22

### framework

#### Security

- A numeric constraint on an argument whose schema has no `integer` or
  `number` type now fails to compile. Before, `Forbid(["x"], 5)` on an
  untyped argument let `5.0` through.

## 2026-10-16

### framework

#### Added

- Authorizers can now check an MCP `tools/call` against a Biscuit token:
  `tool_schema` turns the call into facts (server, tool, time, one fact per
  argument value, typed by the tool's `inputSchema`) and `authorize_call`
  allows it only when the token grants the tool and every check passes.
  Numbers become integers in millionths, since Biscuit has no floats; values
  that can't be converted exactly are refused instead of rounded.
- Caveats can now be written as typed constraints instead of Datalog:
  `Equals`, `OneOf`, `AtMost`, `AtLeast`, `Between`, `DateRange`,
  `AllItemsIn`, `Forbid`, scoped to one tool by `ToolPolicy`, with an
  optional expiry. `compile_caveat_block` turns them into an attenuation
  block (no private key needed), `compile_grant_block` into a token's
  authority block. Bounds are written in real units, and constraints that
  can't apply to the tool's schema fail to compile.
- Clients in any language can now send policies as JSON
  (`caveats.json_form`), and UIs can ask which constraints make sense for
  each argument (`get_argument_list`).
- An example script and tests.

#### Notes

- The caveat model works around Datalog behaviours found while testing:
  variables can't appear inside array terms, `check if` passes when one list
  item matches, and `check all` fails when nothing matches (optional
  constraints and `AllItemsIn` compile to `reject if`, which stays
  fail-closed).
- Not yet supported: path arguments (`starts_with` alone can be bypassed
  with `..`), OR across arguments, cumulative budgets.

### studio

#### Added

- Studio, a web app to issue Biscuit tokens: pick tools from a catalog, add
  constraints, dry-run a call, then sign a token or an attenuation block.

[Unreleased]: https://github.com/Mcqscan/leastward/compare/v0.10.1...HEAD
[0.10.1]: https://github.com/Mcqscan/leastward/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/Mcqscan/leastward/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/Mcqscan/leastward/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/Mcqscan/leastward/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/Mcqscan/leastward/compare/v0.7.8...v0.8.0
[0.7.8]: https://github.com/Mcqscan/leastward/releases/tag/v0.7.8
