# leastward

Fine-grained authorization for AI agent tool calls, built on
[Biscuit](https://www.biscuitsec.org/) tokens.

An agent gets a token that says which MCP (Model Context Protocol) tools it may
call and with which arguments, e.g. "`query_orders` on `orders.b.com`, only for
`status` in {open, shipped}, `amount` at most 100". Anyone holding the token can
narrow it further (attenuate) without a private key. The MCP server or a gateway
checks each `tools/call` against the token before running it.

## How it works

This package is the Python binding of the reference implementation of the
[Leastward profile](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md), the Rust core
([rust/leastward](https://github.com/Mcqscan/leastward/tree/main/rust/leastward), on the `biscuit-auth` crate). The
profile specifies all of the following so that implementations in other
languages accept and refuse the same calls; the core and this package pass
the profile's vectors (`cargo test`, `tests/test_vectors.py`).

1. **Projection.** A `tools/call` is turned into Datalog facts, typed by the
   tool's `inputSchema` (profile, chapters 3 and 4):

   ```datalog
   mcp:server("orders.b.com");
   mcp:tool("query_orders");
   time(2026-10-26T09:20:19Z);
   mcp:arg(["customer"], "alice");
   mcp:arg(["since"], 2026-01-01T00:00:00Z);
   mcp:arg(["min_total"], 12500000);          // 12.5, in millionths
   mcp:arg(["status_list", 0], "open");
   mcp:arg_container(["status_list"], "array");
   mcp:arg(["note"], null);
   ```

   A value whose JSON type the schema does not allow (a string under
   `integer`, an object where a string is typed) is refused before any
   check runs.

2. **Caveats.** Constraints are written in Python (or JSON) and compiled into
   Biscuit checks over these facts, either in the token's first block (issuer)
   or in an appended block (any holder) (chapters 5 and 6).

3. **Authorization.** The server adds the projected facts and its policies to a
   Biscuit authorizer. The default policy allows a call when the token holds
   `right(server, tool)` and every check of every block passes; anything else
   is denied (chapter 7). Refusals and listings describe the token to the
   agent by reading its blocks back (chapter 8).

## Install

Requires Python 3.11+. Wheels are published for Linux (x86_64 and aarch64,
glibc and musl), macOS (arm64 and x86_64) and Windows (x86_64):

```bash
pip install leastward
```

Extras: `leastward[server]` (embedded mode for MCP SDK servers: `mcp`,
`jsonschema`) and `leastward[client]` (the holder helpers of
`leastward.holder`: `mcp`, `httpx2`).

From the repository's sources, a Rust toolchain
([rustup](https://rustup.rs/)) builds the native module:

```bash
uv sync
```

`uv sync` builds the native module (`leastward._core`) with maturin, and
builds it again when the Rust sources change.

Biscuit tokens, keys and builders are in `leastward.biscuit`, under the
names of biscuit-python (`Biscuit`, `KeyPair`, `BiscuitBuilder`,
`AuthorizationError`, ...), with the methods this package and its callers
use.

Each subpackage exports the public names of its main module, e.g.
`from leastward.resource_server import TrustedIssuer`; the modules inside
(`leastward.resource_server.resource_server`) stay importable.

A defect of the native module (a Rust panic) raises `leastward.InternalError`,
an `Exception`, from any call: `except Exception` handlers that deny on any
error deny on it too.

## Usage

### Issuer: grant tools

```python
from decimal import Decimal
from leastward.caveats import caveats as cv

policy_list = [
    cv.ToolPolicy(server="orders.b.com", tool="query_orders", constraints=[
        cv.OneOf(path=["status"], values=["open", "shipped"]),
        cv.AtMost(path=["amount"], max=Decimal("100")),
        cv.AtMost(path=["limit"], max=100, required=False),
    ]),
    cv.ToolPolicy(server="orders.b.com", tool="delete_orders", constraints=[
        cv.Equals(path=["customer"], value="alice"),
    ]),
]
# inputSchema of each tool, from the server's tools/list
schema_by_tool_dict = {
    ("orders.b.com", "query_orders"): query_schema,
    ("orders.b.com", "delete_orders"): delete_schema,
}

token = cv.compile_grant_block(policy_list, schema_by_tool_dict,
                               expires_at=expiry).build(root_private_key)
```

### Holder: restrict an existing token

```python
block = cv.compile_caveat_block(
    [cv.ToolPolicy(server="orders.b.com", tool="query_orders",
                   constraints=[cv.AtMost(path=["amount"], max=20)])],
    schema_by_tool_dict,
    block_index=token.block_count(),
)
token = token.append(block)
```

A caveat block also denies every tool it does not list. A block can only
restrict: it never widens what earlier blocks allow. `block_index` is the
index the block will have in the token: a budget's declaration states it, so
the compiler refuses a block with a budget without it (code `block_index`).
`audit.append_caveat_block`, `narrow_to` and `narrow_by` pass it.

### Holder: get a server's token and narrow it for sub-agents

`leastward.holder` (extra `leastward[client]`) does the holder's work for an
agent harness, without an agent framework: get the token of one MCP server
(behind a gateway or embedded) through the MCP authorization flow, verify it
with the issuer's keys, and append caveat blocks for sub-agents.

```python
from leastward.holder import TokenAttenuator, login_from_env

# LW_GATEWAY_URL (the server's MCP URL), LW_OAUTH_CLIENT_ID (a client
# pre-registered at the issuer), LW_OAUTH_REDIRECT_URI (loopback, optional)
login = login_from_env()
attenuator = TokenAttenuator(login)            # emitter=audit.Emitter(...)

root = await attenuator.get_root_token()       # browser sign-in on first use
policy_list = await attenuator.parse_policy_models(
    [{"tool": "notes_get", "constraints": [{"type": "one_of", "path": ["note_id"],
                                            "values": ["n1"]}]}])
child = await attenuator.attenuate(root, policy_list, agent="reader")
```

- `GatewayLogin` runs the flow once and keeps the token in
  `~/.cache/leastward/tokens/` (mode 0600) until a minute before it
  expires; `get_access_token()` returns its text, for the `Authorization`
  header of the agent's MCP client.
- the root token is verified with the keys of the issuer's JWKS, found
  through the server's protected resource metadata. The server it is for is
  read from its `right(server, tool)` facts (`get_server_name`).
- the tools' input schemas are fetched from the server with the root token,
  once (`fetch_tool_list`).
- `parse_policy_models` takes policies without `server`
  (`ToolConstraints`, or dicts as a model writes them) and raises a
  `ValueError` with a short message the model can act on.
- `attenuate` emits a `block_appended` audit event naming the agent.
- `get_unconstrained_argument_list(policy_list)` names the
  sensitive-looking arguments the policies leave free.

### Token text: compressed or plain

A token travels as text in one of two forms: plain (`token.to_base64()`) or
compressed, `leastward-deflate-2.` and the base64 of a raw DEFLATE stream
compressed with a dictionary that ships with the profile. Compressed tokens
are about a third of the size of plain ones on small grants, and a fifth to
a half on large ones (about 140 tools of real schemas fit the usual
8190-byte header line, against about 28 plain). Hand tokens out compressed;
read either form.

```python
from leastward.biscuit import Biscuit
from leastward import compression

text = compression.compress_token(token)           # "leastward-deflate-2.…"
token = Biscuit.from_bytes(compression.decompress_token(text),
                           root_public_key)        # either form; verifies
```

`decompress_token` raises `compression.TokenCompressionError` (a
`ValueError`) for an unknown version, bad base64, a corrupt stream, or a
stream that decompresses past 128 KiB. `rs.verify_token` reads both forms, and
refuses a plain token past 128 KiB as malformed too.

### Server: authorize a call

```python
from leastward.biscuit import Biscuit
from leastward.tool_schema import tool_schema as ts

token = Biscuit.from_base64(token_b64, root_public_key)  # verifies signature
# or, for a token in either text form:
# token = Biscuit.from_bytes(compression.decompress_token(text), root_public_key)
ts.authorize_call(token, "orders.b.com", "query_orders",
                  arguments_dict,      # params.arguments of the JSON-RPC call
                  input_schema_dict)   # the tool's inputSchema
```

`authorize_call` raises `leastward.biscuit.AuthorizationError` on deny. Its
defaults are what a conformant authorizer does: besides the call's arguments
it adds `mcp:projection(ts.PROJECTION_VERSION)` (compiled blocks check it,
so an authorizer older than a token denies), `mcp:schema(server, tool,
hash)` (tokens are bound to the tool's schema, see below) and the compiler
check (`ts.get_compiler_check()`: the token's authority block must carry
`lw:compiler` of at least `ts.MIN_COMPILER_VERSION`). It can also
raise `ValueError` / `TypeError` for arguments that can't be projected: treat
any exception as deny. Key selection and revocation checks are the caller's
job.

Optional arguments:

- `extra_fact_list`: server-side facts, e.g. a `spent(...)` total from a
  ledger, for checks that need state the token can't carry.
- `extra_check_list`: more server-side checks.
- `min_compiler_version`: the oldest compiler version accepted, default
  `ts.MIN_COMPILER_VERSION`.
- `max_time`: time limit of the authorization (`timedelta`), default
  `ts.AUTHORIZER_MAX_TIME` (200 ms). The authorization runs without the
  GIL, so other threads go on meanwhile. It also stops after 100,000
  Datalog steps, whatever the time (profile section 7.5).

To inspect the generated Datalog without authorizing:

```python
fact_list = ts.get_fact_list(server, tool, arguments_dict, input_schema_dict)
print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))
```

Runnable end-to-end example: `uv run python examples/tool_schema_demo.py`.

### Resource server: verify a presented token

`leastward.resource_server` does what the gateway and embedded MCP servers do
with the token of a request, on top of `tool_schema`: key selection by
`root_key_id`, issuer trusted for the server, expiry, listed tools, catalog
access, the token's `user`, and call authorization bound to the endpoint's URI.

```python
from leastward.resource_server import resource_server as rs

issuer_by_key_id_dict = {1: rs.TrustedIssuer("issuer", 1, root_public_key,
                                             frozenset({"orders"}))}
token, issuer = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")
uri = "https://mcp.example/orders/mcp"
rs.get_listed_tool_set(token, "orders", schema_by_tool_name_dict, uri)  # for tools/list
rs.is_tool_listed(token, "orders", "query_orders", input_schema_dict,
                  uri)                                          # before a call
rs.authorize_call(token, "orders", "query_orders", arguments_dict,
                  input_schema_dict, uri)                       # CallDeniedError
rs.get_user(token)                                              # "alice"
```

`verify_token` raises `TokenError` (answer 401), and so do listings and calls
once the token expired. A token holding a rule, an expression of more than
`rs.MAX_EXPRESSION_OPS` (128) operations, closure bodies included, or more
than `rs.MAX_TOKEN_SYMBOLS` (4,096) symbols over its blocks is refused before
any of its checks is evaluated (`rs.TOO_COSTLY_TEXT`, class `too_costly`); the
compiler writes no rule, expressions of at most 23 operations, and about 2,100
symbols for a grant of 2048 tools. `verify_authorization` reads
the token from the request's `Authorization` headers first
(`MissingTokenError` without one).

Verification reads every block back, which takes milliseconds on grants of
many tools. A server that sees the same token on many requests passes a
`TokenCache` to both functions:

```python
from leastward.resource_server import TokenCache

cache = TokenCache()               # max_size=DEFAULT_TOKEN_CACHE_SIZE, 4 MiB
token, issuer = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                                cache=cache)
```

A token verified before, for the same server name, resource URI and trusted
issuers, is returned once its expiry is compared with the time, without
verifying it again; a token verified there is stored. Listings and calls
authorize as without a cache. Entries are keyed by the SHA-256 digest of the
token's text; the cache holds at most `max_size` bytes of tokens, counted
decompressed, the least recently used dropped first. A verified token takes
about 17 times its decompressed size in memory (biscuit-auth keeps the
serialized blocks and their parsed Datalog), so the default 4 MiB is about
70 MiB: some 4,900 tokens of one tool, or 40 of 256 tools. A hit costs a few
microseconds on a compressed token, against 0.3 to 25 ms for a verification
(`benchmarks/overhead`). Refused tokens are never
stored. Another issuer dictionary empties the cache: replace the dictionary,
do not change it in place (or call `cache.clear()`). The gateway, the
embedded server and the functions mode keep one each, on by default.
Validating arguments against the `inputSchema` is optional: the projection
checks their JSON types itself (profile, section 4.2).

Listings and calls also require the compiler version the issuer writes in
its blocks (`lw:compiler`, checked by `ts.get_compiler_check()`): tokens
without it, or older than `ts.MIN_COMPILER_VERSION`, are refused. Raising
the minimum after a compiler fix retires the tokens compiled before it.
`get_listed_tool_set`, `is_tool_listed`, `may_use_passthrough` and
`authorize_call` take an optional `max_time`.

Tokens are bound to the tools' schemas: every compiled block has one binding
check, `check if mcp:schema(S1, T1, H1) or mcp:schema(S2, T2, H2) or ...`,
one alternative per tool policy, and the authorizer adds `mcp:schema(server,
tool, hash)` for the called tool from its current `inputSchema`
(`ts.get_schema_hash`, 16 bytes over `ts.get_argument_summary`: the argument
paths with their types and `format`). The same check denies the tools a
block does not name. Once an argument is
added, removed, retyped or its `format` changes, calls and listings of the
tool deny until the token is reissued; descriptions, `enum`, `required` and
bounds can change freely. `is_tool_listed` tells a call to such a tool from
an unknown one: its `CallDeniedError` says the schema changed and to get a
new token (profile, sections 3.5, 3.6 and 7.4).

`CallDeniedError` carries a reason for the model, one line per failed check,
naming its block and what the argument must be:

```text
attenuation block 1: `email` = "x@evil.com" is not one bare email address in
example.com; send one bare address per item or argument, e.g. name@example.com
```

Checks the framework compiles are recognized (`leastward.caveats.decompiler`);
others are quoted as Datalog. Values are quoted (80 characters at most), the
reason is capped at 300 characters, and the raw Biscuit error is logged at
DEBUG. A call that reaches the time or step limit is told to send fewer items. The
error also says why in fields: `cause` (`checks`, `unprojectable`, ...) and
`failed_check_list` (origin, type, path and message of each failed check).
The texts are the profile's, byte for byte (section 8.4).

`rs.decide_call` takes the whole decision as a gateway does: whether the
token lists the tool (else `unknown_tool`, or `schema_changed`), an optional
validation of yours, then `authorize_call`. Its `CallDecision` is what an
audit event records (below). A server that keeps a budget ledger passes
`has_ledger=True`: an allowed call then carries the budgets it spends
(`budget_entry_list`, each with its ledger `key`, `amount` and `limit`),
which the server spends all or none before the tool runs; for the first
entry whose limit would be passed, `rs.get_budget_denial(entry, spent)` is
the refusal (cause `budget`). `leastward.budgets` does these steps (see
"Budget ledgers" below).

`leastward.resource_server.listing` shows the token's constraints in a
listing, so the model's first call fits them:

```python
from leastward.resource_server import listing

tool_list = listing.annotate_tool_list(token, "orders", listed_tool_list)
# description=True, keywords=True, description_max_length=600
```

Each listed tool gets its constraints appended to its description
(`cv.describe`, under "Limits of this token (calls outside them are
refused):") and JSON Schema keywords in a copy of its `inputSchema`
(`cv.to_schema_fragment`), never stricter than the token: `required`,
`maximum`, `minimum`, `const`, `enum`, `maxItems`, `items.enum`, only where
the argument is reached through plain `properties`; several blocks and the
server's own keywords are intersected. Constraints come from the checks the
compiler writes, in the authority block and in appended blocks made of checks
only. Other checks are not shown; a token with any gets "this token has other
checks that may refuse some calls" on every tool. The listing informs only;
its rules are in section 8.5 of the profile.

### Embedded mode: an MCP SDK server without a gateway

`leastward.mcp_server` (extra `leastward[server]`) makes an `MCPServer` of the
MCP Python SDK its own resource server, with the gateway's behaviour: protected
resource metadata naming the issuer, 401 for rejected tokens, `tools/list`
limited to the tools the token allows (with its constraints shown, see
above), calls checked before the tool runs
(refusals as `isError` results with the reason), other methods refused. Tool
handlers get the verified token, hence the user to serve data for.

```python
from leastward.mcp_server import ServerAuthorization, get_verified_token
from leastward.resource_server import TrustedIssuer
from mcp.server.mcpserver import MCPServer

authorization = ServerAuthorization(
    "notes",                       # server name the issuer grants tools under
    "https://notes.example/mcp",   # canonical URI of the endpoint
    "https://issuer.example",      # authorization server, in the metadata
    {1: TrustedIssuer("issuer", 1, issuer_public_key, frozenset({"notes"}))})
    # authorizer_max_time=timedelta(...): optional, default 200 ms
    # listing_constraint_description, listing_constraint_keywords (True),
    # listing_constraint_description_max_length (600): constraint-aware listing
    # audit_sink, audit_arguments, audit_fail_closed: audit events, see below
    # ledger=SqliteLedger(...): budgets, see "Budget ledgers"; None refuses
    # budgeted tools. ledger_cleanup_interval=timedelta(hours=1)
    # token_cache=True, token_cache_size=4 MiB: verified tokens, see
    # "Resource server: verify a presented token"
mcp = MCPServer("notes", token_verifier=authorization.token_verifier,
                auth=authorization.auth_settings)
authorization.protect(mcp)         # tokens are rejected until then

@mcp.tool()
def list_notes() -> list[str]:
    return notes_of(get_verified_token().user)

app = mcp.streamable_http_app()    # endpoint path must match the URI's: /mcp
```

With a `ledger`, a call spends its budgets before the tool runs (an SQLite
or other store in a worker thread, off the event loop); an exhausted budget is
an `isError` result with the totals. The first call an interval after the
last deletion starts the ledger's `delete_expired` in a worker thread.

The server keeps a copy of the trusted issuers; assigning
`authorization.issuer_by_key_id_dict` replaces them and empties its token
cache.

Clients on protocol revisions before 2026-07-28 are refused, as by the
gateway. Unlike the gateway, a rejected token's 401 does not say why (the SDK
answers them all alike).

### Plain Python functions: no MCP

`leastward.functions` makes a Python function a tool of the profile, without
MCP, a gateway or a server: tokens grant it, holders narrow it, and each call is
authorized before the function's body runs.

```python
from leastward.biscuit import KeyPair
from leastward.functions import ward, grant, narrow_by, narrow_to, using

@ward()                               # namespace "python:<package>", name "<module>.transfer"
def transfer(amount: int = 100): ...

@ward()
def get_balance(account: str): ...

key_pair = KeyPair()
token = grant(transfer.arg("amount").at_most(10),
              get_balance,            # no constraints
              private_key=key_pair.private_key)

token = narrow_by(token, transfer.arg("amount").at_most(5))   # every function kept
only_balance = narrow_to(token, get_balance)                  # transfer dropped
only_small = narrow_to(token, transfer.arg("amount").at_most(2))   # get_balance dropped

with using(token):
    transfer(amount=3)                # runs
    transfer(amount=7)                # CallDeniedError: `amount` = 7 is not at most 5
    transfer()                        # CallDeniedError: checked as amount = 100
transfer.call(token, amount=3)        # the same check, without `using`
transfer(amount=3)                    # MissingTokenError: no token
```

- **Names.** The name is the function's module and `__qualname__`; a function
  of `__main__` takes the name its module has once imported (`python -m`, or
  the file's stem); without a module (REPL, `python -c`, notebooks), the name
  is the `__qualname__` alone, in namespace `python`. `@ward(namespace=..., name=...)` sets them. Both are
  written in tokens, as the server and the tool of the profile: renaming or
  moving a function retires the tokens that grant it.
  Another function under a taken name raises `RegistryError`.
- **Schema.** Built by pydantic from the signature; `*args` and `**kwargs` are
  refused. It differs from the MCP SDK's schema of the same function, so a
  token for one does not authorize the other.
- **Checks.** Defaults are filled in before the check, so the token checks the
  values the function receives. Refusals carry the gateway's reasons.
  `CallDeniedError`, `TokenError` and `MissingTokenError` are importable from
  `leastward.functions`.
- **Without a token.** A call raises `MissingTokenError`, unless the function
  is declared `@ward(token_required=False)`, which then runs unchecked.
- **`grant` and `narrow_to`** take policies (`transfer.allow(...)`),
  constraints, which allow their function, and decorated functions, allowed
  without constraints; `narrow_to` keeps only the functions it names. The
  constraints of a function join its policy, if one is given. Neither this
  merging nor the order of the arguments changes what the token allows.
- **`narrow_by`** needs every function the token grants registered in the
  process (`RegistryError` otherwise), since a caveat block drops the functions
  it does not list.
- **`async def`** functions are checked when awaited.
- **Audit.** Each checked call emits `call_decided` before the body runs (an
  expired token `token_rejected`, unreadable arguments `request_rejected`),
  and `narrow_to` / `narrow_by` emit `block_appended`, with the namespace as
  the server and resource. `set_audit(name, sink=..., copy_arguments=...,
  fail_closed=...)` chooses where they go, for the process; by default they
  go to the `leastward.audit` logger (see "Audit events" below). `grant`
  emits no `token_issued`, the OAuth issuer's event: later events name the
  token by its revocation ids.
- **Methods.** `self` is left out of the schema and of the check: a token for
  `Account.transfer` allows it on every instance, so an object the token must
  restrict has to be an argument. `@staticmethod` goes over `@ward()`;
  `@classmethod` is not supported.
- **Budgets.** `transfer.arg("amount").total_at_most(500)` and
  `transfer.max_calls(3)` limit a function across calls. The totals are kept
  by the ledger of `set_ledger(ledger)`, for the process (see "Budget
  ledgers" below); without one, budgeted functions are refused. A call
  spends its budgets before the body runs, and a refusal has cause
  `budget`.

  ```python
  from leastward.budgets import InMemoryLedger
  from leastward.functions import set_ledger

  set_ledger(InMemoryLedger())
  token = grant(transfer.allow(transfer.arg("amount").total_at_most(500)),
                private_key=key_pair.private_key)
  ```
- **Trusted issuers.** `using` and `call` accept any token, one signed in the
  process with a key of its own as well. When the private key stays in a
  service of its own, `set_trusted_issuers` makes every call verify the
  token's signature first, as a resource server does (see "Resource server:
  verify a presented token"), with the public keys only:

  ```python
  from leastward.compression import compress_token
  from leastward.functions import set_trusted_issuers
  from leastward.resource_server import TrustedIssuer

  # the service holding the private key
  token_text = compress_token(grant(transfer.allow(), private_key=private_key,
                                    root_key_id=1))

  # the process calling the functions, at startup
  set_trusted_issuers([TrustedIssuer("billing", 1, public_key,
                                     frozenset({transfer.namespace}))])
  with using(token_text):            # the text, or a token object
      transfer(amount=3)             # TokenError if `billing` did not sign it
  ```

  - `root_key_id` selects the issuer's key; a token without one (`grant`'s
    default) is verified by the issuer with `root_key_id=None`.
  - An issuer must list the function's namespace in its `server_set`.
  - A text verified before is found in a process-wide token cache and has
    only its expiry checked (`set_token_cache(enabled=True, size=...)`, on
    by default at 4 MiB; see "Resource server: verify a presented token");
    `set_trusted_issuers` empties it. A token's text without trusted
    issuers raises `TypeError`.
  - This keeps out tokens of untrusted signers, not code running in the
    process: that code can call `set_trusted_issuers` itself, or the
    function's body (`transfer.function`).
- **Agent frameworks.** Decorated functions are given to an agent framework
  as ordinary tools, code mode runtimes included, where the model writes a
  program that calls them: the host binds the token (`using(token)` around
  the run, or `call(token, ...)` in a wrapper), outside the program's
  sandbox, and each call the program makes is checked. See
  [integrations/README.md](https://github.com/Mcqscan/leastward/blob/main/integrations/README.md).

### Budget ledgers

A budget's limit is in the token (`TotalAtMost`, `MaxCalls`, see
"Constraints"); its running total is kept by whoever checks the calls, in a
ledger. `leastward.budgets` has the interface, two stores, and the helper
that decides a call, spends its budgets and emits its audit event:

```python
from leastward.budgets import InMemoryLedger, SqliteLedger, decide_and_spend

ledger = InMemoryLedger()                 # one process checks every call
ledger = SqliteLedger("budgets.sqlite3")  # several processes on one host
ledger = SqliteLedger("budgets.sqlite3", retention=timedelta(days=90))
decision = decide_and_spend(token, "bank", "transfer", arguments_dict, schema_dict,
                            resource_uri, ledger, emitter)
decision.cause                            # None, "budget", "ledger_unavailable", ...
ledger.delete_expired(datetime.now(tz=UTC))   # from time to time
```

On an event loop, `await decide_and_spend_async(...)` takes the same
arguments and calls any store but `InMemoryLedger` in a worker thread. The
gateway (`budget_ledger` in its configuration) and the embedded mode
(`ledger=`) use it, and delete expired entries themselves.

- **Interface.** A ledger has one method, `try_spend(entry_list)`: it adds
  every entry's amount to its total if each total stays within its limit,
  else it changes nothing and returns the first exhausted entry and its
  total (`Exhausted`). Amounts and limits are integers (millionths for a
  `number` argument, 1 per call for `MaxCalls`). Any store with an atomic
  conditional increment fits (PostgreSQL, Redis, a service).
- **Shared counts.** A budget holds across the checkers that share a
  ledger. Checkers that accept the same token (replicas of a gateway, the
  workers of a server or of an application) must share one ledger:
  `InMemoryLedger` counts in one process only, and a restart resets it.
- **Spent before the tool runs, never refunded.** A call that fails, or a
  client that retries a timed-out call, still spends its amount.
- **Unavailable store.** A store that cannot answer raises
  `LedgerUnavailableError`: the call is refused with cause
  `ledger_unavailable`, not `budget`. `SqliteLedger` raises it when its
  database stays locked past `timeout` (5 seconds by default) or cannot be
  opened; other database errors propagate.
- **Expired entries.** An entry expires with the token's grant (its
  authority block): no token spends against it afterwards. The shipped
  stores delete expired entries only when `delete_expired(now)` is called.
  An entry of a grant without expiry is kept, unless the store has a
  `retention`: it then expires that long after its creation, and the
  budgets of such tokens start again.
- **Other stores.** `leastward.budgets.conformance` holds the cases a store
  must pass, as plain functions taking a factory of the store: `CASE_LIST`
  for every store, `PROCESS_CASE_LIST` for stores shared by processes,
  `EXPIRY_CASE_LIST` for stores with `delete_expired`, `RETENTION_CASE_LIST`
  for stores with a retention.

  ```python
  @pytest.mark.parametrize("case", conformance.CASE_LIST + conformance.PROCESS_CASE_LIST)
  def test_my_ledger(case):
      case(make_my_ledger)
  ```

### Audit events

`leastward.audit` records what is done with tokens, in the profile's format
([spec/profile.md](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md), chapter 10): `token_issued`,
`block_appended`, `listing_served`, `call_decided`, `token_rejected` and
`request_rejected`, keyed by the token's revocation ids, so that a delegation chain and its
decisions can be read back from the events alone. Arguments are hashed
(SHA-256 of their RFC 8785 form), copied only on request.

```python
from leastward.audit import audit

emitter = audit.Emitter(audit.GATEWAY, "https://gateway.example")
# sink=callable: where events go, default one JSON line on the
# "leastward.audit" logger; fail_closed=True raises AuditError when it fails
decision = rs.decide_call(token, "orders", "query_orders", arguments, schema,
                          resource_uri)
emitter.call_decided(token, issuer.root_key_id, "orders", "query_orders",
                     resource_uri, arguments, decision)

# a harness appending a block for a sub-agent
child = audit.append_caveat_block(token, policy_list, schema_by_tool_dict,
                                  audit.Emitter(audit.HARNESS, "planner"),
                                  issuer_key_id=1, agent="reader")
```

The embedded server, the gateway and the issuer emit their events already.

### Gateway: server sessions

A token checks tool names and arguments, not the state a stateful server keeps
in its session. A gateway that holds server sessions for agents keeps one per
session key, so tokens with different rights never share state:

```python
from leastward.sessions import sessions

key = sessions.get_session_key(token)   # the token's revocation ids
```

An attenuated token has another key, hence its own session.

## Constraints

Each constraint targets one argument by its path (keys and array indexes, as in
`mcp:arg`, e.g. `["filters", "max_price"]`). Constraints in one `ToolPolicy`
are combined with AND. Constructors take keyword arguments only, with the
names of the JSON form (below).

| Constraint                         | Passes when                              | Argument type              |
| ---------------------------------- | ---------------------------------------- | -------------------------- |
| `Equals(path, value)`              | argument equals `value`                  | scalar                     |
| `OneOf(path, values)`              | argument is in `values`                  | scalar                     |
| `AtMost(path, max)`                | argument <= `max`                        | `integer`, `number`        |
| `AtLeast(path, min)`               | argument >= `min`                        | `integer`, `number`        |
| `Between(path, min, max)`          | `min` <= argument <= `max`               | `integer`, `number`        |
| `DateRange(path, after, before)`   | `after` <= argument <= `before`          | `string`, `date-time`      |
| `AllItemsIn(path, values)`         | every item is in `values`                | array of scalars           |
| `Forbid(path, value)`              | argument is not `value`                  | scalar                     |
| `EmailInDomain(path, domains, include_subdomains=False)` | one bare address in a domain | `string`, array of strings |
| `EmailListInDomain(path, domains, include_subdomains=False)` | addresses in a domain, separated by `,` and at most one space | `string` |
| `UrlHostIn(path, hosts, include_subdomains=False, schemes=["https"], ports=None, default_scheme=None)` | URL on a host | `string`, array of strings |
| `PathBeneath(path, root)`          | `root` or an absolute path under it      | `string`, array of strings |
| `NamePrefix(path, prefix)`         | name starting with `prefix`              | `string`, array of strings |
| `MaxLength(path, max)`             | at most `max` UTF-8 bytes                | `string`                   |
| `MaxItems(path, max)`              | at most `max` items                      | array                      |
| `Absent(path)`                     | argument is not sent, or is `null`       | any                        |
| `TotalAtMost(path, max)`           | over calls, arguments add up to <= `max` | `integer`, `number`        |
| `MaxCalls(max)`                    | at most `max` calls of the tool          | none                       |

- **Missing arguments.** By default (`required=True`) a missing argument
  denies. With `required=False`, the constraint only applies when the argument
  is present. `AllItemsIn`, `Forbid`, `MaxItems` and `Absent` always pass on a
  missing argument. `Absent` keeps an optional argument the task never needs
  (a recipient, a destination) unset.
- **Budgets.** `TotalAtMost` and `MaxCalls` count over calls: the token
  holds the limit, the server keeps the totals in a budget ledger. Every
  token narrowed from a block shares that block's budgets, and a holder's
  budget never extends an inherited one. A server without a ledger refuses
  budgeted tools. With `required=False`, a call without the argument counts
  0. A `TotalAtMost` path names object keys only. A budget in a caveat block
  needs `block_index` (see "Holder: restrict an existing token").
- **Typed strings.** `EmailInDomain`, `EmailListInDomain`, `UrlHostIn`,
  `PathBeneath` and `NamePrefix` accept only a strict grammar that common
  parsers read one way (bare addresses, URLs without user info, absolute
  POSIX paths without `.` or `..`), given in section 5.5 of the profile. On an
  array, every item must match; an empty array passes. **`PathBeneath` is a
  lexical check: it holds only if the server does not follow symlinks out of
  `root`** (no symlinks under `root`, the server confined at `root`, or a
  resolver such as `openat2` with `RESOLVE_BENEATH`).
  `UrlHostIn` with `default_scheme` (one of `schemes`) also accepts a URL
  without a scheme (`www.example.com/page`); set it only for a tool that adds
  that scheme before parsing the string.
- **Cost.** A typed string constraint on an array needs a bound on its size:
  without a `MaxItems` on the same path in the same policy, the compiler adds
  `MaxItems(path=path, max=20)` (`cv.DEFAULT_MAX_ITEMS`). A block whose patterns exceed
  the cost budget (`cv.MAX_PATTERN_COST`, profile section 5.6) is refused.
- **Messages.** `cv.describe(constraint)` (one line in plain words) and
  `cv.explain_violation(constraint, value)` (what is wrong and how to fix
  the call) are used in refusal reasons, `cv.to_schema_fragment(constraint)`
  (JSON Schema keywords never stricter than the check, or None) in
  listings. Their texts are
  the profile's (sections 8.4 to 8.7).
- **Units.** Values are given in real units and converted with the
  argument's schema. Use `Decimal`, not `float`, for fractional values. A
  `Decimal` bound or value that would take more than 4,300 digits written
  without an exponent (`Decimal("1E+5000")`) is refused.
- **Refusals.** Constructing or compiling a policy raises
  `errors.PolicyError` (a `ValueError`) when it cannot be enforced as written
  (unknown path, numeric bound on a string, a string holding `"`, `\` or a
  line break, ...); its `code` is one of the profile's (section 5.7).
- **Bindings.** Every block checks the authorizer's projection version, and
  binds its tools to their schema hashes in one check, which also denies the
  tools it does not name (see "Resource server").
- **Expiry.** `expires_at` (aware `datetime`) adds an expiry check to the
  block.

## JSON form

For clients in other languages, policies can be sent as JSON and parsed with
`leastward.caveats.json_form`:

```json
[
  {"server": "orders.b.com", "tool": "query_orders", "constraints": [
    {"type": "one_of",  "path": ["status"], "values": ["open", "shipped"]},
    {"type": "at_most", "path": ["amount"], "max": "100"},
    {"type": "at_most", "path": ["limit"],  "max": 100, "required": false}
  ]}
]
```

The keys of each constraint type, their defaults and the form in which
policies are written back (`json_form.constraint_to_json`,
`json_form.tool_policy_to_json`) are in chapter 11 of the profile. Bounds
(`min`, `max`) accept a number or a decimal string (`"0.1"` stays exact).

```python
from leastward.caveats import caveats as cv, json_form

policy_list = json_form.tool_policy_list_from_json(json_list)
block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)
```

Malformed input raises `json_form.PolicyFormatError` (a `ValueError`).

`json_form` refuses unknown keys, of a policy or of a constraint type: a
misspelled `"constriants"` or `"maximum"` is an error, not a restriction
silently dropped. The constraint classes accept the same keys and give
per-field errors to error-prone writers (API clients, LLMs).

### Typed models

The constraint classes and `ToolPolicy` are pydantic models, generated from
the core's JSON Schema ([rust/leastward/schema/policy.schema.json](https://github.com/Mcqscan/leastward/blob/main/rust/leastward/schema/policy.schema.json))
into `leastward.caveats.models`: one model per constraint type,
discriminated by `type`, unknown fields rejected, frozen. The core validates
and normalises each one at construction, with the rules the compiler
applies to a constraint alone; the rest (paths, types) waits for the
tool's schema at compilation. Their JSON schema can document an
API or type an LLM tool parameter.

```python
policy_list = [cv.ToolPolicy.model_validate(d) for d in json_list]  # ValidationError
```

`cv.ToolConstraints` is the same policy without `server`, for callers that
imply it (e.g. an agent bound to one server): build a `ToolPolicy` from its
`tool` and `constraints` with the server added.

`json_form.get_argument_list(input_schema)` lists the arguments of a tool
that constraints can target, for building policy editors and for planners
(profile, section 11.4, informative).
Each entry has its `path`, `kind` (and `item_kind`), `format` (and
`item_format`), the `constraint_types` offered for its kind, and
`suggested_types`: ordered, each with its reason, from the schema's `format`
(`email`, `uri`), then the argument's name (`to`, `cc`, `url`, `path`,
`branch`, ...), then its kind. A suggestion never applies by itself. `forbid`
is not offered for strings (a variant of the value, in letter case or
spacing, bypasses it), and `absent` is not offered at all; both are still
parsed.

`json_form.get_unconstrained_argument_list(policy_list, schema_by_tool_dict)`
lists the arguments suggested by format or name that a policy leaves
unconstrained (`max_items` and `max_length` do not count), for Studio's
notices and a planner's log.

## Numbers and dates

Biscuit has no floats: arguments typed `number` are stored in millionths
(`ts.NUMBER_SCALE = 10**6`), other integral numbers as integers within
+-(2^53 - 1), and `format: date-time` strings as dates (strict RFC 3339,
from 1970 on). Values that do not fit (more than 6 decimals, out of range,
another date syntax) are refused, never rounded. The rules are in the
profile, sections 2.4, 2.5 and 4.3.

## Limitations

- **Paths.** `PathBeneath` checks the path as sent; the server must not
  follow symlinks out of `root`. Windows paths are not supported.
- **Syntactic checks only.** Constraints that need a value derived from the
  argument (an IP in a range, a resolved host or path) are not available.
- **One or many.** Arguments typed `string | string[]` cannot be constrained.
- **Hand-written blocks.** Verification refuses them
  (`unrecognized_lw_block`): what they cost to evaluate has no bound.
  Holders attenuate with `compile_caveat_block`.
- **No OR across arguments.** Constraints in one policy are always combined
  with AND.
- **Whole seconds.** Date-time arguments are compared in whole seconds;
  values and bounds with a fraction of a second are refused.
- **Schema changes retire tokens.** A token is bound to the argument
  summary of each tool it names: adding, removing or retyping an argument,
  or changing its `format`, denies the tool until the token is reissued,
  even when the change would not affect the token's constraints.
- **Nesting depth.** Request bodies nested deeper than 64 levels, and
  parsed arguments deeper than 62, are invalid requests (`too_deep`);
  schema nodes deeper than 64 levels are not read, so arguments there are
  untyped and take no constraint.

Planned work: [issues labelled `core`](https://github.com/Mcqscan/leastward/issues?q=is%3Aissue+is%3Aopen+label%3Acore).

## Development

```bash
uv run pytest                     # Python suite, vectors through the binding
cargo test                        # Rust core and its vectors runner, from the repository root
uv run --group codegen python scripts/generate_models.py   # after a change of the constraint model
```

The constraint model is the core's (`rust/leastward/src`); its JSON Schema
is committed and `caveats/models.py` is generated from it, both with an
up-to-date test.

The property tests (`tests/test_properties_*.py`, Hypothesis) run with
the suite, 100 examples each. Their long run, 10 000 examples each with the
comparisons against other implementations (`-m differential`), runs every
night on `main` when it changed what the tests cover, on GitHub
(`.github/workflows/long_properties.yaml`, with the Rust core's fuzz
targets and the TypeScript package's property tests). A release is tagged on a commit whose code that run has passed.
By hand, on GitHub, or locally (about an hour; `scripts/long_tests.sh` runs
the whole long run on `main`, fuzz targets included):

```bash
gh workflow run long_properties.yaml --ref <branch>
HYPOTHESIS_PROFILE=long uv run pytest -m "differential or not differential"
```
