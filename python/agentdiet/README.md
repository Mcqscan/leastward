# agentdiet

Fine-grained authorization for AI agent tool calls, built on
[Biscuit](https://www.biscuitsec.org/) tokens.

An agent gets a token that says which MCP (Model Context Protocol) tools it may
call and with which arguments, e.g. "`query_orders` on `orders.b.com`, only for
`status` in {open, shipped}, `amount` at most 100". Anyone holding the token can
narrow it further (attenuate) without a private key. The MCP server or a gateway
checks each `tools/call` against the token before running it.

## How it works

1. **Projection.** A `tools/call` is turned into Datalog facts, typed by the
   tool's `inputSchema`:

   ```datalog
   mcp:server("orders.b.com");
   mcp:tool("query_orders");
   time(2026-10-26T09:20:19Z);
   mcp:arg(["customer"], "alice");
   mcp:arg(["since"], 2026-01-01T00:00:00Z);
   mcp:arg(["min_total"], 12500000);          // 12.5, see "Numbers"
   mcp:arg(["status_list", 0], "open");
   mcp:arg_container(["status_list"], "array");
   mcp:arg(["note"], null);
   ```

   Every object or array below the root also gets an `mcp:arg_container`
   fact, so a caveat can tell that a container was sent where a scalar is
   expected (e.g. `{"amount": [20]}`), even an empty one.

2. **Caveats.** Constraints are written in Python (or JSON) and compiled into
   Biscuit checks over these facts, either in the token's first block (issuer)
   or in an appended block (any holder).

3. **Authorization.** The server adds the projected facts and its policies to a
   Biscuit authorizer. The default policy allows a call when the token holds
   `right(server, tool)` and every check of every block passes; anything else
   is denied.

Only standard Datalog ends up in the token, so any Biscuit implementation can
authorize it, provided it projects the same `mcp:*` facts.

## Install

Requires Python 3.11+.

```bash
uv sync
```

Extras: `agentdiet[models]` (pydantic models of policies), `agentdiet[server]`
(embedded mode for MCP SDK servers: `mcp`, `jsonschema`).

## Usage

### Issuer: grant tools

```python
from decimal import Decimal
from agentdiet.caveats import caveats as cv

policy_list = [
    cv.ToolPolicy("orders.b.com", "query_orders", [
        cv.OneOf(["status"], {"open", "shipped"}),
        cv.AtMost(["amount"], Decimal("100")),
        cv.AtMost(["limit"], 100, required=False),
    ]),
    cv.ToolPolicy("orders.b.com", "delete_orders", [
        cv.Equals(["customer"], "alice"),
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
    [cv.ToolPolicy("orders.b.com", "query_orders", [cv.AtMost(["amount"], 20)])],
    schema_by_tool_dict,
)
token = token.append(block)
```

A caveat block also denies every tool it does not list. A block can only
restrict: it never widens what earlier blocks allow.

### Server: authorize a call

```python
from biscuit_auth import Biscuit
from agentdiet.tool_schema import tool_schema as ts

token = Biscuit.from_base64(token_b64, root_public_key)  # verifies signature
ts.authorize_call(token, "orders.b.com", "query_orders",
                  arguments_dict,      # params.arguments of the JSON-RPC call
                  input_schema_dict)   # the tool's inputSchema
```

`authorize_call` raises `biscuit_auth.AuthorizationError` on deny. Its
defaults are what a conformant authorizer does: besides the call's arguments
it adds `mcp:projection(ts.PROJECTION_VERSION)` (compiled blocks check it,
so an authorizer older than a token denies), `mcp:schema(server, tool,
hash)` (tokens are bound to the tool's schema, see below) and the compiler
check (`ts.get_compiler_check()`: the token's authority block must carry
`ad:compiler` of at least `ts.MIN_COMPILER_VERSION`). It can also
raise `ValueError` / `TypeError` for arguments that can't be projected: treat
any exception as deny. Key selection and revocation checks are the caller's
job.

Optional arguments:

- `policy_list`: replaces the default allow/deny policies.
- `extra_fact_list`: server-side facts, e.g. a `spent(...)` total from a
  ledger, for checks that need state the token can't carry.
- `extra_check_list`: more server-side checks.
- `min_compiler_version`: the oldest compiler version accepted, default
  `ts.MIN_COMPILER_VERSION`.
- `max_time`: time limit of the authorization (`timedelta`), default
  `ts.AUTHORIZER_MAX_TIME` (20 ms). Biscuit holds the GIL while it
  evaluates, so a slow authorization pauses the whole process.

To inspect the generated Datalog without authorizing:

```python
fact_list = ts.get_fact_list(server, tool, arguments_dict, input_schema_dict)
print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))
```

Runnable end-to-end example: `uv run python examples/tool_schema_demo.py`.

### Resource server: verify a presented token

`agentdiet.resource_server` does what the gateway and embedded MCP servers do
with the token of a request, on top of `tool_schema`: key selection by
`root_key_id`, issuer trusted for the server, expiry, listed tools, catalog
access, the token's `user`, and call authorization bound to the endpoint's URI.

```python
from agentdiet.resource_server import resource_server as rs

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
once the token expired. `verify_authorization` reads the token from the
request's `Authorization` headers first (`MissingTokenError` without one).
Validate arguments against the `inputSchema` before `authorize_call`.

Listings and calls also require the compiler version the issuer writes in
its blocks (`ad:compiler`, checked by `ts.get_compiler_check()`): tokens
without it, or older than `ts.MIN_COMPILER_VERSION`, are refused. Raising
the minimum after a compiler fix retires the tokens compiled before it.
`get_listed_tool_set`, `is_tool_listed`, `may_use_passthrough` and
`authorize_call` take an optional `max_time`.

Tokens are bound to the tools' schemas: every compiled tool policy checks
`mcp:schema(server, tool, hash)`, which the authorizer adds from the tool's
current `inputSchema` (`ts.get_schema_hash`, over `ts.get_argument_summary`:
the argument paths with their types and `format`). Once an argument is
added, removed, retyped or its `format` changes, calls and listings of the
tool deny until the token is reissued; descriptions, `enum`, `required` and
bounds can change freely. `is_tool_listed` tells a call to such a tool from
an unknown one: its `CallDeniedError` says the schema changed and to get a
new token.

`CallDeniedError` carries a reason for the model, one line per failed check,
naming its block and what the argument must be:

```text
attenuation block 1: `email` = "x@evil.com" is not one bare email address in
example.com; send one bare address per item or argument, e.g. name@example.com
```

Checks the framework compiles are recognized (`agentdiet.caveats.decompiler`);
others are quoted as Datalog. Values are quoted (80 characters at most), the
reason is capped at 300 characters, and the raw Biscuit error is logged at
DEBUG. A call that reaches the time limit is told to send fewer items. The
error also says why in fields: `cause` (`checks`, `unprojectable`, ...) and
`failed_check_list` (origin, type, path and message of each failed check).

`rs.decide_call` takes the whole decision as a gateway does: whether the
token lists the tool (else `unknown_tool`, or `schema_changed`), an optional
validation of yours, then `authorize_call`. Its `CallDecision` is what an
audit event records (below).

`agentdiet.resource_server.listing` shows the token's constraints in a
listing, so the model's first call fits them:

```python
from agentdiet.resource_server import listing

tool_list = listing.annotate_tool_list(token, "orders", listed_tool_list)
# description=True, keywords=True, description_max_length=600
```

Each listed tool gets its constraints appended to its description
(`describe()`, under "Limits of this token (calls outside them are
refused):") and JSON Schema keywords in a copy of its `inputSchema`
(`to_schema_fragment()`), never stricter than the token: `required`,
`maximum`, `minimum`, `const`, `enum`, `maxItems`, `items.enum`, only where
the argument is reached through plain `properties`; several blocks and the
server's own keywords are intersected. Constraints come from the checks the
compiler writes, in the authority block and in appended blocks made of checks
only. Other checks are not shown; a token with any gets "this token has other
checks that may refuse some calls" on every tool. The listing informs only:
validate calls against the server's own schema.

### Embedded mode: an MCP SDK server without a gateway

`agentdiet.mcp_server` (extra `agentdiet[server]`) makes an `MCPServer` of the
MCP Python SDK its own resource server, with the gateway's behaviour: protected
resource metadata naming the issuer, 401 for rejected tokens, `tools/list`
limited to the tools the token allows (with its constraints shown, see
above), calls checked before the tool runs
(refusals as `isError` results with the reason), other methods refused. Tool
handlers get the verified token, hence the user to serve data for.

```python
from agentdiet.mcp_server.mcp_server import ServerAuthorization, get_verified_token
from agentdiet.resource_server.resource_server import TrustedIssuer
from mcp.server.mcpserver import MCPServer

authorization = ServerAuthorization(
    "notes",                       # server name the issuer grants tools under
    "https://notes.example/mcp",   # canonical URI of the endpoint
    "https://issuer.example",      # authorization server, in the metadata
    {1: TrustedIssuer("issuer", 1, issuer_public_key, frozenset({"notes"}))})
    # authorizer_max_time=timedelta(...): optional, default 20 ms
    # listing_constraint_description, listing_constraint_keywords (True),
    # listing_constraint_description_max_length (600): constraint-aware listing
    # audit_sink, audit_arguments, audit_fail_closed: audit events, see below
mcp = MCPServer("notes", token_verifier=authorization.token_verifier,
                auth=authorization.auth_settings)
authorization.protect(mcp)         # tokens are rejected until then

@mcp.tool()
def list_notes() -> list[str]:
    return notes_of(get_verified_token().user)

app = mcp.streamable_http_app()    # endpoint path must match the URI's: /mcp
```

Clients on protocol revisions before 2026-07-28 are refused, as by the
gateway. Unlike the gateway, a rejected token's 401 does not say why (the SDK
answers them all alike).

### Audit events

`agentdiet.audit` records what is done with tokens, in the profile's format
([spec/profile.md](../../spec/profile.md), chapter 10): `token_issued`,
`block_appended`, `listing_served`, `call_decided` and `token_rejected`,
keyed by the token's revocation ids, so that a delegation chain and its
decisions can be read back from the events alone. Arguments are hashed
(SHA-256 of their RFC 8785 form), copied only on request.

```python
from agentdiet.audit import audit

emitter = audit.Emitter(audit.GATEWAY, "https://gateway.example")
# sink=callable: where events go, default one JSON line on the
# "agentdiet.audit" logger; fail_closed=True raises AuditError when it fails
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
from agentdiet.sessions import sessions

key = sessions.get_session_key(token)   # the token's revocation ids
```

An attenuated token has another key, hence its own session.

## Constraints

Each constraint targets one argument by its path (keys and array indexes, as in
`mcp:arg`, e.g. `["filters", "max_price"]`). Constraints in one `ToolPolicy`
are combined with AND.

| Constraint                         | Passes when                              | Argument type              |
| ---------------------------------- | ---------------------------------------- | -------------------------- |
| `Equals(path, value)`              | argument equals `value`                  | scalar                     |
| `OneOf(path, value_set)`           | argument is in `value_set`               | scalar                     |
| `AtMost(path, max_value)`          | argument <= `max_value`                  | `integer`, `number`        |
| `AtLeast(path, min_value)`         | argument >= `min_value`                  | `integer`, `number`        |
| `Between(path, min, max)`          | `min` <= argument <= `max`               | `integer`, `number`        |
| `DateRange(path, after, before)`   | `after` <= argument <= `before`          | `string`, `date-time`      |
| `AllItemsIn(path, value_set)`      | every item is in `value_set`             | array of scalars           |
| `Forbid(path, value)`              | argument is not `value`                  | scalar                     |
| `EmailInDomain(path, domain_list, include_subdomains=False)` | one bare address in a domain | `string`, array of strings |
| `EmailListInDomain(path, domain_list, include_subdomains=False)` | addresses in a domain, separated by `,` and at most one space | `string` |
| `UrlHostIn(path, host_list, include_subdomains=False, scheme_list=("https",), port_list=None)` | URL on a host | `string`, array of strings |
| `PathBeneath(path, root)`          | `root` or an absolute path under it      | `string`, array of strings |
| `NamePrefix(path, prefix)`         | name starting with `prefix`              | `string`, array of strings |
| `MaxLength(path, max_length)`      | at most `max_length` UTF-8 bytes         | `string`                   |
| `MaxItems(path, max_count)`        | at most `max_count` items                | array                      |

- **Missing arguments.** By default (`required=True`) a missing argument
  denies. With `required=False`, the constraint only applies when the argument
  is present. `AllItemsIn`, `Forbid` and `MaxItems` always pass on a missing
  argument.
- **Typed strings.** `EmailInDomain`, `EmailListInDomain`, `UrlHostIn`,
  `PathBeneath` and `NamePrefix` accept only a strict grammar that common
  parsers read one way, and refuse the rest:
  - email: `local@domain`, the local part a dot-atom of `[A-Za-z0-9_+-]`;
    no display name (`Bob <b@foo.com>`), comment, quoted local part, IP
    literal or second address;
  - URL: `scheme://host[:port]`, then the end or `/`, `?` or `#` and
    printable ASCII without spaces; no user info (`https://foo.com@evil.com`),
    IP literal, `%` or `\` before the path. With `port_list`, a URL without
    a port passes only if every scheme's default port is listed;
  - path: segments of `[A-Za-z0-9._ -]`, never `.` or `..`, no `//`, no
    trailing slash. POSIX only. **A lexical check: it holds only if the
    server does not follow symlinks out of `root`** (no symlinks under
    `root`, the server confined at `root`, or a resolver such as `openat2`
    with `RESOLVE_BENEATH`);
  - name: the prefix, then letters, digits, `.`, `_`, `/` and `-`; no `..`,
    no `//`, no `.lock` suffix (git branches `agent/`, resource names
    `projects/p1/`).

  Domains, hosts and schemes match in any letter case; parameters are ASCII
  (international domains in their `xn--` form). On an array, every item must
  match; an empty array passes.
- **Cost.** A typed string constraint on an array needs a bound on its size:
  without a `MaxItems` on the same path in the same policy, the compiler adds
  `MaxItems(path, 20)` (`cv.DEFAULT_MAX_ITEMS`). A block whose patterns could
  take more than about 10 ms per call (`cv.MAX_PATTERN_COST`; about 28 µs
  plus 0.36 µs per pattern character, per string or item, counted in
  integer hundredths of a microsecond) raises `ValueError`.
- **Messages.** Every constraint has `describe()` (one line in plain words)
  and `explain_violation(value)` (what is wrong and how to fix the call),
  used in refusal reasons, and `to_schema_fragment()` (JSON Schema keywords
  never stricter than the check, or None), used in listings.
- **Containers.** An object or array sent where a scalar is expected denies,
  even an empty one and with `required=False`. `AllItemsIn` denies an object
  in place of the array, and arrays or objects as items.
- **Units.** Values are given in real units and converted with the
  argument's schema. Use `Decimal`, not `float`, for fractional values.
- **Validation.** Compiling raises `ValueError` when a constraint can't be
  enforced as written: unknown path, numeric bound on a string, `AllItemsIn` on
  a non-array, a numeric value on an argument whose schema has no `integer` or
  `number` type, a scalar constraint (or `AllItemsIn` items) on an untyped
  path or one that also allows `object` / `array` (e.g. `string | string[]`),
  a missing tool schema, or a naive datetime.
- **Strings written into blocks.** Server and tool names, argument path
  steps and string values (`Equals`, `OneOf`, `AllItemsIn`, `Forbid`), the
  grant's `user` and the audience URI may not hold `"`, `\` or a line break
  (`cv.UNSAFE_CHARACTERS`): constructing the policy or constraint raises
  `ValueError`. Biscuit renders strings unescaped, and blocks are read back
  from that text for listings and refusals; with this rule every compiled
  statement is one line and reads back exactly.
- **Bindings.** Every block checks the authorizer's projection version, and
  every tool policy the tool's schema hash (see "Resource server").
- **Expiry.** `expires_at` (aware `datetime`) adds an expiry check to the
  block.

## JSON form

For clients in other languages, policies can be sent as JSON and parsed with
`agentdiet.caveats.json_form`:

```json
[
  {"server": "orders.b.com", "tool": "query_orders", "constraints": [
    {"type": "one_of",  "path": ["status"], "values": ["open", "shipped"]},
    {"type": "at_most", "path": ["amount"], "max": "100"},
    {"type": "at_most", "path": ["limit"],  "max": 100, "required": false}
  ]}
]
```

| `type`         | Fields                               |
| -------------- | ------------------------------------ |
| `equals`       | `path`, `value`, `required?`         |
| `one_of`       | `path`, `values`, `required?`        |
| `at_most`      | `path`, `max`, `required?`           |
| `at_least`     | `path`, `min`, `required?`           |
| `between`      | `path`, `min`, `max`, `required?`    |
| `date_range`   | `path`, `after?`, `before?`, `required?` (RFC 3339) |
| `all_items_in` | `path`, `values`                     |
| `forbid`       | `path`, `value`                      |
| `email_in_domain` | `path`, `domains`, `include_subdomains?`, `required?` |
| `email_list_in_domain` | `path`, `domains`, `include_subdomains?`, `required?` |
| `url_host_in`  | `path`, `hosts`, `include_subdomains?`, `schemes?`, `ports?`, `required?` |
| `path_beneath` | `path`, `root`, `required?`          |
| `name_prefix`  | `path`, `prefix`, `required?`        |
| `max_length`   | `path`, `max`, `required?` (UTF-8 bytes) |
| `max_items`    | `path`, `max`                        |

`min` / `max` accept a number or a decimal string (`"0.1"` stays exact); the
`max` of `max_length` and `max_items` is an integer.

```python
from agentdiet.caveats import caveats as cv, json_form

policy_list = json_form.tool_policy_list_from_json(json_list)
block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)
```

Malformed input raises `json_form.PolicyFormatError` (a `ValueError`).

`json_form` refuses unknown keys, of a policy or of a constraint type: a
misspelled `"constriants"` or `"maximum"` is an error, not a restriction
silently dropped. Strings holding `"`, `\` or a line break are refused too
(see "Constraints"). The typed models below accept the same
keys and give per-field errors to error-prone writers (API clients, LLMs).

### Typed models

`agentdiet.caveats.policy_models` describes the JSON form with pydantic
models: one model per constraint type, discriminated by `type`, strict
scalar types, and unknown fields rejected. Their JSON schema can document an
API (Studio's OpenAPI spec) or type an LLM tool parameter. Needs the
`models` extra:

```bash
uv add "agentdiet[models]"
```

```python
from agentdiet.caveats.policy_models import ToolPolicyModel, policy_list_to_json

policy_model_list = [ToolPolicyModel.model_validate(d) for d in json_list]  # ValidationError
policy_list = json_form.tool_policy_list_from_json(policy_list_to_json(policy_model_list))
```

`ToolConstraintsModel` is the same policy without `server`, for callers that
imply it (e.g. an agent bound to one server); add the server before dumping.
The models check the shape only: `json_form` and the compiler stay the
authority on validity.

`json_form.get_argument_list(input_schema)` lists the arguments of a tool
that constraints can target, for building policy editors and for planners.
Each entry has its `path`, `kind` (and `item_kind`), `format` (and
`item_format`), the `constraint_types` offered for its kind, and
`suggested_types`: ordered, each with its reason, from the schema's `format`
(`email`, `uri`), then the argument's name (`to`, `cc`, `url`, `path`,
`branch`, ...), then its kind. A suggestion never applies by itself. `forbid`
is not offered for strings (a variant of the value, in letter case or
spacing, bypasses it), but is still parsed.

`json_form.get_unconstrained_argument_list(policy_list, schema_by_tool_dict)`
lists the arguments suggested by format or name that a policy leaves
unconstrained (`max_items` and `max_length` do not count), for Studio's
notices and a planner's log.

## Numbers and dates

- A typed argument must have a JSON type of its type set: a string under
  `integer`, or a `null` under a type without `null`, is rejected before
  any check runs. An integral number (`5`, `5.0`) is both an `integer` and a
  `number`.
- Biscuit has no floats. Arguments typed `number` are stored as integers in
  millionths (`ts.NUMBER_SCALE = 10**6`): `12.5` becomes `12500000`. Values
  with more than 6 decimals, or outside the signed 64-bit range once scaled,
  are rejected rather than rounded.
- Other integral numbers are stored as integers, `5.0` as `5`, within
  +-(2^53 - 1) (the integers a double holds exactly); `5.5` is rejected
  under `integer`.
- Strings with `format: date-time` become Datalog dates: RFC 3339 only, with
  an offset, from 1970 on.

## Limitations

- **Paths.** `PathBeneath` checks the path as sent; the server must not
  follow symlinks out of `root`. Windows paths are not supported.
- **Syntactic checks only.** Constraints that need a value derived from the
  argument (an IP in a range, a resolved host or path) are not available.
- **One or many.** Arguments typed `string | string[]` cannot be constrained.
- **Hand-written blocks.** The cost budget applies to blocks the framework
  compiles; a holder's hand-written block is bounded only by `max_time`.
- **No OR across arguments.** Constraints in one policy are always combined
  with AND.
- **Cumulative budgets** need server-side state (`extra_fact_list`); there is
  no standard fact format for it yet.
- **Date-times must be in UTC.** Arguments or bounds with another offset
  (e.g. `+02:00`) are rejected.
- **Sub-second date bounds** are truncated to whole seconds.
- **Schema changes retire tokens.** A token is bound to the argument
  summary of each tool it names: adding, removing or retyping an argument,
  or changing its `format`, denies the tool until the token is reissued,
  even when the change would not affect the token's constraints.

See [TODO.md](../../TODO.md#framework) for planned work.

## Development

```bash
uv run pytest
```
