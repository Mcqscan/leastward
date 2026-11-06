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

`authorize_call` raises `biscuit_auth.AuthorizationError` on deny. It can also
raise `ValueError` / `TypeError` for arguments that can't be projected: treat
any exception as deny. Key selection and revocation checks are the caller's
job.

Optional arguments:

- `policy_list`: replaces the default allow/deny policies.
- `extra_fact_list`: server-side facts, e.g. a `spent(...)` total from a
  ledger, for checks that need state the token can't carry.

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
rs.get_listed_tool_set(token, "orders", tool_name_list, uri)   # for tools/list
rs.authorize_call(token, "orders", "query_orders", arguments_dict,
                  input_schema_dict, uri)                       # CallDeniedError
rs.get_user(token)                                              # "alice"
```

`verify_token` raises `TokenError` (answer 401), and so do listings and calls
once the token expired. `verify_authorization` reads the token from the
request's `Authorization` headers first (`MissingTokenError` without one).
Validate arguments against the `inputSchema` before `authorize_call`.

### Embedded mode: an MCP SDK server without a gateway

`agentdiet.mcp_server` (extra `agentdiet[server]`) makes an `MCPServer` of the
MCP Python SDK its own resource server, with the gateway's behaviour: protected
resource metadata naming the issuer, 401 for rejected tokens, `tools/list`
limited to the tools the token allows, calls checked before the tool runs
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

- **Missing arguments.** By default (`required=True`) a missing argument
  denies. With `required=False`, the constraint only applies when the argument
  is present. `AllItemsIn` and `Forbid` always pass on a missing argument.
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

`min` / `max` accept a number or a decimal string (`"0.1"` stays exact).

```python
from agentdiet.caveats import caveats as cv, json_form

policy_list = json_form.tool_policy_list_from_json(json_list)
block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)
```

Malformed input raises `json_form.PolicyFormatError` (a `ValueError`).

`json_form` ignores unknown keys: a misspelled `"constriants"` reads as a
policy without constraints, and `"maximum"` is dropped. Validate policies
from error-prone writers (API clients, LLMs) with the typed models first.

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
that constraints can target, with their kind and the constraint types offered
for each, for building policy editors.

## Numbers and dates

- Biscuit has no floats. Arguments typed `number` are stored as integers in
  millionths (`ts.NUMBER_SCALE = 10**6`): `12.5` becomes `12500000`. Values
  with more than 6 decimals, or outside the signed 64-bit range once scaled,
  are rejected rather than rounded.
- Arguments typed `integer` are stored as is. A float like `5.0` becomes `5`;
  `5.5` is rejected.
- Strings with `format: date-time` become Datalog dates and must carry a
  timezone.

## Limitations

- **Paths.** No safe constraint for file paths yet: a prefix check alone can be
  bypassed with `..`.
- **No OR across arguments.** Constraints in one policy are always combined
  with AND.
- **Cumulative budgets** need server-side state (`extra_fact_list`); there is
  no standard fact format for it yet.
- **Date-times must be in UTC.** Arguments or bounds with another offset
  (e.g. `+02:00`) are rejected.
- **Sub-second date bounds** are truncated to whole seconds.
- **Schema changes.** A token is not bound to the schema it was compiled
  against: if an argument's type changes (e.g. `number` to `integer`),
  existing bounds may no longer mean the same thing. Reissue tokens after
  schema changes.

See [TODO.md](../TODO.md#framework) for planned work.

## Development

```bash
uv run pytest
```
