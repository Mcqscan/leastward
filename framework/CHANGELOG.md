# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased] - 0.1.0

### Added

- **Dependencies**: `biscuit-python` (runtime, imported as `biscuit_auth`) and a
  `dev` dependency group with `pytest`.
- **`agentdiet.tool_schema`**: projects an MCP (Model Context Protocol)
  `tools/call` into Biscuit authorizer facts.
  - Context facts `mcp:server(name)`, `mcp:tool(name)` and `time(now)`, plus one
    `mcp:arg(path, value)` fact per JSON leaf of the arguments. Paths are
    arrays of keys and indexes, such as `["status_list", 0]`, and JSON `null`
    becomes Datalog `null`.
  - The tool's `inputSchema` decides how values are typed. `date-time` strings
    become dates. `number` values become integers in millionths
    (`NUMBER_SCALE = 10**6`, so `12.5` becomes `12500000`), because Biscuit has
    no float type. Values that can't be scaled exactly raise `ValueError`
    instead of being rounded, and integral floats under an `integer` schema
    become ints.
  - `authorize_call(token, server_name, tool_name, arguments_dict, schema_dict,
    policy_list=None, extra_fact_list=None)` authorizes one call. It takes an
    already verified token, raises on deny and returns the `Authorizer`.
    `extra_fact_list` carries server-side state, such as `spent(...)` for
    cumulative budgets.
  - The default policies allow a call when the token holds
    `right(server, tool)` and deny everything else.
  - Inspection and schema helpers: `get_fact_list`, `get_policy_list`,
    `get_authorizer_source`, `build_authorizer_builder`, `convert_leaf_value`,
    `get_sub_schema`, `get_type_set`.
- **`agentdiet.caveats`**: a typed caveat model that compiles to Biscuit
  blocks.
  - Constraints: `Equals`, `OneOf`, `AtMost`, `AtLeast`, `Between`,
    `DateRange`, `AllItemsIn`, `Forbid`. Each restricts one argument path,
    and `ToolPolicy` scopes them to one server and tool.
  - `compile_caveat_block` builds an attenuation block, which needs no private
    key. Tools without a policy are denied by that block, and each constraint
    only applies to its own tool.
  - `compile_grant_block` builds the token's first (authority) block from the
    same policies, with `right(server, tool)` facts.
  - Bounds are converted with the argument's schema, so caveats are written
    in real units (`AtMost(["amount"], Decimal("100"))`).
  - `required=True` (the default) denies a call with the argument missing.
    `required=False` means "if present, then …".
  - An optional `expires_at` adds an expiry check to the block.
  - Invalid constraints raise `ValueError` when compiled: unknown path, a
    numeric bound on a string, `AllItemsIn` on a non-array, a naive or
    unscalable bound, a missing schema, or a numeric value (`Equals`, `OneOf`,
    `Forbid`, `AllItemsIn`) on an argument whose schema has no `integer` or
    `number` type. Without that type, a call's `5` and `5.0` project to
    different values, so `Forbid(["x"], 5)` could be bypassed with `5.0`.
- **Listings**: `tool_schema.authorize_listing` asks whether a tool is allowed
  whatever its arguments (to filter `tools/list`). It adds
  `mcp:listing(true)` instead of `mcp:arg` facts, and every `check if`
  constraint compiled by `agentdiet.caveats` now ends with
  `or mcp:listing(true)`. Server, tool and expiry checks still apply, so a
  caveat block hides the tools it removes; raw Datalog argument checks
  without the alternative hide the tool.
- **Expiry recognition**: expiry is compiled only as
  `check if time($t), $t <= <date>`. `caveats.is_expiry_check` recognizes that
  shape, and `tool_schema.get_failed_check_list` extracts the failed checks
  from an `AuthorizationError` message, so an authorizer can report an
  expired token (HTTP 401) instead of a denied call.
- **Optional arguments and nested models**: `tool_schema.normalize_schema`
  rewrites the shapes Pydantic produces into typed schemas. The projection,
  the compiler and `json_form.get_argument_list` all apply it, so such
  arguments can be constrained and are offered to UIs.
  - Local references (`{"$ref": "#/$defs/Filter"}`, nested models) are
    inlined, with sibling annotations. A `$ref` with other siblings, external
    or dangling references, the deeper levels of recursive models, and
    references past 1000 expansions per schema stay untyped.
  - Nullable unions (`int | None`:
    `{"anyOf": [{"type": "integer"}, {"type": "null"}]}`) become
    `{"type": ["integer", "null"]}`, keeping the branch's `format` and the
    parent's other keywords. Real unions (`int | str`) stay untyped.
  - An explicit `null` for a constrained argument denies the call.
- **`user` fact**: `compile_grant_block(..., user=...)` adds `user(<user>)` to
  the authority block, the subject the token was issued to.
- **Example**: `examples/tool_schema_demo.py` issues a token and authorizes an
  allowed and a denied call, printing the generated Datalog.
- **Tests**:
  - `tests/test_tool_schema.py` covers the projection and `authorize_call`.
  - `tests/test_caveats.py` covers the main caveat patterns written directly
    in Datalog.
  - `tests/test_caveat_model.py` runs every constraint through both caveat and
    grant blocks, plus validation errors.
  - `tests/test_examples.py` checks that every example script still runs.
- **`TODO.md`**: path caveats.

### Notes

- Datalog behaviours found while testing, which the caveat model works around:
  - variables can't appear inside array terms;
  - `check if` passes when *one* list item matches;
  - `check all` fails when nothing matches, so optional constraints and
    `AllItemsIn` compile to `reject if`, which stays fail-closed.
- Not yet supported:
  - path arguments: `starts_with` alone can be bypassed with `..` (see
    `TODO.md`);
  - OR across arguments;
  - a fact format for cumulative budgets;
  - JSON serialisation of constraints.
