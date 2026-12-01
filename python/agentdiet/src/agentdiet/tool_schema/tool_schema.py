"""
Implementation details:
    - public API, defined first in decreasing order of expected use:
      `parse_request_body`, `read_call_params`, `holds_surrogate`,
      `authorize_call`, `authorize_listing`, `get_compiler_check`,
      `is_compiler_check`, `get_authorizer_check_list`, `get_failed_check_list`,
      `get_failed_check_detail_list`, `get_block_statement_list`, `get_fact_list`,
      `get_policy_list`, `get_authorizer_source`,
      `build_authorizer_builder`, then the schema helpers shared with
      `agentdiet.caveats`: `normalize_schema`, `get_argument_summary`,
      `get_schema_hash`, `convert_leaf_value`, `get_sub_schema`,
      `get_type_set`, `to_canonical_json`.
    - every function wraps the core library, in Rust (`agentdiet._core`,
      the crate's `projection`, `schema`, `canonical` and `authorization`
      modules): what follows describes their behaviour. Authorizations
      release the GIL while Biscuit runs.
    - `normalize_schema()` rewrites the schema shapes Pydantic produces into
      the typed form the projection reads, in two steps per node:
      1. local references are inlined: `{"$ref": "#/$defs/Filter"}` (nested
         models; any `#/...` JSON pointer, or `#`) is replaced by its target,
         merged with sibling annotations (`title`, `description`,
         `default`, ...). A pointer token indexes an array only when it is
         ASCII digits without a leading zero (`0`, `12`; not `01`, `١` or
         `²`), as RFC 6901 says. A token holding a `%` not followed by two
         hex digits, or percent-encoded bytes that are not UTF-8, does not
         resolve. A `$ref` with other siblings, an external or
         dangling reference, a reference already being expanded on the
         current path (recursive models: the deeper levels), every
         reference past 1,000 expansions per schema (against exponential
         blow-up), and a reference whose target holds more JSON values than
         are left of 100,000 per schema (the values inlined so far
         counted) are left as they are.
      2. nullable unions are collapsed, the way Pydantic renders optional
         arguments (`int | None` ->
         `{"anyOf": [{"type": "integer"}, {"type": "null"}]}` ->
         `{"type": ["integer", "null"]}`): an `anyOf` / `oneOf` that leaves
         exactly one typed branch once its `{"type": "null"}` branches are
         dropped, or a one-branch `allOf`, is merged with the parent's
         other keywords. Other unions (`int | str`), branches still untyped
         after step 1, and parents that also carry `type` / `format` are
         left as they are. Branches get steps 1 and 2 only; the merged
         node takes the references expanded in its typed branch, and its
         children are normalized once, with them: normalizing a child
         twice would expand a recursive reference one level more.
      Nodes at depth `MAX_DEPTH` (64; one level per step through
      `properties`, `additionalProperties`, `items`, and per union
      branch) are not normalized: they keep their other members but lose
      their children and their union, so reading a schema never recurses
      deeper, whatever its nesting.
      What is left as is stays untyped (fail closed: no numeric or date
      constraint compiles on it). `get_fact_list` applies it, and so do the
      compiler and `json_form`: the projection and the compiler must type
      every argument the same way. A schema is normalized and hashed once:
      the core keeps the last 256 results per
      process, keyed by the schema as given (member order included).
    - `get_argument_summary()` lists every argument path the compiler can
      target in the normalized schema: through `properties` (the property
      name as the step), `additionalProperties` (step `null`: any other
      key) and `items` (step `0`: any index), depth first in schema order,
      the root excluded. Each entry is `{"path": [...], "type": [...]}`,
      the type set sorted (empty when untyped), plus
      `"format"` when the node has a string `format`. Nothing else:
      descriptions, `enum`, `required`, bounds and patterns are left out,
      so editing them changes nothing the compiler reads.
    - `get_schema_hash()` binds a token to that summary: entries sorted by
      the canonical JSON of their path (compared by code points), the list
      as canonical JSON in UTF-8, SHA-256, first 16 bytes, as `bytes` (a
      Biscuit byte array, rendered `hex:` and 32 lower-case hex digits).
      Every projection (call or listing) gets `mcp:schema(server, tool,
      hash)` of the called tool, and the binding check of every compiled
      block names it for each of its tools (`agentdiet.caveats`): a token
      compiled against another summary (an argument added, removed,
      retyped, or its `format` changed) denies the tool's calls and
      listings until reissued.
    - `authorize_listing()` asks whether a tool is allowed whatever its
      arguments (e.g. to filter `tools/list`): same context facts as a call,
      no `mcp:arg`, plus `mcp:listing(true)`, which argument checks compiled
      by `agentdiet.caveats` accept as an alternative. Server, tool and
      expiry checks still apply, so attenuation hides tools; raw Datalog
      argument checks without the alternative hide the tool (fail closed).
      A holder can only add `mcp:listing(true)` to their own block, which
      does not affect the checks of other blocks. Never add the fact when
      authorizing a call.
    - `get_failed_check_list()` and `get_failed_check_detail_list()` read
      the failed checks of an `AuthorizationError` from the error
      biscuit-auth returned (structured, in Biscuit's order: the
      authorizer's checks, then block 0, 1, and so on), never from its
      text; the detail list also gives the origin of each check
      (`AUTHORIZER`, or the index of its block). `is_allow_policy_matched()`,
      `is_limit_error()` and `is_type_error()` read the kind of the same
      error. Their `token` and `authorizer_check_list` arguments are
      ignored.
    - `get_block_statement_list()` reads every statement of every block
      from `Biscuit.block_source`, which renders one statement per line,
      each ending in `;`. Biscuit does not escape strings, so a string
      holding `;` and a line break splits its statement, and a crafted one
      can yield a piece that reads as another statement. Blocks written
      by `agentdiet.caveats` hold no such string (`cv.UNSAFE_CHARACTERS`)
      and split exactly; others may not: use the result only to describe
      a token (e.g. a constraint-aware listing), never to allow.
    - every projection (call or listing) also gets
      `mcp:projection(PROJECTION_VERSION)`, the version of the facts this
      module emits. Compiled blocks hold `check if mcp:projection($v), $v >=
      M`, M being the oldest version emitting every fact their checks read:
      an authorizer older than the token denies instead of failing open (a
      `reject if` on a fact it does not emit never fires). Version 2: the
      facts described here, the schema hash as bytes (version 1 wrote it
      as a hex string).
    - `mcp:arg` paths are arrays of keys / indexes (e.g. `["items", 0]`);
      JSON `null` is written as a literal `null`.
    - every object or array below the root also gets an
      `mcp:arg_container(path, kind)` fact, `kind` being `"object"` or
      `"array"`, empty ones included. Without it, a container where a
      scalar is expected leaves no fact at `path` (its leaves sit under
      longer paths, an empty one has none), so a `reject if
      mcp:arg(path, ...)` never fires: `{"amount": [20]}` would pass
      "amount, if present, is at most 10". Compiled caveats reject such
      containers explicitly.
    - type check: a value whose node is typed (a non-empty type set) must
      have a JSON type in that set, or the call is unprojectable
      (`WRONG_TYPE`): a string under `integer`, a `null` under a type
      without `null`, an object where an array is typed. An integral number
      (`5`, `5.0`) is an `integer` and a `number`, a non-integral one a
      `number` only, as in JSON Schema. Untyped nodes take any value. So
      no validation against the schema is needed before authorizing: a
      server may still run one, e.g. for `enum` or `pattern`.
    - biscuit has no float type, so JSON numbers typed `number` become
      integers scaled by `NUMBER_SCALE` (10^6): `12.5` -> `12500000`.
      Caveats compare against scaled literals, e.g. `$a <= {cap}` with
      `cap = 100 * NUMBER_SCALE`. Values with more than 6 decimals
      (`TOO_PRECISE`) or outside the signed 64-bit range once scaled
      (`OUT_OF_RANGE`) are unprojectable: no silent rounding, which could
      pass a cap. Scaling shifts the decimal's exponent, in no decimal
      context, so values of more than 28 significant digits are not
      rounded first. Without `number` in the type set, an integral number
      (`5` and `5.0` alike, whatever its JSON text) is a plain integer,
      which must be within +-(2^53 - 1) (`OUT_OF_RANGE`; beyond, a
      language reading JSON numbers as doubles would round it); a
      non-integral one is scaled when the node is untyped. `Decimal`
      values follow the same rules as floats.
    - schema `type` may be a string or a list (e.g. `["number", "null"]`).
      A `type` holding any name other than the seven of JSON Schema
      (`JSON_TYPE_SET`: `"int"`, `"any"`, or `["integer", "any"]`) makes the
      node untyped, in the projection, the compiler and the argument
      summary alike. Refusing values there instead would make the tool
      unusable (`["any", "null"]` would accept null only).
    - strings with `format: date-time` become UTC datetimes (Datalog dates):
      other offsets are converted to the same instant in UTC.
      Aware `datetime` values (constraint bounds) are converted the same way.
      The string must be an RFC 3339 date-time (`YYYY-MM-DDThh:mm:ss`, an
      optional fraction, then `Z` or `+hh:mm` / `-hh:mm`, offset hours 00
      to 23 and minutes 00 to 59; `T` and `Z` in either case), else
      `INVALID_DATE_TIME`; the fraction is truncated
      to whole seconds. Dates before 1970-01-01T00:00:00Z are
      `OUT_OF_RANGE` (Datalog dates count seconds from then), and so is an
      instant whose UTC date falls after year 9999 (e.g.
      `9999-12-31T23:59:59-01:00`).
    - unprojectable values raise `ProjectionError` (a `ValueError`) with
      a `code` (`PROJECTION_ERROR_CODE_LIST`) and, for call arguments, the
      `path` of the value and the `type_list` of its node. Arguments
      are projected depth first, object members in code point order of
      their keys (Python's `str` order), array items by index, a
      container's type checked before its children; the first
      unprojectable value is reported, whatever the member order of the
      parser. A number beyond binary64 (`1e400`, read as infinite) is
      `OUT_OF_RANGE` on any node, before the type check.
    - requests are read before any projection: `parse_request_body`
      refuses a body with two members of the same name in one object (the
      authorizer and the server could read different values) or a string
      or member name holding a UTF-16 surrogate (not Unicode text; Biscuit
      strings cannot hold one), and a body nested deeper than `MAX_DEPTH`
      (64) levels, whatever its depth; parsed arguments deeper than
      `MAX_ARGUMENTS_DEPTH` (62, their depth in a body at the limit) are
      refused by `read_call_params` and `get_fact_list`;
      `read_call_params` refuses `tools/call` params whose `name` is not a
      string or whose `arguments` is present but not an object (`null`
      included), and surrogates in the name or the arguments;
      `get_fact_list` checks the arguments and the tool name again. All
      raise `InvalidRequestError`, answered as an invalid request (a
      JSON-RPC error), never as a refusal; its `code` says which
      (`duplicate_name`, `surrogate`, `too_deep`, `invalid_params`), for
      audit events. Only the component that parses the body can see
      duplicate names: a server handed parsed params must run the tool on
      that same value.
    - sub-schemas come from `properties`, then `additionalProperties`, then
      `items`; a missing sub-schema, or one that is not an object (the
      boolean schemas `true` and `false`), is an empty dict: its leaves are
      projected as untyped ones. Checking arguments against the schema is
      the server's job.
    - default policies: allow when the token grants `right(server, tool)`,
      otherwise deny.
    - all dynamic values go through Biscuit terms (no string
      formatting of Datalog).
    - `authorize_call()` takes an already verified `Biscuit`: key selection
      (root key id) and revocation checks belong to the request layer. It
      raises on deny, like `Authorizer.authorize()`, and returns the
      `Authorizer`; its policies are `get_policy_list()`.
    - `extra_fact_list` carries server-side facts (e.g. `spent(...)` from a
      ledger, for cumulative budgets: tokens are stateless). Authorizer
      facts are visible to the checks of every token block.
    - before anything is evaluated, the authorization's cost is estimated
      (profile section 7.6; `estimate_call`, `estimate_listing`, in
      hundredths of a microsecond, with `QUERY_COST`, `SCAN_COST`,
      `BINDING_COST`, `OP_COST`, `INPUT_CHARACTER_COST` and
      `ELEMENT_COST`) and one past `MAX_AUTHORIZATION_COST` raises `AuthorizationError` with a `cost`
      attribute: `"call"` (the arguments put it past the processing-time
      budget) or `"token"` (a token too costly whatever the call: past that
      budget alone, a rule, a pattern outside the compiler's grammars). The same
      token always gets the same answer, whatever the load of the host.
    - authorizers get explicit limits (`build_authorizer_builder`):
      `AUTHORIZER_MAX_TIME` (200 ms) is a safety net behind the estimate
      (callers may pass their own `max_time`): Biscuit reads its clock only
      between evaluation steps, so it cannot bound one check; `max_facts`
      and `max_iterations` keep biscuit's defaults. A refusal at a limit
      (`is_limit_error`), or where a check met a value it cannot compare
      (`is_type_error`), is told by the kind of biscuit-auth's error, never
      by its text, which quotes the failed checks a holder writes.
    - `authorize_call()` and `authorize_listing()` add the compiler check
      (`get_compiler_check`): `check if ad:compiler($v), $v >=
      MIN_COMPILER_VERSION` (or `min_compiler_version`), against the
      `ad:compiler` fact the compiler writes in grant blocks. Authorizer
      checks see the authority block and the authorizer only, so a token
      without the fact there, or compiled before the minimum, is denied:
      raising the minimum after a compiler fix retires the tokens compiled
      with the flaw. With the projection and schema facts they emit, the
      defaults are what the profile requires of an authorizer.
    - `extra_check_list` carries other authorizer checks; they see the
      authority block and the authorizer only.
    - `now` (calls, listings, `get_fact_list`) fixes the time of the
      `time` fact, e.g. for conformance vectors or to replay a decision;
      None means the current time.
    - public constants: `MIN_COMPILER_VERSION`, `PROJECTION_VERSION`, `NUMBER_SCALE`,
      `SCHEMA_HASH_LENGTH`, `AUTHORIZER_MAX_TIME`, `AUTHORIZER`,
      `LIMIT_ERROR_TEXT`, `TYPE_ERROR_TEXT`, `JSON_TYPE_SET`, the projection
      error codes.

    - `to_canonical_json()` is RFC 8785 (JSON Canonicalization Scheme), the
      canonical JSON of the profile (schema hashes, audit argument hashes):
      no white space; object members sorted by the UTF-16 code units of
      their names; strings with `"`, `\\` and control characters escaped
      as ECMAScript's `JSON.stringify` does them, everything else as is;
      numbers as the binary64 nearest to them, written as ECMAScript's
      `Number::toString` writes it (`1` for `1.0`, `1e+21`, `1e-7`, `0` for
      `-0`). A number beyond binary64 (`1e400`, read as an infinity, or an
      integer too large for a double) or a string holding a lone
      surrogate cannot be written: `CanonicalJsonError`.

Usage tips:
    from agentdiet.biscuit import Biscuit, Fact
    from agentdiet.tool_schema import tool_schema as ts

    # raises InvalidRequestError (duplicate names, surrogates, bad params)
    body = ts.parse_request_body(raw_body)
    tool_name, arguments_dict = ts.read_call_params(body["params"])

    token = Biscuit.from_base64(token_b64, root_public_key)
    # raises on deny; treat any error as deny
    ts.authorize_call(token, "orders.b.com", "query_orders",
                      arguments_dict, input_schema_dict)

    # is the tool allowed at all (e.g. to filter tools/list)?
    ts.authorize_listing(token, "orders.b.com", "query_orders", input_schema_dict)

    # the argument summary and the hash a token is bound to
    ts.get_argument_summary(input_schema_dict)
    ts.get_schema_hash(input_schema_dict)

    # with server-side state for a cumulative budget caveat
    ts.authorize_call(token, "orders.b.com", "query_orders",
                      arguments_dict, input_schema_dict,
                      extra_fact_list=[Fact("spent({s})", {"s": spent})])

    # inspect the projected Datalog without authorizing
    fact_list = ts.get_fact_list("orders.b.com", "query_orders",
                                 arguments_dict, input_schema_dict)
    print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))

    `arguments_dict` is `params.arguments` of the JSON-RPC request;
    `input_schema_dict` is the tool's `inputSchema` from `tools/list`.
    Runnable end-to-end example: `uv run python examples/tool_schema_demo.py`.
"""

from datetime import timedelta

from agentdiet import _core
from agentdiet._core import (
    BINDING_COST,
    ELEMENT_COST,
    INPUT_CHARACTER_COST,
    MAX_AUTHORIZATION_COST,
    OP_COST,
    QUERY_COST,
    SCAN_COST,
    authorize_call,
    authorize_listing,
    build_authorizer_builder,
    convert_leaf_value,
    estimate_call,
    estimate_listing,
    get_argument_summary,
    get_authorizer_check_list,
    get_authorizer_source,
    get_block_statement_list,
    get_compiler_check,
    get_depth,
    get_fact_list,
    get_failed_check_detail_list,
    get_failed_check_list,
    get_policy_list,
    get_schema_hash,
    get_sub_schema,
    get_type_set,
    holds_surrogate,
    is_allow_policy_matched,
    is_compiler_check,
    is_limit_error,
    is_type_error,
    normalize_schema,
    parse_request_body,
    read_call_params,
    to_canonical_json,
)

# oldest `ad:compiler` version accepted in the authority block of a token:
# 3, the first with one binding check per block and the hash as bytes
MIN_COMPILER_VERSION = _core.MIN_COMPILER_VERSION
# version of the facts this module emits (`mcp:projection`)
PROJECTION_VERSION = _core.PROJECTION_VERSION
NUMBER_SCALE = _core.NUMBER_SCALE
SCHEMA_HASH_LENGTH = _core.SCHEMA_HASH_LENGTH
AUTHORIZER_MAX_TIME = timedelta(milliseconds=_core.AUTHORIZER_MAX_TIME_MS)
# origin of the failed checks of the authorizer itself
AUTHORIZER = "authorizer"
# the whole text of biscuit-auth's errors at a run limit and on a value a
# check cannot compare
LIMIT_ERROR_TEXT = "Reached Datalog execution limits"
TYPE_ERROR_TEXT = "Datalog  execution failure: Invalid type"
JSON_TYPE_SET = frozenset({"null", "boolean", "object", "array", "number", "string", "integer"})

# projection error codes
WRONG_TYPE = "wrong_type"
TOO_PRECISE = "too_precise"
OUT_OF_RANGE = "out_of_range"
INVALID_DATE_TIME = "invalid_date_time"
PROJECTION_ERROR_CODE_LIST = [WRONG_TYPE, TOO_PRECISE, OUT_OF_RANGE, INVALID_DATE_TIME]
# invalid request codes
DUPLICATE_NAME = "duplicate_name"
SURROGATE = "surrogate"
TOO_DEEP = "too_deep"
INVALID_PARAMS = "invalid_params"
INVALID_REQUEST_CODE_LIST = [DUPLICATE_NAME, SURROGATE, TOO_DEEP, INVALID_PARAMS]

# nesting limit of request bodies, and of the arguments within one
MAX_DEPTH = _core.MAX_DEPTH
MAX_ARGUMENTS_DEPTH = _core.MAX_ARGUMENTS_DEPTH
MAX_SAFE_INTEGER = 2**53 - 1


class ProjectionError(ValueError):
    """A value cannot be projected into a fact.

    Attributes:
        code (str): Why, one of `PROJECTION_ERROR_CODE_LIST`.
        path (list | None): Path of the argument, for call arguments.
        type_list (list[str]): Type set of the argument's node, sorted
            (empty when untyped or unknown).
    """

    def __init__(self, code, message, path=None, type_list=()):
        super().__init__(message)
        self.code = code
        self.path = path
        self.type_list = list(type_list)


class CanonicalJsonError(ValueError):
    """A JSON value RFC 8785 cannot write: a number beyond binary64, or a lone surrogate."""


class InvalidRequestError(ValueError):
    """A request the authorizer refuses to read, before any projection.

    Its body has an object with two members of the same name, a string
    (value or member name) holding a UTF-16 surrogate, or `tools/call`
    params of the wrong shape. It is answered as an invalid request (a
    JSON-RPC error), never as a refusal of the token.

    Attributes:
        code (str): Which, one of `INVALID_REQUEST_CODE_LIST`.
    """

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


__all__ = [
    "AUTHORIZER",
    "AUTHORIZER_MAX_TIME",
    "BINDING_COST",
    "DUPLICATE_NAME",
    "ELEMENT_COST",
    "INPUT_CHARACTER_COST",
    "INVALID_DATE_TIME",
    "INVALID_PARAMS",
    "INVALID_REQUEST_CODE_LIST",
    "JSON_TYPE_SET",
    "LIMIT_ERROR_TEXT",
    "MAX_ARGUMENTS_DEPTH",
    "MAX_AUTHORIZATION_COST",
    "MAX_DEPTH",
    "MAX_SAFE_INTEGER",
    "MIN_COMPILER_VERSION",
    "NUMBER_SCALE",
    "OP_COST",
    "OUT_OF_RANGE",
    "PROJECTION_ERROR_CODE_LIST",
    "PROJECTION_VERSION",
    "QUERY_COST",
    "SCAN_COST",
    "SCHEMA_HASH_LENGTH",
    "SURROGATE",
    "TOO_DEEP",
    "TOO_PRECISE",
    "TYPE_ERROR_TEXT",
    "WRONG_TYPE",
    "CanonicalJsonError",
    "InvalidRequestError",
    "ProjectionError",
    "authorize_call",
    "authorize_listing",
    "build_authorizer_builder",
    "convert_leaf_value",
    "estimate_call",
    "estimate_listing",
    "get_argument_summary",
    "get_authorizer_check_list",
    "get_authorizer_source",
    "get_block_statement_list",
    "get_compiler_check",
    "get_depth",
    "get_fact_list",
    "get_failed_check_detail_list",
    "get_failed_check_list",
    "get_policy_list",
    "get_schema_hash",
    "get_sub_schema",
    "get_type_set",
    "holds_surrogate",
    "is_allow_policy_matched",
    "is_compiler_check",
    "is_limit_error",
    "is_type_error",
    "normalize_schema",
    "parse_request_body",
    "read_call_params",
    "to_canonical_json",
]
