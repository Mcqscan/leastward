"""Tool schemas, argument projection and the authorizer of tool calls.

Projects the arguments of an MCP (Model Context Protocol) `tools/call` into the
`mcp:*` Datalog facts of the profile (chapters 2 to 4), against the tool's
`inputSchema`, and authorizes calls and listings of a verified Biscuit token
with them (chapter 7). Key selection and revocation belong to the request
layer.

Implementation details:
    - public API, defined first in decreasing order of expected use:
      `parse_request_body`, `read_call_params`, `holds_surrogate`,
      `authorize_call`, `authorize_listing`, `get_compiler_check`,
      `is_compiler_check`, `get_authorizer_check_list`, `get_failed_check_list`,
      `get_failed_check_detail_list`, `get_block_statement_list`, `get_fact_list`,
      `get_policy_list`, `get_authorizer_source`,
      `build_authorizer_builder`, then the schema helpers shared with
      `leastward.caveats`: `normalize_schema`, `get_argument_summary`,
      `get_schema_hash`, `convert_leaf_value`, `get_sub_schema`,
      `get_type_set`, `to_canonical_json`.
    - every function wraps the core library, in Rust (`leastward._core`,
      the crate's `projection`, `schema`, `canonical` and `authorization`
      modules): what follows describes their behaviour, the sections cited
      being those of the profile (`spec/profile.md`). Authorizations
      release the GIL while Biscuit runs.
    - `normalize_schema()` rewrites the schema shapes Pydantic produces into
      the typed form the projection reads, as section 3.1 says: local
      references inlined (resolved as section 3.2 says) within the
      expansion budgets, nullable unions collapsed (`int | None` ->
      `{"type": ["integer", "null"]}`), nodes at depth `MAX_DEPTH` not
      normalized, so reading a schema never recurses deeper, whatever its
      nesting.
      What is left as is stays untyped (fail closed: no numeric or date
      constraint compiles on it). `get_fact_list` applies it, and so do the
      compiler and `json_form`: the projection and the compiler must type
      every argument the same way. A schema is normalized and hashed once:
      the core keeps the last 256 results per
      process, keyed by the schema as given (member order included).
    - `get_argument_summary()` lists every argument path the compiler can
      target in the normalized schema, with its type set and `format`
      (section 3.5), so editing anything else changes nothing the compiler
      reads.
    - `get_schema_hash()` binds a token to that summary (section 3.6),
      returned as `bytes`.
      Every projection (call or listing) gets `mcp:schema(server, tool,
      hash)` of the called tool, and the binding check of every compiled
      block names it for each of its tools (`leastward.caveats`, section
      6.4): a token compiled against another summary denies the tool's
      calls and listings until reissued.
    - `authorize_listing()` asks whether a tool is allowed whatever its
      arguments (e.g. to filter `tools/list`), the listing question of
      section 7.4: same context facts as a call, no `mcp:arg`, plus
      `mcp:listing(true)`, which argument checks compiled by
      `leastward.caveats` accept as an alternative (section 6.5). Raw
      Datalog argument checks without the alternative hide the tool (fail
      closed). Never add the fact when authorizing a call (section 2.2).
    - `get_failed_check_list()` and `get_failed_check_detail_list()` read
      the failed checks of an `AuthorizationError` from the error
      biscuit-auth returned (structured, in Biscuit's order, section 8.4),
      never from its text; the detail list also gives the origin of each
      check (`AUTHORIZER`, or the index of its block).
      `is_allow_policy_matched()`, `is_limit_error()` and `is_type_error()`
      read the kind of the same error. Their `token` and
      `authorizer_check_list` arguments are ignored.
    - `get_block_statement_list()` splits every block of
      `Biscuit.block_source` into statements as section 8.1 says: exactly
      for blocks written by `leastward.caveats`, not always for others, so
      use the result only to describe a token (e.g. a constraint-aware
      listing), never to allow.
    - every projection (call or listing) also gets
      `mcp:projection(PROJECTION_VERSION)`, the version of the facts this
      module emits, which the projection check of compiled blocks reads
      (sections 1.3 and 6.4). Version 2: the facts described here, the
      schema hash as bytes (version 1 wrote it as a hex string).
    - `mcp:arg` paths are arrays of keys / indexes (e.g. `["items", 0]`,
      section 2.3); JSON `null` is written as a literal `null`.
    - every object or array below the root also gets an
      `mcp:arg_container(path, kind)` fact (section 4.2). Without it, a
      container where a scalar is expected leaves no fact at `path`, so a
      `reject if mcp:arg(path, ...)` never fires: `{"amount": [20]}` would
      pass "amount, if present, is at most 10". Compiled caveats reject
      such containers explicitly.
    - type check (section 4.2): a value whose node is typed must have a
      JSON type in that set, or the call is unprojectable (`WRONG_TYPE`).
      So no validation against the schema is needed before authorizing: a
      server may still run one, e.g. for `enum` or `pattern`.
    - biscuit has no float type: JSON numbers are scaled by `NUMBER_SCALE`
      (10^6) or kept as plain integers by the type set of their node
      (sections 2.4 and 4.3), unprojectable (`TOO_PRECISE`,
      `OUT_OF_RANGE`) rather than rounded. Caveats compare against scaled
      literals, e.g. `$a <= {cap}` with `cap = 100 * NUMBER_SCALE`.
      Scaling shifts the decimal's exponent, in no decimal context, so
      values of more than 28 significant digits are not rounded first.
      `Decimal` values follow the same rules as floats.
    - schema `type` may be a string or a list (e.g. `["number", "null"]`);
      a non-standard type name makes the node untyped (section 3.3), in
      the projection, the compiler and the argument summary alike.
    - strings with `format: date-time` become UTC datetimes (Datalog
      dates), as section 4.4 says (`INVALID_DATE_TIME` outside its
      grammar, `OUT_OF_RANGE` outside the range of section 2.5). Aware
      `datetime` values (constraint bounds) are converted the same way.
    - unprojectable values raise `ProjectionError` (a `ValueError`) with
      a `code` (`PROJECTION_ERROR_CODE_LIST`) and, for call arguments, the
      `path` of the value and the `type_list` of its node; the first
      unprojectable value in the order of section 4.2 is reported, whatever
      the member order of the parser.
    - requests are read before any projection (section 4.6):
      `parse_request_body` refuses duplicate member names, lone UTF-16
      surrogates and a body nested deeper than `MAX_DEPTH`; parsed
      arguments deeper than `MAX_ARGUMENTS_DEPTH` are refused by
      `read_call_params` and `get_fact_list`; `read_call_params` refuses
      params of the wrong shape and surrogates in the name or the
      arguments; `get_fact_list` checks the arguments and the tool name
      again. All raise `InvalidRequestError`, answered as an invalid
      request (a JSON-RPC error), never as a refusal; its `code` says which
      (`duplicate_name`, `surrogate`, `too_deep`, `invalid_params`), for
      audit events.
    - sub-schemas as section 3.4 says; a missing one, or one that is not
      an object, is an empty dict: its leaves are projected as untyped
      ones. Checking arguments against the schema is the server's job.
    - default policies (section 7.3): allow when the token grants
      `right(server, tool)`, otherwise deny.
    - all dynamic values go through Biscuit terms (no string
      formatting of Datalog).
    - `authorize_call()` takes an already verified `Biscuit`: key selection
      (root key id) and revocation checks belong to the request layer. It
      raises on deny, like `Authorizer.authorize()`, and returns the
      `Authorizer`; its policies are `get_policy_list()`.
    - `extra_fact_list` carries server-side facts (e.g. `lw:ledger(true)`
      from a server that keeps a budget ledger). Authorizer facts are
      visible to the checks of every token block.
    - authorizers get explicit limits (`build_authorizer_builder`): biscuit's
      default `max_time` is 1 ms, which a few regex checks exceed (each costs
      about 0.1 ms, the pattern being compiled at every evaluation), so
      denials would depend on the load of the host. `AUTHORIZER_MAX_TIME`
      (200 ms) bounds the CPU time one authorization may take by default,
      a safety net for busy hosts (callers may pass their own `max_time`);
      `AUTHORIZER_MAX_STEPS` bounds its work whatever the host;
      `max_facts` and `max_iterations` keep biscuit's defaults. A refusal at a limit
      (`is_limit_error`), or where a check met a value it cannot compare
      (`is_type_error`), is told by the kind of biscuit-auth's error, never
      by its text, which quotes the failed checks a holder writes.
    - `authorize_call()` and `authorize_listing()` add the compiler check
      of section 7.3 (`get_compiler_check`), with `MIN_COMPILER_VERSION`
      or `min_compiler_version`: raising the minimum after a compiler fix
      retires the tokens compiled with the flaw. With the projection and
      schema facts they emit, the defaults are what the profile requires
      of an authorizer.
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
      canonical JSON of section 2.6 (schema hashes, audit argument
      hashes). A value with no canonical form (a number beyond binary64,
      read as an infinity, or an integer too large for a double; a string
      holding a lone surrogate) raises `CanonicalJsonError`.

Usage tips:
    from leastward.biscuit import Biscuit, Fact
    from leastward.tool_schema import tool_schema as ts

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

    # as a server that keeps a budget ledger
    ts.authorize_call(token, "orders.b.com", "query_orders",
                      arguments_dict, input_schema_dict,
                      extra_fact_list=[Fact("lw:ledger(true)")])

    # inspect the projected Datalog without authorizing
    fact_list = ts.get_fact_list("orders.b.com", "query_orders",
                                 arguments_dict, input_schema_dict)
    print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))

    `arguments_dict` is `params.arguments` of the JSON-RPC request;
    `input_schema_dict` is the tool's `inputSchema` from `tools/list`.
    Runnable end-to-end example: `uv run python examples/tool_schema_demo.py`.
"""

from datetime import timedelta

from leastward import _core
from leastward._core import (
    authorize_call,
    authorize_listing,
    build_authorizer_builder,
    convert_leaf_value,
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

# oldest `lw:compiler` version accepted in the authority block of a token:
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
    "DUPLICATE_NAME",
    "INVALID_DATE_TIME",
    "INVALID_PARAMS",
    "INVALID_REQUEST_CODE_LIST",
    "JSON_TYPE_SET",
    "LIMIT_ERROR_TEXT",
    "MAX_ARGUMENTS_DEPTH",
    "MAX_DEPTH",
    "MAX_SAFE_INTEGER",
    "MIN_COMPILER_VERSION",
    "NUMBER_SCALE",
    "OUT_OF_RANGE",
    "PROJECTION_ERROR_CODE_LIST",
    "PROJECTION_VERSION",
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
