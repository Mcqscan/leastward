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
      `get_type_set`; `_`-prefixed functions below them are internal
      helpers of the JSON-to-facts projection.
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
         current path (recursive models: the deeper levels), and every
         reference past `_MAX_REF_EXPANSION_COUNT` expansions per schema
         (against exponential blow-up) are left as they are.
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
      every argument the same way.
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
    - `get_failed_check_list()` parses the message of an
      `AuthorizationError`, since biscuit-python 0.4.0 exposes failed checks
      only there; `get_failed_check_detail_list()` also gives the origin of
      each check (`AUTHORIZER`, or the index of its block). The message
      lists `Check n°N in <origin>: <source>` entries joined by `, `, and
      Biscuit renders string literals unescaped, so a literal can hold a
      header of its own. The parse reads the message against the checks
      the authorizer knows: its own (`authorizer_check_list`, as
      `get_authorizer_check_list` gives them for `authorize_call` and
      `authorize_listing`) and those of every block
      (`get_block_statement_list`). A header starts an entry only if it
      comes in Biscuit's order (the authorizer's checks, then block 0, 1,
      and so on, check numbers ascending within one origin) and the entry
      before it has exactly the source of the check it names; otherwise it
      is part of that source. Forged entries naming the authorizer, or a
      block before the forger's, are read as part of the forger's check. A
      holder can still forge an entry naming a check of their own block or
      of a later one (their own block splitting into other statements, see
      below); that only changes the refusals of their own token. Use the
      result only to choose how to report a denial, never to allow.
      `is_allow_policy_matched()` reads the start of the same message,
      which Biscuit writes before any check source, so no holder can forge
      it.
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
      JSON `null` is written as a literal `null` (biscuit_auth rejects None).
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
      biscuit_auth accepts only `timezone.utc`, so other offsets (and other
      zero-offset tzinfo objects) are converted to the same instant in UTC.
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
      `path_list` of the value and the `type_list` of its node. Arguments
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
      (64) levels, whatever its depth (`json.loads` raising
      `RecursionError` included); parsed arguments deeper than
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
    - all dynamic values go through biscuit_auth parameters (no string
      formatting of Datalog).
    - `authorize_call()` takes an already verified `Biscuit`: key selection
      (root key id) and revocation checks belong to the request layer. It
      raises on deny, like `Authorizer.authorize()`, and returns the
      `Authorizer`; `policy_list` defaults to `get_policy_list()`.
    - `extra_fact_list` carries server-side facts (e.g. `spent(...)` from a
      ledger, for cumulative budgets: tokens are stateless). Authorizer
      facts are visible to the checks of every token block.
    - authorizers get explicit limits (`build_authorizer_builder`): biscuit's
      default `max_time` is 1 ms, which a few regex checks exceed (each costs
      about 0.1 ms, the pattern being compiled at every evaluation), so
      denials would depend on the load of the host. `AUTHORIZER_MAX_TIME`
      bounds the CPU time one authorization may take by default (callers
      may pass their own `max_time`); `max_facts` and `max_iterations` keep
      biscuit's defaults. A refusal at a limit is an `AuthorizationError`
      whose whole message is `LIMIT_ERROR_TEXT` (`is_limit_error`), and one
      where a check met a value it cannot compare, `TYPE_ERROR_TEXT`
      (`is_type_error`). Whole messages, not parts: the message of a check
      failure starts with `authorization failed:` and quotes the failed
      checks, whose strings a holder writes.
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
    from biscuit_auth import Biscuit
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

import hashlib
import json
import math
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from urllib.parse import unquote

from biscuit_auth import AuthorizerBuilder, Check, Fact, Policy

# oldest `ad:compiler` version accepted in the authority block of a token:
# 3, the first with one binding check per block and the hash as bytes
MIN_COMPILER_VERSION = 3
# version of the projection: which facts the authorizer emits; compiled
# blocks check it (`agentdiet.caveats`), so an authorizer older than a
# token denies instead of ignoring the facts it does not emit
PROJECTION_VERSION = 2
# JSON `number` values are projected as integers in millionths
NUMBER_SCALE = 10**6
# bytes of SHA-256 kept in the schema hash of `mcp:schema`
SCHEMA_HASH_LENGTH = 16
# CPU time one authorization may take (biscuit's default is 1 ms)
AUTHORIZER_MAX_TIME = timedelta(milliseconds=20)
# origin of a failed check written by the authorizer, not by a token block
AUTHORIZER = "authorizer"
# the message of an AuthorizationError raised at a limit (time, facts)
LIMIT_ERROR_TEXT = "Reached Datalog execution limits"
# the message of an AuthorizationError raised when an expression of a
# check meets a value of a type it cannot compare (e.g. null <= 5)
TYPE_ERROR_TEXT = "Datalog  execution failure: Invalid type"

# the type names of JSON Schema; other names in `type` are left out
JSON_TYPE_SET = frozenset({"null", "boolean", "object", "array", "number", "string", "integer"})

# codes of ProjectionError
WRONG_TYPE = "wrong_type"
TOO_PRECISE = "too_precise"
OUT_OF_RANGE = "out_of_range"
INVALID_DATE_TIME = "invalid_date_time"
PROJECTION_ERROR_CODE_LIST = [WRONG_TYPE, TOO_PRECISE, OUT_OF_RANGE, INVALID_DATE_TIME]
# codes of InvalidRequestError
DUPLICATE_NAME = "duplicate_name"
SURROGATE = "surrogate"
TOO_DEEP = "too_deep"
INVALID_PARAMS = "invalid_params"
INVALID_REQUEST_CODE_LIST = [DUPLICATE_NAME, SURROGATE, TOO_DEEP, INVALID_PARAMS]

# deepest nesting of a request body (an object or array is one level more
# than its deepest member); the arguments sit two levels below the body
MAX_DEPTH = 64
MAX_ARGUMENTS_DEPTH = MAX_DEPTH - 2

_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
# digits of _INT64_MAX, and of NUMBER_SCALE's exponent
_INT64_DIGITS = 19
_NUMBER_SCALE_DIGITS = 6
# integers beyond are not exact in a double
MAX_SAFE_INTEGER = 2**53 - 1
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# RFC 3339, section 5.6
_DATE_TIME_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
                                r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")

_UNION_KEY_LIST = ["anyOf", "oneOf", "allOf"]
# keywords a merged union branch must not contradict in its parent
_TYPING_KEY_SET = {"type", "format"}

_CHILD_KEY_SET = {"properties", "additionalProperties", "items"}
# keywords that may sit beside a $ref without changing what it types
_ANNOTATION_KEY_SET = {"title", "description", "default", "examples", "deprecated",
                       "readOnly", "writeOnly", "$comment"}
# $ref expansions per normalized schema, against exponential blow-up
_MAX_REF_EXPANSION_COUNT = 1000

# an array index in a JSON pointer (RFC 6901): ASCII digits, no leading zero
_ARRAY_INDEX_PATTERN = re.compile(r"0|[1-9][0-9]*")
# a reference token whose every `%` starts a percent-encoded byte
_PERCENT_ENCODED_PATTERN = re.compile(r"(?:[^%]|%[0-9A-Fa-f]{2})*")
# UTF-16 surrogates: a string holding one is not Unicode text
_SURROGATE_PATTERN = re.compile("[\ud800-\udfff]")

_COMPILER_CHECK_CODE = "check if ad:compiler($v), $v >= {min_version}"
_COMPILER_CHECK_PATTERN = re.compile(r"check if ad:compiler\(\$v\), \$v >= -?\d+")

_FAILED_CHECK_INTRO = "the following checks failed: "
# start of an AuthorizationError message whose allow policy matched
_ALLOW_POLICY_MATCHED_TEXT = "authorization failed: an allow policy matched"
# starts each failed check in an AuthorizationError message; a string
# literal of a check can hold it too
_FAILED_CHECK_HEADER_PATTERN = re.compile(r"Check n°(\d+) in (?:block n°(\d+)|(authorizer)): ")
# joins the failed checks of an AuthorizationError message
_FAILED_CHECK_JOINER = ", "
# a statement of `get_block_statement_list` that is a check
_CHECK_STATEMENT_PATTERN = re.compile(r"(?:check if|check all|reject if)\b")


class ProjectionError(ValueError):
    """A value cannot be projected into a fact.

    Attributes:
        code (str): Why, one of `PROJECTION_ERROR_CODE_LIST`.
        path_list (list | None): Path of the argument, for call arguments.
        type_list (list[str]): Type set of the argument's node, sorted
            (empty when untyped or unknown).
    """

    def __init__(self, code, message, path_list=None, type_list=()):
        super().__init__(message)
        self.code = code
        self.path_list = path_list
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


def parse_request_body(body):
    """Parse the body of a request for an authorizer, refusing what two parsers may read apart.

    Args:
        body (str | bytes): The request body, as received.

    Returns:
        object: The parsed JSON value.

    Raises:
        InvalidRequestError: An object holds two members of the same name,
            the body is nested deeper than `MAX_DEPTH`, or a string holds a
            surrogate (see the module docstring).
        ValueError: The body is not JSON (`NaN` and `Infinity` included).
    """
    try:
        value = json.loads(body, object_pairs_hook=_reject_duplicate_names,
                           parse_constant=_reject_constant)
    except RecursionError:
        raise InvalidRequestError(f"the request is nested deeper than {MAX_DEPTH} levels",
                                  TOO_DEEP) from None
    if get_depth(value) > MAX_DEPTH:
        raise InvalidRequestError(f"the request is nested deeper than {MAX_DEPTH} levels",
                                  TOO_DEEP)
    if holds_surrogate(value):
        raise InvalidRequestError("a string of the request holds a UTF-16 surrogate",
                                  SURROGATE)
    return value


def read_call_params(params_dict):
    """Return the tool name and arguments of `tools/call` params.

    Args:
        params_dict (dict): `params` of the JSON-RPC request.

    Returns:
        tuple[str, dict]: The tool name and the arguments, `{}` when
        `arguments` is absent.

    Raises:
        InvalidRequestError: `params` is not an object, `name` is not a
            string, `arguments` is present but not an object (`null`
            included) or is nested deeper than `MAX_ARGUMENTS_DEPTH`, or the
            name or the arguments hold a surrogate.
    """
    if not isinstance(params_dict, dict):
        raise InvalidRequestError("params must be an object", INVALID_PARAMS)
    tool_name = params_dict.get("name")
    if not isinstance(tool_name, str):
        raise InvalidRequestError("params.name must be a string", INVALID_PARAMS)
    arguments_dict = params_dict.get("arguments", {})
    if not isinstance(arguments_dict, dict):
        raise InvalidRequestError("params.arguments must be an object", INVALID_PARAMS)
    _check_arguments_depth(arguments_dict)
    if holds_surrogate(tool_name) or holds_surrogate(arguments_dict):
        raise InvalidRequestError("a string of the call holds a UTF-16 surrogate", SURROGATE)
    return tool_name, arguments_dict


def get_depth(value):
    """Return the nesting depth of a JSON value: 0 for a scalar, one more per object or array."""
    depth = 0
    pending_list = [(value, 1)]
    while pending_list:
        item, level = pending_list.pop()
        if isinstance(item, dict):
            item = list(item.values())
        if isinstance(item, list):
            depth = max(depth, level)
            pending_list += [(child, level + 1) for child in item]
    return depth


def holds_surrogate(value):
    """Return whether a JSON value holds a string or member name with a UTF-16 surrogate."""
    if isinstance(value, str):
        return _SURROGATE_PATTERN.search(value) is not None
    if isinstance(value, dict):
        return any(holds_surrogate(key) or holds_surrogate(item) for key, item in value.items())
    if isinstance(value, list):
        return any(holds_surrogate(item) for item in value)
    return False


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict,
                   policy_list=None, extra_fact_list=None, extra_check_list=None,
                   max_time=None, min_compiler_version=None, now=None):
    """Authorize one tools/call against a verified token.

    Args:
        token (Biscuit): Verified token presented with the call; signature
            and revocation checks are the caller's job.
        server_name (str): Name of the called MCP server (`mcp:server`).
        tool_name (str): Name of the called tool (`mcp:tool`).
        arguments_dict (dict): `params.arguments` of the JSON-RPC request.
        schema_dict (dict): The tool's `inputSchema` from `tools/list`.
        policy_list (list[Policy] | None): Authorizer policies, tried in
            order. Defaults to `get_policy_list()`.
        extra_fact_list (list[Fact] | None): Server-side facts added to the
            authorizer, e.g. `spent(...)` for a cumulative budget.
        extra_check_list (list[Check] | None): Authorizer checks, added
            to the compiler check.
        max_time (timedelta | None): Time limit of the authorization;
            None means `AUTHORIZER_MAX_TIME`.
        min_compiler_version (int | None): Oldest `ad:compiler` version
            accepted (`get_compiler_check`); None means
            `MIN_COMPILER_VERSION`.
        now (datetime | None): Aware time of the call (`time`); None means
            the current time.

    Returns:
        Authorizer: The authorizer after a successful authorization, for
        queries or audit snapshots.

    Raises:
        AuthorizationError: A check failed, a deny policy matched or no
            policy matched.
        InvalidRequestError: The arguments are not an object, or a string
            holds a surrogate (see `get_fact_list`).
        ProjectionError: An argument cannot be projected (see the module
            docstring).
        TypeError: An argument has an unsupported JSON type.

    Note:
        This module is likely to become a class, with `server_name` and
        `tool_name` as its attributes.
    """
    if policy_list is None:
        policy_list = get_policy_list()
    fact_list = get_fact_list(server_name, tool_name, arguments_dict, schema_dict, now)
    fact_list += extra_fact_list or []
    check_list = get_authorizer_check_list(min_compiler_version, extra_check_list)
    authorizer = build_authorizer_builder(fact_list, policy_list, check_list,
                                          max_time).build(token)
    authorizer.authorize()
    return authorizer


def authorize_listing(token, server_name, tool_name, schema_dict, policy_list=None,
                      extra_fact_list=None, extra_check_list=None, max_time=None,
                      min_compiler_version=None, now=None):
    """Authorize a tool whatever its arguments, e.g. to list it.

    Args:
        token (Biscuit): Verified token; signature and revocation checks are
            the caller's job.
        server_name (str): Name of the MCP server (`mcp:server`).
        tool_name (str): Name of the tool (`mcp:tool`).
        schema_dict (dict): The tool's `inputSchema`, for its
            `mcp:schema` fact.
        policy_list (list[Policy] | None): Authorizer policies, tried in
            order. Defaults to `get_policy_list()`.
        extra_fact_list (list[Fact] | None): Server-side facts added to the
            authorizer, as for `authorize_call`.
        extra_check_list (list[Check] | None): Authorizer checks, as for
            `authorize_call`.
        max_time (timedelta | None): Time limit, as for `authorize_call`.
        min_compiler_version (int | None): As for `authorize_call`.
        now (datetime | None): As for `authorize_call`.

    Returns:
        Authorizer: The authorizer after a successful authorization.

    Raises:
        AuthorizationError: A check failed, a deny policy matched or no
            policy matched.
    """
    if policy_list is None:
        policy_list = get_policy_list()
    fact_list = _get_context_fact_list(server_name, tool_name, get_schema_hash(schema_dict),
                                       now)
    fact_list.append(Fact("mcp:listing(true)"))
    fact_list += extra_fact_list or []
    check_list = get_authorizer_check_list(min_compiler_version, extra_check_list)
    authorizer = build_authorizer_builder(fact_list, policy_list, check_list,
                                          max_time).build(token)
    authorizer.authorize()
    return authorizer


def get_compiler_check(min_version=None):
    """Return the authorizer check denying tokens of an older compiler.

    Args:
        min_version (int | None): Oldest accepted `ad:compiler` version;
            None means `MIN_COMPILER_VERSION`.

    Returns:
        Check: `check if ad:compiler($v), $v >= <min_version>`. Tokens
        without `ad:compiler` in their authority block fail it too.
    """
    if min_version is None:
        min_version = MIN_COMPILER_VERSION
    return Check(_COMPILER_CHECK_CODE, {"min_version": min_version})


def is_compiler_check(check_source):
    """Return whether a check is the check of `get_compiler_check`."""
    return _COMPILER_CHECK_PATTERN.fullmatch(check_source) is not None


def get_authorizer_check_list(min_compiler_version=None, extra_check_list=None):
    """Return the authorizer checks of `authorize_call` and `authorize_listing`.

    Args:
        min_compiler_version (int | None): As for `authorize_call`.
        extra_check_list (list[Check] | None): As for `authorize_call`.

    Returns:
        list[Check]: The compiler check, then the extra checks.
    """
    return [get_compiler_check(min_compiler_version), *(extra_check_list or [])]


def get_failed_check_list(error, token, authorizer_check_list):
    """Return the sources of the failed checks of an AuthorizationError.

    Args:
        error (AuthorizationError): Error raised by `authorize_call`,
            `authorize_listing` or `Authorizer.authorize()`.
        token (Biscuit): The token it authorized.
        authorizer_check_list (list[Check]): The authorizer's checks (see
            `get_failed_check_detail_list`).

    Returns:
        list[str]: One check source per failed check, e.g.
        `check if time($t), $t <= 2026-01-01T00:00:00Z`, in the error's
        order; empty if the error lists no failed check. Holders can forge
        entries of their own block and of later blocks only (see the
        module docstring).
    """
    return [source for _, source in
            get_failed_check_detail_list(error, token, authorizer_check_list)]


def is_limit_error(error):
    """Return whether an authorization stopped at one of the authorizer's limits.

    Args:
        error (AuthorizationError): Error raised by an authorization.

    Returns:
        bool: True when its whole message is `LIMIT_ERROR_TEXT`; a failed
        check holding that text in a string is not a limit.
    """
    return str(error) == LIMIT_ERROR_TEXT


def is_type_error(error):
    """Return whether an authorization stopped on a value a check cannot compare.

    Args:
        error (AuthorizationError): Error raised by an authorization.

    Returns:
        bool: True when its whole message is `TYPE_ERROR_TEXT`; a failed
        check holding that text in a string is not an evaluation error.
    """
    return str(error) == TYPE_ERROR_TEXT


def is_allow_policy_matched(error):
    """Return whether an allow policy matched in a denied authorization.

    With the policies of `get_policy_list()`, it did when the authority
    block grants the called tool (`right`): the denial came from failed
    checks only.

    Args:
        error (AuthorizationError): Error raised by an authorization.

    Returns:
        bool: True when the error says an allow policy matched.
    """
    return str(error).startswith(_ALLOW_POLICY_MATCHED_TEXT)


def get_failed_check_detail_list(error, token, authorizer_check_list):
    """Return the failed checks of an AuthorizationError with their origin.

    Args:
        error (AuthorizationError): Error raised by an authorization.
        token (Biscuit): The token it authorized.
        authorizer_check_list (list[Check]): The authorizer's checks, in the
            order they were added (`get_authorizer_check_list` for
            `authorize_call` and `authorize_listing`).

    Returns:
        list[tuple[int | str, str]]: `(origin, source)` per failed check, in
        the error's order: `origin` is the index of the check's block (0
        for the authority block) or `AUTHORIZER`. A holder can forge
        entries of their own block and of later blocks only (see the
        module docstring).
    """
    _, intro, check_text = str(error).partition(_FAILED_CHECK_INTRO)
    if not intro:
        return []

    source_by_key_dict = {(-1, index): str(check)
                          for index, check in enumerate(authorizer_check_list)}
    for block_index, statement_list in enumerate(get_block_statement_list(token)):
        check_list = [statement for statement in statement_list
                      if _CHECK_STATEMENT_PATTERN.match(statement)]
        for index, source in enumerate(check_list):
            source_by_key_dict[(block_index, index)] = source

    # per entry: its key, where its header starts, where its source starts;
    # a header that does not start an entry is part of the source before it
    entry_list = []
    for match in _FAILED_CHECK_HEADER_PATTERN.finditer(check_text):
        check_index, block_index, authorizer = match.groups()
        key = (-1 if authorizer else int(block_index), int(check_index))
        if not entry_list:
            if match.start() == 0:
                entry_list.append((key, match.start(), match.end()))
            continue

        previous_key, _, previous_start = entry_list[-1]
        previous_end = match.start() - len(_FAILED_CHECK_JOINER)
        expected = source_by_key_dict.get(previous_key)
        if (key > previous_key
                and check_text[previous_end:match.start()] == _FAILED_CHECK_JOINER
                and expected in (None, check_text[previous_start:previous_end])):
            entry_list.append((key, match.start(), match.end()))

    detail_list = []
    end_list = [header_start - len(_FAILED_CHECK_JOINER) for _, header_start, _ in entry_list[1:]]
    for (key, _, start), end in zip(entry_list, [*end_list, len(check_text)], strict=True):
        origin = AUTHORIZER if key[0] == -1 else key[0]
        detail_list.append((origin, check_text[start:end]))
    return detail_list


def get_block_statement_list(token):
    """Return the statements of every block of a token, as Biscuit renders them.

    Args:
        token (Biscuit): The token.

    Returns:
        list[list[str]]: Per block (index 0 for the authority block), its
        statements without the final `;`: facts, rules, `check if` /
        `check all` / `reject if`. Strings holding `;` and a line break
        split their statement (see the module docstring).
    """
    block_statement_list = []
    for index in range(token.block_count()):
        # the last statement ends in `;` and a line break; make sure of it
        source = token.block_source(index).rstrip() + "\n"
        statement_list = [statement.strip() for statement in source.split(";\n")]
        block_statement_list.append([statement for statement in statement_list if statement])

    return block_statement_list


def get_fact_list(server_name, tool_name, arguments_dict, schema_dict, now=None):
    """Project one tools/call into authorizer facts.

    Args:
        server_name (str): Name of the called MCP server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): `params.arguments` of the JSON-RPC request.
        schema_dict (dict): The tool's `inputSchema`, used to type leaves.
        now (datetime | None): Aware time of the call; None means the
            current time.

    Returns:
        list[Fact]: `mcp:server`, `mcp:tool`, `time` (`now`, UTC),
        `mcp:projection(PROJECTION_VERSION)` and `mcp:schema(server, tool,
        hash)` (`get_schema_hash`), followed by one `mcp:arg(path, value)` fact per JSON leaf of the arguments
        and one `mcp:arg_container(path, kind)` fact per object or array
        below the root (see the module docstring).

    Raises:
        InvalidRequestError: arguments_dict is not a dict, is nested deeper
            than `MAX_ARGUMENTS_DEPTH`, or the tool name or the arguments
            hold a surrogate; checked before projecting.
        ProjectionError: A value cannot be projected (see the module
            docstring): the first in the order of the projection.
        TypeError: A leaf has an unsupported JSON type.
    """
    if not isinstance(arguments_dict, dict):
        raise InvalidRequestError("arguments must be an object", INVALID_PARAMS)
    _check_arguments_depth(arguments_dict)
    if holds_surrogate(tool_name) or holds_surrogate(arguments_dict):
        raise InvalidRequestError("a string of the call holds a UTF-16 surrogate", SURROGATE)

    schema_dict = normalize_schema(schema_dict)
    if not isinstance(schema_dict, dict):
        schema_dict = {}
    fact_list = _get_context_fact_list(server_name, tool_name, _hash_summary(schema_dict), now)
    # members in code point order of their keys: which unprojectable value
    # is reported must not depend on the parser's member order
    for key, value in sorted(arguments_dict.items()):
        child_schema_dict = _get_property_schema(schema_dict, key)
        _collect_arg_facts(value, child_schema_dict, [key], fact_list)
    return fact_list


def get_policy_list():
    """Return the authorizer policies, most specific first."""
    return [
        Policy("allow if mcp:server($s), mcp:tool($t), right($s, $t)"),
        Policy("deny if true"),
    ]


def get_authorizer_source(fact_list, policy_list):
    """Render facts and policies as Datalog source, for inspection only."""
    statement_list = [str(fact) for fact in fact_list]
    statement_list += [str(policy) for policy in policy_list]
    return "".join(statement + ";\n" for statement in statement_list)


def build_authorizer_builder(fact_list, policy_list, check_list=None, max_time=None):
    """Return an AuthorizerBuilder with the given facts, checks and policies.

    Its time limit is max_time, or `AUTHORIZER_MAX_TIME` if None.
    """
    builder = AuthorizerBuilder()
    limits = builder.limits()
    limits.max_time = AUTHORIZER_MAX_TIME if max_time is None else max_time
    builder.set_limits(limits)
    for fact in fact_list:
        builder.add_fact(fact)
    for check in check_list or []:
        builder.add_check(check)
    for policy in policy_list:
        builder.add_policy(policy)
    return builder


def normalize_schema(schema_dict):
    """Return a copy of a schema with local $refs inlined and unions collapsed.

    Args:
        schema_dict (dict): A tool's `inputSchema`: the root its `$ref`s
            point into.

    Returns:
        dict: The schema, rewritten as described in the module docstring,
        recursively through `properties`, `additionalProperties` and
        `items`. Non-dict input is returned unchanged.
    """
    if not isinstance(schema_dict, dict):
        return schema_dict
    return _normalize(schema_dict, _RefResolver(schema_dict), (), 0)


def get_argument_summary(schema_dict):
    """Return the argument summary of a tool's inputSchema.

    Args:
        schema_dict (dict): The tool's `inputSchema`.

    Returns:
        list[dict]: One `{"path", "type"[, "format"]}` per argument path of
        the normalized schema, depth first in schema order (see the module
        docstring). Empty for a schema that is not a dict.
    """
    return _summarize(normalize_schema(schema_dict))


def get_schema_hash(schema_dict):
    """Return the hash of a tool's argument summary, as in `mcp:schema`.

    Args:
        schema_dict (dict): The tool's `inputSchema`.

    Returns:
        bytes: `SCHEMA_HASH_LENGTH` bytes (see the module docstring).
    """
    return _hash_summary(normalize_schema(schema_dict))


def convert_leaf_value(value, schema_dict):
    """Convert a JSON leaf into the Python value sent to biscuit_auth.

    Also accepts `Decimal` and aware `datetime`, so constraint bounds (see
    `agentdiet.caveats`) are projected by exactly the same rules as call
    arguments.

    Args:
        value (bool | int | float | Decimal | str | datetime): The leaf.
        schema_dict (dict): The leaf's sub-schema; may be empty.

    Returns:
        bool | int | str | datetime: `bool` and `str` unchanged; numbers
        scaled by `NUMBER_SCALE` under a `number` type, otherwise integral
        ones as plain ints and other ones scaled; `format: date-time`
        strings and aware datetimes as UTC datetimes (same instant). The
        JSON type is not checked here (see `get_fact_list`).

    Raises:
        ProjectionError: A number has more than 6 decimals, is out of
            range (see the module docstring), is not integral under an
            `integer`-only type, or a date-time is not RFC 3339, has no
            timezone, or is before 1970.
        TypeError: The value has an unsupported type.
    """
    # bool must be tested before int: bool is a subclass of int
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float, Decimal)):
        type_set = get_type_set(schema_dict)
        if "number" in type_set:
            # biscuit has no float type: fixed-point integer in millionths
            return _scale_number(value)
        if _is_integral(value):
            # JSON parsers may decode `5.0` as a float: 5 whatever the text
            return _to_safe_integer(value)
        if "integer" in type_set:
            raise ProjectionError(WRONG_TYPE, f"non-integral value for integer schema: "
                                              f"{value!r}", type_list=sorted(type_set))
        return _scale_number(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ProjectionError(INVALID_DATE_TIME, f"datetime without timezone: {value!r}")
        return _to_utc(value)
    if isinstance(value, str):
        if schema_dict.get("format") == "date-time":
            return _parse_date_time(value)
        return value
    raise TypeError(f"unsupported JSON leaf type: {type(value).__name__}")


def get_sub_schema(schema_dict, path_list):
    """Return the sub-schema at an `mcp:arg` path.

    Args:
        schema_dict (dict): The tool's `inputSchema`.
        path_list (list[str | int]): Path as in `mcp:arg`, e.g.
            `["items", 0, "sku"]`. String steps follow `properties`, then
            `additionalProperties`; integer steps follow `items`.

    Returns:
        dict | None: The sub-schema, or None if the path leaves the schema.
    """
    for step in path_list:
        if isinstance(step, int):
            next_schema_dict = schema_dict.get("items")
        elif step in schema_dict.get("properties", {}):
            next_schema_dict = schema_dict["properties"][step]
        else:
            next_schema_dict = schema_dict.get("additionalProperties")
        if not isinstance(next_schema_dict, dict):
            return None
        schema_dict = next_schema_dict
    return schema_dict


def get_type_set(schema_dict):
    """Return the schema `type` as a set of JSON Schema type names.

    `type` may be a string or a list. A `type` holding any name other than
    the seven of JSON Schema (`JSON_TYPE_SET`), e.g. `"int"` or `["integer",
    "any"]`, makes the node untyped (an empty set).
    """
    return set(_get_type_list(schema_dict))


class _RefResolver:
    """Local `$ref` lookup in one root schema, with an expansion budget."""

    def __init__(self, root_dict):
        self.root_dict = root_dict
        self.remaining_count = _MAX_REF_EXPANSION_COUNT

    def resolve(self, ref):
        """Return the target of a local reference, or None."""
        if ref == "#":
            return self.root_dict
        if not ref.startswith("#/"):
            return None
        node = self.root_dict
        for token in ref[2:].split("/"):
            # a JSON pointer in a URI fragment: percent-decoded, then ~1 ~0;
            # a `%` without two hex digits, or bytes that are not UTF-8,
            # leave the reference unresolved
            if not _PERCENT_ENCODED_PATTERN.fullmatch(token):
                return None
            try:
                token = unquote(token, errors="strict")
            except UnicodeDecodeError:
                return None
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif (isinstance(node, list) and _ARRAY_INDEX_PATTERN.fullmatch(token)
                  and int(token) < len(node)):
                node = node[int(token)]
            else:
                return None
        return node


def _normalize(schema_dict, resolver, ref_tuple, depth):
    """Normalize one node at depth; ref_tuple holds the references being expanded."""
    if depth >= MAX_DEPTH:
        return _truncate(schema_dict)
    schema_dict, ref_tuple = _normalize_node(schema_dict, resolver, ref_tuple, depth)
    result_dict = dict(schema_dict)
    if isinstance(result_dict.get("properties"), dict):
        result_dict["properties"] = {
            key: _normalize(sub_schema_dict, resolver, ref_tuple, depth + 1)
            if isinstance(sub_schema_dict, dict) else sub_schema_dict
            for key, sub_schema_dict in result_dict["properties"].items()
        }
    for key in ("additionalProperties", "items"):
        if isinstance(result_dict.get(key), dict):
            result_dict[key] = _normalize(result_dict[key], resolver, ref_tuple, depth + 1)
    return result_dict


def _truncate(schema_dict):
    """Return a node at MAX_DEPTH as it is, without its children and its union."""
    return {key: value for key, value in schema_dict.items()
            if key not in _CHILD_KEY_SET and key not in _UNION_KEY_LIST}


def _inline_ref(schema_dict, resolver, ref_tuple):
    """Return (schema_dict with its local $ref inlined, extended ref_tuple)."""
    # a target may itself be a reference
    while True:
        ref = schema_dict.get("$ref")
        if not isinstance(ref, str) or ref in ref_tuple or resolver.remaining_count <= 0:
            return schema_dict, ref_tuple
        sibling_dict = {key: value for key, value in schema_dict.items() if key != "$ref"}
        if sibling_dict.keys() - _ANNOTATION_KEY_SET:
            return schema_dict, ref_tuple
        target_dict = resolver.resolve(ref)
        if not isinstance(target_dict, dict):
            return schema_dict, ref_tuple
        resolver.remaining_count -= 1
        schema_dict = {**target_dict, **sibling_dict}
        ref_tuple = ref_tuple + (ref,)


def _normalize_node(schema_dict, resolver, ref_tuple, depth):
    """Inline the references of one node and collapse its union, not its children.

    Returns (node, the references expanded on its path, its own included).
    """
    schema_dict, ref_tuple = _inline_ref(schema_dict, resolver, ref_tuple)
    return _collapse_union(schema_dict, resolver, ref_tuple, depth)


def _collapse_union(schema_dict, resolver, ref_tuple, depth):
    """Return (schema_dict with its nullable union merged, its references).

    Unchanged, with ref_tuple, when the union does not collapse. A merged
    node takes the references of its typed branch, so its children are
    normalized once, with every reference expanded on their path.
    """
    union_key_list = [key for key in _UNION_KEY_LIST if key in schema_dict]
    if len(union_key_list) != 1 or schema_dict.keys() & _TYPING_KEY_SET:
        return schema_dict, ref_tuple
    union_key = union_key_list[0]
    branch_list = schema_dict[union_key]
    if not isinstance(branch_list, list) or not all(isinstance(branch, dict)
                                                    for branch in branch_list):
        return schema_dict, ref_tuple
    # references and unions first: a branch may be a reference; its
    # children are normalized once, below the merged node
    # a branch is one level deeper than its node
    if depth + 1 >= MAX_DEPTH:
        branch_pair_list = [(_truncate(branch), ref_tuple) for branch in branch_list]
    else:
        branch_pair_list = [_normalize_node(branch, resolver, ref_tuple, depth + 1)
                            for branch in branch_list]
    if union_key == "allOf":
        typed_pair_list = branch_pair_list
    else:
        typed_pair_list = [(branch, branch_ref_tuple)
                           for branch, branch_ref_tuple in branch_pair_list
                           if get_type_set(branch) != {"null"}]
    if len(typed_pair_list) != 1:
        return schema_dict, ref_tuple
    branch_dict, branch_ref_tuple = typed_pair_list[0]
    type_set = get_type_set(branch_dict)
    # an untyped branch (unresolved $ref, {}) would become "null only"
    if not type_set:
        return schema_dict, ref_tuple

    merged_dict = {key: value for key, value in schema_dict.items() if key != union_key}
    merged_dict.update(branch_dict)
    if len(typed_pair_list) < len(branch_list):
        merged_dict["type"] = sorted(type_set | {"null"})
    return merged_dict, branch_ref_tuple


def _summarize(schema_dict):
    """Return the argument summary of a normalized schema."""
    summary_list = []
    if isinstance(schema_dict, dict):
        _collect_summary(schema_dict, [], summary_list)
    return summary_list


def _collect_summary(schema_dict, path_list, summary_list):
    """Append the summary entries of the arguments below schema_dict, depth first."""
    child_list = []
    property_dict = schema_dict.get("properties")
    if isinstance(property_dict, dict):
        child_list += list(property_dict.items())
    # null: any key not in `properties`; 0: any index
    child_list.append((None, schema_dict.get("additionalProperties")))
    child_list.append((0, schema_dict.get("items")))

    for step, child_schema_dict in child_list:
        if not isinstance(child_schema_dict, dict):
            continue
        child_path_list = path_list + [step]
        entry_dict = {"path": child_path_list, "type": sorted(_get_type_list(child_schema_dict))}
        if isinstance(child_schema_dict.get("format"), str):
            entry_dict["format"] = child_schema_dict["format"]
        summary_list.append(entry_dict)
        _collect_summary(child_schema_dict, child_path_list, summary_list)


def _get_type_list(schema_dict):
    """Return the type names of the schema `type`, unique, in order.

    Empty (untyped) when `type` is missing or holds anything but JSON Schema
    type names.
    """
    schema_type = schema_dict.get("type")
    if not isinstance(schema_type, list):
        schema_type = [] if schema_type is None else [schema_type]
    if not all(isinstance(item, str) and item in JSON_TYPE_SET for item in schema_type):
        return []
    return list(dict.fromkeys(schema_type))


def to_canonical_json(value):
    """Return a JSON value as RFC 8785 canonical JSON (see the module docstring).

    Args:
        value: A JSON value as `json.loads` returns it (dict, list, str,
            int, float, bool, None).

    Returns:
        str: The canonical text; encode it in UTF-8 to hash it.

    Raises:
        CanonicalJsonError: A number beyond binary64, or a string holding a
            lone surrogate.
        TypeError: A value of no JSON type.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number_to_canonical_text(value)
    if isinstance(value, str):
        if holds_surrogate(value):
            raise CanonicalJsonError("a string holds a lone surrogate")
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(to_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        key_list = sorted(value, key=_get_utf16_sort_key)
        return "{" + ",".join(f"{to_canonical_json(key)}:{to_canonical_json(value[key])}"
                              for key in key_list) + "}"
    raise TypeError(f"not a JSON value: {value!r}")


def _hash_summary(schema_dict):
    """Return the schema hash of a normalized schema."""
    summary_list = sorted(_summarize(schema_dict),
                          key=lambda entry: to_canonical_json(entry["path"]))
    digest = hashlib.sha256(to_canonical_json(summary_list).encode("utf-8")).digest()
    return digest[:SCHEMA_HASH_LENGTH]


def _get_context_fact_list(server_name, tool_name, schema_hash, now):
    """Return the facts of a call or listing that do not depend on arguments.

    `mcp:server`, `mcp:tool`, `time` (`now`, or the current time, UTC),
    `mcp:projection` and `mcp:schema` (the called tool's schema hash).
    """
    if now is None:
        now = datetime.now(tz=UTC)
    elif now.tzinfo is None:
        raise ValueError(f"now must be an aware datetime: {now!r}")

    return [
        Fact("mcp:server({name})", {"name": server_name}),
        Fact("mcp:tool({name})", {"name": tool_name}),
        Fact("time({now})", {"now": now.astimezone(UTC)}),
        Fact("mcp:projection({version})", {"version": PROJECTION_VERSION}),
        Fact("mcp:schema({server}, {tool}, {hash})",
             {"server": server_name, "tool": tool_name, "hash": schema_hash}),
    ]


def _get_property_schema(schema_dict, key):
    """Return the sub-schema of an object property, or an empty dict.

    A sub-schema that is not an object (`true`, `false`) is an empty dict.
    """
    property_dict = schema_dict.get("properties", {})
    if key in property_dict:
        sub_schema_dict = property_dict[key]
    else:
        sub_schema_dict = schema_dict.get("additionalProperties")
    return sub_schema_dict if isinstance(sub_schema_dict, dict) else {}


def _get_item_schema(schema_dict):
    """Return the sub-schema of array items, or an empty dict."""
    items = schema_dict.get("items")
    if isinstance(items, dict):
        return items
    return {}


def _to_decimal(value):
    """Return a number as an exact Decimal, or raise ProjectionError if not finite."""
    # str() gives the shortest repr of a float, so Decimal is exact here
    decimal_value = value if isinstance(value, Decimal) else Decimal(str(value))
    if not decimal_value.is_finite():
        raise ProjectionError(OUT_OF_RANGE, f"number out of range: {value!r}")
    return decimal_value


def _is_integral(value):
    """Return whether a finite number has an integral value (`5`, `5.0`)."""
    if isinstance(value, int):
        return True
    decimal_value = value if isinstance(value, Decimal) else Decimal(str(value))
    return decimal_value.is_finite() and decimal_value == decimal_value.to_integral_value()


def _to_safe_integer(value):
    """Return an integral number as an int within +-(2^53 - 1), or raise ProjectionError."""
    result = value if isinstance(value, int) else int(_to_decimal(value))
    if not -MAX_SAFE_INTEGER <= result <= MAX_SAFE_INTEGER:
        raise ProjectionError(OUT_OF_RANGE, f"integer out of range (2^53 - 1): {value!r}")
    return result


def _scale_number(value):
    """Return value * NUMBER_SCALE as an exact int64, or raise ProjectionError.

    Works on the digits and the exponent, in no decimal context: a
    multiplication would round values of more than 28 digits first.
    `TOO_PRECISE` is checked before `OUT_OF_RANGE`.
    """
    sign, digit_tuple, exponent = _to_decimal(value).as_tuple()
    digit_text = "".join(map(str, digit_tuple))
    significant_text = digit_text.rstrip("0")
    if not significant_text:
        return 0

    # exponent of the last non-zero digit, once scaled
    exponent += len(digit_text) - len(significant_text) + _NUMBER_SCALE_DIGITS
    if exponent < 0:
        raise ProjectionError(TOO_PRECISE, f"number not representable in millionths: {value!r}")
    # bounds the integer built below: int64 has 19 digits
    if len(significant_text) + exponent > _INT64_DIGITS:
        raise ProjectionError(OUT_OF_RANGE, f"scaled number out of int64 range: {value!r}")

    result = int(significant_text) * 10**exponent
    if sign:
        result = -result
    if not _INT64_MIN <= result <= _INT64_MAX:
        raise ProjectionError(OUT_OF_RANGE, f"scaled number out of int64 range: {value!r}")
    return result


def _parse_date_time(value):
    """Parse an RFC 3339 date-time into a UTC datetime (same instant), or raise."""
    if not _DATE_TIME_PATTERN.fullmatch(value):
        raise ProjectionError(INVALID_DATE_TIME, f"not an RFC 3339 date-time: {value!r}")
    try:
        # fromisoformat takes T and Z in upper case only
        parsed = datetime.fromisoformat(value.upper())
    except ValueError:
        raise ProjectionError(INVALID_DATE_TIME,
                              f"not an RFC 3339 date-time: {value!r}") from None
    return _to_utc(parsed)


def _to_utc(value):
    """Return an aware datetime in UTC, or raise ProjectionError if out of range.

    The same instant may fall outside Python's years 1 to 9999 in UTC (e.g.
    9999-12-31T23:59:59-01:00); dates before 1970 are refused too.
    """
    try:
        value = value.astimezone(UTC)
    except OverflowError:
        raise ProjectionError(OUT_OF_RANGE,
                              f"date-time out of range: {value.isoformat()!r}") from None
    if value < _EPOCH:
        raise ProjectionError(OUT_OF_RANGE, f"date-time before 1970: {value.isoformat()!r}")
    return value


def _get_json_type_set(value):
    """Return the JSON Schema types of a JSON value (both numeric ones if integral)."""
    if value is None:
        return {"null"}
    if isinstance(value, bool):
        return {"boolean"}
    if isinstance(value, (int, float, Decimal)):
        return {"integer", "number"} if _is_integral(value) else {"number"}
    if isinstance(value, str):
        return {"string"}
    if isinstance(value, dict):
        return {"object"}
    if isinstance(value, list):
        return {"array"}
    raise TypeError(f"unsupported JSON leaf type: {type(value).__name__}")


def _collect_arg_facts(value, schema_dict, path_list, fact_list):
    """Append the mcp:arg and mcp:arg_container facts of value to fact_list.

    Depth first, object members in code point order of their keys, array
    items by index; a container's type is checked before its children.
    """
    type_set = get_type_set(schema_dict)
    # a JSON number beyond binary64 (`1e400`), on any node
    if isinstance(value, (float, Decimal)) and not Decimal(value).is_finite():
        raise ProjectionError(OUT_OF_RANGE, f"argument {path_list!r}: number out of range",
                              path_list, sorted(type_set))
    if type_set and not type_set & _get_json_type_set(value):
        raise ProjectionError(WRONG_TYPE, f"argument {path_list!r} is not of type "
                                          f"{sorted(type_set)}", path_list, sorted(type_set))

    if isinstance(value, dict):
        fact_list.append(_make_container_fact(path_list, "object"))
        for key, child in sorted(value.items()):
            child_schema_dict = _get_property_schema(schema_dict, key)
            _collect_arg_facts(child, child_schema_dict, path_list + [key], fact_list)
        return
    if isinstance(value, list):
        fact_list.append(_make_container_fact(path_list, "array"))
        item_schema_dict = _get_item_schema(schema_dict)
        for index, child in enumerate(value):
            _collect_arg_facts(child, item_schema_dict, path_list + [index], fact_list)
        return
    if value is None:
        fact_list.append(Fact("mcp:arg({path}, null)", {"path": path_list}))
        return
    try:
        leaf = convert_leaf_value(value, schema_dict)
    except ProjectionError as error:
        raise ProjectionError(error.code, f"argument {path_list!r}: {error}", path_list,
                              sorted(type_set)) from None
    fact_list.append(Fact("mcp:arg({path}, {value})", {"path": path_list, "value": leaf}))


def _check_arguments_depth(arguments_dict):
    """Refuse arguments nested deeper than they can be in a body within MAX_DEPTH."""
    if get_depth(arguments_dict) > MAX_ARGUMENTS_DEPTH:
        raise InvalidRequestError(f"the arguments are nested deeper than "
                                  f"{MAX_ARGUMENTS_DEPTH} levels", TOO_DEEP)


def _reject_duplicate_names(pair_list):
    """object_pairs_hook of json.loads refusing two members of the same name."""
    object_dict = {}
    for key, value in pair_list:
        if key in object_dict:
            raise InvalidRequestError(f"duplicate member name {key!r}", DUPLICATE_NAME)
        object_dict[key] = value
    return object_dict


def _reject_constant(name):
    """parse_constant hook of json.loads refusing NaN and Infinity, which are not JSON."""
    raise ValueError(f"not JSON: {name}")


def _make_container_fact(path_list, kind):
    """Return the mcp:arg_container fact of an object or array at path_list."""
    return Fact("mcp:arg_container({path}, {kind})", {"path": path_list, "kind": kind})


def _get_utf16_sort_key(name):
    """Return the sort key of a member name in RFC 8785: its UTF-16 code units."""
    if not isinstance(name, str):
        raise TypeError(f"member name is not a string: {name!r}")
    if holds_surrogate(name):
        raise CanonicalJsonError("a member name holds a lone surrogate")
    # big-endian bytes compare as the code units they encode
    return name.encode("utf-16-be")


def _number_to_canonical_text(value):
    """Return a number as ECMAScript's Number::toString writes its binary64 value."""
    try:
        number = float(value)
    except OverflowError:
        raise CanonicalJsonError(f"number beyond binary64: {value!r}") from None
    if not math.isfinite(number):
        raise CanonicalJsonError(f"number beyond binary64: {value!r}")
    if number == 0:
        return "0"

    # repr gives the shortest digits that read back as the same double
    _, digit_tuple, exponent = Decimal(repr(abs(number))).as_tuple()
    digit_list = list(digit_tuple)
    while len(digit_list) > 1 and digit_list[-1] == 0:
        digit_list.pop()
        exponent += 1
    digits = "".join(map(str, digit_list))
    # ECMAScript's k (digit count) and n (position of the decimal point)
    digit_count = len(digits)
    point = exponent + digit_count

    sign = "-" if number < 0 else ""
    if digit_count <= point <= 21:
        return sign + digits + "0" * (point - digit_count)
    if 0 < point <= 21:
        return f"{sign}{digits[:point]}.{digits[point:]}"
    if -6 < point <= 0:
        return f"{sign}0.{'0' * -point}{digits}"
    exponent_text = f"{'+' if point - 1 >= 0 else '-'}{abs(point - 1)}"
    if digit_count == 1:
        return f"{sign}{digits}e{exponent_text}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exponent_text}"
