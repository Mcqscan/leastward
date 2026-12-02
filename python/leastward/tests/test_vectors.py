"""
Intention:
    Conformance runner of the AgentDiet profile vectors: load every case of
    `spec/vectors/<family>/<case>.json` and check that the implementation
    gives its `expected` result, using nothing but the vector files and the
    public API of `agentdiet`. It is the model for the runners of other
    implementations (TypeScript first): each family below says which
    operation of the profile it calls and how it compares.

Implementation details:
    - keys: `keys.json` holds the test key pair (Ed25519, raw bytes in hex).
      Tokens in inputs are URL-safe base64, verified with the public key;
      their `blocks` are the `block_source` of each block, compared byte
      for byte, so a rendering change in Biscuit is caught.
    - times are RFC 3339 strings; every authorization fixes `time` (the
      `now` of the call) and `resource` (an `mcp:resource(uri)` fact, as a
      resource server adds it).
    - per family:
      - normalization: `ts.normalize_schema`, `ts.get_argument_summary`,
        `ts.get_schema_hash`, each compared when the case has it; an edit
        case compares the hashes of `schema` and `edited_schema`;
      - projection: the facts of `ts.get_fact_list`, rendered and sorted
        (their order is not normative), or `error: "unprojectable"` with
        the `code` and the `path` of the `ts.ProjectionError` it raises
        (the first unprojectable value). A case with a `request` (the raw
        text of a `tools/call` request, for what a parsed value cannot
        hold: duplicate member names, `1e400`, escaped surrogates) reads
        it with `ts.parse_request_body` and `ts.read_call_params` first;
        `error: "invalid_request"` when they, or `ts.get_fact_list`, raise
        `ts.InvalidRequestError`;
      - compilation: policies parsed from their JSON form, compiled into a
        grant block (signed with the test key, plus the audience check of
        `cv.get_resource_check` when `resource` is set) or a caveat block
        (appended to a token with an empty authority block); the
        `block_source` of that block equals `expected.block_source`, and
        each of its statements (split by `ts.get_block_statement_list`)
        reads back (`decompiler.recognize_check` with the input's schemas,
        as JSON as for decompilation) as the entry of `expected.recognized`
        at the same index, `null` for a fact or an unrecognized check;
      - rejection: the first stage that raises `errors.PolicyError`
        (`policy`: parsing the JSON form; `resource`: the audience check;
        `compile`: compiling) equals `expected.stage`, and its `code`
        equals `expected.class`;
      - authorization: `ts.authorize_call` (or `ts.authorize_listing` when
        `listing` is true) with the default policies and the compiler check,
        and `ad:ledger(true)` when `ledger` is true;
        the decision and the failed checks (origin and source, sorted). For
        a denied call, also `rs.authorize_call`: the text of its
        `CallDeniedError` as `reason`, or of its `TokenError` as
        `token_error` (`has_ledger` as `ledger`);
      - decompilation: `decompiler.recognize_check` with the tools'
        schemas, compared as JSON (the constraint in its JSON form,
        `json_form.constraint_to_json`), for checks no compilation case
        holds (fixed shapes, units without a schema, checks that must not
        be recognized), or the statements of every block
        (`ts.get_block_statement_list`) for a case with a token;
      - listing: the tools listed by `rs.get_listed_tool_set`, in input
        order, as `listing.annotate_tool_list` shows them;
      - cost: `ts.estimate_call` (or `ts.estimate_listing` when `listing` is
        true) with the resource fact, as an integer `estimate`; past
        `ts.MAX_AUTHORIZATION_COST`, also the `cost` attribute (`call` or
        `token`) of the `AuthorizationError` the authorization raises before
        evaluating anything; a token the estimate refuses has `estimate`
        null and `cost` `token`;
      - refusal: `rs.authorize_call` (or `rs.is_tool_listed` when
        `operation` says so): `allowed`, `denied` with the reason of
        `CallDeniedError`, `token_error` with the text of `TokenError`, or
        `listed` / `unknown_tool`;
      - budget: `rs.decide_call` with `has_ledger` as `ledger`, then the
        vectors' ledger: `spent` holds each entry's total before the call,
        in chain order (0 for entries past its end); the first entry whose
        total plus amount passes its limit refuses the call
        (`rs.get_budget_denial`), else it is allowed. `outcome`, `cause` and
        `reason` of the final decision; for a call the core allowed, its
        `entries` (block, key, amount, limit, expiry in RFC 3339 or null);
      - verification: what a resource server reads from a token before any
        call, by `operation`: `rs.verify_token` at `time`, for the endpoint
        `resource`, of `compressed_token` when the case has one (section
        6.7), else of `token` (`verified`, or `token_error` with the
        `rejection_class` of `TokenError` and, when the vector gives one,
        its text); a compressed form that verifies must decompress to the
        bytes of `token`; `rs.has_catalog_access`
        for `server` and `rs.has_catalog_index_access` (`allowed`), or
        `rs.get_user` (`user`, null for none). Signature checks and key
        trust are left out (Biscuit's and the deployment's): the runner
        trusts the test key, under the root key id None the tokens carry,
        for every server and with catalog facts, and verifies without a
        server;
      - audit: the event an emitter (`emitter`: kind and name) builds at
        `time` for one `operation`, with the root key id `issuer_key_id`,
        compared as a JSON value with `expected.event` (member order free):
        `call` decides like a resource server (`rs.decide_call`: the
        listing question, then the authorization; arguments from
        `arguments`, or parsed from `arguments_text` by
        `ts.parse_request_body`), with the ledger of the budget family when
        `ledger` is true, and builds `call_decided`; `listing`
        builds `listing_served` from the tools in input order that
        `rs.get_listed_tool_set` lists, or all of them for a catalog token
        (`rs.has_catalog_access`); `verify` runs `rs.verify_token` (the
        token, or `raw_token` that does not decode) with an issuer trusted
        for `trusted_servers`, for `server` and `resource`: a
        `token_rejected` event, or `null` when it verifies; `request`
        reads the raw request text `request` with `ts.parse_request_body`
        then, for `tools/call`, `ts.read_call_params`: a `request_rejected`
        event with the code of their `ts.InvalidRequestError` (`method`
        `null` when the body could not be read), or `null`; `issue` and
        `append` build `token_issued` and `block_appended` from a stored
        token and the operation's inputs.

Usage tips:
    uv run pytest tests/test_vectors.py -v
    uv run pytest tests/test_vectors.py -k refusal
"""

import json
from datetime import datetime
from pathlib import Path

import pytest
from agentdiet import compression
from agentdiet.audit import audit
from agentdiet.biscuit import (
    Algorithm,
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    Fact,
    PrivateKey,
    PublicKey,
)
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import decompiler as dc
from agentdiet.caveats import errors, json_form
from agentdiet.resource_server import listing
from agentdiet.resource_server import resource_server as rs
from agentdiet.tool_schema import tool_schema as ts

VECTOR_DIR = Path(__file__).resolve().parents[3] / "spec" / "vectors"
FAMILY_LIST = ["normalization", "projection", "compilation", "authorization", "decompilation",
               "listing", "refusal", "budget", "verification", "rejection", "audit",
               "cost"]
CASE_KEY_LIST = ["name", "input", "expected", "notes"]

_KEY_DICT = json.loads((VECTOR_DIR / "keys.json").read_text(encoding="utf-8"))
PRIVATE_KEY = PrivateKey.from_bytes(bytes.fromhex(_KEY_DICT["private_key"]), Algorithm.Ed25519)
PUBLIC_KEY = PublicKey.from_bytes(bytes.fromhex(_KEY_DICT["public_key"]), Algorithm.Ed25519)


def load_case_list(family):
    """Return the cases of a family, as pytest parameters named after their file."""
    path_list = sorted((VECTOR_DIR / family).glob("*.json"))
    return [pytest.param(json.loads(path.read_text(encoding="utf-8")), id=path.stem) for path in path_list]


def parse_time(text):
    return datetime.fromisoformat(text)


def get_schema_dict(schema_list):
    """Return `(server, tool) -> schema` from the `schemas` list of an input."""
    return {(entry["server"], entry["tool"]): entry["schema"] for entry in schema_list}


def load_token(case_input):
    """Return the verified token of an input, after checking its blocks' rendering."""
    token = Biscuit.from_base64(case_input["token"], PUBLIC_KEY)
    source_list = [token.block_source(index) for index in range(token.block_count())]
    assert source_list == case_input["blocks"]
    return token


def get_resource_fact(resource):
    return Fact("mcp:resource({uri})", {"uri": resource})


def get_exhausted(entry_list, spent_list):
    """Return `(entry, spent)` of the first entry the vectors' ledger refuses, or None."""
    spent_list = list(spent_list or [])
    for index, entry in enumerate(entry_list):
        spent = spent_list[index] if index < len(spent_list) else 0
        if spent + entry.amount > entry.limit:
            return entry, spent
    return None


def decide_with_ledger(token, case_input, arguments, now):
    """Return the core's decision on a call and the final one, after the vectors' ledger."""
    decision = rs.decide_call(token, case_input["server"], case_input["tool"], arguments,
                              case_input["schema"], case_input["resource"], now=now,
                              has_ledger=case_input.get("ledger", False))
    exhausted = get_exhausted(decision.budget_entry_list, case_input.get("spent"))
    if decision.is_allowed and exhausted is not None:
        return decision, rs.CallDecision.from_denial(rs.get_budget_denial(*exhausted))
    return decision, decision


@pytest.mark.parametrize("family", FAMILY_LIST)
def test_family_has_cases_in_the_case_format(family):
    path_list = sorted((VECTOR_DIR / family).glob("*.json"))
    assert path_list
    for path in path_list:
        case = json.loads(path.read_text(encoding="utf-8"))
        assert list(case) == CASE_KEY_LIST
        assert case["name"] == path.stem


@pytest.mark.parametrize("case", load_case_list("normalization"))
def test_normalization(case):
    case_input, expected = case["input"], case["expected"]
    schema = case_input["schema"]
    if "edited_schema" in case_input:
        schema_hash = ts.get_schema_hash(schema).hex()
        edited_hash = ts.get_schema_hash(case_input["edited_schema"]).hex()
        assert schema_hash == expected["schema_hash"]
        assert edited_hash == expected["edited_schema_hash"]
        assert (schema_hash == edited_hash) is expected["same_hash"]
        return

    assert ts.get_schema_hash(schema).hex() == expected["schema_hash"]
    if "normalized" in expected:
        assert ts.normalize_schema(schema) == expected["normalized"]
    if "summary" in expected:
        assert ts.get_argument_summary(schema) == expected["summary"]


@pytest.mark.parametrize("case", load_case_list("projection"))
def test_projection(case):
    case_input, expected = case["input"], case["expected"]
    try:
        if "request" in case_input:
            body = ts.parse_request_body(case_input["request"])
            tool, arguments = ts.read_call_params(body["params"])
        else:
            tool, arguments = case_input["tool"], case_input["arguments"]
        fact_list = ts.get_fact_list(case_input["server"], tool, arguments,
                                     case_input["schema"], now=parse_time(case_input["time"]))
    except ts.InvalidRequestError:
        assert expected == {"error": "invalid_request"}
        return
    except ts.ProjectionError as error:
        assert expected == {"error": "unprojectable", "code": error.code,
                            "path": error.path}
        return
    assert sorted(str(fact) for fact in fact_list) == expected["facts"]


def compile_block(case_input):
    """Return the token holding the compiled block of a compilation input, and its index."""
    policy_list = json_form.tool_policy_list_from_json(case_input["policies"])
    schema_dict = get_schema_dict(case_input["schemas"])
    expires_at = parse_time(case_input["expires_at"]) if "expires_at" in case_input else None
    if case_input["block"] == "grant":
        builder = cv.compile_grant_block(policy_list, schema_dict, expires_at=expires_at,
                                         user=case_input.get("user"))
        if case_input.get("resource") is not None:
            builder.add_check(cv.get_resource_check(case_input["resource"]))
        return builder.build(PRIVATE_KEY), 0

    block = cv.compile_caveat_block(policy_list, schema_dict, expires_at=expires_at)
    return BiscuitBuilder().build(PRIVATE_KEY).append(block), 1


@pytest.mark.parametrize("case", load_case_list("compilation"))
def test_compilation(case):
    token, index = compile_block(case["input"])
    assert token.block_source(index) == case["expected"]["block_source"]

    schema_dict = get_schema_dict(case["input"]["schemas"])
    recognized_list = [get_recognized_json(dc.recognize_check(statement, schema_dict))
                       for statement in ts.get_block_statement_list(token)[index]]
    assert recognized_list == case["expected"]["recognized"]


@pytest.mark.parametrize("case", load_case_list("rejection"))
def test_rejection(case):
    case_input = case["input"]
    stage = "policy"
    try:
        policy_list = json_form.tool_policy_list_from_json(case_input["policies"])
        stage = "resource"
        if case_input.get("resource") is not None:
            cv.get_resource_check(case_input["resource"])
        stage = "compile"
        compile_block(case_input)
    except errors.PolicyError as error:
        assert {"stage": stage, "class": error.code} == case["expected"]
        return
    pytest.fail(f"not refused: {policy_list!r}")


@pytest.mark.parametrize("case", load_case_list("authorization"))
def test_authorization(case):
    case_input, expected = case["input"], case["expected"]
    token = load_token(case_input)
    fact_list = [get_resource_fact(case_input["resource"])]
    if case_input.get("ledger"):
        fact_list.append(Fact("ad:ledger(true)"))
    option_dict = {"extra_fact_list": fact_list, "now": parse_time(case_input["time"])}
    try:
        if case_input.get("listing"):
            ts.authorize_listing(token, case_input["server"], case_input["tool"],
                                 case_input["schema"], **option_dict)
        else:
            ts.authorize_call(token, case_input["server"], case_input["tool"],
                              case_input["arguments"], case_input["schema"], **option_dict)
    except AuthorizationError as error:
        failed_list = [{"origin": origin, "check": source}
                       for origin, source in ts.get_failed_check_detail_list(
                           error, token, ts.get_authorizer_check_list())]
        failed_list.sort(key=lambda failed: (str(failed["origin"]), failed["check"]))
        assert expected == {"decision": "deny", "failed_checks": failed_list,
                            **get_call_refusal(token, case_input)}
        return
    assert expected == {"decision": "allow", "failed_checks": []}


def get_call_refusal(token, case_input):
    """Return what rs.authorize_call says of a denied call (nothing for a listing)."""
    if case_input.get("listing"):
        return {}
    try:
        rs.authorize_call(token, case_input["server"], case_input["tool"],
                          case_input["arguments"], case_input["schema"], case_input["resource"],
                          now=parse_time(case_input["time"]),
                          has_ledger=case_input.get("ledger", False))
    except rs.CallDeniedError as error:
        return {"reason": str(error)}
    except rs.TokenError as error:
        return {"token_error": str(error)}
    pytest.fail("denied by ts.authorize_call, allowed by rs.authorize_call")


def get_recognized_json(recognized):
    """Return what recognize_check read, as JSON: the fields that are set."""
    if recognized is None:
        return None
    result = {"kind": recognized.kind}
    if recognized.server is not None:
        result["server"] = recognized.server
        result["tool"] = recognized.tool
    if recognized.path is not None:
        result["path"] = recognized.path
    if recognized.constraint is not None:
        result["constraint"] = json_form.constraint_to_json(recognized.constraint)
    if recognized.binding_list is not None:
        result["bindings"] = [[server, tool, schema_hash.hex()]
                              for server, tool, schema_hash in recognized.binding_list]
    return result


@pytest.mark.parametrize("case", load_case_list("decompilation"))
def test_decompilation(case):
    case_input, expected = case["input"], case["expected"]
    if "token" in case_input:
        statement_list = ts.get_block_statement_list(load_token(case_input))
        assert statement_list == expected["statements"]
        return

    recognized = dc.recognize_check(case_input["check"], get_schema_dict(case_input["schemas"]))
    assert get_recognized_json(recognized) == expected["recognized"]


@pytest.mark.parametrize("case", load_case_list("listing"))
def test_listing(case):
    case_input = case["input"]
    token = load_token(case_input)
    schema_dict = {tool["name"]: tool["inputSchema"] for tool in case_input["tools"]}
    listed_set = rs.get_listed_tool_set(token, case_input["server"], schema_dict,
                                        case_input["resource"],
                                        now=parse_time(case_input["time"]))
    tool_list = [tool for tool in case_input["tools"] if tool["name"] in listed_set]
    option_dict = {key: case_input[key] for key in ("description", "keywords",
                                                    "description_max_length")
                   if key in case_input}
    annotated_list = listing.annotate_tool_list(token, case_input["server"], tool_list,
                                                **option_dict)
    assert annotated_list == case["expected"]["tools"]


@pytest.mark.parametrize("case", load_case_list("verification"))
def test_verification(case):
    case_input, expected = case["input"], case["expected"]
    issuer = rs.TrustedIssuer("vectors", None, PUBLIC_KEY, frozenset(), catalog=True)
    operation = case_input["operation"]
    if operation == "verify_token":
        text = case_input.get("compressed_token", case_input.get("token"))
        try:
            rs.verify_token(text, {None: issuer}, resource_uri=case_input["resource"],
                            now=parse_time(case_input["time"]))
        except rs.TokenError as error:
            actual = {"outcome": "token_error", "class": error.rejection_class}
            if "reason" in expected:
                actual["reason"] = str(error)
            assert expected == actual
            return
        assert expected == {"outcome": "verified"}
        if "compressed_token" in case_input and "token" in case_input:
            assert (compression.decompress_token(case_input["compressed_token"])
                    == load_token(case_input).to_bytes())
        return

    token = load_token(case_input)
    if operation == "has_catalog_access":
        assert expected == {"allowed": rs.has_catalog_access(token, issuer,
                                                             case_input["server"])}
    elif operation == "has_catalog_index_access":
        assert expected == {"allowed": rs.has_catalog_index_access(token, issuer)}
    else:
        assert expected == {"user": rs.get_user(token)}


@pytest.mark.parametrize("case", load_case_list("refusal"))
def test_refusal(case):
    case_input, expected = case["input"], case["expected"]
    token = load_token(case_input)
    target = (token, case_input["server"], case_input["tool"])
    now = parse_time(case_input["time"])
    try:
        if case_input["operation"] == "is_tool_listed":
            listed = rs.is_tool_listed(*target, case_input["schema"], case_input["resource"],
                                       now=now)
            assert expected == {"outcome": "listed" if listed else "unknown_tool"}
            return
        rs.authorize_call(*target, case_input["arguments"], case_input["schema"],
                          case_input["resource"], now=now)
    except rs.CallDeniedError as error:
        assert expected == {"outcome": "denied", "reason": str(error)}
        return
    except rs.TokenError as error:
        assert expected == {"outcome": "token_error", "reason": str(error)}
        return
    assert expected == {"outcome": "allowed"}


@pytest.mark.parametrize("case", load_case_list("budget"))
def test_budget(case):
    case_input, expected = case["input"], case["expected"]
    decision, final = decide_with_ledger(load_token(case_input), case_input,
                                         case_input["arguments"], parse_time(case_input["time"]))
    actual = {"outcome": "allowed" if final.is_allowed else "denied"}
    if not final.is_allowed:
        actual["cause"] = final.cause
        actual["reason"] = final.reason
    if decision.is_allowed:
        actual["entries"] = [
            {"block": entry.block, "key": entry.key, "amount": entry.amount,
             "limit": entry.limit,
             "expires_at": None if entry.expires_at is None
             else entry.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")}
            for entry in decision.budget_entry_list]
    assert actual == expected


@pytest.mark.parametrize("case", load_case_list("audit"))
def test_audit(case):
    case_input, expected = case["input"], case["expected"]
    emitter_dict = audit.get_emitter_dict(case_input["emitter"]["kind"],
                                          case_input["emitter"]["name"])
    now = parse_time(case_input["time"])
    key_id = case_input["issuer_key_id"]
    operation = case_input["operation"]
    event = None
    if operation == "verify":
        issuer = rs.TrustedIssuer("vectors", key_id, PUBLIC_KEY,
                                  frozenset(case_input["trusted_servers"]))
        if "token" in case_input:
            load_token(case_input)
        try:
            rs.verify_token(case_input.get("raw_token", case_input.get("token")),
                            {None: issuer}, case_input["server"], case_input["resource"], now)
        except rs.TokenError as error:
            event = audit.build_token_rejected(
                emitter_dict, now, error.rejection_class, case_input["server"],
                case_input["resource"], error.token,
                None if error.issuer is None else error.issuer.root_key_id)
    elif operation == "call":
        token = load_token(case_input)
        arguments = (ts.parse_request_body(case_input["arguments_text"])
                     if "arguments_text" in case_input else case_input["arguments"])
        _, decision = decide_with_ledger(token, case_input, arguments, now)
        event = audit.build_call_decided(emitter_dict, now, token, key_id, case_input["server"],
                                         case_input["tool"], case_input["resource"], arguments,
                                         decision, case_input["audit_arguments"])
    elif operation == "request":
        token = load_token(case_input)
        method = None
        try:
            body = ts.parse_request_body(case_input["request"])
            method = body["method"]
            if method == "tools/call":
                ts.read_call_params(body["params"])
        except ts.InvalidRequestError as error:
            event = audit.build_request_rejected(emitter_dict, now, token, key_id, error.code,
                                                 case_input["server"], case_input["resource"],
                                                 method)
    elif operation == "listing":
        token = load_token(case_input)
        server = case_input["server"]
        schema_by_name = {tool["name"]: tool["schema"] for tool in case_input["tools"]}
        catalog_issuer = rs.TrustedIssuer("vectors", key_id, PUBLIC_KEY, frozenset(),
                                          catalog=True)
        is_catalog = rs.has_catalog_access(token, catalog_issuer, server)
        listed_set = (set(schema_by_name) if is_catalog else
                      rs.get_listed_tool_set(token, server, schema_by_name,
                                             case_input["resource"], now=now))
        event = audit.build_listing_served(
            emitter_dict, now, token, key_id, server, case_input["resource"],
            [tool["name"] for tool in case_input["tools"] if tool["name"] in listed_set],
            catalog=is_catalog)
    elif operation == "issue":
        event = audit.build_token_issued(
            emitter_dict, now, load_token(case_input), key_id, case_input["client"],
            case_input["server"], case_input["resource"], case_input["tools"],
            json_form.tool_policy_list_from_json(case_input["policies"]),
            parse_time(case_input["expires_at"]), catalog=case_input.get("catalog", False),
            catalog_index=case_input.get("catalog_index", False))
    else:
        expires_at = case_input.get("expires_at")
        event = audit.build_block_appended(
            emitter_dict, now, load_token(case_input), key_id,
            json_form.tool_policy_list_from_json(case_input["policies"]),
            agent=case_input.get("agent"),
            expires_at=parse_time(expires_at) if expires_at else None)

    # through JSON, as the event is written: compared as a JSON value
    assert json.loads(json.dumps(event)) == expected["event"]


@pytest.mark.parametrize("case", load_case_list("cost"))
def test_cost(case):
    case_input, expected = case["input"], case["expected"]
    token = load_token(case_input)
    option_dict = {"extra_fact_list": [get_resource_fact(case_input["resource"])],
                   "now": parse_time(case_input["time"])}
    server, tool, schema = case_input["server"], case_input["tool"], case_input["schema"]
    try:
        if case_input.get("listing"):
            estimate = ts.estimate_listing(token, server, tool, schema, **option_dict)
        else:
            estimate = ts.estimate_call(token, server, tool, case_input["arguments"], schema,
                                        **option_dict)
    except AuthorizationError as error:
        assert expected == {"estimate": None, "cost": error.cost}
        return
    if estimate <= ts.MAX_AUTHORIZATION_COST:
        assert expected == {"estimate": estimate}
        return
    with pytest.raises(AuthorizationError) as raised:
        if case_input.get("listing"):
            ts.authorize_listing(token, server, tool, schema, **option_dict)
        else:
            ts.authorize_call(token, server, tool, case_input["arguments"], schema,
                              **option_dict)
    assert expected == {"estimate": estimate, "cost": raised.value.cost}
