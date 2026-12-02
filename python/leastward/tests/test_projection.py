"""
Intention:
    Tests for the projection version: the authorizer adds
    `mcp:projection(ts.PROJECTION_VERSION)` to calls and listings, every
    compiled block (grant and caveat) checks it, so an authorizer that emits
    an older version, or none, denies a compiled token (calls and listings)
    instead of skipping the `reject if` checks whose facts it lacks; the
    check is recognized by `cv.is_projection_check` and the decompiler, and
    the refusal says the server's authorizer is too old.

Implementation details:
    - an older authorizer is simulated by the facts of `ts.get_fact_list`
      with the `mcp:projection` fact removed or replaced.

Usage tips:
    uv run pytest tests/test_projection.py -v
"""

from datetime import datetime, timedelta, timezone

import pytest
from leastward.biscuit import AuthorizationError, Fact, KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import errors
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

SERVER_NAME = "orders"
TOOL_NAME = "query"
SCHEMA = {"type": "object", "properties": {"limit": {"type": "integer"}}}
SCHEMA_BY_TOOL_DICT = {(SERVER_NAME, TOOL_NAME): SCHEMA}
KEY_PAIR = KeyPair()


def _make_token(with_caveat):
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)
    token = cv.compile_grant_block([policy], SCHEMA_BY_TOOL_DICT).build(KEY_PAIR.private_key)
    if with_caveat:
        caveat_policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=[
            cv.AtMost(path=["limit"], max=5, required=False)])
        token = token.append(cv.compile_caveat_block([caveat_policy], SCHEMA_BY_TOOL_DICT))
    return token


def _authorize_with_projection(token, version, arguments_dict):
    """Authorize a call as an authorizer emitting projection `version` (None: none)."""
    fact_list = [fact for fact in ts.get_fact_list(SERVER_NAME, TOOL_NAME, arguments_dict, SCHEMA)
                 if not str(fact).startswith("mcp:projection(")]
    if version is not None:
        fact_list.append(Fact("mcp:projection({v})", {"v": version}))
    ts.build_authorizer_builder(fact_list, ts.get_policy_list()).build(token).authorize()


def test_projection_fact_is_in_every_projection():
    fact_source_list = [str(fact) for fact in ts.get_fact_list(SERVER_NAME, TOOL_NAME, {}, SCHEMA)]

    assert f"mcp:projection({ts.PROJECTION_VERSION})" in fact_source_list


def test_every_compiled_block_checks_the_projection():
    token = _make_token(with_caveat=True)

    for index in range(token.block_count()):
        statement_list = ts.get_block_statement_list(token)[index]
        projection_list = [statement for statement in statement_list
                           if cv.is_projection_check(statement)]
        assert projection_list == [
            f"check if mcp:projection($v), $v >= {cv.REQUIRED_PROJECTION_VERSION}"]
        assert dc.recognize_check(projection_list[0]).kind == dc.PROJECTION


@pytest.mark.parametrize("with_caveat", [False, True])
def test_current_and_newer_projections_pass(with_caveat):
    token = _make_token(with_caveat)

    ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {"limit": 3}, SCHEMA)
    ts.authorize_listing(token, SERVER_NAME, TOOL_NAME, SCHEMA)
    _authorize_with_projection(token, cv.REQUIRED_PROJECTION_VERSION + 1, {"limit": 3})


@pytest.mark.parametrize("version", [None, cv.REQUIRED_PROJECTION_VERSION - 1])
@pytest.mark.parametrize("with_caveat", [False, True])
def test_older_authorizer_denies(with_caveat, version):
    token = _make_token(with_caveat)

    with pytest.raises(AuthorizationError):
        _authorize_with_projection(token, version, {"limit": 3})


def test_older_authorizer_refusal_names_the_cause():
    token = _make_token(with_caveat=False)
    try:
        _authorize_with_projection(token, None, {})
    except AuthorizationError as error:
        reason = rs.get_denial_reason(error, token, SERVER_NAME, TOOL_NAME, {}, SCHEMA)
    else:
        pytest.fail("an authorizer without mcp:projection must deny")

    assert reason == "issuer grant: the token needs a newer version of this server's authorizer"


@pytest.mark.parametrize("value", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00"])
def test_date_time_out_of_python_range_is_unprojectable(value):
    schema = {"type": "object", "properties": {"when": {"type": "string",
                                                        "format": "date-time"}}}
    with pytest.raises(ts.ProjectionError) as error_info:
        ts.get_fact_list("server", "tool", {"when": value}, schema)
    assert error_info.value.code == ts.OUT_OF_RANGE


def test_date_bound_out_of_python_range_is_refused():
    after = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-1)))
    # a `datetime` bound is checked at construction, a text bound when compiled
    with pytest.raises(errors.PolicyError) as error_info:
        cv.DateRange(path=["when"], after=after)
    assert error_info.value.code == errors.UNPROJECTABLE_VALUE

    policy = cv.ToolPolicy(server="server", tool="tool", constraints=[
        cv.DateRange(path=["when"], after=after.isoformat())])
    schema = {"type": "object", "properties": {"when": {"type": "string",
                                                        "format": "date-time"}}}
    with pytest.raises(errors.PolicyError) as error_info:
        cv.compile_caveat_block([policy], {("server", "tool"): schema})
    assert error_info.value.code == errors.UNPROJECTABLE_VALUE
