"""
Intention:
    Tests for the cost bounds of authorization: authorizers built by
    `leastward.tool_schema` get the explicit time limit
    `ts.AUTHORIZER_MAX_TIME` instead of biscuit's 1 ms default; extra
    authorizer checks (`extra_check_list`) apply to calls and listings; and
    a block at the compiler's regex cost budget (`cv.MAX_PATTERN_COST`,
    three arrays of addresses) is authorized within the time limit, with
    margin, so the compiler's cost estimate is not too optimistic.

Implementation details:
    - the worst-case test measures wall-clock time, so it tolerates a busy
      host: it passes when one of a few attempts is allowed within the
      limit, and checks that the fastest attempt, regex checks plus the
      projection of the arguments, takes at most 85% of it.

Usage tips:
    uv run pytest tests/test_limits.py -v
"""

import time

import pytest
from leastward.biscuit import AuthorizationError, BiscuitBuilder, Check, KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import grammars as gr
from leastward.tool_schema import tool_schema as ts

SERVER_NAME = "mail.b.com"
TOOL_NAME = "send"
ARRAY_NAME_LIST = ["to", "cc", "bcc"]
SCHEMA = {
    "type": "object",
    "properties": {name: {"type": "array", "items": {"type": "string"}}
                   for name in ARRAY_NAME_LIST},
}
SCHEMA_BY_TOOL_DICT = {(SERVER_NAME, TOOL_NAME): SCHEMA}


@pytest.fixture(scope="module")
def key_pair():
    return KeyPair()


def test_authorizer_builder_has_the_time_limit():
    builder = ts.build_authorizer_builder([], [])
    assert builder.limits().max_time == ts.AUTHORIZER_MAX_TIME


def test_extra_checks_apply_to_calls_and_listings(key_pair):
    token = BiscuitBuilder("right({s}, {t}); lw:compiler({v});",
                           {"s": SERVER_NAME, "t": TOOL_NAME, "v": cv.COMPILER_VERSION}).build(
        key_pair.private_key)
    failing_check = Check("check if false")
    ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {}, SCHEMA)
    with pytest.raises(AuthorizationError):
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {}, SCHEMA,
                          extra_check_list=[failing_check])
    with pytest.raises(AuthorizationError):
        ts.authorize_listing(token, SERVER_NAME, TOOL_NAME, SCHEMA,
                             extra_check_list=[failing_check])


def test_block_at_the_cost_budget_stays_within_the_time_limit(key_pair):
    domain_list = ["foo.com", "bar.org"]
    cost = (cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST
               * len(gr.build_email_pattern(domain_list, False)))
    max_count = cv.MAX_PATTERN_COST // (cost * len(ARRAY_NAME_LIST))
    constraint_list = []
    for name in ARRAY_NAME_LIST:
        constraint_list += [cv.EmailInDomain(path=[name], domains=domain_list),
                            cv.MaxItems(path=[name], max=max_count)]
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=constraint_list)
    token = cv.compile_grant_block([policy], SCHEMA_BY_TOOL_DICT).build(key_pair.private_key)
    arguments_dict = {name: [f"user{index}@foo.com" for index in range(max_count)]
                      for name in ARRAY_NAME_LIST}

    duration_list = []
    is_allowed = False
    for _ in range(5):
        start = time.perf_counter()
        try:
            ts.authorize_call(token, SERVER_NAME, TOOL_NAME, arguments_dict, SCHEMA)
            is_allowed = True
        except AuthorizationError as error:
            assert "limits" in str(error)
        duration_list.append(time.perf_counter() - start)

    assert is_allowed
    assert min(duration_list) <= ts.AUTHORIZER_MAX_TIME.total_seconds() * 0.85
