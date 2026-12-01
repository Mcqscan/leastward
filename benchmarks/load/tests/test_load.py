"""
Intention:
    Tests of the load test bench: every token case compiles and its call is
    decided as expected without load (`light`, `budget` allowed; `bomb`
    and `join_bomb` rejected as too costly before any check runs), the core level runs
    and summarises its samples, the percentiles are nearest-rank, and the
    service level starts the stub upstream and the gateway and gets
    `light` calls allowed through them.

Implementation details:
    - timing assertions only where the margin is large (the bombs are
      rejected in the time reading them takes, a few times less than
      evaluating them did); `two_blocks` sits at
      the limit and is not asserted.
    - the service test runs two seconds of load at a low rate.

Usage tips:
    uv run pytest
"""

import time
from datetime import timedelta

import pytest
from agentdiet.biscuit import Biscuit, KeyPair
from agentdiet.resource_server import resource_server as rs
from agentdiet_load import core_load, report, service_load
from agentdiet_load.cases import (
    CASE_NAME_LIST,
    SCHEMA,
    SERVER_NAME,
    TOOL_NAME,
    build_case,
    get_budget_item_count,
)
from agentdiet_load.service_load import ClientSpec

MAX_TIME = timedelta(milliseconds=20)


@pytest.fixture(scope="module")
def key_pair():
    return KeyPair()


def _decide(case, key_pair):
    token = Biscuit.from_base64(case.token.to_base64(), key_pair.public_key)
    return rs.decide_call(token, SERVER_NAME, TOOL_NAME, case.arguments_dict, SCHEMA,
                          core_load.RESOURCE_URI, MAX_TIME)


@pytest.mark.parametrize("case_name", CASE_NAME_LIST)
def test_every_case_compiles_and_fits_a_header(case_name, key_pair):
    case = build_case(case_name, key_pair)
    assert case.text.startswith("agentdiet-deflate-")
    assert len(case.text) < 8000


@pytest.mark.parametrize("case_name", ["light", "budget"])
def test_cases_within_the_budget_are_allowed(case_name, key_pair):
    assert _decide(build_case(case_name, key_pair), key_pair).is_allowed


def test_budget_case_fills_the_arrays_to_the_bound(key_pair):
    case = build_case("budget", key_pair)
    assert all(len(value_list) == get_budget_item_count()
               for value_list in case.arguments_dict.values())


@pytest.mark.parametrize("case_name", ["bomb", "join_bomb"])
def test_bombs_are_rejected_before_any_check_runs(case_name, key_pair):
    case = build_case(case_name, key_pair, bomb_size=3000, join_size=100)
    start = time.perf_counter()
    with pytest.raises(rs.TokenError) as raised:
        _decide(case, key_pair)
    assert raised.value.rejection_class == rs.TOO_COSTLY
    # reading the token, not evaluating it: well under the 110 ms and more
    # an evaluation of these checks takes
    assert time.perf_counter() - start < 0.1


def test_core_level_runs_and_summarises(key_pair):
    row_list = core_load.run(["light"], [1, 2], 3, 0, 20, 10)
    assert [(row["threads"], row["calls"]) for row in row_list] == [(1, 3), (2, 6)]
    assert row_list[0]["outcomes"] == {"allowed": 3}
    assert "| light | 2 | 6 |" in report.format_core({"metadata": {
        "machine": "m", "cpu_model": "c", "allowed_cpus": 1, "settings": {}}, "rows": row_list})


def test_percentiles_are_nearest_rank():
    stats_dict = report.get_percentiles([index / 1000 for index in range(1, 101)])
    assert stats_dict == {"p50": 50.0, "p95": 95.0, "p99": 99.0, "max": 100.0}
    assert report.get_percentiles([])["p50"] is None


def test_service_level_allows_light_calls_through_the_gateway():
    client_list, probe_dict, _ = service_load.run([ClientSpec("light", "light", 5)], 2, 20, 10)
    assert client_list[0]["sent"] == 10
    assert client_list[0]["outcomes"] == {"allowed": 10}
    assert probe_dict["count"] == 200
