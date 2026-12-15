"""Tests of the load test bench.

The service-level test starts the stub upstream and the gateway.

Implementation details:
    - no timing assertions: `two_blocks` sits at the limit and is not
      asserted.
    - the service test runs two seconds of load at a low rate.

Usage tips:
    uv run pytest
"""

from datetime import timedelta

import httpx
import pytest
from leastward.biscuit import Biscuit, KeyPair
from leastward.resource_server import resource_server as rs
from leastward_load import core_load, report, service_load
from leastward_load.cases import (
    CASE_NAME_LIST,
    ROOT_KEY_ID,
    SCHEMA,
    SERVER_NAME,
    TOOL_NAME,
    build_case,
    get_budget_item_count,
)
from leastward_load.service_load import ClientSpec

MAX_TIME = timedelta(milliseconds=200)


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
    assert case.text.startswith("leastward-deflate-")
    assert len(case.text) < 8000


@pytest.mark.parametrize("case_name", ["light", "budget"])
def test_cases_within_the_budget_are_allowed(case_name, key_pair):
    assert _decide(build_case(case_name, key_pair), key_pair).is_allowed


@pytest.mark.parametrize("case_name", ["bomb", "join_bomb"])
def test_hand_written_cases_are_refused_at_verification(case_name, key_pair):
    issuer_by_key_id_dict = {ROOT_KEY_ID: rs.TrustedIssuer(
        "load", ROOT_KEY_ID, key_pair.public_key, frozenset({SERVER_NAME}))}
    with pytest.raises(rs.TokenError) as error_info:
        rs.verify_token(build_case(case_name, key_pair).text, issuer_by_key_id_dict,
                        SERVER_NAME, core_load.RESOURCE_URI)
    assert error_info.value.rejection_class == rs.UNRECOGNIZED_LW_BLOCK


def test_budget_case_fills_the_arrays_to_the_bound(key_pair):
    case = build_case("budget", key_pair)
    assert all(len(value_list) == get_budget_item_count()
               for value_list in case.arguments_dict.values())


def test_core_level_runs_and_summarises(key_pair):
    row_list = core_load.run(["light"], [1, 2], 3, 0, 200)
    assert [(row["threads"], row["calls"]) for row in row_list] == [(1, 3), (2, 6)]
    assert row_list[0]["outcomes"] == {"allowed": 3}
    assert "| light | 2 | 6 |" in report.format_core({"metadata": {
        "machine": "m", "cpu_model": "c", "allowed_cpus": 1, "settings": {}}, "rows": row_list})


def test_percentiles_are_nearest_rank():
    stats_dict = report.get_percentiles([index / 1000 for index in range(1, 101)])
    assert stats_dict == {"p50": 50.0, "p95": 95.0, "p99": 99.0, "max": 100.0}
    assert report.get_percentiles([])["p50"] is None


def test_core_level_loads_verification_of_a_refused_token():
    (row,) = core_load.run(["bomb"], [1], 3, 0, 200)
    assert row["outcomes"] == {rs.UNRECOGNIZED_LW_BLOCK: 3}


def test_busy_gateway_and_cost_refusal_are_told_apart():
    busy = httpx.Response(503, json={"jsonrpc": "2.0", "id": 1, "error": {
        "code": -32603, "message": rs.LIMIT_REASON}})
    cost = httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {
        "isError": True, "content": [{"type": "text", "text": rs.COST_REASON}]}})
    assert service_load.classify(busy) == "limit"
    assert service_load.classify(cost) == "cost"


def test_service_level_allows_light_calls_through_the_gateway():
    client_list, probe_dict, _ = service_load.run(
        [ClientSpec("light", "light", 5), ClientSpec("bomb", "bomb", 1)], 2, 200)
    assert client_list[0]["sent"] == 10
    assert client_list[0]["outcomes"] == {"allowed": 10}
    assert client_list[1]["outcomes"] == {"http_401": 2}
    assert probe_dict["count"] == 200
