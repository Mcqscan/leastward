"""Tests of the fixed inputs of the overhead benchmarks.

Checks that every grid point is what it claims to be.

Implementation details:
    - decisions through `rs.decide_call`, as the benchmarks check them.
    - the cost limits are the compiler's: `MAX_PATTERN_COST` over the
      model cost of one constraint.

Usage tips:
    cd benchmarks/overhead && uv run pytest tests/test_cases.py
"""

import pytest
from leastward.caveats import caveats as cv
from leastward.caveats import errors as er
from leastward.resource_server import resource_server as rs
from leastward_overhead import cases
from leastward_overhead.run import check_decisions

CONSTRAINT_TYPE_LIST = cases.VALUE_TYPE_LIST + cases.PATTERN_TYPE_LIST


@pytest.mark.parametrize("constraint_type", CONSTRAINT_TYPE_LIST, ids=lambda type_: type_.name)
@pytest.mark.parametrize("count", [1, 3])
def test_constraint_case_decides_as_expected(constraint_type, count):
    check_decisions(cases.build_constraint_case(constraint_type, count).build_token())


@pytest.mark.parametrize("constraint_type", cases.ARRAY_TYPE_LIST, ids=lambda type_: type_.name)
@pytest.mark.parametrize("item_count", [1, 5])
def test_array_case_decides_as_expected(constraint_type, item_count):
    check_decisions(cases.build_array_case(constraint_type, 2, item_count).build_token())


@pytest.mark.parametrize("tool_count", [1, 3])
def test_tools_case_decides_as_expected(tool_count):
    check_decisions(cases.build_tools_case(tool_count).build_token())


@pytest.mark.parametrize("block_count", [1, 2, 3])
def test_blocks_case_has_its_blocks_and_fails_in_the_last(block_count):
    case = cases.build_blocks_case(block_count).build_token()

    assert case.token.block_count() == block_count
    check_decisions(case)


@pytest.mark.parametrize("constraint_type", cases.PATTERN_TYPE_LIST, ids=lambda type_: type_.name)
def test_pattern_case_compiles_up_to_the_cost_limit(constraint_type):
    max_count = cv.MAX_PATTERN_COST // cases.get_model_cost(constraint_type)

    cases.build_constraint_case(constraint_type, max_count).build_token()
    with pytest.raises(er.PolicyError) as error_info:
        cases.build_constraint_case(constraint_type, max_count + 1).build_token()
    assert error_info.value.code == er.COST_LIMIT


def test_denied_call_fails_the_requested_number_of_constraints():
    case = cases.build_constraint_case(cases.TYPE_BY_NAME["equals"], 6, failed_count=4)
    case.build_token()

    decision = rs.decide_call(case.token, cases.SERVER_NAME, case.tool_name,
                              case.denied_arguments, case.schema_dict, cases.RESOURCE_URI,
                              now=cases.NOW)

    assert len(decision.failed_check_list) == 4


def test_grant_policies_cycle_through_the_value_types():
    policy_list, schema_by_tool_dict = cases.build_grant_policies(2, 12)

    assert len(policy_list) == 2
    assert len(schema_by_tool_dict) == 2
    type_list = [type(constraint) for constraint in policy_list[0].constraints]
    assert type_list[0] is type_list[10] is cv.Equals
    cases.build_token(policy_list, schema_by_tool_dict)


def test_agentdojo_token_grants_real_tools_with_constraints():
    tool_list = cases.get_agentdojo_tool_list()
    token = cases.build_agentdojo_token(16)
    source = token.block_source(0)

    assert len(tool_list) == 74
    assert len({suite for suite, _, _ in tool_list[:4]}) == 4
    assert source.count("right(") == 16
    assert "mcp:arg(" in source


@pytest.mark.parametrize("type_name", cases.INPUT_TYPE_NAME_LIST)
@pytest.mark.parametrize("byte_count", [16, 4096])
def test_input_case_sends_a_long_value_its_check_allows(type_name, byte_count):
    case = cases.build_input_case(type_name, byte_count).build_token()

    assert len(case.allowed_arguments["arg_0"]) >= byte_count
    check_decisions(case)


def test_long_domain_pattern_compiles_near_the_cost_limit():
    model_cost = cases.get_call_model_cost(
        cases.build_input_case("email_in_domain_500", 16), {"arg_0": "u@d3example3.com"})

    assert 0.9 * cv.MAX_PATTERN_COST < model_cost < cv.MAX_PATTERN_COST


@pytest.mark.parametrize("constraint_count, is_past_bound", [(169, True), (168, False)])
def test_call_model_cost_matches_the_core(constraint_count, is_past_bound):
    # two blocks of email checks, each within the compiler's cost bound
    case = cases.build_repeated_block_case(cases.TYPE_BY_NAME["email_in_domain"],
                                           constraint_count, 2).build_token()
    model_cost = cases.get_call_model_cost(case, case.allowed_arguments)
    decision = rs.decide_call(case.token, cases.SERVER_NAME, case.tool_name,
                              case.allowed_arguments, case.schema_dict, cases.RESOURCE_URI,
                              now=cases.NOW)

    assert (model_cost > cases.MAX_AUTHORIZATION_COST) == is_past_bound
    assert (decision.cause == rs.COST) == is_past_bound
