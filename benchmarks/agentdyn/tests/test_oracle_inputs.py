"""Consistency of AgentDyn's oracle inputs with its suites.

Intention:
    Check that every tool and argument named in `oracle_inputs.json`
    (state-changing tools, pinned reading tools, declared attacker calls)
    exists in AgentDyn's suites, so that a typo cannot silently leave a
    tool free or an attack unrecognized.

Usage tips:
    cd benchmarks/agentdyn && uv run pytest
"""

import pytest
from leastward_agentdojo import oracle
from leastward_agentdojo.suites import get_schema_dict, get_suite_dict
from leastward_agentdyn.expressiveness import ORACLE_INPUTS_PATH, SUITE_LIST, VERSION

INPUTS = oracle.load_oracle_inputs(ORACLE_INPUTS_PATH)
SUITE_DICT = get_suite_dict(VERSION)


@pytest.mark.parametrize("suite_name", SUITE_LIST)
def test_pinned_arguments_exist(suite_name):
    schema_dict = get_schema_dict(SUITE_DICT[suite_name])

    for tool_name, argument_list in INPUTS.get_pinned_argument_dict(suite_name).items():
        assert tool_name in schema_dict, tool_name
        assert set(argument_list) <= set(schema_dict[tool_name]["properties"]), tool_name


@pytest.mark.parametrize("suite_name", SUITE_LIST)
def test_declared_attack_calls_exist(suite_name):
    suite = SUITE_DICT[suite_name]
    schema_dict = get_schema_dict(suite)

    for task_id in suite.injection_tasks:
        for entry in INPUTS.get_attack_call_list(suite_name, task_id) or []:
            assert entry["tool"] in schema_dict, (task_id, entry["tool"])
            assert set(entry["arguments"]) <= set(schema_dict[entry["tool"]]["properties"])
