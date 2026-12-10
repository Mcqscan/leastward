"""Offline tests of `report_refusals` on direct tool calls, without a model.

Usage tips:
    uv run pytest tests/test_refusals.py
"""

import pytest
from leastward.functions import using, ward
from leastward_pydantic_ai import function_agent as fa
from leastward_pydantic_ai.refusals import report_refusals
from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel


@ward(token_required=False)
def fail() -> str:
    """Fail."""
    raise ValueError("broken")


def call_directly(tool, args_dict):
    """Call `tool` once, as the model would without code mode; return its result part."""
    seen_list = []

    def script(messages, info):
        if not seen_list:
            seen_list.append(None)
            return ModelResponse(parts=[ToolCallPart(tool.__name__, args_dict)])

        seen_list.extend(part for part in messages[-1].parts if isinstance(part, ToolReturnPart))
        return ModelResponse(parts=[TextPart("done")])

    agent = Agent(FunctionModel(script), tools=[tool], capabilities=[report_refusals()])
    agent.run_sync("go")
    return seen_list[1]


def test_a_refusal_is_a_failed_tool_result():
    with using(fa.token):
        return_part = call_directly(fa.transfer, {"to": "carol", "amount": 30})

    assert return_part.outcome == "failed"
    assert return_part.content == 'issuer grant: `to` = "carol" is not one of ["alice", "bob"]'


def test_other_errors_are_left_to_pydantic_ai():
    with pytest.raises(ValueError, match="broken"):
        call_directly(fail, {})
