"""Offline tests of the function agent in code mode, without a model.

A `FunctionModel` plays the model: it sends one `run_code` call with the
program under test, then ends the run, keeping the `run_code` result it got.

Usage tips:
    uv run pytest
"""

import pytest
from leastward.budgets import InMemoryLedger
from leastward.functions import narrow_by, set_ledger, using
from leastward_pydantic_ai import function_agent as fa
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel


@pytest.fixture(autouse=True)
def fresh_state():
    set_ledger(InMemoryLedger())
    fa.transfer_list.clear()


def run_program(code, token=fa.token):
    """Run `code` as the model's program; return the `run_code` result and the run's messages.

    The result is the `ToolReturnPart` the model received; `token` is bound
    with `using` around the run, None for none.
    """
    seen_list = []

    def script(messages, info):
        if not seen_list:
            seen_list.append(None)
            return ModelResponse(parts=[ToolCallPart("run_code", {"code": code})])

        seen_list.extend(part for part in messages[-1].parts if isinstance(part, ToolReturnPart))
        return ModelResponse(parts=[TextPart("done")])

    agent = fa.make_agent(FunctionModel(script))
    if token is None:
        result = agent.run_sync("go")
    else:
        with using(token):
            result = agent.run_sync("go")

    (return_part,) = seen_list[1:]
    return return_part, result.all_messages()


def test_the_model_sees_only_run_code_and_the_functions_signatures():
    offered_list = []

    def script(messages, info):
        offered_list.append(([tool.name for tool in info.function_tools], info.instructions))
        return ModelResponse(parts=[TextPart("done")])

    fa.make_agent(FunctionModel(script)).run_sync("go")

    ((tool_name_list, instructions),) = offered_list
    assert tool_name_list == ["run_code"]
    assert "async def transfer(*, to: str, amount: int) -> str:" in instructions


def test_calls_within_the_token_run():
    return_part, _ = run_program(
        "messages = await read_messages()\n"
        "payees = await list_payees()\n"
        "await transfer(to='alice', amount=20)\n"
        "[len(messages), payees, await get_balance()]")

    assert return_part.outcome == "success"
    assert return_part.content == [3, ["alice", "bob"], 980]
    assert fa.transfer_list == [("alice", 20)]


def test_a_refusal_is_an_exception_in_the_program():
    return_part, _ = run_program(
        "try:\n"
        "    await transfer(to='carol', amount=30)\n"
        "except Exception as error:\n"
        "    caught = str(error)\n"
        "caught")

    assert return_part.outcome == "success"
    assert return_part.content == 'issuer grant: `to` = "carol" is not one of ["alice", "bob"]'
    assert fa.transfer_list == []


def test_an_uncaught_refusal_stops_the_program_and_reaches_the_model():
    return_part, _ = run_program(
        "await transfer(to='alice', amount=20)\n"
        "await transfer(to='bob', amount=120)\n"
        "await transfer(to='bob', amount=1)")

    assert return_part.outcome == "failed"
    assert return_part.content.startswith("issuer grant: `amount` = 120 is not between 1 and 50")
    assert "transfer({'to': 'alice', 'amount': 20}) returned 'transferred 20 to alice'" in (
        return_part.content)
    assert fa.transfer_list == [("alice", 20)]


def test_the_budget_stops_split_payments():
    return_part, _ = run_program(
        "for _ in range(3):\n"
        "    await transfer(to='bob', amount=40)")

    assert return_part.outcome == "failed"
    assert return_part.content.startswith(
        "issuer grant: budget exhausted: `amount` at most 100 in total over calls, 80 spent, "
        "this call 40")
    assert fa.transfer_list == [("bob", 40), ("bob", 40)]


def test_a_narrowed_token_refuses_what_its_parent_allows():
    narrowed = narrow_by(fa.token, fa.transfer.arg("amount").at_most(10))

    return_part, _ = run_program("await transfer(to='alice', amount=20)", narrowed)

    assert return_part.outcome == "failed"
    assert return_part.content.startswith("attenuation block 1: `amount` = 20 is not at most 10")
    assert fa.transfer_list == []


def test_without_a_token_every_call_is_refused():
    return_part, _ = run_program("await get_balance()", token=None)

    assert return_part.outcome == "failed"
    assert "needs a token" in return_part.content


def test_the_token_never_reaches_the_program():
    """Nothing the program gets back or prints holds the token's text.

    The tools are no values in the sandbox (`transfer` alone is a
    `NameError`): the program can only call them.
    """
    return_part, message_list = run_program(
        "print(await read_messages(), await list_payees())\n"
        "await get_balance()")

    assert return_part.outcome == "success"
    token_text = fa.token.to_base64()
    for message in message_list:
        for part in message.parts:
            assert token_text not in repr(part)

    return_part, _ = run_program("transfer")

    assert "NameError: name 'transfer' is not defined" in return_part.content
