"""
Intention:
    Offline tests of `agentdiet_adk.function_tools`, without a model: ADK
    (Agent Development Kit) declares functions decorated with
    `agentdiet.functions.diet` as their own (name, docstring, parameters,
    `self` left out of methods), runs the calls the token allows, sync and
    async, and turns the token's refusals into the tool's response; a
    budget on a tool refuses the calls past its total (cause `budget`).

Implementation details:
    - tools are built as the agents build them (`FunctionTool` over
      `bind_token`) and run with `FunctionTool.run_async`, the call ADK makes
      for a model's function call; `tool_context` is not needed by these
      functions.
    - a throwaway `KeyPair()` signs the tokens.

Usage tips:
    uv run pytest tests/test_function_tools.py
"""

import asyncio

import pytest
from agentdiet.biscuit import KeyPair
from agentdiet.budgets import InMemoryLedger
from agentdiet.functions import diet, grant, set_ledger
from agentdiet.resource_server.resource_server import BUDGET, CallDeniedError, MissingTokenError
from agentdiet_adk.function_tools import bind_token, return_refusal
from google.adk.tools.function_tool import FunctionTool

KEY_PAIR = KeyPair()


@diet()
def transfer(to: str, amount: int = 100) -> str:
    """Transfer money."""
    return f"{amount} to {to}"


@diet()
async def send_report(email: str) -> str:
    """Send a report."""
    return f"sent to {email}"


class Account:
    def __init__(self, owner):
        self.owner = owner

    @diet()
    def withdraw(self, amount: int) -> str:
        """Withdraw money."""
        return f"{self.owner}: {amount}"


TOKEN = grant(transfer.allow(transfer.arg("amount").at_most(10)), send_report.allow(),
              Account.withdraw.allow(Account.withdraw.arg("amount").at_most(5)),
              private_key=KEY_PAIR.private_key)


def get_declaration(function):
    return FunctionTool(bind_token(function, lambda: TOKEN))._get_declaration().model_dump(
        exclude_none=True)


def run(function, args_dict, token=TOKEN):
    tool = FunctionTool(bind_token(function, lambda: token))
    return asyncio.run(tool.run_async(args=args_dict, tool_context=None))


def test_declaration_is_the_function():
    declaration = get_declaration(transfer)

    assert declaration["name"] == "transfer"
    assert declaration["description"] == "Transfer money."
    schema = declaration["parameters_json_schema"]
    assert list(schema["properties"]) == ["to", "amount"]
    assert schema["required"] == ["to"]


def test_declaration_of_a_method_leaves_self_out():
    declaration = get_declaration(Account("a").withdraw)

    assert declaration["name"] == "withdraw"
    assert declaration["description"] == "Withdraw money."
    assert list(declaration["parameters_json_schema"]["properties"]) == ["amount"]


def test_allowed_calls_run():
    assert run(transfer, {"to": "bob", "amount": 3}) == "3 to bob"
    assert run(send_report, {"email": "a@example.com"}) == "sent to a@example.com"
    assert run(Account("a").withdraw, {"amount": 5}) == "a: 5"


def test_refused_calls_raise_before_the_body_runs():
    with pytest.raises(CallDeniedError, match="= 100 is not at most 10"):
        run(transfer, {"to": "bob"})

    with pytest.raises(CallDeniedError, match="= 6 is not at most 5"):
        run(Account("a").withdraw, {"amount": 6})


def test_refusals_become_the_tool_response():
    refusal = CallDeniedError("issuer grant: `amount` = 100 is not at most 10", "checks")

    assert return_refusal(None, {}, None, refusal) == {
        "error": "issuer grant: `amount` = 100 is not at most 10"}
    assert return_refusal(None, {}, None, MissingTokenError("no token")) == {
        "error": "no token"}
    assert return_refusal(None, {}, None, ValueError("other")) is None


def test_a_budget_refuses_the_payments_past_its_total():
    @diet()
    def pay(amount: int) -> str:
        """Pay money."""
        return f"paid {amount}"

    token = grant(pay.allow(pay.arg("amount").total_at_most(100)),
                  private_key=KEY_PAIR.private_key)
    set_ledger(InMemoryLedger())
    try:
        assert run(pay, {"amount": 50}, token) == "paid 50"
        assert run(pay, {"amount": 40}, token) == "paid 40"
        with pytest.raises(CallDeniedError, match="budget exhausted") as error_info:
            run(pay, {"amount": 20}, token)
        assert run(pay, {"amount": 10}, token) == "paid 10"
    finally:
        set_ledger(None)

    assert error_info.value.cause == BUDGET
