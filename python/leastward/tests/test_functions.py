"""Unit tests for `leastward.functions.functions`, tokens for Python functions.

Implementation details:
    - functions are defined inside each test, so their `__qualname__`
      (`test_x.<locals>.f`) keeps them apart in the process-wide registry.
    - the `__main__` cases run a small file in a subprocess, with the
      interpreter running the tests.
    - a throwaway `KeyPair()` signs the tokens.
    - audit tests send the events to a list (`event_list` fixture) and set
      the default sink back afterwards: `set_audit` is process-wide; budget
      tests set the ledger back to None likewise (`ledger` fixture).

Usage tips:
    uv run pytest tests/test_functions.py
"""

import asyncio
import inspect
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
from leastward import _core
from leastward.audit import audit
from leastward.biscuit import KeyPair
from leastward.budgets import InMemoryLedger
from leastward.caveats import caveats as cv
from leastward.caveats import errors
from leastward.compression import compress_token
from leastward.functions import (
    DEFAULT_NAMESPACE,
    DUPLICATE,
    UNREGISTERED,
    AsyncWardFunction,
    RegistryError,
    functions,
    grant,
    narrow_by,
    narrow_to,
    set_audit,
    set_ledger,
    set_token_cache,
    set_trusted_issuers,
    using,
    ward,
)
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

KEY_PAIR = KeyPair()

MAIN_SOURCE = """
from leastward.functions import ward

@ward()
def transfer(amount: int): ...

print(transfer.namespace, transfer.name)
"""


def make_functions():
    @ward()
    def transfer(amount: int = 100):
        return amount

    @ward()
    def get_balance(account: str):
        return account

    return transfer, get_balance


def test_names_come_from_module_and_qualname():
    transfer, _ = make_functions()

    assert transfer.name == f"{__name__}.make_functions.<locals>.transfer"
    assert transfer.namespace == "python:" + __name__.split(".")[0]


def test_explicit_namespace_and_name():
    @ward(namespace="payments", name="transfer")
    def transfer(amount: int): ...

    assert transfer.key == ("payments", "transfer")


@pytest.mark.parametrize("launch", ["file", "module"])
def test_main_takes_the_imported_module_name(tmp_path, launch):
    package = tmp_path / "somepkg"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "somemod.py").write_text(MAIN_SOURCE)
    argument_list = (["-m", "somepkg.somemod"] if launch == "module"
                     else [str(package / "somemod.py")])

    result = subprocess.run([sys.executable, *argument_list], cwd=tmp_path, capture_output=True,
                            text=True, check=True)

    expected = "python:somepkg somepkg.somemod.transfer" if launch == "module" else \
        "python:somemod somemod.transfer"
    assert result.stdout.strip() == expected


def test_main_without_module_name_takes_the_qualname():
    result = subprocess.run([sys.executable, "-c", MAIN_SOURCE], capture_output=True,
                            text=True, check=True)

    assert result.stdout.strip() == f"{DEFAULT_NAMESPACE} transfer"


def test_schema_comes_from_the_signature():
    @ward()
    def search(query: str, limit: int = 10, note=None): ...

    assert search.schema["type"] == "object"
    assert search.schema["required"] == ["query"]
    assert search.schema["properties"]["limit"] == {"default": 10, "title": "Limit",
                                                    "type": "integer"}
    assert "type" not in search.schema["properties"]["note"]


def test_variadic_parameters_are_refused():
    with pytest.raises(TypeError, match="named parameters"):
        @ward()
        def spread(*values: int): ...

    with pytest.raises(TypeError, match="named parameters"):
        @ward()
        def options(**option_dict: int): ...


def test_another_source_under_a_taken_name_is_refused():
    @ward(name="duplicate_transfer")
    def first(amount: int): ...

    with pytest.raises(RegistryError) as error:
        @ward(name="duplicate_transfer")
        def second(amount: int): ...

    assert error.value.code == DUPLICATE


def test_the_same_source_registered_again_is_accepted():
    def transfer(amount: int): ...

    first = ward()(transfer)
    second = ward()(transfer)

    assert first.key == second.key


def test_arg_refuses_an_unknown_argument():
    transfer, _ = make_functions()

    with pytest.raises(errors.PolicyError) as error:
        transfer.arg("amout")

    assert error.value.code == errors.UNKNOWN_PATH


def test_constraint_of_another_type_is_refused_when_built():
    _, get_balance = make_functions()

    with pytest.raises(errors.PolicyError) as error:
        get_balance.arg("account").at_most(10)

    assert error.value.code == errors.WRONG_TYPE


def test_allow_refuses_a_constraint_of_another_function():
    transfer, get_balance = make_functions()

    with pytest.raises(ValueError, match="cannot restrict"):
        get_balance.allow(transfer.arg("amount").at_most(10))


def test_allow_builds_the_tool_policy():
    transfer, _ = make_functions()

    policy = transfer.allow(transfer.arg("amount").at_most(10))

    assert policy == cv.ToolPolicy(server=transfer.namespace, tool=transfer.name,
                                   constraints=[cv.AtMost(path=["amount"], max=10)])


def test_granted_calls_are_checked():
    """Refusals give the reason the gateway gives."""
    transfer, get_balance = make_functions()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)), get_balance.allow(),
                  private_key=KEY_PAIR.private_key)

    assert transfer.call(token, amount=3) == 3
    assert get_balance.call(token, "a") == "a"
    with pytest.raises(rs.CallDeniedError) as error:
        transfer.call(token, amount=11)

    assert error.value.cause == rs.CHECKS
    assert str(error.value) == "issuer grant: `amount` = 11 is not at most 10"


def test_defaults_are_checked():
    transfer, _ = make_functions()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    with pytest.raises(rs.CallDeniedError, match="= 100 is not at most 10"):
        transfer.call(token)


def test_grant_constraints_allow_their_function(ledger):
    transfer, get_balance = make_functions()
    token = grant(transfer.arg("amount").at_most(5), transfer.max_calls(3),
                  private_key=KEY_PAIR.private_key)

    assert transfer.call(token, amount=5) == 5
    with pytest.raises(rs.CallDeniedError, match="issuer grant: `amount` = 7 is not at most 5"):
        transfer.call(token, amount=7)

    with pytest.raises(rs.CallDeniedError) as error:
        get_balance.call(token, "a")

    assert error.value.cause == rs.UNKNOWN_TOOL


def test_grant_takes_functions_and_bound_methods():
    transfer, get_balance = make_functions()

    class Bank:
        @ward()
        def deposit(self, amount: int):
            return amount

    token = grant(get_balance, Bank().deposit, private_key=KEY_PAIR.private_key)

    assert get_balance.call(token, "a") == "a"
    assert Bank().deposit.call(token, amount=4) == 4
    with pytest.raises(rs.CallDeniedError) as error:
        transfer.call(token, amount=1)

    assert error.value.cause == rs.UNKNOWN_TOOL


def test_grant_merges_constraints_into_one_policy_per_function():
    transfer, get_balance = make_functions()
    at_most_5 = transfer.arg("amount").at_most(5)
    at_least_1 = transfer.arg("amount").at_least(1)

    token = grant(at_most_5, get_balance, transfer.allow(at_least_1),
                  private_key=KEY_PAIR.private_key)

    assert token.block_source(0).count(f'right("{transfer.namespace}", "{transfer.name}")') == 1
    for amount in [0, 1, 5, 6]:
        try:
            transfer.call(token, amount=amount)
            allowed = True
        except rs.CallDeniedError:
            allowed = False

        assert allowed == (1 <= amount <= 5)


def test_grant_refuses_other_items():
    with pytest.raises(TypeError, match="grant takes policies, constraints and decorated "
                                        "functions, not str"):
        grant("transfer", private_key=KEY_PAIR.private_key)


def test_ungranted_function_is_refused():
    transfer, get_balance = make_functions()
    token = grant(get_balance.allow(), private_key=KEY_PAIR.private_key)

    with pytest.raises(rs.CallDeniedError) as error:
        transfer.call(token, amount=1)

    assert error.value.cause == rs.UNKNOWN_TOOL
    assert str(error.value) == f"the token does not allow {transfer.name}"


def test_value_of_another_type_is_refused():
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)

    with pytest.raises(rs.CallDeniedError) as error:
        transfer.call(token, amount="3")

    assert error.value.cause == rs.UNPROJECTABLE


def test_narrow_to_drops_unlisted_functions():
    transfer, get_balance = make_functions()
    token = grant(transfer.allow(), get_balance.allow(), private_key=KEY_PAIR.private_key)

    token = narrow_to(token, get_balance.allow())

    assert get_balance.call(token, "a") == "a"
    with pytest.raises(rs.CallDeniedError) as error:
        transfer.call(token, amount=1)

    assert error.value.cause == rs.UNKNOWN_TOOL


def test_narrow_to_constraints_allow_their_function(ledger):
    transfer, get_balance = make_functions()
    token = grant(transfer.allow(), get_balance.allow(), private_key=KEY_PAIR.private_key)

    token = narrow_to(token, transfer.arg("amount").at_most(5), transfer.max_calls(3))

    assert transfer.call(token, amount=5) == 5
    with pytest.raises(rs.CallDeniedError, match="`amount` = 7 is not at most 5"):
        transfer.call(token, amount=7)

    with pytest.raises(rs.CallDeniedError) as error:
        get_balance.call(token, "a")

    assert error.value.cause == rs.UNKNOWN_TOOL


def test_narrow_to_takes_functions_and_bound_methods():
    transfer, get_balance = make_functions()

    class Bank:
        @ward()
        def deposit(self, amount: int):
            return amount

    token = grant(transfer.allow(), get_balance.allow(), Bank.deposit.allow(),
                  private_key=KEY_PAIR.private_key)

    token = narrow_to(token, get_balance, Bank().deposit)

    assert get_balance.call(token, "a") == "a"
    assert Bank().deposit.call(token, amount=4) == 4
    with pytest.raises(rs.CallDeniedError):
        transfer.call(token, amount=1)


def test_narrow_to_merges_constraints_into_the_functions_policy():
    transfer, get_balance = make_functions()
    at_most_5 = transfer.arg("amount").at_most(5)
    at_least_1 = transfer.arg("amount").at_least(1)

    policy_list = functions._merge_policies([at_most_5, get_balance,
                                             transfer.allow(at_least_1)], "narrow_to")

    assert policy_list == [get_balance.allow(), transfer.allow(at_least_1, at_most_5)]


def test_narrow_to_groups_constraints_at_their_first_place():
    transfer, get_balance = make_functions()
    at_most_5 = transfer.arg("amount").at_most(5)
    at_least_1 = transfer.arg("amount").at_least(1)

    policy_list = functions._merge_policies([at_most_5, get_balance, at_least_1], "narrow_to")

    assert policy_list == [transfer.allow(at_most_5, at_least_1), get_balance.allow()]


def test_narrow_to_merged_and_separate_policies_decide_alike():
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)
    at_most_5 = transfer.arg("amount").at_most(5)
    at_least_1 = transfer.arg("amount").at_least(1)

    merged = narrow_to(token, transfer.allow(at_least_1), at_most_5)
    separate = audit.append_caveat_block(
        token, [transfer.allow(at_least_1), transfer.allow(at_most_5)],
        {transfer.key: transfer.schema},
        functions._audit_settings.harness_emitter)

    for amount in [0, 1, 5, 6]:
        decision_list = []
        for child in [merged, separate]:
            try:
                transfer.call(child, amount=amount)
                decision_list.append(True)
            except rs.CallDeniedError:
                decision_list.append(False)

        assert decision_list[0] == decision_list[1] == (1 <= amount <= 5)


def test_narrow_to_refuses_other_items():
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)

    with pytest.raises(TypeError, match="not str"):
        narrow_to(token, "transfer")


def test_narrow_by_keeps_every_granted_function():
    transfer, get_balance = make_functions()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)), get_balance.allow(),
                  private_key=KEY_PAIR.private_key)

    token = narrow_by(token, transfer.arg("amount").at_most(5))

    assert get_balance.call(token, "a") == "a"
    assert transfer.call(token, amount=5) == 5
    with pytest.raises(rs.CallDeniedError, match="attenuation block 1: `amount` = 7 is not at "
                                                 "most 5"):
        transfer.call(token, amount=7)


def test_narrow_by_cannot_widen():
    transfer, _ = make_functions()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    token = narrow_by(token, transfer.arg("amount").at_most(15))

    with pytest.raises(rs.CallDeniedError, match="issuer grant"):
        transfer.call(token, amount=12)


def test_narrow_by_refuses_unregistered_granted_functions():
    transfer, _ = make_functions()
    schema_by_tool_dict = {transfer.key: transfer.schema, ("elsewhere", "other"): {
        "type": "object", "properties": {}}}
    policy_list = [transfer.allow(), cv.ToolPolicy(server="elsewhere", tool="other")]
    token = cv.compile_grant_block(policy_list, schema_by_tool_dict).build(
        KEY_PAIR.private_key)

    with pytest.raises(RegistryError) as error:
        narrow_by(token, transfer.arg("amount").at_most(5))

    assert error.value.code == UNREGISTERED


def test_grant_refuses_unregistered_functions():
    with pytest.raises(RegistryError) as error:
        grant(cv.ToolPolicy(server="elsewhere", tool="other"), private_key=KEY_PAIR.private_key)

    assert error.value.code == UNREGISTERED


def test_granted_token_verified_by_its_root_key_id():
    transfer, _ = make_functions()
    other_key_pair = KeyPair()
    issuer_by_key_id_dict = {
        1: rs.TrustedIssuer("first", 1, KEY_PAIR.public_key, frozenset({transfer.namespace})),
        2: rs.TrustedIssuer("second", 2, other_key_pair.public_key,
                            frozenset({transfer.namespace})),
    }
    token = grant(transfer.allow(), private_key=other_key_pair.private_key, root_key_id=2)

    verified, issuer = rs.verify_token(token.to_base64(), issuer_by_key_id_dict,
                                       transfer.namespace)

    assert issuer.name == "second"
    transfer.call(verified, amount=1)

    forged = grant(transfer.allow(), private_key=KeyPair().private_key, root_key_id=2)
    with pytest.raises(rs.TokenError, match="not signed by a trusted issuer"):
        rs.verify_token(forged.to_base64(), issuer_by_key_id_dict, transfer.namespace)


@pytest.fixture
def trusted_issuers():
    """Trust `KEY_PAIR` (root key id 1) for the test's functions; reset after."""

    def trust(*namespace_list):
        set_trusted_issuers([rs.TrustedIssuer("trusted", 1, KEY_PAIR.public_key,
                                              frozenset(namespace_list))])

    yield trust
    set_trusted_issuers(None)


def test_trusted_issuers_accept_their_tokens_and_text(trusted_issuers, event_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key, root_key_id=1)

    transfer.call(token, amount=1)
    with using(compress_token(token)):
        transfer(amount=2)
    transfer.call(token.to_base64(), amount=3)

    assert [event["event"] for event in event_list] == [audit.CALL_DECIDED] * 3
    assert {event["token"]["issuer_key_id"] for event in event_list} == {1}


def test_trusted_issuers_refuse_other_signers(trusted_issuers, event_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    forged = grant(transfer.allow(), private_key=KeyPair().private_key, root_key_id=1)

    with pytest.raises(rs.TokenError, match="not signed by a trusted issuer"):
        transfer.call(forged, amount=1)

    assert [event["event"] for event in event_list] == [audit.TOKEN_REJECTED]
    assert event_list[0]["class"] == rs.MALFORMED_OR_UNTRUSTED


def test_trusted_issuers_limit_blocks(trusted_issuers, event_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    set_trusted_issuers([rs.TrustedIssuer("trusted", 1, KEY_PAIR.public_key,
                                          frozenset({transfer.namespace}))], max_blocks=1)
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key, root_key_id=1)

    transfer.call(token, amount=1)
    with pytest.raises(rs.TokenError, match="too costly"):
        transfer.call(narrow_to(token, transfer.allow()), amount=1)

    assert event_list[-1]["class"] == rs.TOO_COSTLY


@pytest.mark.parametrize("max_blocks", [0, True, "8"])
def test_trusted_issuers_refuse_invalid_block_limit(max_blocks):
    issuer = rs.TrustedIssuer("trusted", 1, KEY_PAIR.public_key, frozenset({"python:x"}))

    with pytest.raises(ValueError, match="max_blocks"):
        set_trusted_issuers([issuer], max_blocks=max_blocks)


def test_trusted_issuers_refuse_other_namespaces(trusted_issuers):
    transfer, _ = make_functions()
    trusted_issuers("python:elsewhere")
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key, root_key_id=1)

    with pytest.raises(rs.TokenError) as error:
        transfer.call(token, amount=1)

    assert error.value.rejection_class == rs.UNTRUSTED_ISSUER


@pytest.fixture
def verification_list(monkeypatch):
    """Record every call of the core's verification; the token cache is reset after."""
    call_list = []
    verify = _core.rs_verify_token

    def counting(*argument_list):
        call_list.append(argument_list)
        return verify(*argument_list)

    monkeypatch.setattr(_core, "rs_verify_token", counting)
    set_token_cache()
    yield call_list
    set_token_cache()


def test_token_text_seen_before_is_not_verified_again(trusted_issuers, verification_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    token_text = grant(transfer.allow(), private_key=KEY_PAIR.private_key,
                       root_key_id=1).to_base64()

    transfer.call(token_text, amount=1)
    transfer.call(token_text, amount=2)

    assert len(verification_list) == 1


def test_new_trusted_issuers_empty_the_token_cache(trusted_issuers, verification_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    token_text = grant(transfer.allow(), private_key=KEY_PAIR.private_key,
                       root_key_id=1).to_base64()
    transfer.call(token_text, amount=1)

    trusted_issuers("python:elsewhere")
    with pytest.raises(rs.TokenError) as error:
        transfer.call(token_text, amount=2)

    assert error.value.rejection_class == rs.UNTRUSTED_ISSUER
    assert len(verification_list) == 2


def test_token_cache_off_verifies_every_call(trusted_issuers, verification_list):
    transfer, _ = make_functions()
    trusted_issuers(transfer.namespace)
    token_text = grant(transfer.allow(), private_key=KEY_PAIR.private_key,
                       root_key_id=1).to_base64()
    set_token_cache(enabled=False)

    transfer.call(token_text, amount=1)
    transfer.call(token_text, amount=2)

    assert len(verification_list) == 2


@pytest.mark.parametrize("size", [0, -1, True, 1.5, "100"])
def test_invalid_token_cache_size_is_refused(size):
    with pytest.raises(ValueError, match="size"):
        set_token_cache(size=size)


def test_token_text_needs_trusted_issuers():
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)

    with pytest.raises(TypeError, match="set_trusted_issuers"):
        transfer.call(token.to_base64(), amount=1)


def test_trusted_issuers_refuse_duplicate_root_key_ids():
    issuer = rs.TrustedIssuer("trusted", 1, KEY_PAIR.public_key, frozenset({"python:x"}))

    with pytest.raises(ValueError, match="root key id 1"):
        set_trusted_issuers([issuer, issuer])


def test_call_without_token_is_refused():
    transfer, _ = make_functions()

    with pytest.raises(rs.MissingTokenError, match="needs a token"):
        transfer(amount=1)


def test_call_without_token_runs_when_not_required():
    @ward(token_required=False)
    def transfer(amount: int):
        return amount

    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    assert transfer(amount=50) == 50
    with using(token), pytest.raises(rs.CallDeniedError):
        transfer(amount=50)


def test_using_scopes_the_token():
    transfer, _ = make_functions()
    wide = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                 private_key=KEY_PAIR.private_key)
    narrow = narrow_by(wide, transfer.arg("amount").at_most(5))

    with using(wide):
        assert transfer(amount=8) == 8
        with using(narrow), pytest.raises(rs.CallDeniedError):
            transfer(amount=8)

        assert transfer(amount=8) == 8

    with pytest.raises(rs.MissingTokenError):
        transfer(amount=8)


def test_async_functions_are_checked_when_awaited():
    @ward()
    async def transfer(amount: int):
        return amount

    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    async def run():
        with using(token):
            allowed = await transfer(amount=3)
            with pytest.raises(rs.CallDeniedError):
                await transfer(amount=11)

        return allowed, await transfer.call(token, amount=4)

    assert isinstance(transfer, AsyncWardFunction)
    assert asyncio.run(run()) == (3, 4)


def test_methods_leave_self_out_of_the_check():
    class Account:
        def __init__(self, name):
            self.name = name

        @ward()
        def transfer(self, amount: int):
            return f"{self.name}: {amount}"

    account = Account("a")
    transfer = Account.transfer
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    assert transfer.name.endswith("Account.transfer")
    assert list(transfer.schema["properties"]) == ["amount"]
    assert account.transfer.call(token, amount=3) == "a: 3"
    with using(token):
        assert account.transfer(amount=4) == "a: 4"
        assert Account.transfer(account, 5) == "a: 5"
        with pytest.raises(rs.CallDeniedError, match="= 11 is not at most 10"):
            account.transfer(amount=11)


def test_static_methods_are_functions():
    class Bank:
        @staticmethod
        @ward()
        def transfer(amount: int):
            return amount

    token = grant(Bank.transfer.allow(), private_key=KEY_PAIR.private_key)

    assert list(Bank.transfer.schema["properties"]) == ["amount"]
    assert Bank().transfer.call(token, amount=3) == 3


@pytest.mark.skipif(sys.version_info >= (3, 13), reason="classmethod no longer chains __get__")
def test_class_methods_are_refused():
    class Bank:
        @classmethod
        @ward()
        def transfer(cls, amount: int):
            return amount

    with pytest.raises(TypeError, match="class methods"):
        Bank.transfer(amount=3)


def test_tokens_stay_in_their_task():
    transfer, _ = make_functions()
    wide = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                 private_key=KEY_PAIR.private_key)
    narrow = narrow_by(wide, transfer.arg("amount").at_most(5))

    async def call_with(token, started, other_started):
        with using(token):
            started.set()
            await other_started.wait()
            try:
                return transfer(amount=8)
            except rs.CallDeniedError:
                return None

    async def run():
        wide_started, narrow_started = asyncio.Event(), asyncio.Event()
        return await asyncio.gather(call_with(wide, wide_started, narrow_started),
                                    call_with(narrow, narrow_started, wide_started))

    assert asyncio.run(run()) == [8, None]


def test_bound_methods_show_the_method_without_self():
    class Account:
        @ward()
        def withdraw(self, amount: int):
            """Withdraw money."""

    withdraw = Account().withdraw

    assert withdraw.__name__ == "withdraw"
    assert withdraw.__doc__ == "Withdraw money."
    assert list(inspect.signature(withdraw).parameters) == ["amount"]


def test_main_read_from_standard_input_takes_the_qualname():
    result = subprocess.run([sys.executable, "-"], input=MAIN_SOURCE, capture_output=True,
                            text=True, check=True)

    assert result.stdout.strip() == f"{DEFAULT_NAMESPACE} transfer"


@pytest.fixture
def event_list():
    """The audit events of the test, in order; the default sink is set back after."""
    collected_list = []
    set_audit("test", sink=collected_list.append)
    yield collected_list
    set_audit()


def test_calls_emit_call_decided(event_list):
    transfer, _ = make_functions()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  private_key=KEY_PAIR.private_key)

    transfer.call(token, amount=3)
    with pytest.raises(rs.CallDeniedError):
        transfer.call(token, amount=11)

    allowed, denied = event_list
    assert allowed["event"] == audit.CALL_DECIDED
    assert allowed["emitter"]["kind"] == audit.SERVER
    assert allowed["emitter"]["name"] == "test"
    assert allowed["call"]["server"] == transfer.namespace
    assert allowed["call"]["tool"] == transfer.name
    assert allowed["call"]["resource"] == transfer.namespace
    assert allowed["decision"] == "allow"
    assert "arguments" not in allowed["call"]
    assert allowed["token"]["issuer_key_id"] is None
    assert denied["decision"] == "deny"
    assert denied["cause"] == rs.CHECKS
    assert denied["reason"] == "issuer grant: `amount` = 11 is not at most 10"


def test_arguments_are_copied_when_asked(event_list):
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)
    set_audit("test", sink=event_list.append, copy_arguments=True)

    transfer.call(token)

    assert event_list[0]["call"]["arguments"] == {"amount": 100}


def test_narrowing_emits_block_appended(event_list):
    transfer, get_balance = make_functions()
    token = grant(transfer.allow(), get_balance.allow(), private_key=KEY_PAIR.private_key)

    child = narrow_by(token, transfer.arg("amount").at_most(5), agent="reader")
    narrow_to(child, get_balance.allow())

    first, second = event_list
    assert first["event"] == audit.BLOCK_APPENDED
    assert first["emitter"]["kind"] == audit.HARNESS
    assert first["agent"] == "reader"
    assert first["block"] == 1
    assert second["block"] == 2
    assert second["agent"] is None
    assert second["token"]["revocation_ids"][:2] == first["token"]["revocation_ids"]


def test_expired_token_emits_token_rejected(event_list):
    transfer, _ = make_functions()
    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key,
                  expires_at=datetime.now(UTC) - timedelta(minutes=1))

    with pytest.raises(rs.TokenError):
        transfer.call(token, amount=1)

    assert [event["event"] for event in event_list] == [audit.TOKEN_REJECTED]
    assert event_list[0]["class"] == rs.EXPIRED


def test_unreadable_arguments_emit_request_rejected(event_list):
    _, get_balance = make_functions()
    token = grant(get_balance.allow(), private_key=KEY_PAIR.private_key)

    with pytest.raises(ts.InvalidRequestError):
        get_balance.call(token, "\ud800")

    assert [event["event"] for event in event_list] == [audit.REQUEST_REJECTED]
    assert event_list[0]["class"] == "surrogate"


def test_failing_sink_refuses_when_fail_closed():
    calls_list = []

    @ward()
    def transfer(amount: int):
        calls_list.append(amount)

    def failing_sink(event_dict):
        raise OSError("collector down")

    token = grant(transfer.allow(), private_key=KEY_PAIR.private_key)
    try:
        set_audit("test", sink=failing_sink)
        transfer.call(token, amount=1)

        set_audit("test", sink=failing_sink, fail_closed=True)
        with pytest.raises(audit.AuditError):
            transfer.call(token, amount=2)

        with pytest.raises(audit.AuditError):
            narrow_to(token, transfer.allow())
    finally:
        set_audit()

    assert calls_list == [1]


@pytest.fixture
def ledger():
    """An in-memory ledger set for the process; no ledger is set back after."""
    in_memory_ledger = InMemoryLedger()
    set_ledger(in_memory_ledger)
    yield in_memory_ledger
    set_ledger(None)


def make_budgeted_transfer(calls_list):
    @ward()
    def transfer(amount: int):
        calls_list.append(amount)

    return transfer


def test_budget_builders_check_the_schema():
    transfer, get_balance = make_functions()

    assert transfer.arg("amount").total_at_most(10).constraint == cv.TotalAtMost(
        path=["amount"], max=10)
    assert transfer.max_calls(2).constraint == cv.MaxCalls(max=2)
    with pytest.raises(errors.PolicyError):
        get_balance.arg("account").total_at_most(10)


def test_budgeted_calls_are_refused_without_a_ledger():
    calls_list = []
    transfer = make_budgeted_transfer(calls_list)
    token = grant(transfer.allow(transfer.max_calls(2)), private_key=KEY_PAIR.private_key)

    with pytest.raises(rs.CallDeniedError, match="budget ledger"):
        transfer.call(token, amount=1)
    assert calls_list == []


def test_budgets_are_spent_before_the_body_runs(ledger):
    calls_list = []
    transfer = make_budgeted_transfer(calls_list)
    token = grant(transfer.allow(transfer.arg("amount").total_at_most(10)),
                  private_key=KEY_PAIR.private_key)

    transfer.call(token, amount=6)
    with pytest.raises(rs.CallDeniedError, match="budget exhausted") as error_info:
        transfer.call(token, amount=5)
    transfer.call(token, amount=4)

    assert error_info.value.cause == rs.BUDGET
    assert calls_list == [6, 4]


def test_a_narrowed_token_spends_against_the_grants_budget(ledger):
    calls_list = []
    transfer = make_budgeted_transfer(calls_list)
    token = grant(transfer.allow(transfer.max_calls(2)), private_key=KEY_PAIR.private_key)
    child = narrow_by(token, transfer.max_calls(5))

    with using(child):
        transfer(amount=1)
    transfer.call(token, amount=2)
    with pytest.raises(rs.CallDeniedError, match="at most 2 calls"):
        transfer.call(child, amount=3)

    assert calls_list == [1, 2]


def test_an_exhausted_budget_is_audited_as_such(ledger, event_list):
    transfer = make_budgeted_transfer([])
    token = grant(transfer.allow(transfer.max_calls(1)), private_key=KEY_PAIR.private_key)

    transfer.call(token, amount=1)
    with pytest.raises(rs.CallDeniedError):
        transfer.call(token, amount=1)

    allowed, denied = event_list
    assert allowed["decision"] == "allow"
    assert (denied["decision"], denied["cause"]) == ("deny", rs.BUDGET)
