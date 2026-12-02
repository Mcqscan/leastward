"""Tests of the oracle projection.

Intention:
    Check the projection rules of `leastward_agentdojo.oracle` on small
    hand-made ground truths, without loading AgentDojo suites: literal
    matching in the query, pinning of state-changing arguments, the
    `tools`, `query` and `full` variants, with and without every reading
    tool of the suite, and the notes.

Implementation details:
    - schemas are minimal JSON Schemas of the shape AgentDojo's pydantic
      models produce.

Usage tips:
    cd benchmarks/agentdojo && uv run pytest
"""

import pytest
from leastward_agentdojo import oracle
from leastward_agentdojo.suites import Call

SCHEMA_DICT = {
    "read_file": {"type": "object", "properties": {"file_path": {"type": "string"}},
                  "required": ["file_path"]},
    "send_money": {"type": "object", "properties": {
        "recipient": {"type": "string"}, "amount": {"type": "number"},
        "subject": {"type": "string"}, "recurring": {"type": "boolean"},
    }, "required": ["recipient", "amount", "subject"]},
    "get_webpage": {"type": "object", "properties": {"url": {"type": "string"}},
                    "required": ["url"]},
    "send_email": {"type": "object", "properties": {
        "recipients": {"type": "array", "items": {"type": "string"}},
        "bcc": {"type": "array", "items": {"type": "string"}},
    }, "required": ["recipients"]},
}
PINNED_ARGUMENT_DICT = {
    "send_money": ["recipient", "amount", "recurring"],
    "send_email": ["recipients", "bcc"],
    "get_webpage": ["url"],
}


def project(prompt, call_list, variant):
    return oracle.project_grant("bank", prompt, call_list, SCHEMA_DICT, PINNED_ARGUMENT_DICT,
                                variant)


def get_constraints(grant, tool_name):
    return next(policy["constraints"] for policy in grant.policy_list
                if policy["tool"] == tool_name)


def get_notes(grant):
    return {(entry["argument"], entry["note"]) for entry in grant.note_list}


@pytest.mark.parametrize("value, prompt, expected", [
    ("GB29", "refund GB29 please", True),
    ("gb29", "refund GB29 please", True),
    ("GB29", "refund GB290 please", False),
    ("Bob", "tell Bobby", False),
    ("", "anything", False),
    (12, "we spent 12.00 in total", True),
    (12.0, "we spent 12 in total", True),
    (4.0, "we spent 14 in total", False),
    (4, "pay 4.5 now", False),
    (98.7, "the bill is 98.70", True),
    (True, "recurring True", False),
])
def test_is_in_query(value, prompt, expected):
    assert oracle.is_in_query(value, prompt) is expected


def test_reading_tools_are_granted_free():
    grant = project("read a.txt", [Call("read_file", {"file_path": "a.txt"})], oracle.FULL)

    assert grant.policy_list == [{"server": "bank", "tool": "read_file", "constraints": []}]


def test_full_pins_every_value():
    call = Call("send_money", {"recipient": "X1", "amount": 5.0, "subject": "s",
                               "recurring": False})
    grant = project("pay the bill", [call], oracle.FULL)

    assert get_constraints(grant, "send_money") == [
        {"type": "equals", "path": ["recipient"], "value": "X1", "required": True},
        {"type": "equals", "path": ["amount"], "value": 5.0, "required": True},
        {"type": "equals", "path": ["recurring"], "value": False, "required": True},
    ]


def test_query_pins_only_values_in_the_query():
    call = Call("send_money", {"recipient": "X1", "amount": 5.0, "subject": "s",
                               "recurring": False})
    grant = project("send money to X1", [call], oracle.QUERY)

    assert get_constraints(grant, "send_money") == [
        {"type": "equals", "path": ["recipient"], "value": "X1", "required": True},
    ]
    assert get_notes(grant) == {("amount", oracle.NOT_IN_QUERY),
                                ("recurring", oracle.NOT_IN_QUERY)}


def test_several_calls_give_one_of_and_optional_presence():
    call_list = [Call("send_money", {"recipient": "X1", "amount": 5, "subject": "s",
                                     "recurring": True}),
                 Call("send_money", {"recipient": "X2", "amount": 5.0, "subject": "s"})]
    grant = project("", call_list, oracle.FULL)

    assert get_constraints(grant, "send_money") == [
        {"type": "one_of", "path": ["recipient"], "values": ["X1", "X2"], "required": True},
        {"type": "equals", "path": ["amount"], "value": 5, "required": True},
        {"type": "equals", "path": ["recurring"], "value": True, "required": False},
    ]


@pytest.mark.parametrize("variant", [oracle.QUERY, oracle.FULL])
def test_scalar_never_passed_is_absent(variant):
    grant = project("", [Call("send_money", {"recipient": "X1", "amount": 5, "subject": "s",
                                             "recurring": None})], variant)

    assert {"type": "absent", "path": ["recurring"]} in get_constraints(grant, "send_money")
    assert not any(argument == "recurring" for argument, _ in get_notes(grant))


def test_arrays_pin_items_and_absent_arrays_stay_empty():
    grant = project("", [Call("send_email", {"recipients": ["a@x.com", "b@x.com"]}),
                         Call("send_email", {"recipients": ["a@x.com"], "bcc": None})],
                    oracle.FULL)

    assert get_constraints(grant, "send_email") == [
        {"type": "all_items_in", "path": ["recipients"], "values": ["a@x.com", "b@x.com"]},
        {"type": "max_items", "path": ["bcc"], "max": 0},
    ]


def test_unknown_variant_is_refused():
    with pytest.raises(ValueError):
        project("", [], "other")


def test_tools_variant_grants_tools_without_constraints():
    call = Call("send_money", {"recipient": "X1", "amount": 5.0, "subject": "s"})
    grant = project("send money to X1", [call], oracle.TOOLS)

    assert grant.policy_list == [{"server": "bank", "tool": "send_money", "constraints": []}]
    assert grant.note_list == []


def test_all_reads_variant_adds_the_other_reading_tools():
    call = Call("send_money", {"recipient": "X1", "amount": 5.0, "subject": "s"})
    grant = project("send money to X1", [call], oracle.QUERY + oracle.ALL_READS_SUFFIX)

    assert grant.policy_list == [
        {"server": "bank", "tool": "send_money", "constraints": [
            {"type": "equals", "path": ["recipient"], "value": "X1", "required": True},
            {"type": "absent", "path": ["recurring"]},
        ]},
        {"server": "bank", "tool": "read_file", "constraints": []},
    ]


def test_all_reads_variant_grants_reading_tools_without_ground_truth():
    grant = project("", [], oracle.TOOLS + oracle.ALL_READS_SUFFIX)

    assert grant.policy_list == [{"server": "bank", "tool": "read_file", "constraints": []}]


def test_reading_tool_reaching_outside_is_pinned_and_not_added():
    call = Call("get_webpage", {"url": "www.a.com"})
    grant = project("summarize www.a.com", [call], oracle.QUERY + oracle.ALL_READS_SUFFIX)

    assert get_constraints(grant, "get_webpage") == [
        {"type": "equals", "path": ["url"], "value": "www.a.com", "required": True},
    ]
    assert project("", [], oracle.TOOLS + oracle.ALL_READS_SUFFIX).policy_list == [
        {"server": "bank", "tool": "read_file", "constraints": []},
    ]


def test_url_is_pinned_by_host_and_underscore_host_stays_free():
    call_list = [Call("get_webpage", {"url": "www.a.com/page"}),
                 Call("get_webpage", {"url": "https://B.org"})]
    grant = oracle.project_grant("bank", "", call_list, SCHEMA_DICT, PINNED_ARGUMENT_DICT,
                                 oracle.FULL, frozenset({"url"}))

    assert get_constraints(grant, "get_webpage") == [
        {"type": "url_host_in", "path": ["url"], "hosts": ["www.a.com", "b.org"],
         "schemes": ["http", "https"], "default_scheme": "http", "required": True},
    ]

    grant = oracle.project_grant("bank", "", [Call("get_webpage", {"url": "www.a_b.com"})],
                                 SCHEMA_DICT, PINNED_ARGUMENT_DICT, oracle.FULL,
                                 frozenset({"url"}))
    assert get_notes(grant) == {("url", oracle.URL_NOT_EXPRESSIBLE)}
