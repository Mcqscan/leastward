"""
Intention:
    Property tests of constraint-aware listings (sections 7.4 and 8.5 of
    the profile), widening `test_listing.py` to every constraint kind of
    `test_properties_compiler.py`: nested and nullable arguments, arrays of
    objects, typed strings, a grant block and a caveat block.

Implementation details:
    - properties:
      - keywords never stricter than the token: every call the token
        allows validates against the annotated `inputSchema`; with budgets,
        every first call a ledger allows (its totals still 0) does too
        (`minimum` 0 and `maximum` the limit);
      - the description suffix stays within `description_max_length`,
        unless not even its first line fits (section 8.5);
      - a tool a caveat block leaves out is not listed, and its calls are
        denied, whatever the constraints of the grant.

Usage tips:
    uv run pytest tests/test_properties_listing.py
"""

import re

from agentdiet.budgets import InMemoryLedger, spend
from agentdiet.caveats import caveats as cv
from agentdiet.resource_server import listing
from agentdiet.resource_server import resource_server as rs
from hypothesis import assume, example, given
from hypothesis import strategies as st
from jsonschema.validators import validator_for
from test_properties_compiler import (
    NOW,
    SCHEMA,
    SCHEMA_BY_TOOL,
    SERVER_NAME,
    TOOL_NAME,
    calls,
    compile_or_none,
    grant_token,
    is_allowed,
    policies,
)

OTHER_TOOL = "other"
RESOURCE_URI = "https://mcp.example.com/mcp"


def annotate(token, max_length=listing.DESCRIPTION_MAX_LENGTH):
    tool = {"name": TOOL_NAME, "inputSchema": SCHEMA}
    return listing.annotate_tool_list(token, SERVER_NAME, [tool],
                                      description_max_length=max_length)[0]


@given(grant=policies(), caveat=policies(), arguments=calls())
# `strs` and `nstrs` share one `items` dict: a deep copy kept it shared, and
# the keyword of `strs` appeared on `nstrs`
@example(grant={"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": []},
         caveat={"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": [
             {"type": "all_items_in", "path": ["strs"], "values": ["a"]}]},
         arguments={"nstrs": ["b"]})
def test_allowed_calls_validate_against_the_annotated_schema(grant, caveat, arguments):
    token = grant_token([grant])
    block = compile_or_none([caveat], "caveat")
    if token is None or block is None:
        return
    token = token.append(block)
    if not is_allowed(token, arguments):
        return
    annotated_schema = annotate(token)["inputSchema"]
    validator = validator_for(annotated_schema)(annotated_schema)
    assert validator.is_valid(arguments), list(validator.iter_errors(arguments))


@given(grant=policies(budgets=True), arguments=calls())
def test_first_calls_a_ledger_allows_validate_against_the_annotated_schema(grant, arguments):
    token = grant_token([grant])
    if token is None:
        return
    decision = rs.decide_call(token, SERVER_NAME, TOOL_NAME, arguments, SCHEMA, RESOURCE_URI,
                              now=NOW, has_ledger=True)
    if not spend(decision, InMemoryLedger()).is_allowed:
        return
    annotated_schema = annotate(token)["inputSchema"]
    validator = validator_for(annotated_schema)(annotated_schema)
    assert validator.is_valid(arguments), list(validator.iter_errors(arguments))


@given(grant=policies(), max_length=st.integers(20, 200))
def test_description_suffix_stays_within_its_cap(grant, max_length):
    token = grant_token([grant])
    if token is None:
        return
    description = annotate(token, max_length).get("description", "")
    # section 8.5: only when not even the first line fits does the header
    # with its count of lines left out exceed the cap
    assert (len(description) <= max_length
            or re.fullmatch(re.escape(listing.DESCRIPTION_HEADER) + r"\n- \(and \d+ more\)",
                            description)), description


# whatever the grant allows: its constraints are drawn, calls are drawn
@given(grant=policies(), arguments=calls())
def test_a_tool_left_out_by_a_caveat_block_is_hidden(grant, arguments):
    token = grant_token([grant])
    assume(token is not None)
    block = cv.compile_caveat_block([cv.ToolPolicy(server=SERVER_NAME, tool=OTHER_TOOL,
                                                   constraints=[])],
                                    {**SCHEMA_BY_TOOL, (SERVER_NAME, OTHER_TOOL): SCHEMA})
    token = token.append(block)
    listed = rs.get_listed_tool_set(token, SERVER_NAME, {TOOL_NAME: SCHEMA}, RESOURCE_URI,
                                    now=NOW)
    assert TOOL_NAME not in listed
    assert not is_allowed(token, arguments)
