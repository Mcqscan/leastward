"""
Intention:
    Property tests of reading a block back (chapter 8 of the profile):
    `ts.get_block_statement_list` and `decompiler.recognize_check` on
    compiled statements, mutated statements and crafted blocks, whose
    strings hold `"`, `;`, line breaks and other characters the compiler
    refuses.

Implementation details:
    - statements come from blocks compiled from the policies of
      `test_properties_compiler.constraints`; mutations insert, delete or
      replace characters (`strategies.edge_text`); crafted blocks take a
      compiled statement, turn its first string literal into a parameter
      and give it a crafted string, so Biscuit renders it unescaped.
    - properties:
      - reading is total: splitting and recognising never raise;
      - no misreading: a statement recognised as a constraint or a binding
        check compiles back, from what was recognised, to the same text
        (set items in any order, section 6.6). A crafted statement
        reads as the check it is, or as nothing. Server and tool names the
        compiler refuses (empty, or with a character of the parameter rule)
        are read exactly as written, though they cannot be recompiled; so
        is a path the schema does not have.

Usage tips:
    uv run pytest tests/test_properties_reader.py
"""

import json
import re

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import decompiler as dc
from agentdiet.caveats import errors
from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import BiscuitBuilder, BlockBuilder, Check, DataLogError, KeyPair
from hypothesis import assume, event, example, given
from hypothesis import strategies as st
from strategies import UNSAFE_CHARACTER_LIST, edge_text
from test_properties_compiler import SCHEMA, SCHEMA_BY_TOOL, compile_or_none, policies

_key_pair = KeyPair()
_EMPTY_TOKEN = BiscuitBuilder().build(_key_pair.private_key)

STRING_LITERAL_PATTERN = re.compile(r'"[^"]*"')
SET_PATTERN = re.compile(r"\{([^{}]*)\}")
ARRAY_PATTERN = re.compile(r"\[[^\[\]]*\]")


@st.composite
def compiled_statements(draw):
    """Draw a check of a compiled caveat block."""
    policy = draw(policies(max_size=2))
    block = compile_or_none([policy], "caveat")
    assume(block is not None)
    statement_list = ts.get_block_statement_list(_EMPTY_TOKEN.append(block))[1]
    return draw(st.sampled_from(statement_list))


@st.composite
def mutated_statements(draw):
    statement = draw(compiled_statements())
    for _ in range(draw(st.integers(1, 3))):
        position = draw(st.integers(0, len(statement)))
        piece = draw(st.one_of(edge_text(max_size=2), st.sampled_from(
            ['"', '", "', ", ", "$v", "!", "(", ")", "true", "null", "1", "-", "[0]"])))
        statement = statement[:position] + piece + statement[position + draw(st.integers(0, 2)):]
    return statement


crafted_strings = st.one_of(
    edge_text(max_size=10),
    st.lists(st.sampled_from(['"', ";\n", 'check if true', '", "', ")", "(", "s", "t", "a",
                              *UNSAFE_CHARACTER_LIST]), max_size=6).map("".join))


@st.composite
def crafted_blocks(draw):
    """Draw a token whose last block is a compiled check with one string replaced."""
    statement = draw(compiled_statements())
    # a parameter inside a set or array literal panics in biscuit-rust 6.0.0
    set_span_list = [match.span() for match in SET_PATTERN.finditer(statement)]
    set_span_list += [match.span() for match in ARRAY_PATTERN.finditer(statement)]
    literal_list = [match for match in STRING_LITERAL_PATTERN.finditer(statement)
                    if not any(start < match.start() < end for start, end in set_span_list)]
    assume(literal_list)
    match = draw(st.sampled_from(literal_list))
    source = statement[:match.start()] + "{crafted}" + statement[match.end():]
    block = BlockBuilder()
    try:
        check = Check(source, {"crafted": draw(crafted_strings)})
    # Biscuit renders `\` unescaped, so the text of a pattern check does not parse
    except DataLogError:
        assume(False)
    block.add_check(check)
    return _EMPTY_TOKEN.append(block)


def sorted_sets(statement):
    """Return a statement with the items of each set sorted (section 6.6)."""
    return SET_PATTERN.sub(lambda match: "{" + ", ".join(sorted(match.group(1).split(", ")))
                           + "}", statement)


def check_reads_as_itself(statement):
    """Recognise a statement; when it reads as a constraint or a binding check, recompile it.

    The statements derive from checks compiled against SCHEMA, so a crafted
    server or tool name is read with SCHEMA too. A name the compiler
    refuses (empty, or holding a character of the parameter rule) cannot be
    recompiled: it must then be read exactly as it is written.
    """
    recognized = dc.recognize_check(statement, SCHEMA_BY_TOOL)
    event("unrecognized" if recognized is None else recognized.kind)
    if recognized is None or recognized.kind not in (dc.CONSTRAINT, dc.SCHEMA_BINDING):
        return
    if recognized.kind == dc.SCHEMA_BINDING:
        pair_list = [(server, tool) for server, tool, _ in recognized.binding_list]
    else:
        pair_list = [(recognized.server_name, recognized.tool_name)]
        recognized = dc.recognize_check(statement, {pair_list[0]: SCHEMA})
    schema_by_tool = {pair: SCHEMA for pair in pair_list}

    try:
        if recognized.kind == dc.SCHEMA_BINDING:
            # the names a ToolPolicy accepts; the hashes are written as read
            for server, tool in pair_list:
                cv.ToolPolicy(server, tool, [])
            block = BlockBuilder()
            block.add_check(cv.get_binding_check(recognized.binding_list))
        else:
            block = cv.compile_caveat_block(
                [cv.ToolPolicy(*pair_list[0], [recognized.constraint])], schema_by_tool)
    except errors.PolicyError as error:
        if error.code == errors.UNKNOWN_PATH:
            # a path the schema does not have: read as written, never compiled;
            # max_items writes the path followed by an index, hence the prefix
            path_text = json.dumps(recognized.path_list, ensure_ascii=False)[:-1]
            assert path_text in statement, (path_text, statement)
            return
        assert error.code in (errors.INVALID_PARAMETER, errors.PARAMETER_RULE), statement
        for name in (name for pair in pair_list for name in pair):
            assert f'"{name}"' in statement, (name, statement)
        return

    recompiled_list = ts.get_block_statement_list(_EMPTY_TOKEN.append(block))[1]
    assert sorted_sets(statement) in [sorted_sets(item) for item in recompiled_list], \
        (statement, recompiled_list)


@given(statement=st.one_of(compiled_statements(), mutated_statements(), edge_text(max_size=40)))
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg($p, $v), '
                   '$p.starts_with(["trs"]), !{"a"}.contains($v)')
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg(["trs", 0], $item)')
def test_statements_read_as_themselves(statement):
    check_reads_as_itself(statement)


@given(token=crafted_blocks())
def test_crafted_blocks_read_as_themselves(token):
    for statement in ts.get_block_statement_list(token)[-1]:
        check_reads_as_itself(statement)
