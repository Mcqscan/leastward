"""
Intention:
    Property tests of reading a block back (chapter 8 of the profile):
    `ts.get_block_statement_list` and `decompiler.recognize_check` on
    compiled statements, mutated statements and crafted blocks, whose
    strings hold `"`, `;`, line breaks and other characters the compiler
    refuses.

Implementation details:
    - statements come from blocks compiled from the policies of
      `test_properties_compiler.constraints`. Four mutations in five are
      token-level, most of them a string, number, date or byte string
      replaced by another of its kind, so that a mutated statement often
      still reads as a check; the others replace an operator, a name or a
      variable, delete or repeat a token, or drop a top-level condition.
      The fifth inserts, deletes or replaces characters
      (`strategies.edge_text`). Random text is a test of its
      own. Crafted blocks take a compiled statement, turn one of its string
      literals (outside set and array literals) into a parameter and give
      it a crafted string, so Biscuit renders it unescaped. Literal
      replacements put any literal text (strings, dates with any digits,
      integers, `true`, `false`, `null`, arrays and sets of any of them,
      kinds mixed) in the place of one literal of a compiled statement:
      what a string holding `"` can make Biscuit render there.
    - properties:
      - reading is total: splitting and recognising never raise, whatever
        literal text stands in a shape's position (a date naming no
        instant, a set of two kinds, a path of booleans);
      - no misreading: a statement recognised as a constraint or a binding
        check compiles back, from what was recognised, to the same text
        (set items in any order, section 6.6, and without duplicates, as
        Biscuit stores a set). A crafted statement
        reads as the check it is, or as nothing. A check the schema does not
        fit (a path it lacks, a value of another type than the argument)
        recompiles on a schema built for its path, a leaf of a fitting
        type. Server and tool names the compiler refuses (empty, or with a
        character of the parameter rule) are read exactly as written, though
        they cannot be recompiled; so is the path of a value no compiler
        accepts (an empty range, an integer beyond 2^53).

Usage tips:
    uv run pytest tests/test_properties_reader.py
"""

import json
import re

from hypothesis import assume, event, example, given
from hypothesis import strategies as st
from leastward.biscuit import BiscuitBuilder, BlockBuilder, Check, DataLogError, KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import errors
from leastward.tool_schema import tool_schema as ts
from strategies import UNSAFE_CHARACTER_LIST, edge_integers, edge_text
from test_properties_compiler import SCHEMA, SCHEMA_BY_TOOL, compile_or_none, policies

_key_pair = KeyPair()
_EMPTY_TOKEN = BiscuitBuilder().build(_key_pair.private_key)

STRING_LITERAL_PATTERN = re.compile(r'"[^"]*"')
SET_PATTERN = re.compile(r"\{([^{}]*)\}")
ARRAY_PATTERN = re.compile(r"\[[^\[\]]*\]")


@st.composite
def compiled_statement_lists(draw):
    """Draw the checks of a compiled caveat block, with at least one constraint."""
    policy = draw(policies(max_size=2, min_size=1))
    block = compile_or_none([policy], "caveat")
    assume(block is not None)
    return ts.get_block_statement_list(_EMPTY_TOKEN.append(block))[1]


@st.composite
def compiled_statements(draw):
    """Draw a check of a compiled caveat block."""
    return draw(st.sampled_from(draw(compiled_statement_lists())))


# tokens of a compiled statement, each replaced by one of its own kind; a
# replacement keeps the syntax, so that the result is often still read as a
# check, and must then be read as what it now says
TOKEN_PATTERN = re.compile(
    r'(?P<string>"[^"]*")|(?P<bytes>hex:[0-9a-f]+)'
    r"|(?P<date>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)|(?P<number>-?\d+)"
    r"|(?P<variable>\$\w+)|(?P<name>[A-Za-z_][\w:]*)"
    r"|(?P<operator><=|>=|==|!=|&&|\|\||[<>!])|(?P<punctuation>\S)")
REPLACEMENT_BY_KIND = {
    "string": ['"s"', '"t"', '"r"', '""', '"a"', '"b"', '"i"', '"o"', '"k"', '"x"', '"strs"',
               '"ints"', '"objs"', '"array"', '"object"', '"/data"', '"agent/"'],
    "bytes": ["hex:00", "hex:" + "ab" * 16],
    "date": ["1970-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"],
    "number": ["-1", "0", "1", "2", "5", "20", "21", "500000", str(2**53), str(2**63 - 1)],
    "variable": ["$v", "$p", "$s", "$t", "$k", "$item", "$absent", "$x"],
    "name": ["mcp:arg", "mcp:arg_container", "mcp:projection", "mcp:server", "mcp:tool",
             "mcp:listing", "mcp:schema", "check", "reject", "if", "or", "true", "false", "null",
             "contains", "starts_with", "matches", "length"],
    "operator": ["<=", ">=", "<", ">", "==", "!=", "&&", "||", "!"],
}


def split_tokens(statement):
    return [(match.lastgroup, match.span()) for match in TOKEN_PATTERN.finditer(statement)]


def get_conjunct_span_list(statement, token_list):
    """Return the spans of the top-level conditions of a statement, commas included."""
    span_list = []
    depth = 0
    start = None
    for kind, (token_start, token_end) in token_list:
        text = statement[token_start:token_end]
        if kind == "punctuation" and text in "([{":
            depth += 1
        elif kind == "punctuation" and text in ")]}":
            depth -= 1
        elif depth == 0 and text == ",":
            if start is not None:
                span_list.append((start, token_end))
            start = token_start
    if start is not None:
        span_list.append((start, len(statement)))
    return span_list


LITERAL_KIND_LIST = ["string", "number", "date", "bytes"]


@st.composite
def token_mutations(draw, statement):
    """Apply one token-level edit, most often to a literal.

    A literal replaced by another keeps a check readable most of the time;
    an operator less often; a name or variable replaced, a token deleted or
    repeated, or a condition dropped, almost never.
    """
    token_list = split_tokens(statement)
    target = draw(st.sampled_from(["literal", "literal", "literal", "operator", "structure"]))
    candidate_list = [token for token in token_list
                      if token[0] in (LITERAL_KIND_LIST if target == "literal" else ["operator"])]
    if target != "structure" and candidate_list:
        kind, (start, end) = draw(st.sampled_from(candidate_list))
        return (statement[:start] + draw(st.sampled_from(REPLACEMENT_BY_KIND[kind]))
                + statement[end:])

    operation = draw(st.sampled_from(["replace", "delete", "repeat", "drop"]))
    if operation == "drop":
        span_list = get_conjunct_span_list(statement, token_list)
        if span_list:
            start, end = draw(st.sampled_from(span_list))
            return statement[:start] + statement[end:]

    kind, (start, end) = draw(st.sampled_from(token_list))
    if operation == "repeat":
        return statement[:end] + " " + statement[start:end] + statement[end:]
    replacement_list = REPLACEMENT_BY_KIND.get(kind)
    if operation == "delete" or replacement_list is None:
        return statement[:start] + statement[end:]
    return statement[:start] + draw(st.sampled_from(replacement_list)) + statement[end:]


@st.composite
def character_mutations(draw, statement):
    """Insert, delete or replace characters at one position."""
    position = draw(st.integers(0, len(statement)))
    piece = draw(st.one_of(edge_text(max_size=2), st.sampled_from(
        ['"', '", "', ", ", "$v", "!", "(", ")", "true", "null", "1", "-", "[0]"])))
    return statement[:position] + piece + statement[position + draw(st.integers(0, 2)):]


@st.composite
def mutated_statements(draw):
    """Draw a compiled check with one to three edits, mostly token-level ones."""
    statement = draw(compiled_statements())
    for _ in range(draw(st.integers(1, 3))):
        mutation = draw(st.sampled_from([token_mutations] * 4 + [character_mutations]))
        statement = draw(mutation(statement))
    return statement


crafted_strings = st.one_of(
    edge_text(max_size=10),
    st.lists(st.sampled_from(['"', ";\n", 'check if true', '", "', ")", "(", "s", "t", "a",
                              *UNSAFE_CHARACTER_LIST]), max_size=6).map("".join))


def get_craftable_literal_list(statement):
    """Return the string literals of a statement outside set and array literals."""
    # a parameter inside a set or array literal panics in biscuit-rust 6.0.0
    span_list = [match.span() for match in SET_PATTERN.finditer(statement)]
    span_list += [match.span() for match in ARRAY_PATTERN.finditer(statement)]
    return [match for match in STRING_LITERAL_PATTERN.finditer(statement)
            if not any(start < match.start() < end for start, end in span_list)]


@st.composite
def crafted_blocks(draw):
    """Draw a token whose last block is a compiled check with one string replaced."""
    candidate_list = [(statement, match) for statement in draw(compiled_statement_lists())
                      for match in get_craftable_literal_list(statement)]
    assume(candidate_list)
    statement, match = draw(st.sampled_from(candidate_list))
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
    """Return a statement with the items of each set sorted, duplicates removed.

    Set items come in any order (section 6.6), and Biscuit stores a set
    without duplicates: `{1, 1}` is the set `{1}`.
    """
    return SET_PATTERN.sub(lambda match: "{" + ", ".join(sorted(set(match.group(1).split(", "))))
                           + "}", statement)


# refusals of a constraint the schema does not fit, and of values no schema
# makes compilable (the token mutations write empty ranges and integers
# beyond 2^53)
SCHEMA_ERROR_CODE_LIST = [errors.UNKNOWN_PATH, errors.UNTYPED_ARGUMENT, errors.NOT_SCALAR,
                          errors.WRONG_TYPE]
VALUE_ERROR_CODE_LIST = [errors.EMPTY_RANGE, errors.UNPROJECTABLE_VALUE, errors.NO_BOUNDS]
# no `number` leaf: values read at a number node are divided by 10^6, and a
# number leaf would hide a division at another node
FITTING_LEAF_LIST = [{"type": "string"}, {"type": "integer"}, {"type": "boolean"},
                     {"type": "string", "format": "date-time"},
                     {"type": "array", "items": {"type": "string"}},
                     {"type": "array", "items": {"type": "integer"}}]


def nest_leaf(path_list, leaf):
    """Return a tool schema whose only argument path is `path_list`, ending in `leaf`."""
    node = leaf
    for step in reversed(path_list[1:]):
        node = ({"type": "array", "items": node} if isinstance(step, int)
                else {"type": "object", "properties": {step: node}})
    return {"type": "object", "properties": {path_list[0]: node}}


def recompile(constraint, pair, schema):
    """Return the statements, sets sorted, of a constraint compiled on a schema.

    Returns (statement list, None), or ([], the code of the refusal).
    """
    try:
        block = cv.compile_caveat_block(
            [cv.ToolPolicy(server=pair[0], tool=pair[1], constraints=[constraint])], {pair: schema})
    except errors.PolicyError as error:
        return [], error.code
    return [sorted_sets(item) for item in ts.get_block_statement_list(
        _EMPTY_TOKEN.append(block))[1]], None


def check_reads_as_itself(statement):
    """Recognise a statement; when it reads as a constraint or a binding check, recompile it.

    The statements derive from checks compiled against SCHEMA, so a crafted
    server or tool name is read with SCHEMA too. A name the compiler
    refuses (empty, or holding a character of the parameter rule) cannot be
    recompiled: it must then be read exactly as it is written. A check
    SCHEMA does not fit (a path it lacks, a value of another type than its
    argument) is read for what it does (section 8.3): it must recompile on a
    schema built for its path; one with a value no compiler accepts must
    hold its path as written. With SCHEMA, a check is read as a constraint
    only when the constraint compiles back to it (the round trip): a check
    left unrecognised there must not.
    """
    recognized = dc.recognize_check(statement, SCHEMA_BY_TOOL)
    event("unrecognized" if recognized is None else recognized.kind)
    if recognized is None or recognized.kind not in (dc.CONSTRAINT, dc.SCHEMA_BINDING):
        return
    if recognized.kind == dc.SCHEMA_BINDING:
        pair_list = [(server, tool) for server, tool, _ in recognized.binding_list]
    else:
        pair_list = [(recognized.server, recognized.tool)]
        with_schema = dc.recognize_check(statement, {pair_list[0]: SCHEMA})
        if with_schema is None:
            # the round trip (section 8.3): the constraint read as written
            # does not compile to this statement on SCHEMA
            recompiled, _ = recompile(recognized.constraint, pair_list[0], SCHEMA)
            assert sorted_sets(statement) not in recompiled, statement
            return
        recognized = with_schema
    schema_by_tool = {pair: SCHEMA for pair in pair_list}

    try:
        if recognized.kind == dc.SCHEMA_BINDING:
            # the names a ToolPolicy accepts; the hashes are written as read
            for server, tool in pair_list:
                cv.ToolPolicy(server=server, tool=tool, constraints=[])
            block = BlockBuilder()
            block.add_check(cv.get_binding_check(recognized.binding_list))
        else:
            block = cv.compile_caveat_block(
                [cv.ToolPolicy(server=pair_list[0][0], tool=pair_list[0][1],
                               constraints=[recognized.constraint])], schema_by_tool)
    except errors.PolicyError as error:
        code_set = {error.code}
        if error.code in SCHEMA_ERROR_CODE_LIST and isinstance(recognized.path[0], str):
            # a check SCHEMA does not fit: it recompiles on a schema that does,
            # unless its value is one no compiler accepts
            fitting_list = [recompile(recognized.constraint, pair_list[0],
                                      nest_leaf(recognized.path, leaf))
                            for leaf in FITTING_LEAF_LIST]
            if any(sorted_sets(statement) in recompiled for recompiled, _ in fitting_list):
                return
            code_set = {code for _, code in fitting_list}
            assert code_set & set(VALUE_ERROR_CODE_LIST), (statement, error.code, code_set)

        if code_set & set(SCHEMA_ERROR_CODE_LIST + VALUE_ERROR_CODE_LIST):
            # a path or value no compiler accepts: the path read as written;
            # max_items writes the path followed by an index, hence the prefix
            path_text = json.dumps(recognized.path, ensure_ascii=False)[:-1]
            assert path_text in statement, (path_text, statement)
            return
        assert error.code in (errors.INVALID_PARAMETER, errors.PARAMETER_RULE), statement
        for name in (name for pair in pair_list for name in pair):
            assert f'"{name}"' in statement, (name, statement)
        return

    recompiled_list = ts.get_block_statement_list(_EMPTY_TOKEN.append(block))[1]
    assert sorted_sets(statement) in [sorted_sets(item) for item in recompiled_list], \
        (statement, recompiled_list)


@given(statement=st.one_of(compiled_statements(), mutated_statements()))
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg($p, $v), '
                   '$p.starts_with(["trs"]), !{"a"}.contains($v)')
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg(["trs", 0], $item)')
# a set with a duplicate item, read as the set without it
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg($p, $v), '
                   '$p.starts_with(["ints"]), !{1, 1}.contains($v)')
# a value binary64 cannot hold, at a number path
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg(["n"], $v), '
                   '!($v == 9223372036854775807)')
def test_statements_read_as_themselves(statement):
    check_reads_as_itself(statement)


# random text is almost never a check: apart, so that it does not take a
# third of the examples of the test above
@given(statement=edge_text(max_size=40))
def test_any_text_is_read_without_error(statement):
    check_reads_as_itself(statement)


def date_fields(limit):
    """Draw a date field, mostly around its valid range."""
    return st.one_of(st.integers(0, limit + 1), st.integers(0, 99))


# dates with any digits: most name no instant (month 13, day 31 of a 30-day
# month, hour 24, second 60, year 0000)
date_texts = st.builds("{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}Z".format,
                       st.one_of(st.sampled_from([0, 1, 1969, 1970, 2026, 9999]),
                                 st.integers(0, 9999)),
                       date_fields(12), date_fields(31), date_fields(23), date_fields(59),
                       date_fields(59))
scalar_literal_texts = st.one_of(
    st.sampled_from(REPLACEMENT_BY_KIND["string"]),
    edge_text(max_size=8).map(lambda text: f'"{text}"'),
    date_texts,
    edge_integers().map(str),
    st.sampled_from(["true", "false", "null"]),
)
literal_lists = st.lists(scalar_literal_texts, max_size=4).map(", ".join)
literal_texts = st.one_of(
    scalar_literal_texts,
    literal_lists.map(lambda text: f"[{text}]"),
    literal_lists.map(lambda text: f"{{{text}}}"),
)
# literals of a compiled statement, a set or array as one; a string is
# matched whole, so the braces of a pattern are not taken for a set
LITERAL_POSITION_PATTERN = re.compile(
    r'\{[^{}]*\}|\[[^\[\]]*\]|"[^"]*"|hex:[0-9a-f]+'
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|-?\d+|\b(?:true|false|null)\b")


@st.composite
def literal_replaced_statements(draw):
    """Draw a compiled check with one or two literals replaced by any literal text."""
    statement = draw(compiled_statements())
    for _ in range(draw(st.integers(1, 2))):
        match_list = list(LITERAL_POSITION_PATTERN.finditer(statement))
        if not match_list:
            break
        match = draw(st.sampled_from(match_list))
        statement = statement[:match.start()] + draw(literal_texts) + statement[match.end():]
    return statement


@given(statement=literal_replaced_statements())
@example(statement='check if mcp:server($s), mcp:tool($t), ($s != "s" || $t != "t") or '
                   'mcp:arg(["k"], $v), {"a", 2026-13-01T00:00:00Z, "b"}.contains($v) '
                   "or mcp:listing(true)")
@example(statement='check if mcp:server($s), mcp:tool($t), ($s != "s" || $t != "t") or '
                   'mcp:arg(["k"], $v), {1, true}.contains($v) or mcp:listing(true)')
@example(statement='reject if mcp:server("s"), mcp:tool("t"), mcp:arg(["s"], $v), '
                   '!($v == 0001-01-01T00:00:00Z)')
@example(statement='check if mcp:server($s), mcp:tool($t), ($s != "s" || $t != "t") or '
                   'mcp:arg_container([true], $k), $k == "array" or mcp:listing(true)')
def test_any_literal_is_read_without_error(statement):
    recognized = dc.recognize_check(statement, SCHEMA_BY_TOOL)
    event("unrecognized" if recognized is None else recognized.kind)
    dc.recognize_check(statement)


@given(token=crafted_blocks())
def test_crafted_blocks_read_as_themselves(token):
    for statement in ts.get_block_statement_list(token)[-1]:
        check_reads_as_itself(statement)
