"""
Intention:
    Constraint-aware tool listing, shared by the gateway and by MCP (Model
    Context Protocol) servers that authorize their own calls (embedded
    mode): `tools/list` shows the constraints the token puts on each listed
    tool, so that the model's first call already satisfies them, instead of
    learning them from a refusal. Two parts, switched separately by the
    operator, both on by default: a suffix to the tool's description in
    plain words, and JSON Schema keywords added to a copy of its
    `inputSchema`. Informational only: calls are still validated against
    the server's own schema and authorized against the token
    (docs/development/constraint_aware_listing_plan.md).

Implementation details:
    - wraps the core library, in Rust (`leastward._core`, the crate's
      `listing` module); the token is read without the GIL.
    - constraints come from every check of every block
      (`ts.get_block_statement_list`), read by
      `leastward.caveats.decompiler.recognize_check` with the tool's
      `inputSchema` (values in real units). Only checks guarded to a listed
      tool of the server count: `constraint`, and `required_array` for the
      `required` keyword.
    - checks are used from the authority block (written by the issuer) and
      from appended blocks made of checks only, as `compile_caveat_block`
      writes them; the checks of any other appended block count as
      unrecognized. Reading also the blocks whose facts look harmless
      (no fact or rule head with an `mcp:` or `time` predicate) was
      considered and left out:
      - a block's checks see its own facts and rules (and those of the
        authority block and the authorizer, never those of other appended
        blocks). A fact `mcp:listing(true)` or `mcp:arg(["limit"], 3)`
        makes them pass on every call: their constraints would be listed
        but not enforced, and the keywords would be stricter than the
        token. Authorization is unaffected: a block can only loosen its
        own checks;
      - the statements are split from the text Biscuit prints, which does
        not escape strings (`ts.get_block_statement_list`). One string fact
        can hold `x");`, a line break, a whole compiled shape, a line break
        and `note("y`, and read as a fact, a check and a fact. A rule on
        predicate names would let that fake check through; checks-only
        does not, since the block holds a fact. The split never hides a
        real statement (every real one starts after a real `;` and line
        break), so the head test itself would have been sound: the fake
        checks are the problem.
    - the compiler refuses `"`, `\\` and line breaks in the strings it
      writes (`cv.UNSAFE_CHARACTERS`), so a block it compiled splits into
      its real statements and every string in them reads back exactly.
      Known limit, for hand-written blocks: a string value inside a check
      can still carry a fake check (e.g. a value made of `")`, a line
      break, a compiled shape, a line break and the start of another
      shape), and the block still reads as checks only. So a block written
      by hand to deceive can be listed with other constraints than it
      enforces. Only the token's holder can write it, it changes only the
      listing that agents holding this token see, and never a decision.
    - unrecognized checks (raw Datalog, other compilers, string values
      holding `"`, the blocks above) cannot be tied to a tool: when the
      token has one, the description of every listed tool ends with
      `OTHER_CHECKS_LINE`.

Usage tips:
    from leastward.resource_server import listing

    tool_list = listing.annotate_tool_list(token, "notes", listed_tool_list)
    tool_list = listing.annotate_tool_list(token, "notes", listed_tool_list,
                                           keywords=False, description_max_length=300)
"""

from leastward import _core

DESCRIPTION_HEADER = _core.DESCRIPTION_HEADER
OTHER_CHECKS_LINE = _core.OTHER_CHECKS_LINE
# characters of the description suffix, by default
DESCRIPTION_MAX_LENGTH = _core.DESCRIPTION_MAX_LENGTH


def annotate_tool_list(token, server_name, tool_dict_list, description=True, keywords=True,
                       description_max_length=DESCRIPTION_MAX_LENGTH):
    """Return the listed tools with the token's constraints shown.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_dict_list (list[dict]): The tools the token allows, as the
            server lists them (`name`, `description`, `inputSchema`, ...).
        description (bool): Append the constraints to each description:
            `DESCRIPTION_HEADER`, then one line per constraint (`describe()`,
            with `is_array=True` for a string type whose argument the
            schema types as an array), grouped by argument in order of
            first appearance, duplicates removed; a line for an argument
            whose `const` / `enum` values have no value in common. Appended
            to the tool's description after a blank line, or the whole
            description if the tool has none. Parameters are quoted by
            `describe()`, so a block cannot write free text into a tool
            description. When the token has an unrecognized check, every
            description ends with `OTHER_CHECKS_LINE`.
        keywords (bool): Add JSON Schema keywords to each `inputSchema`
            (`to_schema_fragment()` of each constraint), never stricter
            than the token:

            - written only where the argument's path goes through
              `properties` of plain object schemas (`type: object`, no
              `$ref`, `anyOf`, `oneOf`, `allOf`); at the argument itself,
              next to whatever is there (a nullable `anyOf` included:
              `maximum` and `maxItems` apply to numbers and arrays only,
              and the token denies `null`);
            - a required constraint adds the name to `required` at every
              step of the path (the check needs the leaf, so its parents
              too);
            - a string type on an array reads back optional: its item
              check is a `reject if`, and "required" is a separate
              `required_array` check. Such a constraint is described as
              required when its array is;
            - several constraints on one argument, and the server's own
              keywords, are intersected: smallest `maximum` and `maxItems`,
              largest `minimum`, `const` / `enum` values in common (JSON
              equality: `1` equals `1.0`, not `true`), written as `const`
              when one is left; none left writes no `const` / `enum`.
        description_max_length (int): Characters of the description suffix,
            the lines left out counted as `(and N more)`.

    Returns:
        list[dict]: One tool per input tool, in the same order: annotated
        copies, or the input tools themselves (same object) when the token
        puts no recognized constraint on them and has no unrecognized
        check. An annotated copy keeps the tool's other members as they
        are (the `inputSchema` too when no keyword is added). The input
        tools are never modified.
    """
    tool_dict_list = list(tool_dict_list)
    annotated_list = _core.annotate_tool_list_core(token, server_name, tool_dict_list,
                                                   description, keywords,
                                                   description_max_length)
    return [tool_dict if annotated is None else _merge(tool_dict, annotated)
            for tool_dict, annotated in zip(tool_dict_list, annotated_list, strict=True)]


def _merge(tool_dict, annotated_dict):
    """Return a copy of a tool with the members the core changed, the others as they are."""
    merged_dict = dict(tool_dict)
    for key in ("description", "inputSchema"):
        if key in annotated_dict and annotated_dict[key] != tool_dict.get(key):
            merged_dict[key] = annotated_dict[key]
    return merged_dict
