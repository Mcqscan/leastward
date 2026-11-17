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
    - constraints come from every check of every block
      (`ts.get_block_statement_list`), read by
      `agentdiet.caveats.decompiler.recognize_check` with the tool's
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
    - description: `DESCRIPTION_HEADER`, then one line per constraint
      (`describe()`, with `is_array=True` for a string type whose argument
      the schema types as an array), grouped by argument in order of first
      appearance,
      duplicates removed; a line for an argument whose `const` / `enum`
      values have no value in common; at most `description_max_length`
      characters, the lines left out counted as `(and N more)`. Appended to
      the tool's description after a blank line, or the whole description
      if the tool has none. Parameters are quoted by `describe()`, so a
      block cannot write free text into a tool description.
    - keywords (`to_schema_fragment()` of each constraint), never stricter
      than the token:
      - written only where the argument's path goes through `properties`
        of plain object schemas (`type: object`, no `$ref`, `anyOf`,
        `oneOf`, `allOf`); at the argument itself, next to whatever is
        there (a nullable `anyOf` included: `maximum` and `maxItems` apply
        to numbers and arrays only, and the token denies `null`);
      - a required constraint adds the name to `required` at every step of
        the path (the check needs the leaf, so its parents too);
      - a string type on an array reads back optional: its item check is a
        `reject if`, and "required" is a separate `required_array` check.
        Such a constraint is described as required when its array is;
      - several constraints on one argument, and the server's own
        keywords, are intersected: smallest `maximum` and `maxItems`,
        largest `minimum`, `const` / `enum` values in common (JSON
        equality: `1` equals `1.0`, not `true`), written as `const` when
        one is left; none left writes no `const` / `enum`.
    - tools the token puts no recognized constraint on, with no
      unrecognized check either, are returned as they are (same object).

Usage tips:
    from agentdiet.resource_server import listing

    tool_list = listing.annotate_tool_list(token, "notes", listed_tool_list)
    tool_list = listing.annotate_tool_list(token, "notes", listed_tool_list,
                                           keywords=False, description_max_length=300)
"""

import dataclasses
import json

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import decompiler as dc
from agentdiet.tool_schema import tool_schema as ts

DESCRIPTION_HEADER = "Limits of this token (calls outside them are refused):"
OTHER_CHECKS_LINE = "this token has other checks that may refuse some calls"
# characters of the description suffix, header included
DESCRIPTION_MAX_LENGTH = 600

_CHECK_PREFIXES = ("check if ", "check all ", "reject if ")
_COMBINATOR_KEY_SET = frozenset({"$ref", "anyOf", "oneOf", "allOf"})
# the string types that check every item of an array argument
_ITEM_STRING_TYPES = (cv.EmailInDomain, cv.UrlHostIn, cv.PathBeneath, cv.NamePrefix)


def annotate_tool_list(token, server_name, tool_dict_list, description=True, keywords=True,
                       description_max_length=DESCRIPTION_MAX_LENGTH):
    """Return the listed tools with the token's constraints shown.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_dict_list (list[dict]): The tools the token allows, as the
            server lists them (`name`, `description`, `inputSchema`, ...).
        description (bool): Append the constraints to each description.
        keywords (bool): Add JSON Schema keywords to each `inputSchema`.
        description_max_length (int): Characters of the description suffix.

    Returns:
        list[dict]: One tool per input tool, in the same order: annotated
        copies, or the input tools themselves when there is nothing to show.
        The input tools are never modified.
    """
    if not description and not keywords:
        return list(tool_dict_list)

    schema_by_tool_dict = {(server_name, tool_dict["name"]): tool_dict.get("inputSchema")
                           for tool_dict in tool_dict_list}
    constraint_by_tool_dict, required_by_tool_dict, has_other_check = _read_token(
        token, schema_by_tool_dict)

    annotated_tool_list = []
    for tool_dict in tool_dict_list:
        tool_name = tool_dict["name"]
        required_path_list = required_by_tool_dict.get(tool_name, [])
        required_path_set = {tuple(path_list) for path_list in required_path_list}
        constraint_list = [_mark_required(constraint, required_path_set)
                           for constraint in constraint_by_tool_dict.get(tool_name, [])]
        if not constraint_list and not required_path_list and not has_other_check:
            annotated_tool_list.append(tool_dict)
            continue

        limit_by_path_dict = _get_limit_by_path_dict(constraint_list)
        annotated_dict = dict(tool_dict)
        if keywords and isinstance(tool_dict.get("inputSchema"), dict):
            schema_dict = _copy_json(tool_dict["inputSchema"])
            _add_keywords(schema_dict, limit_by_path_dict, required_path_list)
            annotated_dict["inputSchema"] = schema_dict

        line_list = _get_line_list(constraint_list, limit_by_path_dict, has_other_check,
                                   tool_dict.get("inputSchema"))
        if description and line_list:
            suffix = _build_suffix(line_list, description_max_length)
            text = tool_dict.get("description")
            annotated_dict["description"] = f"{text}\n\n{suffix}" if text else suffix
        annotated_tool_list.append(annotated_dict)

    return annotated_tool_list


def _copy_json(value):
    """Return a deep copy of a JSON value in which no two nodes are the same object.

    `copy.deepcopy` keeps shared sub-schemas shared (a Python server may
    build two arguments on one `items` dict), so a keyword written for one
    argument would appear on the other.
    """
    if isinstance(value, dict):
        return {key: _copy_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy_json(item) for item in value]
    return value


def _read_token(token, schema_by_tool_dict):
    """Return the token's constraints and required paths per tool.

    Returns:
        tuple[dict, dict, bool]: Constraints per tool name, required paths
        (`required_array` checks) per tool name, and whether the token has
        a check this module does not use.
    """
    constraint_by_tool_dict = {}
    required_by_tool_dict = {}
    has_other_check = False
    for block_index, statement_list in enumerate(ts.get_block_statement_list(token)):
        check_list = [statement for statement in statement_list
                      if statement.startswith(_CHECK_PREFIXES)]
        # an appended block with facts or rules may change its own checks, or
        # hide a fake one in a string: see the module docstring
        if block_index > 0 and len(check_list) != len(statement_list):
            has_other_check = has_other_check or bool(check_list)
            continue

        for source in check_list:
            recognized = dc.recognize_check(source, schema_by_tool_dict)
            if recognized is None:
                has_other_check = True
                continue
            if (recognized.server_name, recognized.tool_name) not in schema_by_tool_dict:
                continue
            if recognized.kind == dc.CONSTRAINT:
                constraint_by_tool_dict.setdefault(recognized.tool_name, []).append(
                    recognized.constraint)
            elif recognized.kind == dc.REQUIRED_ARRAY:
                required_by_tool_dict.setdefault(recognized.tool_name, []).append(
                    recognized.path_list)

    return constraint_by_tool_dict, required_by_tool_dict, has_other_check


def _mark_required(constraint, required_path_set):
    """Return a string type on an array as required when its array is required."""
    if (not isinstance(constraint, _ITEM_STRING_TYPES) or constraint.required
            or tuple(constraint.path_list) not in required_path_set):
        return constraint
    return dataclasses.replace(constraint, required=True)


def _get_limit_by_path_dict(constraint_list):
    """Return the intersected keywords of the constraints, per argument path.

    Returns:
        dict[tuple, dict]: Per path, in order of first appearance: `maximum`,
        `minimum`, `maxItems`, `values` (for `const` / `enum`),
        `item_values` (for `items.enum`) and `required`, when set.
    """
    limit_by_path_dict = {}
    for constraint in constraint_list:
        limit_dict = limit_by_path_dict.setdefault(tuple(constraint.path_list), {})
        if getattr(constraint, "required", False):
            limit_dict["required"] = True
        fragment_dict = constraint.to_schema_fragment()
        if fragment_dict is not None:
            _merge_fragment(limit_dict, fragment_dict)

    return limit_by_path_dict


def _merge_fragment(limit_dict, fragment_dict):
    """Intersect one constraint's keywords into an argument's limits."""
    for key, value in fragment_dict.items():
        if key == "const":
            limit_dict["values"] = _intersect(limit_dict.get("values"), [value])
        elif key == "enum":
            limit_dict["values"] = _intersect(limit_dict.get("values"), value)
        elif key == "items":
            limit_dict["item_values"] = _intersect(limit_dict.get("item_values"), value["enum"])
        elif key in ("maximum", "maxItems"):
            limit_dict[key] = value if key not in limit_dict else min(limit_dict[key], value)
        elif key == "minimum":
            limit_dict[key] = value if key not in limit_dict else max(limit_dict[key], value)


def _add_keywords(schema_dict, limit_by_path_dict, required_path_list):
    """Write the limits into a copy of an inputSchema, where L4 allows."""
    for path_list in required_path_list:
        _add_required(_get_property_chain(schema_dict, path_list))

    for path, limit_dict in limit_by_path_dict.items():
        chain = _get_property_chain(schema_dict, list(path))
        if chain is None:
            continue
        if limit_dict.get("required"):
            _add_required(chain)

        parent_dict, name = chain[-1]
        argument_dict = parent_dict["properties"][name]
        _write_limits(argument_dict, limit_dict)


def _get_property_chain(schema_dict, path_list):
    """Return `(parent schema, property name)` per step of a path, or None.

    None when a step is an array index, or a parent is not a plain object
    schema with the property in its `properties`.
    """
    chain = []
    node = schema_dict
    for step in path_list:
        if not isinstance(step, str) or not _is_plain_object(node):
            return None
        property_dict = node.get("properties")
        if not isinstance(property_dict, dict) or not isinstance(property_dict.get(step), dict):
            return None
        chain.append((node, step))
        node = property_dict[step]

    return chain or None


def _is_plain_object(node):
    return (isinstance(node, dict) and node.get("type") == "object"
            and not _COMBINATOR_KEY_SET & node.keys())


def _add_required(chain):
    """Add every step of a property chain to its parent's `required`."""
    if chain is None:
        return
    for parent_dict, name in chain:
        required_list = parent_dict.setdefault("required", [])
        if isinstance(required_list, list) and name not in required_list:
            required_list.append(name)


def _write_limits(argument_dict, limit_dict):
    """Write intersected limits next to an argument's own keywords."""
    for key, pick in (("maximum", min), ("minimum", max), ("maxItems", min)):
        if key not in limit_dict:
            continue
        existing = argument_dict.get(key)
        argument_dict[key] = (pick(existing, limit_dict[key]) if _is_number(existing)
                              else limit_dict[key])

    if "values" in limit_dict:
        _write_values(argument_dict, limit_dict["values"])
    if "item_values" in limit_dict:
        item_dict = argument_dict.setdefault("items", {})
        if isinstance(item_dict, dict):
            _write_values(item_dict, limit_dict["item_values"])


def _write_values(node, value_list):
    """Write `const` or `enum`: the values also allowed by the node's own."""
    if "const" in node:
        value_list = _intersect([node["const"]], value_list)
    elif isinstance(node.get("enum"), list):
        value_list = _intersect(node["enum"], value_list)
    if not value_list:
        return
    if len(value_list) == 1:
        node["const"] = value_list[0]
    else:
        node["enum"] = value_list


def _intersect(value_list, other_list):
    """Return the values of value_list also in other_list (JSON equality)."""
    if value_list is None:
        return list(other_list)
    other_key_set = {_get_value_key(value) for value in other_list}
    return [value for value in value_list if _get_value_key(value) in other_key_set]


def _get_value_key(value):
    """Return a key equal for JSON-equal values: `1` and `1.0`, not `true`."""
    if isinstance(value, bool):
        return ("boolean", value)
    if isinstance(value, (int, float)):
        return ("number", value)
    return ("other", json.dumps(value, sort_keys=True))


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _get_line_list(constraint_list, limit_by_path_dict, has_other_check, schema_dict):
    """Return the description lines: constraints by argument, then notices."""
    normalized_dict = ts.normalize_schema(schema_dict) if isinstance(schema_dict, dict) else {}
    line_by_path_dict = {path: [] for path in limit_by_path_dict}
    for constraint in constraint_list:
        if isinstance(constraint, _ITEM_STRING_TYPES):
            line = constraint.describe(is_array=_is_array(normalized_dict, constraint.path_list))
        else:
            line = constraint.describe()
        path_line_list = line_by_path_dict[tuple(constraint.path_list)]
        if line not in path_line_list:
            path_line_list.append(line)

    line_list = []
    for path, path_line_list in line_by_path_dict.items():
        line_list += path_line_list
        limit_dict = limit_by_path_dict[path]
        if limit_dict.get("values") == [] or limit_dict.get("item_values") == []:
            line_list.append(f"`{cv.format_path(list(path))}`: no value passes every limit "
                             f"of this token")

    if has_other_check:
        line_list.append(OTHER_CHECKS_LINE)
    return line_list


def _is_array(schema_dict, path_list):
    """Return whether the schema types the argument at path_list as an array."""
    sub_schema_dict = ts.get_sub_schema(schema_dict, path_list)
    return (sub_schema_dict is not None
            and ts.get_type_set(sub_schema_dict) - {"null"} == {"array"})


def _build_suffix(line_list, max_length):
    """Return the header and the lines that fit in max_length characters."""
    text = DESCRIPTION_HEADER
    for index, line in enumerate(line_list):
        remaining_count = len(line_list) - index
        more = f"\n- (and {remaining_count - 1} more)" if remaining_count > 1 else ""
        candidate = f"{text}\n- {line}"
        if len(candidate) + len(more) > max_length:
            return f"{text}\n- (and {remaining_count} more)"
        text = candidate

    return text
