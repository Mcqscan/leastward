"""
Intention:
    Recognize the checks that `agentdiet.caveats` compiles, from their
    Datalog source as Biscuit renders it (e.g. the failed checks of a
    refusal, `ts.get_failed_check_list`), and give back what they mean: the
    constraint with its type, path and parameters, the tool it applies to,
    or the kind of check (binding check, expiry, compiler version,
    projection version, audience, required array).
    Authorizers use it to tell a model why a call was refused and how to fix
    it, instead of quoting Datalog.

Implementation details:
    - one regular expression per compiled shape, generated from the
      compiler's own fragments (`cv.ARG_PREDICATE`, ...) and
      `cv.get_guarded_code`, so a change of a fragment or of the tool guard
      changes both. Each placeholder becomes a group matching one Biscuit
      literal; a placeholder used twice must have the same text twice.
    - Biscuit renders string literals without escaping (`"a"b"` for the
      string `a"b`). The compiler refuses `"`, `\\` and line breaks in the
      strings it writes (`cv.UNSAFE_CHARACTERS`), so a string literal of a
      compiled check is exactly `"[^"]*"`, which is how it is matched. A
      hand-written check with `"` in a string does not match (generic
      message), and one with `\\` or a line break matches but its
      constraint refuses the value, so it is not recognized either: never
      misread. Any text can thus reach a literal's position (a string
      `a", 2026-13-01T00:00:00Z, "b` in a set renders as a set of three
      items): `recognize_check` never raises, a literal naming no value (a
      date naming no instant: month 13, hour 24, second 60, year 0000)
      leaves the check unrecognized.
    - a recognized shape says what the check does, not who wrote it: any
      holder can append a block with the same Datalog. Callers render the
      parameters as quoted data (`cv.quote_value`) and name the block.
    - typed string constraints are rebuilt from their pattern
      (`grammars.parse_*_pattern`, which re-renders the pattern and
      compares), so only patterns the compiler writes are recognized.
    - values of value and bound constraints are projected values (numbers
      of `number` arguments in millionths). A value must be a string, an
      integer, a boolean or a date, and a set must not be empty; bounds
      must be integers or dates, both of one kind. A set literal is read
      with its items as written, duplicates of one kind and value removed
      (`true` and `1` stay two items, unlike in a Python set), and must
      hold one kind: strings and dates, integers or booleans. Other
      literals (`null`, arrays, a string bound, a date with an integer, a
      set of two kinds) are not compiled shapes, so the check is not
      recognized. With the tool's `inputSchema`,
      they are converted back to real units (`Decimal`); without it, they
      stay projected.
    - every path read back, the one of `required_array` included, follows
      the path rules of the constraints (`cv._check_path`): string steps
      under the parameter rule, integer steps from 0 to 2^53 - 1; a path
      with any other step (`[true]`, `[-1]`) leaves the check unrecognized,
      so a path that cannot name an argument is never reported.
    - `Absent` compiles to two checks; each reads back as the whole
      constraint. A `url_host_in` pattern with an optional scheme reads
      back with its first scheme as `default_scheme`.
    - an `items` variant (every item of an array) comes back with
      `required=False`: whether the array itself is required is a separate
      check (`required_array`).
    - the binding check of a block (`cv.get_binding_check`) reads back as
      its `(server, tool, hash)` alternatives, in order, each hash a
      `hex:` literal of `ts.SCHEMA_HASH_LENGTH` bytes in lower-case
      digits; any other literal there leaves it unrecognized.

Usage tips:
    from agentdiet.caveats import decompiler

    for source in ts.get_failed_check_list(error, token, ts.get_authorizer_check_list()):
        recognized = decompiler.recognize_check(source, {("mail", "send"): schema})
        if recognized is not None and recognized.constraint is not None:
            value = decompiler.get_argument_value(arguments_dict, recognized.path_list)
            print(recognized.constraint.explain_violation(value))
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import grammars as gr
from agentdiet.tool_schema import tool_schema as ts

# kinds of RecognizedCheck
CONSTRAINT = "constraint"
REQUIRED_ARRAY = "required_array"
EXPIRY = "expiry"
COMPILER = "compiler"
PROJECTION = "projection"
RESOURCE = "resource"
SCHEMA_BINDING = "schema_binding"

_REQUIRED = "required"
_OPTIONAL = "optional"
_ITEMS = "items"

_STRING_LITERAL = r'"[^"]*"'
_DATE_LITERAL = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
_SCALAR_LITERAL = rf"(?:{_STRING_LITERAL}|{_DATE_LITERAL}|-?\d+|true|false|null)"
_LITERAL = (rf"(?:{_SCALAR_LITERAL}"
            rf"|\[(?:{_SCALAR_LITERAL}(?:, {_SCALAR_LITERAL})*)?\]"
            rf"|\{{(?:{_SCALAR_LITERAL}(?:, {_SCALAR_LITERAL})*)?\}})")
_SCALAR_LITERAL_PATTERN = re.compile(_SCALAR_LITERAL)
_PLACEHOLDER_PATTERN = re.compile(r"\{(\w+)\}")
_BINDING_ALTERNATIVE_PATTERN = re.compile(re.escape(cv.BINDING_ALTERNATIVE_CODE).replace(
    re.escape("{server}"), f"({_STRING_LITERAL})").replace(
    re.escape("{tool}"), f"({_STRING_LITERAL})").replace(
    re.escape("{schema_hash}"), f"hex:([0-9a-f]{{{2 * ts.SCHEMA_HASH_LENGTH}}})"))


@dataclass(frozen=True)
class RecognizedCheck:
    """What one compiled check means.

    Attributes:
        kind (str): `constraint`, `required_array`, `schema_binding`
            (the binding check of a block: its tools and the schema hashes
            they were compiled against), `expiry`, `compiler`,
            `projection` (the authorizer's projection version) or
            `resource` (audience check).
        server_name (str | None): Server the check applies to, for guarded
            checks.
        tool_name (str | None): Tool the check applies to, likewise.
        path_list (list | None): Argument path, for argument checks.
        constraint (object | None): The constraint, for `constraint`.
        binding_list (list | None): `(server, tool, hash)` alternatives,
            in order, the hash as `bytes`, for `schema_binding`.
    """

    kind: str
    server_name: str | None = None
    tool_name: str | None = None
    path_list: list | None = None
    constraint: object | None = None
    binding_list: list | None = None


def recognize_check(check_source, schema_by_tool_dict=None):
    """Return what a check compiled by `agentdiet.caveats` means, or None.

    Args:
        check_source (str): Source of one check, as Biscuit renders it.
        schema_by_tool_dict (dict | None): Maps `(server_name, tool_name)`
            to the tool's `inputSchema`, to convert projected values back
            to real units.

    Returns:
        RecognizedCheck | None: None for checks of another shape (raw
        Datalog, other compilers, string values containing `"`, literals
        naming no value). Never raises, whatever the text.
    """
    if cv.is_expiry_check(check_source):
        return RecognizedCheck(EXPIRY)
    if ts.is_compiler_check(check_source):
        return RecognizedCheck(COMPILER)
    if cv.is_projection_check(check_source):
        return RecognizedCheck(PROJECTION)
    if cv.is_resource_check(check_source):
        return RecognizedCheck(RESOURCE)
    binding_list = _parse_binding_check(check_source)
    if binding_list is not None:
        return RecognizedCheck(SCHEMA_BINDING, binding_list=binding_list)

    for shape_pattern, build in _SHAPE_LIST:
        match = shape_pattern.fullmatch(check_source)
        if match is None:
            continue
        try:
            parameter_dict = {name: _parse_literal(text)
                              for name, text in match.groupdict().items()}
            server_name = parameter_dict.pop("guard_server")
            tool_name = parameter_dict.pop("guard_tool")
            if not isinstance(server_name, str) or not isinstance(tool_name, str):
                return None
            schema_dict = (schema_by_tool_dict or {}).get((server_name, tool_name))
            result = build(parameter_dict, schema_dict)
        # a literal naming no value (a date naming no instant) or parameters
        # a constraint refuses: a shape the compiler did not write
        except (ValueError, TypeError):
            return None
        if result is None:
            return None
        kind, path_list, constraint = result
        return RecognizedCheck(kind, server_name, tool_name, path_list, constraint)

    return None


def get_argument_value(arguments_dict, path_list):
    """Return the argument at an `mcp:arg` path, or `cv.MISSING` if absent."""
    value = arguments_dict
    for step in path_list:
        is_item = isinstance(step, int) and isinstance(value, list) and 0 <= step < len(value)
        is_key = isinstance(step, str) and isinstance(value, dict) and step in value
        if not is_item and not is_key:
            return cv.MISSING
        value = value[step]
    return value


def _get_shape_pattern(quantifier, predicate_code, expression_code):
    """Return the regex of a guarded condition, a group per placeholder."""
    return _get_code_pattern(cv.get_guarded_code(quantifier, predicate_code, expression_code))


def _get_code_pattern(code):
    """Return the regex of compiled code, a group per placeholder."""
    pattern = ""
    seen_set = set()
    position = 0
    for match in _PLACEHOLDER_PATTERN.finditer(code):
        pattern += re.escape(code[position:match.start()])
        name = match[1]
        pattern += f"(?P={name})" if name in seen_set else f"(?P<{name}>{_LITERAL})"
        seen_set.add(name)
        position = match.end()
    pattern += re.escape(code[position:])
    return re.compile(pattern, re.DOTALL)


def _parse_literal(text):
    """Return the Python value of one Biscuit literal matched by _LITERAL.

    An array is a list; a set is a tuple of its items in rendered order,
    without duplicates of the same kind and value (`true` and `1` stay two
    items). Raises ValueError for a date naming no instant.
    """
    if text.startswith("["):
        return _parse_sequence(text[1:-1])
    if text.startswith("{"):
        item_list = []
        for item in _parse_sequence(text[1:-1]):
            if not any(_is_same_literal(item, other) for other in item_list):
                item_list.append(item)
        return tuple(item_list)
    if text.startswith('"'):
        return text[1:-1]
    if text in ("true", "false"):
        return text == "true"
    if text == "null":
        return None
    if "T" in text:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return int(text)


def _is_same_literal(value, other):
    """Return whether two parsed literals have the same kind and value."""
    return type(value) is type(other) and value == other


def _parse_sequence(text):
    """Return the scalar values of a comma-separated literal list."""
    if not text:
        return []
    item_text_list = _SCALAR_LITERAL_PATTERN.findall(text)
    # strings hold no `"`, so the items read back the same text
    if ", ".join(item_text_list) != text:
        raise ValueError(f"ambiguous literal list: {text!r}")
    return [_parse_literal(item_text) for item_text in item_text_list]


def _parse_binding_check(check_source):
    """Return the (server, tool, hash) alternatives of a binding check, or None."""
    prefix = "check if "
    if not check_source.startswith(prefix):
        return None
    body = check_source[len(prefix):]
    match_list = list(_BINDING_ALTERNATIVE_PATTERN.finditer(body))
    if not match_list or cv.BINDING_SEPARATOR.join(match[0] for match in match_list) != body:
        return None
    return [(match[1][1:-1], match[2][1:-1], bytes.fromhex(match[3])) for match in match_list]


def _get_path(parameter_dict, name):
    """Return a path parameter, or raise ValueError unless it follows the path rules."""
    path_list = parameter_dict[name]
    if not isinstance(path_list, list) or not path_list:
        raise ValueError("not a path")
    cv._check_path(path_list)
    return path_list


def _to_real_value(value, schema_dict, path_list):
    """Return a projected value in real units, when the schema tells them."""
    if schema_dict is None or isinstance(value, bool) or not isinstance(value, int):
        return value
    sub_schema_dict = ts.get_sub_schema(ts.normalize_schema(schema_dict), path_list)
    if sub_schema_dict is None or "number" not in ts.get_type_set(sub_schema_dict):
        return value
    return (Decimal(value) / ts.NUMBER_SCALE).normalize()


def _build_value(expression_code, variant):
    """Return the builder of a value or bound constraint shape."""

    def build(parameter_dict, schema_dict):
        path_list = _get_path(parameter_dict, "path")
        required = variant == _REQUIRED

        def real(value):
            return _to_real_value(value, schema_dict, path_list)

        if expression_code == cv.EQUALS_EXPRESSION:
            _check_value(parameter_dict["value"])
            constraint = cv.Equals(path_list, real(parameter_dict["value"]), required)
        elif expression_code == cv.ONE_OF_EXPRESSION:
            _check_value_set(parameter_dict["value_set"])
            constraint = cv.OneOf(path_list, {real(value) for value in
                                              parameter_dict["value_set"]}, required)
        else:
            _check_bounds([parameter_dict[name] for name in ("min_value", "max_value")
                           if name in parameter_dict])
            min_value = parameter_dict.get("min_value")
            max_value = parameter_dict.get("max_value")
            if isinstance(min_value, datetime) or isinstance(max_value, datetime):
                constraint = cv.DateRange(path_list, min_value, max_value, required)
            elif min_value is None:
                constraint = cv.AtMost(path_list, real(max_value), required)
            elif max_value is None:
                constraint = cv.AtLeast(path_list, real(min_value), required)
            else:
                constraint = cv.Between(path_list, real(min_value), real(max_value), required)
        return CONSTRAINT, path_list, constraint

    return build


def _build_string(expression_code, variant):
    """Return the builder of a typed string constraint shape."""

    def build(parameter_dict, _):
        path_list = _get_path(parameter_dict, "prefix" if variant == _ITEMS else "path")
        required = variant == _REQUIRED
        if expression_code == cv.LENGTH_EXPRESSION:
            return CONSTRAINT, path_list, cv.MaxLength(path_list, parameter_dict["max_length"],
                                                       required)

        pattern = parameter_dict["pattern"]
        if not isinstance(pattern, str):
            return None
        if expression_code == cv.NAME_EXPRESSION:
            prefix = gr.parse_prefix_pattern(pattern)
            if prefix is None:
                return None
            return CONSTRAINT, path_list, cv.NamePrefix(path_list, prefix, required)
        return CONSTRAINT, path_list, _build_pattern_constraint(path_list, pattern, required,
                                                                variant)

    return build


def _build_pattern_constraint(path_list, pattern, required, variant):
    """Return the constraint whose `.matches()` pattern this is, or None."""
    email = gr.parse_email_pattern(pattern)
    if email is not None:
        return cv.EmailInDomain(path_list, email[0], email[1], required)
    email_list = gr.parse_email_list_pattern(pattern)
    if email_list is not None and variant != _ITEMS:
        return cv.EmailListInDomain(path_list, email_list[0], email_list[1], required)
    url = gr.parse_url_pattern(pattern)
    if url is not None:
        host_list, include_subdomains, scheme_list, port_list, default_scheme = url
        return cv.UrlHostIn(path_list, host_list, include_subdomains, tuple(scheme_list),
                            port_list, required, default_scheme)
    root = gr.parse_path_pattern(pattern)
    if root is not None:
        return cv.PathBeneath(path_list, root, required)
    raise ValueError("unknown pattern")


def _check_value(value):
    """Raise TypeError unless value is a literal a compiled value can be."""
    if not isinstance(value, (str, int, datetime)):
        raise TypeError(f"not a constraint value: {value!r}")


def _check_value_set(value_set):
    """Raise ValueError or TypeError unless value_set holds compiled values of one kind.

    value_set is a set literal as `_parse_literal` reads it. Strings and
    dates are one kind (`cv.has_mixed_kinds`).
    """
    if not isinstance(value_set, tuple) or not value_set:
        raise ValueError(f"not a constraint value set: {value_set!r}")
    for value in value_set:
        _check_value(value)
    if cv.has_mixed_kinds(value_set):
        raise ValueError(f"a constraint value set of more than one kind: {value_set!r}")


def _check_bounds(bound_list):
    """Raise TypeError or ValueError unless the bounds are integers or dates of one kind."""
    is_date_set = set()
    for bound in bound_list:
        if isinstance(bound, bool) or not isinstance(bound, (int, datetime)):
            raise TypeError(f"not a bound: {bound!r}")
        is_date_set.add(isinstance(bound, datetime))
    if len(is_date_set) > 1:
        raise ValueError("a date bound with an integer bound")


def _build_all_items_in(parameter_dict, schema_dict):
    path_list = _get_path(parameter_dict, "prefix")
    _check_value_set(parameter_dict["value_set"])
    value_set = {_to_real_value(value, schema_dict, path_list + [0])
                 for value in parameter_dict["value_set"]}
    return CONSTRAINT, path_list, cv.AllItemsIn(path_list, value_set)


def _build_forbid(parameter_dict, schema_dict):
    path_list = _get_path(parameter_dict, "path")
    _check_value(parameter_dict["value"])
    value = _to_real_value(parameter_dict["value"], schema_dict, path_list)
    return CONSTRAINT, path_list, cv.Forbid(path_list, value)


def _build_max_items(parameter_dict, _):
    item_path_list = _get_path(parameter_dict, "path")
    max_count = item_path_list[-1]
    if len(item_path_list) < 2 or isinstance(max_count, bool) or not isinstance(max_count, int):
        return None
    path_list = item_path_list[:-1]
    return CONSTRAINT, path_list, cv.MaxItems(path_list, max_count)


def _build_absent(parameter_dict, _):
    path_list = _get_path(parameter_dict, "path")
    return CONSTRAINT, path_list, cv.Absent(path_list)


def _build_required_array(parameter_dict, _):
    if parameter_dict["array_kind"] != cv.ARRAY_KIND:
        return None
    return REQUIRED_ARRAY, _get_path(parameter_dict, "path"), None


def _get_shape_list():
    """Return (pattern, builder) per shape the compiler writes."""
    exists, reject = "exists", "reject"
    shape_list = []
    bound_expression_list = [
        cv.MIN_EXPRESSION, cv.MAX_EXPRESSION,
        cv.MIN_EXPRESSION + cv.BOUND_SEPARATOR + cv.MAX_EXPRESSION,
    ]
    for expression_code in [cv.EQUALS_EXPRESSION, cv.ONE_OF_EXPRESSION, *bound_expression_list]:
        shape_list.append(((exists, cv.ARG_PREDICATE, expression_code),
                           _build_value(expression_code, _REQUIRED)))
        shape_list.append(((reject, cv.ARG_PREDICATE, f"!({expression_code})"),
                           _build_value(expression_code, _OPTIONAL)))

    for expression_code in [cv.MATCHES_EXPRESSION, cv.NAME_EXPRESSION, cv.LENGTH_EXPRESSION]:
        string_shape_list = cv.get_string_shape_list(expression_code)
        for shape, variant in zip(string_shape_list, [_REQUIRED, _OPTIONAL, _ITEMS],
                                  strict=True):
            shape_list.append((shape, _build_string(expression_code, variant)))

    shape_list += [
        ((reject, cv.ITEM_PREDICATE, cv.ALL_ITEMS_IN_EXPRESSION), _build_all_items_in),
        ((reject, cv.FORBID_PREDICATE, ""), _build_forbid),
        ((reject, cv.MAX_ITEMS_LEAF_PREDICATE, ""), _build_max_items),
        ((reject, cv.MAX_ITEMS_CONTAINER_PREDICATE, ""), _build_max_items),
        ((reject, cv.ABSENT_LEAF_PREDICATE, cv.ABSENT_LEAF_EXPRESSION), _build_absent),
        ((reject, cv.ABSENT_CONTAINER_PREDICATE, ""), _build_absent),
        ((exists, cv.CONTAINER_PREDICATE, cv.ARRAY_PRESENT_EXPRESSION), _build_required_array),
    ]
    return [(_get_shape_pattern(*shape), build) for shape, build in shape_list]


_SHAPE_LIST = _get_shape_list()
