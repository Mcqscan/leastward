"""
Intention:
    Recognize the checks that `leastward.caveats` compiles, from their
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
    from leastward.caveats import decompiler

    for source in ts.get_failed_check_list(error, token, ts.get_authorizer_check_list()):
        recognized = decompiler.recognize_check(source, {("mail", "send"): schema})
        if recognized is not None and recognized.constraint is not None:
            value = decompiler.get_argument_value(arguments_dict, recognized.path)
            print(cv.explain_violation(recognized.constraint, value))
"""

from dataclasses import dataclass

from leastward import _core
from leastward.caveats import caveats as cv
from leastward.caveats import json_form

CONSTRAINT = "constraint"
REQUIRED_ARRAY = "required_array"
EXPIRY = "expiry"
COMPILER = "compiler"
PROJECTION = "projection"
RESOURCE = "resource"
SCHEMA_BINDING = "schema_binding"


@dataclass(frozen=True)
class RecognizedCheck:
    """What one compiled check means.

    Attributes:
        kind (str): `constraint`, `required_array`, `schema_binding`
            (the binding check of a block: its tools and the schema hashes
            they were compiled against), `expiry`, `compiler`,
            `projection` (the authorizer's projection version) or
            `resource` (audience check).
        server (str | None): Server the check applies to, for guarded
            checks.
        tool (str | None): Tool the check applies to, likewise.
        path (list | None): Argument path, for argument checks.
        constraint (object | None): The constraint, for `constraint`.
        binding_list (list | None): `(server, tool, hash)` alternatives,
            in order, the hash as `bytes`, for `schema_binding`.
    """

    kind: str
    server: str | None = None
    tool: str | None = None
    path: list | None = None
    constraint: object | None = None
    binding_list: list | None = None


def recognize_check(check_source, schema_by_tool_dict=None):
    """Return what a check the compiler writes means, or None.

    Args:
        check_source (str): A check as Biscuit renders it.
        schema_by_tool_dict (dict | None): `(server, tool)` -> the tool's
            `inputSchema`: values at a `number` path are read back in real
            units, and a check is read as a constraint only when compiling
            that constraint on the schema writes it back (the round trip).

    Returns:
        RecognizedCheck | None: None for a check of another shape; never
        raises on any text.
    """
    recognized = _core.recognize_check(check_source, schema_by_tool_dict)
    if recognized is None:
        return None
    if recognized["constraint"] is not None:
        recognized["constraint"] = json_form._build_constraint(recognized["constraint"])
    return RecognizedCheck(**recognized)


def get_argument_value(arguments_dict, path):
    """Return the argument at an `mcp:arg` path, or `cv.MISSING` if absent."""
    value = arguments_dict
    for step in path:
        is_item = isinstance(step, int) and isinstance(value, list) and 0 <= step < len(value)
        is_key = isinstance(step, str) and isinstance(value, dict) and step in value
        if not is_item and not is_key:
            return cv.MISSING
        value = value[step]
    return value
