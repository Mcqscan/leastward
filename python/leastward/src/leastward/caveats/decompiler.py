"""Recognize the checks `leastward.caveats` compiles, from their Datalog.

Takes a check as Biscuit renders it (e.g. a failed check of a refusal,
`ts.get_failed_check_list`) and gives back what it means, as section 8.3 of the
profile reads it: the constraint with its path and parameters and the tool it
applies to, or the kind of fixed check. Authorizers use it to tell a model why
a call was refused and how to fix it, instead of quoting Datalog.

Implementation details:
    - one regular expression per compiled shape, generated from the
      compiler's own fragments (`cv.ARG_PREDICATE`, ...) and
      `cv.get_guarded_code`, so a change of a fragment or of the tool guard
      changes both. Each placeholder becomes a group matching one Biscuit
      literal; a placeholder used twice must have the same text twice.
    - Biscuit renders string literals without escaping (`"a"b"` for the
      string `a"b`); a string literal of a compiled check is exactly
      `"[^"]*"` (section 8.2 of the profile), which is how it is matched.
      Any text can thus reach a literal's position (a string
      `a", 2026-13-01T00:00:00Z, "b` in a set renders as a set of three
      items): `recognize_check` never raises, and a literal section 8.2
      does not read (a date naming no instant) leaves the check
      unrecognized.
    - a recognized shape says what the check does, not who wrote it
      (section 8.3). Callers render the parameters as quoted data
      (`cv.quote_value`) and name the block.
    - typed string constraints are rebuilt from their pattern
      (`grammars.parse_*_pattern`, which re-renders the pattern and
      compares), so only patterns the compiler writes are recognized
      (section 8.3).
    - values of value and bound constraints are read in units as section
      8.3 says (real units with the tool's schema, projected units
      without); values, sets and bounds of other kinds than section 8.3
      reads leave the check unrecognized. A
      set literal is read with its items as written, duplicates of one
      kind and value removed (`true` and `1` stay two items, unlike in a
      Python set).
    - a budget declaration `lw:budget(I, S, T, PATH, MAX)` reads back only
      in the block whose index is `I` (`block_index`); another `I` leaves
      it unrecognized (section 8.3).
    - every path read back, the one of `required_array` included, follows
      the path rules of the constraints (`cv._check_path`, section 8.3),
      so a path that cannot name an argument is never reported.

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
        constraint (object | None): The constraint, for `constraint`. An
            `items` variant (every item of an array) comes back with
            `required=False`: whether the array itself is required is a
            separate check (`required_array`). `Absent` compiles to two
            checks; each reads back as the whole constraint. A
            `url_host_in` pattern with an optional scheme reads back with
            its first scheme as `default_scheme`.
        binding_list (list | None): `(server, tool, hash)` alternatives,
            in order, the hash as `bytes`, for `schema_binding`. Each hash
            must be a `hex:` literal of `ts.SCHEMA_HASH_LENGTH` bytes in
            lower-case digits; any other literal there leaves the check
            unrecognized.
    """

    kind: str
    server: str | None = None
    tool: str | None = None
    path: list | None = None
    constraint: object | None = None
    binding_list: list | None = None


def recognize_check(check_source, schema_by_tool_dict=None, block_index=0):
    """Return what a check the compiler writes means, or None.

    Args:
        check_source (str): A check, or a budget declaration, as Biscuit
            renders it.
        schema_by_tool_dict (dict | None): `(server, tool)` -> the tool's
            `inputSchema`: values at a `number` path are read back in real
            units (`Decimal`), and a check is read as a constraint only
            when compiling that constraint on the schema writes it back
            (the round trip). Without it, values stay projected (numbers of
            `number` arguments in millionths).
        block_index (int): The index of the block `check_source` is read
            from: a declaration `lw:budget(I, ...)` is read only when `I`
            is this index.

    Returns:
        RecognizedCheck | None: None for a check of another shape; never
        raises on any text.
    """
    recognized = _core.recognize_check(check_source, schema_by_tool_dict, block_index)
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
