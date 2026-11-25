"""Base class of the generated constraint classes (`agentdiet.caveats.models`).

Intention:
    The constraint classes are generated from the core's JSON Schema; this
    hand-written base gives them what a schema cannot say: validation and
    normalisation by the core, at construction.

Implementation details:
    - a `before` validator hands the input, as its JSON form, to the core
      (`_core.normalize_json_form`), which refuses what the compiler
      would refuse of the constraint alone (parameter rules, grammars,
      empty lists, ...) and returns the normalised JSON form (domains
      lower-cased and deduplicated, default schemes, ...); the model is
      built from that.
    - a refusal raises the core's `PolicyError` (or `PolicyFormatError`),
      with its code, from the constructor; `model_validate` wraps it in
      pydantic's `ValidationError`, as pydantic does for any validator.
    - frozen: a field changed after construction would skip the core's
      validation.
    - a `datetime` among the values of `Equals`, `OneOf`, `AllItemsIn` and
      `Forbid` is a date of the core (compared as an instant, listed after
      strings) and stays a `datetime` in the model; it crosses to the core
      as a `DateText`, its RFC 3339 text. Other dates (`DateRange` bounds) are
      their text. A naive or sub-second `datetime` is refused, as is a value
      given in one constraint both as a string and as a `datetime` of the
      same text; a date compiles on `date-time` arguments only.

Usage tips:
    Not used directly: `from agentdiet.caveats.caveats import AtMost, ToolPolicy`.
"""

from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, ValidationError, model_validator

from agentdiet import _core
from agentdiet.caveats import errors

# a value given as a date: equals, one_of, all_items_in and forbid compare
# it as a date (an instant), not as a string
Scalar = str | int | float | bool | AwareDatetime


class DateText(str):
    """The RFC 3339 text of a `datetime`, which the core reads as a date."""


def to_json_form(value):
    """Return a value with its models and dates as their JSON form.

    Models become dicts of their fields (None fields left out), dates their
    RFC 3339 text (`Z` for UTC, as the decompiler reads them back) as a
    `DateText`; decimals stay `Decimal`, read by the core exactly.
    """
    if isinstance(value, BaseModel):
        return {key: to_json_form(item) for key, item in value if item is not None}
    if isinstance(value, dict):
        return {key: to_json_form(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_json_form(item) for item in value]
    if isinstance(value, datetime):
        if value.utcoffset() is not None and not value.utcoffset():
            return DateText(value.isoformat().replace("+00:00", "Z"))
        return DateText(value.isoformat())
    return value


class PolicyModel(BaseModel):
    """A class of the JSON form, validated and normalised by the core."""

    model_config = ConfigDict(use_attribute_docstrings=True, frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data):
        if not isinstance(data, dict):
            return data
        kind = cls.__name__
        return _core.normalize_json_form(kind, to_json_form(data))

    def __init__(self, /, **data):
        try:
            super().__init__(**data)
        except ValidationError as error:
            for item in error.errors():
                cause = (item.get("ctx") or {}).get("error")
                if isinstance(cause, errors.PolicyError):
                    raise cause from None
            raise
