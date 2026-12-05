"""Base class of the generated constraint classes (`leastward.caveats.models`).

Intention:
    The constraint classes are generated from the core's JSON Schema; this
    hand-written base gives them what a schema cannot say: validation and
    normalisation by the core, at construction.

Implementation details:
    - the JSON Schema of the classes (`model_json_schema`, a function
      declaration built from them) says what the core's schema says, which
      `tests/test_policy_models.py` checks: the `type` tag is required in
      it (`PolicyModel.__get_pydantic_json_schema__`); the types the
      generator is told to replace (`ArgumentPath`, `Bound`, `DateBound`,
      `Scalar`) are defined here with the core's keywords and descriptions,
      the date of `Scalar` left out (a JSON value is never one).
    - a `datetime` among the values of `Equals`, `OneOf`, `AllItemsIn` and
      `Forbid` is a date of the core (compared as an instant, listed after
      strings) and stays a `datetime` in the model; it crosses to the core
      as a `DateText`, its RFC 3339 text. Other dates (`DateRange` bounds) are
      their text. A naive or sub-second `datetime` is refused, as is a value
      given in one constraint both as a string and as a `datetime` of the
      same text; a date compiles on `date-time` arguments only.

Usage tips:
    Not used directly: `from leastward.caveats import AtMost, ToolPolicy`.
"""

from datetime import datetime
from decimal import Decimal
from typing import Annotated

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    WithJsonSchema,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from leastward import _core
from leastward.caveats import errors

# the largest path index, the largest integer a binary64 holds exactly
MAX_INDEX = 2**53 - 1

ArgumentPath = Annotated[
    list[str | Annotated[int, Field(ge=0, le=MAX_INDEX)]],
    Field(min_length=1, description='mcp:arg path: object keys and array indexes, e.g. ["to"] '
                                    'or ["filters", "max_price"]'),
]
# a Decimal, read exactly by the core; given as a JSON number or a decimal
# string
Bound = Annotated[Decimal, WithJsonSchema({
    "anyOf": [{"type": "integer"}, {"type": "number"},
              {"type": "string", "pattern": "^-?[0-9]+(\\.[0-9]+)?$"}],
    "description": 'number, or decimal string for exact values, e.g. "0.1"',
})]
# a date bound stays its text, checked by the compiler
DateBound = Annotated[str, WithJsonSchema({"type": "string", "format": "date-time"})]
# a value given as a date: equals, one_of, all_items_in and forbid compare
# it as a date (an instant), not as a string; Python callers only
Scalar = str | int | float | bool | SkipJsonSchema[AwareDatetime]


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
    """A class of the JSON form, validated and normalised by the core.

    Frozen: a field changed after construction would skip the core's
    validation.
    """

    model_config = ConfigDict(use_attribute_docstrings=True, frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data):
        """Return the input as the core normalises it (`before` validator).

        The input, as its JSON form, goes to `_core.normalize_json_form`,
        which refuses what the compiler would refuse of the constraint alone
        (parameter rules, grammars, empty lists, ...) and returns the
        normalised JSON form (domains lower-cased and deduplicated, default
        schemes, ...); the model is built from that.
        """
        if not isinstance(data, dict):
            return data
        kind = cls.__name__
        return _core.normalize_json_form(kind, to_json_form(data))

    @classmethod
    def __get_pydantic_json_schema__(cls, core_schema, handler):
        """Return pydantic's JSON Schema with the `type` tag required.

        The tag is defaulted for keyword construction, but the core refuses
        a constraint without it.
        """
        schema = handler(core_schema)
        definition = handler.resolve_ref_schema(schema)
        tag = definition.get("properties", {}).get("type")
        if tag is not None:
            tag.pop("default", None)
            definition["required"] = ["type", *definition.get("required", [])]

        return schema

    def __init__(self, /, **data):
        """Build the model, raising the core's refusal as it is.

        A refusal raises the core's `PolicyError` (or `PolicyFormatError`),
        with its code, from the constructor; `model_validate` wraps it in
        pydantic's `ValidationError`, as pydantic does for any validator.
        """
        try:
            super().__init__(**data)
        except ValidationError as error:
            for item in error.errors():
                cause = (item.get("ctx") or {}).get("error")
                if isinstance(cause, errors.PolicyError):
                    raise cause from None
            raise
