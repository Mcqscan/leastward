"""
Intention:
    Typed request models for tool policies (the JSON format of
    `agentdiet.caveats.json_form`), so the ad_studio OpenAPI spec describes
    each constraint precisely. Clients in any language can then generate
    types from `/openapi.json` instead of reading the framework docstring.

Implementation details:
    - one pydantic model per constraint type, combined in a union
      discriminated by `type`; the OpenAPI spec shows a `oneOf` with a
      discriminator mapping.
    - the models describe the shape only. The framework parser stays the
      authority: `policy_list_to_json()` dumps validated models back to
      plain JSON, which `json_form.tool_policy_list_from_json()` then parses
      and the compiler validates against the tool schemas.
    - strict scalar types: `true` is not accepted where a number is
      expected, and numbers are not coerced to strings (or the reverse).
    - numeric bounds accept a JSON number or a decimal string; strings keep
      exact values such as `"0.1"`.
    - the shared field types are explicit `TypeAlias`es, so static type
      checkers (e.g. Pylance) treat them as types, not as variables.
    - unknown fields are rejected (`extra="forbid"`), so a typo like
      `"maximum"` is a 422 instead of a silently ignored field.
    - date bounds are aware datetimes; they are dumped as RFC 3339 strings.
    - `tests/test_policy_models.py` checks that the set of constraint types
      matches the framework's, so the two cannot silently drift apart.

Usage tips:
    class MyRequest(BaseModel):
        policies: list[ToolPolicyModel]

    json_form.tool_policy_list_from_json(policy_list_to_json(request.policies))
"""

from typing import Annotated, Literal, TypeAlias

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
)

Path: TypeAlias = Annotated[
    list[StrictStr | StrictInt],
    Field(min_length=1, description="mcp:arg path: object keys and array indexes"),
]
Scalar: TypeAlias = StrictStr | StrictInt | StrictFloat | StrictBool
ScalarList: TypeAlias = Annotated[list[Scalar], Field(min_length=1)]
DecimalValue: TypeAlias = Annotated[
    StrictInt | StrictFloat | StrictStr,
    Field(description="number, or decimal string for exact values, e.g. \"0.1\""),
]
Required: TypeAlias = Annotated[
    bool, Field(description="true: calls without this argument are denied; "
                            "false: the constraint only applies when it is present"),
]


class _ConstraintBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: Path


class EqualsConstraint(_ConstraintBase):
    type: Literal["equals"]
    value: Scalar
    required: Required = True


class OneOfConstraint(_ConstraintBase):
    type: Literal["one_of"]
    values: ScalarList
    required: Required = True


class AtMostConstraint(_ConstraintBase):
    type: Literal["at_most"]
    max: DecimalValue
    required: Required = True


class AtLeastConstraint(_ConstraintBase):
    type: Literal["at_least"]
    min: DecimalValue
    required: Required = True


class BetweenConstraint(_ConstraintBase):
    type: Literal["between"]
    min: DecimalValue
    max: DecimalValue
    required: Required = True


class DateRangeConstraint(_ConstraintBase):
    type: Literal["date_range"]
    after: AwareDatetime | None = None
    before: AwareDatetime | None = None
    required: Required = True


class AllItemsInConstraint(_ConstraintBase):
    type: Literal["all_items_in"]
    values: ScalarList


class ForbidConstraint(_ConstraintBase):
    type: Literal["forbid"]
    value: Scalar


Constraint: TypeAlias = Annotated[
    EqualsConstraint | OneOfConstraint | AtMostConstraint | AtLeastConstraint
    | BetweenConstraint | DateRangeConstraint | AllItemsInConstraint | ForbidConstraint,
    Field(discriminator="type"),
]


class ToolPolicyModel(BaseModel):
    """The tool `tool` on server `server` is allowed, under `constraints`."""

    model_config = ConfigDict(extra="forbid")

    server: Annotated[str, Field(min_length=1)]
    tool: Annotated[str, Field(min_length=1)]
    constraints: list[Constraint] = Field(default_factory=list)


def policy_list_to_json(policy_list):
    """Dump validated policy models to the plain JSON form of json_form."""
    return [policy.model_dump(mode="json", exclude_none=True) for policy in policy_list]
