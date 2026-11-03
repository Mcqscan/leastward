"""
Intention:
    Typed pydantic models for tool policies (the JSON form of
    `agentdiet.caveats.json_form`), shared by every service or agent that
    receives policies from an untrusted or error-prone writer: the
    ad_studio API (its OpenAPI spec documents each constraint), and LLM
    agents that write policies themselves (the JSON schema becomes a typed
    tool parameter, and validation rejects typos).

Implementation details:
    - needs pydantic: install the `models` extra (`agentdiet[models]`); the
      rest of the framework does not import this module.
    - one model per constraint type, combined in a union discriminated by
      `type`; its JSON schema is a `oneOf` with a discriminator mapping.
    - the models describe the shape only. The framework parser stays the
      authority: `policy_list_to_json()` dumps validated models back to
      plain JSON, which `json_form.tool_policy_list_from_json()` then parses
      and the compiler validates against the tool schemas.
    - `ToolConstraintsModel` is a policy without `server`, for contexts
      where the server is implied (e.g. an agent bound to one gateway
      server); `ToolPolicyModel` adds `server`. Add the server before
      dumping a `ToolConstraintsModel` to the JSON form.
    - strict scalar types: `true` is not accepted where a number is
      expected, and numbers are not coerced to strings (or the reverse).
    - numeric bounds accept a JSON number or a decimal string; strings keep
      exact values such as `"0.1"`.
    - the shared field types are explicit `TypeAlias`es, so static type
      checkers (e.g. Pylance) treat them as types, not as variables.
    - unknown fields are rejected (`extra="forbid"`): `json_form` ignores
      them, so without these models a typo like `"constriants"` would
      silently drop every constraint, and `"maximum"` would be ignored.
    - date bounds are aware datetimes; they are dumped as RFC 3339 strings.
    - `tests/test_policy_models.py` checks that the set of constraint types
      matches `json_form.CONSTRAINT_TYPES_BY_KIND`, so the two cannot
      silently drift apart.

Usage tips:
    from agentdiet.caveats.policy_models import ToolPolicyModel, policy_list_to_json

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


class ToolConstraintsModel(BaseModel):
    """The tool `tool`, on a server implied by context, under `constraints`."""

    model_config = ConfigDict(extra="forbid")

    tool: Annotated[str, Field(min_length=1)]
    constraints: list[Constraint] = Field(default_factory=list)


class ToolPolicyModel(ToolConstraintsModel):
    """The tool `tool` on server `server` is allowed, under `constraints`."""

    server: Annotated[str, Field(min_length=1)]


def policy_list_to_json(policy_list):
    """Dump validated policy models to the plain JSON form of json_form."""
    return [policy.model_dump(mode="json", exclude_none=True) for policy in policy_list]
