"""
Intention:
    Typed pydantic models for tool policies (the JSON form of
    `agentdiet.caveats.json_form`), shared by every service or agent that
    receives policies from an untrusted or error-prone writer: the
    Studio API (its OpenAPI spec documents each constraint), and LLM
    agents that write policies themselves (the JSON schema becomes a typed
    tool parameter, and validation rejects typos). The descriptions are
    written for models choosing constraints: what each type accepts, what
    it refuses, and its precondition.

Implementation details:
    - needs pydantic: install the `models` extra (`agentdiet[models]`); the
      rest of the framework does not import this module.
    - one model per constraint type, combined in a union discriminated by
      `type`; its JSON schema is a `oneOf` with a discriminator mapping. The
      class docstrings become the `description` of each model in the JSON
      schema, field descriptions those of the fields.
    - the models describe the shape only. The framework parser stays the
      authority: `policy_list_to_json()` dumps validated models back to
      plain JSON, which `json_form.tool_policy_list_from_json()` then parses
      (validating the parameters of the typed string constraints: ASCII
      domains, absolute roots, ...) and the compiler validates against the
      tool schemas.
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
    - unknown fields are rejected (`extra="forbid"`), as `json_form`
      refuses unknown keys; `tests/test_policy_models.py` checks that both
      accept the same keys.
    - date bounds are aware datetimes; they are dumped as RFC 3339 strings.
    - `tests/test_policy_models.py` checks that the set of constraint types
      matches the types `json_form` parses, so the two cannot silently
      drift apart.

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
    Field(min_length=1, description="mcp:arg path: object keys and array indexes, "
                                    "e.g. [\"to\"] or [\"filters\", \"max_price\"]"),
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
DomainList: TypeAlias = Annotated[
    list[StrictStr],
    Field(min_length=1, description="ASCII domain names, e.g. [\"foo.com\"]; "
                                    "international domains in A-labels (xn--...)"),
]
IncludeSubdomains: TypeAlias = Annotated[
    StrictBool, Field(description="also allow subdomains, e.g. eu.foo.com for foo.com"),
]
Count: TypeAlias = Annotated[StrictInt, Field(ge=0)]


class _ConstraintBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: Path


class EqualsConstraint(_ConstraintBase):
    """The argument equals `value` exactly."""

    type: Literal["equals"]
    value: Scalar
    required: Required = True


class OneOfConstraint(_ConstraintBase):
    """The argument is one of `values` exactly."""

    type: Literal["one_of"]
    values: ScalarList
    required: Required = True


class AtMostConstraint(_ConstraintBase):
    """The numeric argument is at most `max`."""

    type: Literal["at_most"]
    max: DecimalValue
    required: Required = True


class AtLeastConstraint(_ConstraintBase):
    """The numeric argument is at least `min`."""

    type: Literal["at_least"]
    min: DecimalValue
    required: Required = True


class BetweenConstraint(_ConstraintBase):
    """The numeric argument is between `min` and `max`, both included."""

    type: Literal["between"]
    min: DecimalValue
    max: DecimalValue
    required: Required = True


class DateRangeConstraint(_ConstraintBase):
    """The date-time argument is between `after` and `before`, both included."""

    type: Literal["date_range"]
    after: AwareDatetime | None = None
    before: AwareDatetime | None = None
    required: Required = True


class AllItemsInConstraint(_ConstraintBase):
    """Every item of the array argument is one of `values`; an empty array passes."""

    type: Literal["all_items_in"]
    values: ScalarList


class ForbidConstraint(_ConstraintBase):
    """The argument is anything but `value`. Avoid it for strings: a variant of
    the value (letter case, spaces) would pass."""

    type: Literal["forbid"]
    value: Scalar


class EmailInDomainConstraint(_ConstraintBase):
    """The string argument, or every item of an array of strings, is one bare
    email address (name@domain) in one of `domains`, any letter case. Refused:
    display names ("Bob <b@foo.com>"), several addresses in one string, quoted
    or commented addresses, IP literals, look-alike domains (foo.com.evil.com,
    evilfoo.com). For a string holding comma-separated recipients, use
    email_list_in_domain."""

    type: Literal["email_in_domain"]
    domains: DomainList
    include_subdomains: IncludeSubdomains = False
    required: Required = True


class EmailListInDomainConstraint(_ConstraintBase):
    """The string argument is a list of bare email addresses in `domains`,
    separated by a comma and at most one space ("a@foo.com, b@foo.com"), for
    tools that take several recipients in one string. Refused as for
    email_in_domain, and empty items, other separators, a trailing comma."""

    type: Literal["email_list_in_domain"]
    domains: DomainList
    include_subdomains: IncludeSubdomains = False
    required: Required = True


class UrlHostInConstraint(_ConstraintBase):
    """The string argument, or every item of an array of strings, is a URL
    scheme://host[:port][/path][?query][#fragment] on one of `hosts`, with one
    of `schemes`. Refused: user info (https://foo.com@evil.com), IP addresses,
    other hosts, percent-encoding or backslashes before the path, spaces."""

    type: Literal["url_host_in"]
    hosts: DomainList
    include_subdomains: IncludeSubdomains = False
    schemes: Annotated[list[StrictStr], Field(min_length=1)] = ["https"]
    ports: Annotated[
        list[StrictInt] | None,
        Field(description="allowed ports, or null for any; a URL without a port is "
                          "allowed only if the default port of every scheme is listed"),
    ] = None
    default_scheme: Annotated[
        StrictStr | None,
        Field(description="one of `schemes`, to also allow a URL without a scheme "
                          "(www.foo.com/page), which the tool reads as this scheme; null "
                          "(default) refuses such URLs. Set it only for a tool known to "
                          "add this scheme before parsing the URL"),
    ] = None
    required: Required = True


class PathBeneathConstraint(_ConstraintBase):
    """The string argument, or every item of an array of strings, is `root` or
    an absolute path beneath it, e.g. /data/alice/notes/a.txt for root
    /data/alice. Refused: relative paths, `.` or `..` segments, `//`, `\\`, a
    trailing slash, characters other than letters, digits, `.`, `_`, `-` and
    space. Precondition: the server must not follow symlinks out of `root`."""

    type: Literal["path_beneath"]
    root: Annotated[StrictStr, Field(description="absolute POSIX directory, e.g. /data/alice")]
    required: Required = True


class NamePrefixConstraint(_ConstraintBase):
    """The string argument, or every item of an array of strings, is a name
    starting with `prefix` (a git branch such as agent/fix-1 for prefix
    agent/, or a resource name such as projects/p1/x). Allowed characters:
    letters, digits, `.`, `_`, `/`, `-`. Refused: `..`, `//`, a `.lock`
    suffix."""

    type: Literal["name_prefix"]
    prefix: Annotated[StrictStr, Field(min_length=1)]
    required: Required = True


class MaxLengthConstraint(_ConstraintBase):
    """The string argument is at most `max` bytes long in UTF-8 (an accented
    letter counts 2, most emoji 4)."""

    type: Literal["max_length"]
    max: Count
    required: Required = True


class MaxItemsConstraint(_ConstraintBase):
    """The array argument has at most `max` items; an absent array passes."""

    type: Literal["max_items"]
    max: Count


class AbsentConstraint(_ConstraintBase):
    """The argument is not sent: leaving it out, or sending null, passes; any
    other value denies. For optional arguments the task never needs, which
    could redirect the call (a recipient, a destination)."""

    type: Literal["absent"]


Constraint: TypeAlias = Annotated[
    EqualsConstraint | OneOfConstraint | AtMostConstraint | AtLeastConstraint
    | BetweenConstraint | DateRangeConstraint | AllItemsInConstraint | ForbidConstraint
    | EmailInDomainConstraint | EmailListInDomainConstraint | UrlHostInConstraint
    | PathBeneathConstraint | NamePrefixConstraint | MaxLengthConstraint
    | MaxItemsConstraint | AbsentConstraint,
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
