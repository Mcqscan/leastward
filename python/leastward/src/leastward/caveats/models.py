# ruff: noqa: RUF012
"""Constraint classes of the JSON form, generated from the core's JSON Schema.

Do not edit: run `scripts/generate_models.py`.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import ConfigDict, Field
from typing_extensions import TypeAliasType

from leastward.caveats.model_base import (
    ArgumentPath,
    Bound,
    DateBound,
    PolicyModel,
    Scalar,
)

ArgumentPath1 = TypeAliasType(
    "ArgumentPath1", Annotated[int, Field(ge=0, le=9007199254740991)]
)


Bound1 = TypeAliasType(
    "Bound1", Annotated[str, Field(pattern="^-?[0-9]+(\\.[0-9]+)?$")]
)
"""
number, or decimal string for exact values, e.g. "0.1"
"""


class AtMost(PolicyModel):
    """
    The numeric argument is at most `max`.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Bound
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["at_most"] = "at_most"


class AtLeast(PolicyModel):
    """
    The numeric argument is at least `min`.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    min: Bound
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["at_least"] = "at_least"


class Between(PolicyModel):
    """
    The numeric argument is between `min` and `max`, both included.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Bound
    min: Bound
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["between"] = "between"


class DateRange(PolicyModel):
    """
    The date-time argument is between `after` and `before`, both included.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    after: DateBound | None = None
    """
    RFC 3339 date-time, in whole seconds
    """
    before: DateBound | None = None
    """
    RFC 3339 date-time, in whole seconds
    """
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["date_range"] = "date_range"


class EmailInDomain(PolicyModel):
    """
    The string argument, or every item of an array of strings, is one bare
    email address (name@domain) in one of `domains`, any letter case.
    Refused: display names ("Bob <b@foo.com>"), several addresses in one
    string, quoted or commented addresses, IP literals, look-alike domains
    (foo.com.evil.com, evilfoo.com). For a string holding comma-separated
    recipients, use email_list_in_domain.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    domains: Annotated[list[str], Field(min_length=1)]
    """
    ASCII domain names, e.g. ["foo.com"]; international domains in
    A-labels (xn--...)
    """
    include_subdomains: bool = False
    """
    also allow subdomains, e.g. eu.foo.com for foo.com
    """
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["email_in_domain"] = "email_in_domain"


class EmailListInDomain(PolicyModel):
    """
    The string argument is a list of bare email addresses in `domains`,
    separated by a comma and at most one space ("a@foo.com, b@foo.com"), for
    tools that take several recipients in one string. Refused as for
    email_in_domain, and empty items, other separators, a trailing comma.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    domains: Annotated[list[str], Field(min_length=1)]
    """
    ASCII domain names, e.g. ["foo.com"]; international domains in
    A-labels (xn--...)
    """
    include_subdomains: bool = False
    """
    also allow subdomains, e.g. eu.foo.com for foo.com
    """
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["email_list_in_domain"] = "email_list_in_domain"


Port = TypeAliasType("Port", Annotated[int, Field(ge=0, le=65535)])


class UrlHostIn(PolicyModel):
    """
    The string argument, or every item of an array of strings, is a URL
    `scheme://host[:port][/path][?query][#fragment]` on one of `hosts`, with
    one of `schemes`. Refused: user info (`https://foo.com@evil.com`), IP
    addresses, other hosts, percent-encoding or backslashes before the path,
    spaces.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    default_scheme: str | None = None
    """
    one of `schemes`, to also allow a URL without a scheme
    (www.foo.com/page), which the tool reads as this scheme; null
    (default) refuses such URLs. Set it only for a tool known to add this
    scheme before parsing the URL
    """
    hosts: Annotated[list[str], Field(min_length=1)]
    """
    ASCII domain names, e.g. ["foo.com"]; international domains in
    A-labels (xn--...)
    """
    include_subdomains: bool = False
    """
    also allow subdomains, e.g. eu.foo.com for foo.com
    """
    path: ArgumentPath
    ports: list[Port] | None = None
    """
    allowed ports, or null for any; a URL without a port is allowed only
    if the default port of every scheme is listed
    """
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    schemes: Annotated[list[str], Field(min_length=1)] = ["https"]
    type: Literal["url_host_in"] = "url_host_in"


class PathBeneath(PolicyModel):
    """
    The string argument, or every item of an array of strings, is `root` or
    an absolute path beneath it, e.g. /data/alice/notes/a.txt for root
    /data/alice. Refused: relative paths, `.` or `..` segments, `//`, `\\`, a
    trailing slash, characters other than letters, digits, `.`, `_`, `-` and
    space. Precondition: the server must not follow symlinks out of `root`.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    root: str
    """
    absolute POSIX directory, e.g. /data/alice
    """
    type: Literal["path_beneath"] = "path_beneath"


class NamePrefix(PolicyModel):
    """
    The string argument, or every item of an array of strings, is a name
    starting with `prefix` (a git branch such as agent/fix-1 for prefix
    agent/, or a resource name such as projects/p1/x). Allowed characters:
    letters, digits, `.`, `_`, `/`, `-`. Refused: `..`, `//`, a `.lock`
    suffix.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    prefix: Annotated[str, Field(min_length=1)]
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["name_prefix"] = "name_prefix"


class MaxLength(PolicyModel):
    """
    The string argument is at most `max` bytes long in UTF-8 (an accented
    letter counts 2, most emoji 4).
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Annotated[int, Field(ge=0, le=9007199254740991)]
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["max_length"] = "max_length"


class MaxItems(PolicyModel):
    """
    The array argument has at most `max` items; an absent array passes.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Annotated[int, Field(ge=0, le=9007199254740991)]
    path: ArgumentPath
    type: Literal["max_items"] = "max_items"


class Absent(PolicyModel):
    """
    The argument is not sent: leaving it out, or sending null, passes; any
    other value denies. For optional arguments the task never needs, which
    could redirect the call (a recipient, a destination).
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    type: Literal["absent"] = "absent"


class TotalAtMost(PolicyModel):
    """
    Over the calls of the tool, the numeric argument adds up to at most
    `max`: a budget, counted by the server from this token's block on and
    shared by every token narrowed from it. A call without the argument
    counts 0 when it is not required. Its path has object keys only.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Bound
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: such calls
    count 0
    """
    type: Literal["total_at_most"] = "total_at_most"


class MaxCalls(PolicyModel):
    """
    At most `max` calls of the tool: a budget, counted by the server from
    this token's block on and shared by every token narrowed from it.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    max: Annotated[int, Field(ge=0, le=9007199254740991)]
    type: Literal["max_calls"] = "max_calls"


class Equals(PolicyModel):
    """
    The argument equals `value` exactly.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["equals"] = "equals"
    value: Scalar


class OneOf(PolicyModel):
    """
    The argument is one of `values` exactly.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    required: bool = True
    """
    true: calls without this argument are denied; false: the constraint
    only applies when it is present
    """
    type: Literal["one_of"] = "one_of"
    values: Annotated[list[Scalar], Field(min_length=1)]


class AllItemsIn(PolicyModel):
    """
    Every item of the array argument is one of `values`; an empty array
    passes.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    type: Literal["all_items_in"] = "all_items_in"
    values: Annotated[list[Scalar], Field(min_length=1)]


class Forbid(PolicyModel):
    """
    The argument is anything but `value`. Avoid it for strings: a variant of
    the value (letter case, spaces) would pass.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    path: ArgumentPath
    type: Literal["forbid"] = "forbid"
    value: Scalar


Constraint = TypeAliasType(
    "Constraint",
    Annotated[
        Equals
        | OneOf
        | AtMost
        | AtLeast
        | Between
        | DateRange
        | AllItemsIn
        | Forbid
        | EmailInDomain
        | EmailListInDomain
        | UrlHostIn
        | PathBeneath
        | NamePrefix
        | MaxLength
        | MaxItems
        | Absent
        | TotalAtMost
        | MaxCalls,
        Field(discriminator="type"),
    ],
)
"""
A constraint on the arguments of a call, by its `type`.
"""


class ToolConstraints(PolicyModel):
    """
    The tool `tool`, on a server implied by context, under `constraints`.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    constraints: Annotated[list[Constraint], Field(validate_default=True)] = []
    tool: Annotated[str, Field(min_length=1)]


class ToolPolicy(PolicyModel):
    """
    The tool `tool` on server `server` is allowed, under `constraints`.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        use_attribute_docstrings=True,
    )
    constraints: Annotated[list[Constraint], Field(validate_default=True)] = []
    server: Annotated[str, Field(min_length=1)]
    tool: Annotated[str, Field(min_length=1)]


LeastwardToolPolicies = TypeAliasType(
    "LeastwardToolPolicies",
    Annotated[list[ToolPolicy], Field(title="Leastward tool policies")],
)
"""
The JSON form of tool policies: the tools a token allows and the constraints on their arguments.
"""
