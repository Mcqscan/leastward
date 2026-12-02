"""
Intention:
    A second reading of chapter 5 of the Leastward profile, for the property
    tests: decide whether a call passes a list of tool policies, from the
    policies' JSON form and the call's JSON arguments, without compiling
    anything. `test_properties_compiler.py` compares it with Biscuit's
    decision on the compiled blocks.

Implementation details:
    - written from the profile's text (sections 2.4, 4.3, 4.4, 5.4, 5.6),
      not from `leastward.caveats`: values are compared as exact decimals
      (the shortest decimal of a binary64, section 2.4), date-times as
      instants truncated to the second, strings as they are.
    - an argument is found by its path (object members by key, array
      items by index); absent when a step is missing.
    - per constraint (section 5.4): an absent argument passes an optional
      constraint, `forbid`, `all_items_in`, `max_items` and `absent`, and
      fails a required one; an explicit `null` fails every constraint but
      `forbid`, `max_items` and `absent` (an inequality, or an evaluation
      error, both deny). `absent` fails on any other value, object or
      array.
    - typed strings are decided by the reference predicates of
      `reference_grammars.py` (written without regular expressions), with the
      parameters normalised as section 5.5 says (domains in lower case).
    - arrays of strings under a typed string constraint get the item bound
      of section 5.6: the smallest `max_items` of the same policy on that
      path, else `DEFAULT_MAX_ITEMS`.
    - unprojectable calls (section 4.5) are not decided here: callers
      check them with the projection first.

Usage tips:
    from reference_evaluator import passes
    passes(policy_json_list, arguments, schema)
"""

from datetime import UTC, datetime
from decimal import Decimal

from reference_grammars import (
    is_address,
    is_address_list,
    is_name_under_prefix,
    is_path_beneath,
    is_url,
)

DEFAULT_MAX_ITEMS = 20
ABSENT = object()


def passes(policy_list, arguments, schema):
    """Return whether a call passes every constraint of every policy."""
    return all(_passes_policy(policy, arguments, schema) for policy in policy_list)


def _passes_policy(policy, arguments, schema):
    constraint_list = policy["constraints"]
    return all(_passes(constraint, arguments, schema, constraint_list)
               for constraint in constraint_list)


def _passes(constraint, arguments, schema, constraint_list):
    kind = constraint["type"]
    path = constraint["path"]
    required = constraint.get("required", True)
    value = get_argument(arguments, path)
    node = get_node(schema, path)
    is_date = node.get("format") == "date-time"

    if kind == "absent":
        return value is ABSENT or value is None
    if kind == "forbid":
        return value is ABSENT or value is None or not _equal(value, constraint["value"], is_date)
    if kind == "max_items":
        return value is ABSENT or value is None or len(value) <= constraint["max"]
    if kind == "all_items_in":
        if value is ABSENT:
            return True
        if value is None:
            return False
        item_is_date = node.get("items", {}).get("format") == "date-time"
        return all(any(_equal(item, allowed, item_is_date) for allowed in constraint["values"])
                   for item in value)

    if value is ABSENT:
        return not required
    if value is None:
        return False

    if kind == "equals":
        return _equal(value, constraint["value"], is_date)
    if kind == "one_of":
        return any(_equal(value, allowed, is_date) for allowed in constraint["values"])
    if kind == "at_most":
        return _number(value) <= _number(constraint["max"])
    if kind == "at_least":
        return _number(value) >= _number(constraint["min"])
    if kind == "between":
        return _number(constraint["min"]) <= _number(value) <= _number(constraint["max"])
    if kind == "date_range":
        instant = _instant(value)
        return (("after" not in constraint or instant >= _instant(constraint["after"]))
                and ("before" not in constraint or instant <= _instant(constraint["before"])))
    if kind == "max_length":
        return len(value.encode("utf-8")) <= constraint["max"]

    accepts = _get_string_predicate(constraint)
    if isinstance(value, list):
        bound = min([other["max"] for other in constraint_list
                     if other["type"] == "max_items" and other["path"] == path],
                    default=DEFAULT_MAX_ITEMS)
        return len(value) <= bound and all(accepts(item) for item in value)
    return accepts(value)


def get_argument(arguments, path):
    """Return the argument at a path, or ABSENT."""
    value = arguments
    for step in path:
        if isinstance(step, int):
            if not isinstance(value, list) or step >= len(value):
                return ABSENT
        elif not isinstance(value, dict) or step not in value:
            return ABSENT
        value = value[step]
    return value


def get_node(schema, path):
    """Return the schema node at a path (no references: the tests' schemas have none)."""
    node = schema
    for step in path:
        if isinstance(step, int):
            node = node.get("items", {})
        else:
            node = node.get("properties", {}).get(step, node.get("additionalProperties", {}))
    return node


def _equal(value, expected, is_date):
    if is_date and isinstance(value, str) and isinstance(expected, str):
        return _instant(value) == _instant(expected)
    if isinstance(value, bool) or isinstance(expected, bool):
        return value is expected
    if isinstance(value, (int, float)) and isinstance(expected, (int, float)):
        return _number(value) == _number(expected)
    return type(value) is type(expected) and value == expected


def _number(value):
    """Return the exact decimal value of a JSON number or a decimal string (section 2.4)."""
    if isinstance(value, str):
        return Decimal(value)
    return Decimal(value) if isinstance(value, int) else Decimal(repr(value))


def _instant(text):
    """Return a date-time as an instant in UTC, its fraction of a second dropped."""
    instant = datetime.fromisoformat(text.upper()).astimezone(UTC)
    return instant.replace(microsecond=0)


def _get_string_predicate(constraint):
    kind = constraint["type"]
    include = constraint.get("include_subdomains", False)
    if kind == "email_in_domain":
        domain_list = [domain.lower() for domain in constraint["domains"]]
        return lambda value: is_address(value, domain_list, include)
    if kind == "email_list_in_domain":
        domain_list = [domain.lower() for domain in constraint["domains"]]
        return lambda value: is_address_list(value, domain_list, include)
    if kind == "url_host_in":
        host_list = [host.lower() for host in constraint["hosts"]]
        scheme_list = [scheme.lower() for scheme in constraint.get("schemes", ["https"])]
        default_scheme = constraint.get("default_scheme")
        return lambda value: is_url(value, host_list, include, scheme_list,
                                    constraint.get("ports"), default_scheme)
    if kind == "path_beneath":
        root = constraint["root"]
        root = root[:-1] if root.endswith("/") and root != "/" else root
        return lambda value: is_path_beneath(value, root)
    if kind == "name_prefix":
        return lambda value: is_name_under_prefix(value, constraint["prefix"])
    raise ValueError(f"unknown constraint type {kind}")
