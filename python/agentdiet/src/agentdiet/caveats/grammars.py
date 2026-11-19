"""
Intention:
    Strict grammars of the typed string constraints of `agentdiet.caveats`:
    one bare email address in a domain, a comma-separated list of such
    addresses, a URL on a host, an absolute POSIX path beneath a root, a
    name under a prefix. Validate their parameters, build the regular
    expressions that Biscuit's `.matches()` evaluates, test them against
    Biscuit before use, read the parameters back from a pattern (for the
    decompiler), and give a Python predicate with the same decision (for
    refusal messages and tests).

Implementation details:
    - patterns are written for Rust's `regex` crate, which biscuit uses
      (findings of Phase 0, typed_constraints_plan.md):
      - anchored `^...$` (`.matches()` searches); Rust's `$` matches at the
        end of text only, so `"a\\n"` does not match `^a$`;
      - ASCII classes only (`[0-9]`, never `\\d`, which is Unicode in Rust);
      - no `(?i)`: Unicode case folding makes the Kelvin sign match `k`, so
        letters are written as `[Kk]`;
      - no lookaround (Rust has none) and no counted repetition (it costs
        about twice as much as `+`);
      - only characters validated beforehand reach a pattern, so escaping
        is limited to `.` and `+`.
    - an invalid pattern makes `.matches()` return false instead of raising
      an error: `check_pattern` runs every new pattern against a sample that
      must match, in Biscuit and in Python, and raises an error if either
      refuses it.
    - every refusal is an `errors.PolicyError` (a `ValueError`) with the
      code `parameter_grammar`.
    - `matches(pattern, value)` is the Python decision: `re.fullmatch` of
      the same pattern. Python's `$` would accept a trailing newline, but
      `fullmatch` must consume the whole string, so the decision is the
      same as Rust's for the constructs used here.
    - domains are ASCII only: international domains are given in A-labels
      (`xn--...`), Unicode is refused (no IDNA conversion, which would need
      a dependency: the standard library only has IDNA 2003, which maps
      `straße.de` to `strasse.de`, another domain). They are lowered and
      checked as LDH labels (letters, digits, hyphens; 1 to 63 bytes, 253
      in total). The last label must start with a letter: WHATWG URL
      parsers read a numeric (or `0x...`) last label as an IPv4 address.
      No trailing dot. A-labels are not decoded: a malformed `xn--` label
      only restricts to a name nobody can use.
    - a URL pattern built with `optional_scheme` also accepts the URL
      without `scheme://` (`host[:port]` and the rest), for tools that add
      a default scheme; `parse_url_pattern` then gives the first scheme as
      the default.
    - `parse_*_pattern` read the parameters back from a pattern and return
      them only if building the pattern again from them gives the same
      text, so a pattern this module did not write is never misread.

Usage tips:
    from agentdiet.caveats import grammars as gr

    pattern = gr.build_email_pattern(["foo.com"], include_subdomains=False)
    gr.matches(pattern, "alice@foo.com")          # True
    gr.parse_email_pattern(pattern)               # (["foo.com"], False)
"""

import re
from datetime import timedelta

from biscuit_auth import AuthorizerBuilder, Check, Fact, Policy

from agentdiet.caveats import errors as er

# a label of a host name: letters, digits, hyphens inside
_LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_SUBDOMAINS = f"(?:{_LABEL}\\.)*"
# dot-atom of RFC 5322, without the characters mail parsers disagree on
_LOCAL_PART = "[A-Za-z0-9_+-]+(?:\\.[A-Za-z0-9_+-]+)*"
_LIST_SEPARATOR = ", ?"
_ANY_PORT = "(?::[1-9][0-9]*)?"
# after the host: path, query or fragment, printable ASCII without spaces
_URL_REST = "(?:[/?#][!-~]*)?"
# any segment but `.` and `..`, written without lookaround
_PATH_CHARACTERS = "[A-Za-z0-9._ -]"
_PATH_SEGMENT = (f"(?:[A-Za-z0-9_ -]{_PATH_CHARACTERS}*"
                 f"|\\.[A-Za-z0-9_ -]{_PATH_CHARACTERS}*"
                 f"|\\.\\.{_PATH_CHARACTERS}+)")
_NAME_REST = "[A-Za-z0-9._/-]*"

_DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443, "ws": 80, "wss": 443}

_DOMAIN_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_SCHEME_PATTERN = re.compile(r"[a-z][a-z0-9+.-]*")
_PATH_SEGMENT_PATTERN = re.compile(_PATH_SEGMENT)
_NAME_PATTERN = re.compile(r"[A-Za-z0-9._/-]+")
_CASED_LETTER_PATTERN = re.compile(r"\[([A-Z])([a-z])\]")

# the self-test runs one regex: generous, so a loaded host does not fail it
_CHECK_MAX_TIME = timedelta(milliseconds=200)


def normalize_domain(domain):
    """Return an ASCII domain in lower case, or raise PolicyError.

    Args:
        domain (str): Domain name; international domains in A-labels
            (`xn--...`).

    Returns:
        str: The domain in lower case.

    Raises:
        PolicyError: The domain is empty, not ASCII, not made of LDH labels,
            longer than 253 bytes, ends with a dot, or its last label does
            not start with a letter.
    """
    if not isinstance(domain, str) or not domain:
        raise _grammar_error(f"domain must be a non-empty string: {domain!r}")
    if not domain.isascii():
        raise _grammar_error(f"domain must be ASCII; give international domains in "
                             f"A-labels (xn--...): {domain!r}")
    ascii_domain = domain.lower()

    label_list = ascii_domain.split(".")
    is_valid = (
        len(ascii_domain) <= 253
        and all(len(label) <= 63 and _DOMAIN_LABEL_PATTERN.fullmatch(label)
                for label in label_list)
        and label_list[-1][0].isalpha()
    )
    if not is_valid:
        raise _grammar_error(f"invalid domain {domain!r}: expected LDH labels, "
                             f"the last one starting with a letter")
    return ascii_domain


def normalize_domain_list(domain_list):
    """Return domains normalized, without duplicates, in their first order."""
    if isinstance(domain_list, str) or not domain_list:
        raise _grammar_error(f"expected a non-empty list of domains: {domain_list!r}")
    return list(dict.fromkeys(normalize_domain(domain) for domain in domain_list))


def normalize_scheme_list(scheme_list):
    """Return URL schemes in lower case, without duplicates, or raise PolicyError."""
    if isinstance(scheme_list, str) or not scheme_list:
        raise _grammar_error(f"expected a non-empty list of schemes: {scheme_list!r}")
    result_list = []
    for scheme in scheme_list:
        if not isinstance(scheme, str) or not _SCHEME_PATTERN.fullmatch(scheme.lower()):
            raise _grammar_error(f"invalid URL scheme: {scheme!r}")
        result_list.append(scheme.lower())
    return list(dict.fromkeys(result_list))


def normalize_default_scheme(default_scheme, scheme_list):
    """Return the default scheme in lower case (None stays None), or raise PolicyError.

    It must be one of `scheme_list`, already normalized.
    """
    if default_scheme is None:
        return None
    if not isinstance(default_scheme, str) or default_scheme.lower() not in scheme_list:
        raise _grammar_error(f"the default scheme must be one of the schemes {scheme_list!r}: "
                             f"{default_scheme!r}")
    return default_scheme.lower()


def normalize_port_list(port_list):
    """Return ports without duplicates (None stays None), or raise PolicyError."""
    if port_list is None:
        return None
    if isinstance(port_list, (str, int)) or not port_list:
        raise _grammar_error(f"expected a non-empty list of ports: {port_list!r}")
    for port in port_list:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise _grammar_error(f"invalid port: {port!r}")
    return list(dict.fromkeys(port_list))


def normalize_root(root):
    """Return an absolute POSIX root without its trailing slash, or raise PolicyError.

    Every segment must be in the charset of `PathBeneath` and be neither
    `.` nor `..`; `/` alone is accepted.
    """
    if not isinstance(root, str) or not root.startswith("/"):
        raise _grammar_error(f"root must be an absolute POSIX path: {root!r}")
    if root == "/":
        return root
    root = root.removesuffix("/")
    for segment in root[1:].split("/"):
        if not _PATH_SEGMENT_PATTERN.fullmatch(segment):
            raise _grammar_error(f"invalid root segment {segment!r} in {root!r}")
    return root


def normalize_prefix(prefix):
    """Return a name prefix, or raise PolicyError.

    Letters, digits, `.`, `_`, `/` and `-` only, without `..` or `//`.
    """
    is_valid = (isinstance(prefix, str) and _NAME_PATTERN.fullmatch(prefix)
                and ".." not in prefix and "//" not in prefix)
    if not is_valid:
        raise _grammar_error(f"invalid name prefix: {prefix!r}")
    return prefix


def build_email_pattern(domain_list, include_subdomains):
    """Return the pattern of one bare address in one of the domains."""
    return f"^{_get_address_pattern(domain_list, include_subdomains)}$"


def build_email_list_pattern(domain_list, include_subdomains):
    """Return the pattern of addresses in the domains, separated by `,` and one space at most."""
    address = _get_address_pattern(domain_list, include_subdomains)
    return f"^{address}(?:{_LIST_SEPARATOR}{address})*$"


def build_url_pattern(host_list, include_subdomains, scheme_list, port_list,
                      optional_scheme=False):
    """Return the pattern of a URL on one of the hosts.

    With `port_list`, the port may be left out only when the default port
    of every scheme is listed; otherwise it must be written and listed.
    With `optional_scheme`, `scheme://` may be left out (the caller reads
    such a URL with a default scheme, one of `scheme_list`).
    """
    scheme_part = "|".join(_get_case_insensitive(scheme) for scheme in scheme_list)
    scheme_part = f"(?:{scheme_part})://"
    if optional_scheme:
        scheme_part = f"(?:{scheme_part})?"
    host_part = "|".join(_get_case_insensitive(host) for host in host_list)
    subdomain_part = _SUBDOMAINS if include_subdomains else ""
    return (f"^{scheme_part}{subdomain_part}(?:{host_part})"
            f"{_get_port_pattern(scheme_list, port_list)}{_URL_REST}$")


def build_path_pattern(root):
    """Return the pattern of the root itself or a path beneath it."""
    if root == "/":
        return f"^/(?:{_PATH_SEGMENT}(?:/{_PATH_SEGMENT})*)?$"
    return f"^{_get_literal(root)}(?:/{_PATH_SEGMENT})*$"


def build_prefix_pattern(prefix):
    """Return the pattern of the prefix followed by name characters.

    `..`, `//` and a `.lock` suffix are refused by separate conditions (see
    `caveats.NamePrefix`), not by the pattern.
    """
    return f"^{_get_literal(prefix)}{_NAME_REST}$"


def parse_email_pattern(pattern):
    """Return (domain_list, include_subdomains) of an email pattern, or None."""
    match = _EMAIL_PARSE_PATTERN.fullmatch(pattern)
    if match is None:
        return None
    domain_list = _parse_alternatives(match["domains"])
    if domain_list is None:
        return None
    include_subdomains = match["subdomains"] is not None
    if build_email_pattern(domain_list, include_subdomains) != pattern:
        return None
    return domain_list, include_subdomains


def parse_email_list_pattern(pattern):
    """Return (domain_list, include_subdomains) of an email list pattern, or None."""
    head = "^"
    middle = f"(?:{_LIST_SEPARATOR}"
    tail = ")*$"
    address_length, remainder = divmod(len(pattern) - len(head) - len(middle) - len(tail), 2)
    if remainder or address_length <= 0:
        return None
    address = pattern[len(head):len(head) + address_length]
    result = parse_email_pattern(f"^{address}$")
    if result is None or build_email_list_pattern(*result) != pattern:
        return None
    return result


def parse_url_pattern(pattern):
    """Return the parameters of a URL pattern, or None.

    Returns:
        tuple | None: (host_list, include_subdomains, scheme_list,
        port_list, default_scheme); `default_scheme` is the first scheme
        when the scheme part is optional, None otherwise.
    """
    match = _URL_PARSE_PATTERN.fullmatch(pattern)
    if match is None:
        return None
    optional_scheme = match["optional_schemes"] is not None
    scheme_list = _parse_alternatives(match["optional_schemes"] or match["schemes"])
    host_list = _parse_alternatives(match["hosts"])
    if scheme_list is None or host_list is None:
        return None
    port_text = match["optional_ports"] or match["required_ports"]
    port_list = [int(port) for port in port_text.split("|")] if port_text else None
    include_subdomains = match["subdomains"] is not None
    rebuilt = build_url_pattern(host_list, include_subdomains, scheme_list, port_list,
                                optional_scheme)
    if rebuilt != pattern:
        return None
    default_scheme = scheme_list[0] if optional_scheme else None
    return host_list, include_subdomains, scheme_list, port_list, default_scheme


def parse_path_pattern(pattern):
    """Return the root of a path pattern, or None."""
    if pattern == build_path_pattern("/"):
        return "/"
    match = _PATH_PARSE_PATTERN.fullmatch(pattern)
    if match is None:
        return None
    root = match["root"].replace("\\.", ".")
    if build_path_pattern(root) != pattern:
        return None
    return root


def parse_prefix_pattern(pattern):
    """Return the prefix of a name prefix pattern, or None."""
    match = _PREFIX_PARSE_PATTERN.fullmatch(pattern)
    if match is None:
        return None
    prefix = match["prefix"].replace("\\.", ".")
    if build_prefix_pattern(prefix) != pattern:
        return None
    return prefix


def matches(pattern, value):
    """Return whether value is a string matched by pattern, as Biscuit decides."""
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def check_pattern(pattern, sample):
    """Raise PolicyError unless Biscuit and Python both match sample with pattern.

    Guards against a builder bug: Biscuit evaluates an invalid pattern to
    false without an error, which would make a check deny every call.
    """
    builder = AuthorizerBuilder()
    limits = builder.limits()
    limits.max_time = _CHECK_MAX_TIME
    builder.set_limits(limits)
    builder.add_fact(Fact("sample({value})", {"value": sample}))
    builder.add_check(Check("check if sample($v), $v.matches({pattern})", {"pattern": pattern}))
    builder.add_policy(Policy("allow if true"))
    try:
        builder.build_unauthenticated().authorize()
    # any failure, including an invalid pattern, is a refusal here
    except Exception:  # noqa: BLE001
        raise _grammar_error(f"generated pattern refused by biscuit: {pattern!r}") from None

    if not matches(pattern, sample):
        raise _grammar_error(f"generated pattern refused by python: {pattern!r}")


def _grammar_error(message):
    """Return the error of a parameter outside its grammar."""
    return er.PolicyError(er.PARAMETER_GRAMMAR, message)


def _get_address_pattern(domain_list, include_subdomains):
    domain_part = "|".join(_get_case_insensitive(domain) for domain in domain_list)
    subdomain_part = _SUBDOMAINS if include_subdomains else ""
    return f"{_LOCAL_PART}@{subdomain_part}(?:{domain_part})"


def _get_port_pattern(scheme_list, port_list):
    if port_list is None:
        return _ANY_PORT
    port_part = "|".join(str(port) for port in port_list)
    is_optional = all(_DEFAULT_PORT_BY_SCHEME.get(scheme) in port_list for scheme in scheme_list)
    if is_optional:
        return f"(?::(?:{port_part}))?"
    return f":(?:{port_part})"


def _get_case_insensitive(text):
    """Return text as a pattern matching it in any ASCII letter case."""
    return "".join(f"[{character.upper()}{character}]" if character.isalpha()
                   else _get_literal(character) for character in text)


def _get_literal(text):
    """Return text as a pattern; only `.` and `+` need escaping in validated input."""
    return text.replace(".", "\\.").replace("+", "\\+")


def _parse_alternatives(text):
    """Return the lower-case words of a `|`-separated case-insensitive pattern, or None."""
    word_list = []
    for alternative in text.split("|"):
        word = _CASED_LETTER_PATTERN.sub(r"\2", alternative).replace("\\.", ".")
        word = word.replace("\\+", "+")
        if _get_case_insensitive(word) != alternative:
            return None
        word_list.append(word)
    return word_list


_EMAIL_PARSE_PATTERN = re.compile(
    re.escape(f"^{_LOCAL_PART}@") + f"(?P<subdomains>{re.escape(_SUBDOMAINS)})?"
    + r"\(\?:(?P<domains>[^()]+)\)\$")
_URL_PARSE_PATTERN = re.compile(
    r"\^(?:\(\?:(?P<schemes>[^()]+)\)://|\(\?:\(\?:(?P<optional_schemes>[^()]+)\)://\)\?)"
    + f"(?P<subdomains>{re.escape(_SUBDOMAINS)})?"
    + r"\(\?:(?P<hosts>[^()]+)\)"
    + f"(?:{re.escape(_ANY_PORT)}"
    + r"|\(\?::\(\?:(?P<optional_ports>[0-9|]+)\)\)\?"
    + r"|:\(\?:(?P<required_ports>[0-9|]+)\))"
    + re.escape(_URL_REST) + r"\$")
_PATH_PARSE_PATTERN = re.compile(
    r"\^(?P<root>/.+)" + re.escape(f"(?:/{_PATH_SEGMENT})*") + r"\$")
_PREFIX_PARSE_PATTERN = re.compile(r"\^(?P<prefix>.+)" + re.escape(_NAME_REST) + r"\$")
