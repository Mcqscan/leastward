"""
Intention:
    Tests for the typed string constraints of `leastward.caveats.caveats`
    (`EmailInDomain`, `EmailListInDomain`, `UrlHostIn`, with and without a
    default scheme, `PathBeneath`, `NamePrefix`, `MaxLength`, `MaxItems`),
    and of `Absent` (any argument, `null` passing), compiled and authorized for
    real: accept and refuse tables per type with adversarial inputs (comma
    lists, display names, CR/LF, NUL, look-alike domains, confusables, user
    info, IP literals, dot segments, sibling roots, `..` in names,
    multi-byte strings at a byte bound, containers at an item index),
    fail-closed behaviour (missing, `null`, numbers, containers, nested
    arrays, a scalar in place of an array), two blocks intersecting,
    listings unaffected, the Datalog of each type pinned (golden text), the
    polarity of `.matches()` in compiled checks, the regex cost budget with
    its automatic `MaxItems`, compile-time refusals (paths of the
    wrong type, bad parameters), and the compiler version fact and check.

Implementation details:
    - the base token grants the tool with no caveats; each test appends one
      caveat block (`cv.compile_caveat_block`), so any denial comes from it.
    - `is_allowed()` maps `AuthorizationError` to False only.
    - golden texts are the compiler's output as reviewed on 2026-11-09; any
      change to them must be reviewed again (typed_constraints_plan.md,
      Phase 2).

Usage tips:
    uv run pytest tests/test_typed_constraints.py -v
    uv run pytest tests/test_typed_constraints.py -k email
"""

import re

import pytest
from leastward.biscuit import AuthorizationError, Biscuit, BiscuitBuilder, BlockBuilder, KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import errors as er
from leastward.caveats import grammars as gr
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

SERVER_NAME = "mail.b.com"
TOOL_NAME = "send"

STRING_SCHEMA = {"type": "string"}
STRING_ARRAY_SCHEMA = {"type": "array", "items": {"type": "string"}}
SCHEMA = {
    "type": "object",
    "properties": {
        "value": STRING_SCHEMA,
        "values": STRING_ARRAY_SCHEMA,
        "other": STRING_SCHEMA,
        "nullable": {"type": ["string", "null"]},
        "since": {"type": "string", "format": "date-time"},
        "count": {"type": "integer"},
        "mixed": {"type": ["string", "integer"]},
        "filter": {"type": "object", "properties": {"region": STRING_SCHEMA}},
        "numbers": {"type": "array", "items": {"type": "integer"}},
        "nested": {"type": "array", "items": STRING_ARRAY_SCHEMA},
        **{f"array_{index}": STRING_ARRAY_SCHEMA for index in range(10)},
        **{f"string_{index}": STRING_SCHEMA for index in range(200)},
    },
}
SCHEMA_BY_TOOL_DICT = {(SERVER_NAME, TOOL_NAME): SCHEMA}


@pytest.fixture(scope="module")
def root_key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def token(root_key_pair):
    """Verified token granting the tool, no caveats."""
    builder = BiscuitBuilder("right({s}, {t}); lw:compiler({v});",
                             {"s": SERVER_NAME, "t": TOOL_NAME, "v": cv.COMPILER_VERSION})
    token_b64 = builder.build(root_key_pair.private_key).to_base64()
    return Biscuit.from_base64(token_b64, root_key_pair.public_key)


def restrict(token, constraint_list):
    """Append one caveat block holding constraint_list for the tool."""
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=constraint_list)
    return token.append(cv.compile_caveat_block([policy], SCHEMA_BY_TOOL_DICT))


def is_allowed(token, arguments_dict):
    """Authorize one call; False on AuthorizationError or ProjectionError only.

    The projection refuses a value of another JSON type than its argument's
    (a container where a scalar is typed): a deny, as in `rs.authorize_call`.
    """
    try:
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, arguments_dict, SCHEMA)
    except (AuthorizationError, ts.ProjectionError):
        return False
    return True


def compile_source(constraint_list):
    """Return the Datalog of a caveat block holding constraint_list."""
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=constraint_list)
    return str(cv.compile_caveat_block([policy], SCHEMA_BY_TOOL_DICT))


EMAIL_CASE_LIST = [
    ("alice@foo.com", True),
    ("Alice.Smith+tag@FOO.COM", True),
    ("a_b-c@foo.com", True),
    ("alice@bar.org", True),
    ("alice@eu.foo.com", False),
    ("alice@foo.com.evil.com", False),
    ("alice@evilfoo.com", False),
    ("alice@foo.com.", False),
    ("alice@foo.com, bob@foo.com", False),
    ("alice@foo.com,bob@evil.com", False),
    ("Alice <alice@foo.com>", False),
    ("alice@foo.com (Alice)", False),
    ('"alice"@foo.com', False),
    ('"a@evil.com"@foo.com', False),
    ("alice@foo.com\r\nBcc: x@evil.com", False),
    ("alice@foo.com\n", False),
    ("alice@foo.com\x00", False),
    ("alice@@foo.com", False),
    ("alice@evil.com@foo.com", False),
    ("@foo.com", False),
    (".alice@foo.com", False),
    ("alice.@foo.com", False),
    ("al..ice@foo.com", False),
    ("alice@[127.0.0.1]", False),
    (" alice@foo.com", False),
    ("alice@foo.com ", False),
    # confusables: Kelvin sign, dotless i, fullwidth @, Cyrillic o
    ("alice@Koo.com", False),
    ("alıce@foo.com", False),
    ("alice＠foo.com", False),
    ("alice@fоo.com", False),
    ("", False),
]


@pytest.mark.parametrize(("value", "expected"), EMAIL_CASE_LIST)
def test_email_in_domain(token, value, expected):
    restricted = restrict(token, [cv.EmailInDomain(path=["value"], domains=["foo.com", "bar.org"])])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("value", "expected"), [
    ("alice@foo.com", True),
    ("alice@eu.foo.com", True),
    ("alice@a.b-c.foo.com", True),
    ("alice@-a.foo.com", False),
    ("alice@a..foo.com", False),
    ("alice@.foo.com", False),
    ("alice@evilfoo.com", False),
    ("alice@foo.com.evil.com", False),
])
def test_email_in_domain_with_subdomains(token, value, expected):
    restricted = restrict(token, [cv.EmailInDomain(path=["value"], domains=["foo.com"],
                                                   include_subdomains=True)])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("value", "expected"), [
    ("alice@foo.com", True),
    ("alice@foo.com, bob@foo.com", True),
    ("alice@foo.com,bob@FOO.com", True),
    ("alice@foo.com, bob@evil.com", False),
    ("alice@foo.com,, bob@foo.com", False),
    ("alice@foo.com, ", False),
    ("alice@foo.com,", False),
    ("alice@foo.com,  bob@foo.com", False),
    ("alice@foo.com,\tbob@foo.com", False),
    ("alice@foo.com; bob@foo.com", False),
    (", alice@foo.com", False),
    ("Alice <alice@foo.com>, bob@foo.com", False),
    ("alice@foo.com,\nbob@foo.com", False),
])
def test_email_list_in_domain(token, value, expected):
    restricted = restrict(token, [cv.EmailListInDomain(path=["value"], domains=["foo.com"])])
    assert is_allowed(restricted, {"value": value}) is expected


URL_CASE_LIST = [
    ("https://foo.com", True),
    ("https://foo.com/", True),
    ("https://foo.com/a/b?x=1&y=%20#top", True),
    ("HTTPS://FOO.com/x", True),
    ("https://foo.com?q", True),
    ("https://foo.com#f", True),
    ("https://foo.com/a\\b", True),
    ("http://foo.com/", False),
    ("ftp://foo.com/", False),
    ("https://eu.foo.com/", False),
    ("https://foo.com.evil.com/", False),
    ("https://evilfoo.com/", False),
    ("https://foo.com./", False),
    ("https://foo.com@evil.com/", False),
    ("https://user:pass@foo.com/", False),
    ("https://foo.com:443@evil.com/", False),
    ("https://foo.com\\@evil.com/", False),
    ("https://foo.com%2eevil.com/", False),
    ("https://foo.com\t.evil.com/", False),
    ("https://foo.com /", False),
    ("https://foo.com/ x", False),
    ("https://foo.com/\n", False),
    ("//foo.com/", False),
    ("https:/foo.com/", False),
    ("https:foo.com", False),
    ("https://127.0.0.1/", False),
    ("https://2130706433/", False),
    ("https://0x7f000001/", False),
    ("https://0177.0.0.1/", False),
    ("https://[::1]/", False),
    ("https://Koo.com/", False),
    ("https://foo.com:8443/", True),
    ("https://foo.com:0443/", False),
    ("https://foo.com:/", False),
    ("", False),
]


@pytest.mark.parametrize(("value", "expected"), URL_CASE_LIST)
def test_url_host_in(token, value, expected):
    restricted = restrict(token, [cv.UrlHostIn(path=["value"], hosts=["foo.com"])])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("port_list", "scheme_list", "value", "expected"), [
    ([443], ("https",), "https://foo.com/", True),
    ([443], ("https",), "https://foo.com:443/", True),
    ([443], ("https",), "https://foo.com:8443/", False),
    ([8443], ("https",), "https://foo.com/", False),
    ([8443], ("https",), "https://foo.com:8443/", True),
    ([80, 443], ("http", "https"), "http://foo.com/", True),
    ([443], ("http", "https"), "https://foo.com/", False),
    ([443], ("http", "https"), "https://foo.com:443/", True),
    ([5000], ("git",), "git://foo.com/", False),
])
def test_url_host_in_ports(token, port_list, scheme_list, value, expected):
    restricted = restrict(token, [cv.UrlHostIn(path=["value"], hosts=["foo.com"],
                                               schemes=scheme_list, ports=port_list)])
    assert is_allowed(restricted, {"value": value}) is expected


PATH_CASE_LIST = [
    ("/data/alice", True),
    ("/data/alice/notes.txt", True),
    ("/data/alice/a/b c/d-e_f.txt", True),
    ("/data/alice/.hidden", True),
    ("/data/alice/...", True),
    ("/data/alice/..x", True),
    ("/data/alice/", False),
    ("/data/alice/.", False),
    ("/data/alice/..", False),
    ("/data/alice/../bob", False),
    ("/data/alice/./x", False),
    ("/data/alice//x", False),
    ("/data/alice/x/", False),
    ("/data/alice_evil", False),
    ("/data/alice-evil/x", False),
    ("/data/bob", False),
    ("/data", False),
    ("data/alice/x", False),
    ("./data/alice/x", False),
    ("/data/alice\\..\\bob", False),
    ("/data/alice/%2e%2e/bob", False),
    ("/data/alice/x\x00", False),
    ("/data/alice/x\n", False),
    ("/DATA/alice/x", False),
    ("/data/alice/café", False),
    ("/data/alice/café", False),
    ("", False),
]


@pytest.mark.parametrize(("value", "expected"), PATH_CASE_LIST)
def test_path_beneath(token, value, expected):
    restricted = restrict(token, [cv.PathBeneath(path=["value"], root="/data/alice/")])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("value", "expected"), [
    ("/", True),
    ("/x", True),
    ("/x/y", True),
    ("//x", False),
    ("/..", False),
    ("/x/../y", False),
    ("x", False),
])
def test_path_beneath_root(token, value, expected):
    restricted = restrict(token, [cv.PathBeneath(path=["value"], root="/")])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("value", "expected"), [
    ("agent/", True),
    ("agent/fix-1", True),
    ("agent/a/b.c_d", True),
    ("agent/../main", False),
    ("agent/x..y", False),
    ("agent//x", False),
    ("agent/x.lock", False),
    ("agent/x lock", False),
    ("agent/x~1", False),
    ("agent/x^", False),
    ("agent/x:y", False),
    ("agent/@{x}", False),
    ("Agent/x", False),
    ("main", False),
    ("xagent/x", False),
    ("agent/x\n", False),
])
def test_name_prefix(token, value, expected):
    restricted = restrict(token, [cv.NamePrefix(path=["value"], prefix="agent/")])
    assert is_allowed(restricted, {"value": value}) is expected


def test_name_prefix_junction_is_checked(token):
    restricted = restrict(token, [cv.NamePrefix(path=["value"], prefix="projects/p1.")])
    assert is_allowed(restricted, {"value": "projects/p1.x"})
    assert not is_allowed(restricted, {"value": "projects/p1../x"})


@pytest.mark.parametrize(("value", "expected"), [
    ("", True),
    ("abcd", True),
    ("abcde", False),
    ("éé", True),
    ("ééa", False),
    ("\U0001f600", True),
    ("\U0001f600a", False),
])
def test_max_length_counts_bytes(token, value, expected):
    restricted = restrict(token, [cv.MaxLength(path=["value"], max=4)])
    assert is_allowed(restricted, {"value": value}) is expected


@pytest.mark.parametrize(("value_list", "expected"), [
    ([], True),
    (["a"], True),
    (["a", "b"], True),
    (["a", "b", "c"], False),
    (["a", "b", None], False),
    (["a", "b", ["c"]], False),
    (["a", "b", {"k": "c"}], False),
])
def test_max_items(token, value_list, expected):
    restricted = restrict(token, [cv.MaxItems(path=["values"], max=2)])
    assert is_allowed(restricted, {"values": value_list}) is expected


def test_max_items_absent_array_passes(token):
    restricted = restrict(token, [cv.MaxItems(path=["values"], max=2)])
    assert is_allowed(restricted, {})


def test_max_items_zero_allows_only_empty(token):
    restricted = restrict(token, [cv.MaxItems(path=["values"], max=0)])
    assert is_allowed(restricted, {"values": []})
    assert not is_allowed(restricted, {"values": ["a"]})


@pytest.mark.parametrize(("path_list", "arguments_dict", "expected"), [
    (["nullable"], {}, True),
    (["nullable"], {"nullable": None}, True),
    (["nullable"], {"nullable": "x"}, False),
    (["nullable"], {"nullable": ""}, False),
    (["count"], {"count": 0}, False),
    (["filter"], {"filter": {}}, False),
    (["filter"], {"filter": {"region": "eu"}}, False),
    (["filter", "region"], {"filter": {}}, True),
    (["filter", "region"], {"filter": {"region": "eu"}}, False),
    (["values"], {"values": []}, False),
    (["values", 1], {"values": ["a"]}, True),
    (["values", 1], {"values": ["a", "b"]}, False),
    (["nested", 0], {"nested": [["a"]]}, False),
    (["value"], {"other": "x"}, True),
])
def test_absent(token, path_list, arguments_dict, expected):
    restricted = restrict(token, [cv.Absent(path=path_list)])
    assert is_allowed(restricted, arguments_dict) is expected


def test_absent_on_an_untyped_argument(root_key_pair):
    schema = {"type": "object", "properties": {"any": {}}}
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME,
                           constraints=[cv.Absent(path=["any"])])
    granted = cv.compile_grant_block([policy], {(SERVER_NAME, TOOL_NAME): schema}).build(
        root_key_pair.private_key)

    def allowed(arguments_dict):
        try:
            ts.authorize_call(granted, SERVER_NAME, TOOL_NAME, arguments_dict, schema)
        except AuthorizationError:
            return False
        return True

    assert allowed({}) and allowed({"any": None})
    assert not allowed({"any": 1}) and not allowed({"any": [None]})
    assert not allowed({"any": {"k": None}})


def test_absent_refuses_an_unknown_path():
    with pytest.raises(er.PolicyError) as error_info:
        compile_source([cv.Absent(path=["missing"])])
    assert error_info.value.code == er.UNKNOWN_PATH


def test_absent_reads_back():
    source = compile_source([cv.Absent(path=["filter", "region"])])
    recognized_list = [dc.recognize_check(line.strip().rstrip(";"), SCHEMA_BY_TOOL_DICT)
                       for line in source.splitlines() if line.startswith("reject if")]
    assert [recognized.constraint for recognized in recognized_list] == [
        cv.Absent(path=["filter", "region"])] * 2


def test_absent_texts():
    absent = cv.Absent(path=["filter", "region"])
    assert cv.describe(absent) == "`filter.region`: must be left out"
    assert cv.explain_violation(absent, "eu") == (
        "`filter.region` must be left out; this token does not allow it")
    assert cv.to_schema_fragment(absent) is None


@pytest.mark.parametrize(("value", "expected"), [
    ("http://foo.com/a", True),
    ("https://foo.com/a", True),
    ("foo.com", True),
    ("FOO.com/a?b#c", True),
    ("foo.com:80/a", True),
    ("foo.com:8443", False),
    ("foo.com/a://evil.com", True),
    ("sub.foo.com", False),
    ("evil.com/foo.com", False),
    ("//foo.com", False),
    ("ftp://foo.com", False),
    ("foo.com@evil.com", False),
    ("foo.com\\@evil.com", False),
    ("foo.com.evil.com", False),
    (" foo.com", False),
])
def test_url_host_in_default_scheme(token, value, expected):
    restricted = restrict(token, [cv.UrlHostIn(path=["value"], hosts=["foo.com"],
                                               schemes=("https", "http"),
                                               ports=[80, 443], default_scheme="http")])
    assert is_allowed(restricted, {"value": value}) is expected


def test_url_host_in_default_scheme_comes_first():
    url = cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("https", "HTTP"),
                       default_scheme="Http")
    assert url.schemes == ["http", "https"] and url.default_scheme == "http"
    assert url == cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("http", "https"),
                               default_scheme="http")
    assert cv.describe(url) == ("`value`: a URL (http or https, or without a scheme for http) "
                               "on foo.com, without user info (required)")


@pytest.mark.parametrize(("default_scheme", "code"), [
    ("ftp", er.PARAMETER_GRAMMAR),
    # not a scheme name at all: refused as a malformed field
    ("", er.INVALID_PARAMETER),
    (1, er.INVALID_PARAMETER),
    (["http"], er.INVALID_PARAMETER),
])
def test_url_host_in_default_scheme_outside_the_schemes(default_scheme, code):
    with pytest.raises(er.PolicyError) as error_info:
        cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("https", "http"),
                     default_scheme=default_scheme)
    assert error_info.value.code == code


def test_url_host_in_default_scheme_reads_back():
    url = cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("https", "http"),
                       default_scheme="http", required=False)
    source = compile_source([url])
    (line,) = [line for line in source.splitlines() if line.startswith("reject if")]
    assert dc.recognize_check(line.strip().rstrip(";"), SCHEMA_BY_TOOL_DICT).constraint == url


# fail-closed behaviour, on one representative of each grammar

STRING_CONSTRAINT_FACTORY_LIST = [
    pytest.param(lambda path, required: cv.EmailInDomain(path=path, domains=["foo.com"],
                                                         required=required),
                 "a@foo.com", id="email"),
    pytest.param(lambda path, required: cv.EmailListInDomain(path=path, domains=["foo.com"],
                                                             required=required),
                 "a@foo.com", id="email_list"),
    pytest.param(lambda path, required: cv.UrlHostIn(path=path, hosts=["foo.com"],
                                                     required=required),
                 "https://foo.com/", id="url"),
    pytest.param(lambda path, required: cv.PathBeneath(path=path, root="/data", required=required),
                 "/data/x", id="path"),
    pytest.param(lambda path, required: cv.NamePrefix(path=path, prefix="agent/",
                                                      required=required),
                 "agent/x", id="prefix"),
    pytest.param(lambda path, required: cv.MaxLength(path=path, max=10, required=required),
                 "short", id="length"),
]


@pytest.mark.parametrize(("factory", "good"), STRING_CONSTRAINT_FACTORY_LIST)
def test_required_string_constraint_fails_closed(token, factory, good):
    restricted = restrict(token, [factory(["nullable"], True)])
    assert is_allowed(restricted, {"nullable": good})
    assert not is_allowed(restricted, {})
    assert not is_allowed(restricted, {"nullable": None})
    assert not is_allowed(restricted, {"nullable": 5})
    assert not is_allowed(restricted, {"nullable": [good]})
    assert not is_allowed(restricted, {"nullable": {"x": good}})


@pytest.mark.parametrize(("factory", "good"), STRING_CONSTRAINT_FACTORY_LIST)
def test_optional_string_constraint_fails_closed(token, factory, good):
    restricted = restrict(token, [factory(["nullable"], False)])
    assert is_allowed(restricted, {"nullable": good})
    assert is_allowed(restricted, {})
    assert not is_allowed(restricted, {"nullable": None})
    assert not is_allowed(restricted, {"nullable": 5})
    assert not is_allowed(restricted, {"nullable": [good]})
    assert not is_allowed(restricted, {"nullable": []})
    assert not is_allowed(restricted, {"nullable": {}})


ARRAY_CONSTRAINT_FACTORY_LIST = [
    pytest.param(lambda required: cv.EmailInDomain(path=["values"], domains=["foo.com"],
                                                   required=required),
                 "a@foo.com", "a@evil.com", id="email"),
    pytest.param(lambda required: cv.UrlHostIn(path=["values"], hosts=["foo.com"],
                                               required=required),
                 "https://foo.com/", "https://evil.com/", id="url"),
    pytest.param(lambda required: cv.PathBeneath(path=["values"], root="/data", required=required),
                 "/data/x", "/etc/x", id="path"),
    pytest.param(lambda required: cv.NamePrefix(path=["values"], prefix="agent/",
                                                required=required),
                 "agent/x", "main", id="prefix"),
]


@pytest.mark.parametrize(("factory", "good", "bad"), ARRAY_CONSTRAINT_FACTORY_LIST)
def test_array_constraint_checks_every_item(token, factory, good, bad):
    restricted = restrict(token, [factory(True)])
    assert is_allowed(restricted, {"values": [good]})
    assert is_allowed(restricted, {"values": [good, good]})
    assert is_allowed(restricted, {"values": []})
    assert not is_allowed(restricted, {"values": [good, bad]})
    assert not is_allowed(restricted, {"values": [bad, good]})
    assert not is_allowed(restricted, {"values": [good, None]})
    assert not is_allowed(restricted, {"values": [good, 5]})
    assert not is_allowed(restricted, {"values": [good, [good]]})
    assert not is_allowed(restricted, {"values": [good, {"x": good}]})
    assert not is_allowed(restricted, {"values": {"x": good}})


@pytest.mark.parametrize(("factory", "good", "bad"), ARRAY_CONSTRAINT_FACTORY_LIST)
def test_required_array_must_be_present(token, factory, good, bad):
    assert not is_allowed(restrict(token, [factory(True)]), {})
    assert not is_allowed(restrict(token, [factory(True)]), {"values": good})
    assert is_allowed(restrict(token, [factory(False)]), {})


@pytest.mark.parametrize(("factory", "good", "bad"), ARRAY_CONSTRAINT_FACTORY_LIST)
def test_optional_array_checks_a_scalar_sent_in_its_place(token, factory, good, bad):
    restricted = restrict(token, [factory(False)])
    assert not is_allowed(restricted, {"values": bad})
    assert not is_allowed(restricted, {"values": None})


def test_array_gets_default_max_items(token):
    restricted = restrict(token, [cv.EmailInDomain(path=["values"], domains=["foo.com"])])
    full_list = [f"user{index}@foo.com" for index in range(cv.DEFAULT_MAX_ITEMS)]
    assert is_allowed(restricted, {"values": full_list})
    assert not is_allowed(restricted, {"values": [*full_list, "one@foo.com"]})


def test_explicit_max_items_replaces_the_default(token):
    restricted = restrict(token, [cv.EmailInDomain(path=["values"], domains=["foo.com"]),
                                  cv.MaxItems(path=["values"], max=30)])
    assert is_allowed(restricted, {"values": [f"u{index}@foo.com" for index in range(30)]})
    assert not is_allowed(restricted, {"values": [f"u{index}@foo.com" for index in range(31)]})


def test_two_blocks_intersect(token):
    issuer_block = restrict(token, [cv.EmailInDomain(path=["value"], domains=["foo.com"],
                                                     include_subdomains=True)])
    attenuated = restrict(issuer_block, [cv.EmailInDomain(path=["value"], domains=["bar.foo.com"])])
    assert is_allowed(attenuated, {"value": "x@bar.foo.com"})
    assert not is_allowed(attenuated, {"value": "x@foo.com"})
    assert not is_allowed(attenuated, {"value": "x@baz.foo.com"})
    assert not is_allowed(attenuated, {"value": "x@evil.com"})


def test_constraint_only_applies_to_its_argument(token):
    restricted = restrict(token, [cv.EmailInDomain(path=["value"], domains=["foo.com"])])
    assert is_allowed(restricted, {"value": "a@foo.com", "other": "a@evil.com"})


@pytest.mark.parametrize("constraint", [
    cv.EmailInDomain(path=["value"], domains=["foo.com"]),
    cv.EmailListInDomain(path=["value"], domains=["foo.com"]),
    cv.UrlHostIn(path=["value"], hosts=["foo.com"]),
    cv.PathBeneath(path=["value"], root="/data"),
    cv.NamePrefix(path=["value"], prefix="agent/"),
    cv.MaxLength(path=["value"], max=1),
    cv.MaxItems(path=["values"], max=0),
    cv.EmailInDomain(path=["values"], domains=["foo.com"]),
])
def test_listing_passes_typed_constraints(token, constraint):
    ts.authorize_listing(restrict(token, [constraint]), SERVER_NAME, TOOL_NAME, SCHEMA)


# golden Datalog

_GUARD = f'mcp:server("{SERVER_NAME}"), mcp:tool("{TOOL_NAME}")'
_CHECK_GUARD = (f'mcp:server($s), mcp:tool($t), ($s != "{SERVER_NAME}" || '
                f'$t != "{TOOL_NAME}")')
_LOCAL = r"[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_SEGMENT = r"(?:[A-Za-z0-9_ -][A-Za-z0-9._ -]*|\.[A-Za-z0-9_ -][A-Za-z0-9._ -]*" \
           r"|\.\.[A-Za-z0-9._ -]+)"
# the projection check and the binding check of SCHEMA
_ALLOW = ('check if mcp:projection($v), $v >= 2;\n'
          f'check if mcp:schema("{SERVER_NAME}", "{TOOL_NAME}", '
          f'hex:7b214b84986f81ff9b2dec151777f18e);\n')

GOLDEN_CASE_LIST = [
    pytest.param(
        [cv.EmailInDomain(path=["value"], domains=["Foo.com"])],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^{_LOCAL}@(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm])$") or mcp:listing(true);\n',
        id="email-required"),
    pytest.param(
        [cv.EmailInDomain(path=["value"], domains=["foo.com", "bar.org"], include_subdomains=True,
                          required=False)],
        _ALLOW
        + f'reject if {_GUARD}, mcp:arg(["value"], $v), '
          f'!($v.matches("^{_LOCAL}@(?:{_LABEL}\\.)*(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm]'
          f'|[Bb][Aa][Rr]\\.[Oo][Rr][Gg])$"));\n',
        id="email-optional-subdomains"),
    pytest.param(
        [cv.EmailInDomain(path=["values"], domains=["foo.com"])],
        _ALLOW
        + f'reject if {_GUARD}, mcp:arg($p, $v), $p.starts_with(["values"]), '
          f'!($v.matches("^{_LOCAL}@(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm])$"));\n'
        + f'check if {_CHECK_GUARD} or mcp:arg_container(["values"], $k), $k == "array" '
          f'or mcp:listing(true);\n'
        + f'reject if {_GUARD}, mcp:arg(["values", 20], $item);\n'
        + f'reject if {_GUARD}, mcp:arg_container(["values", 20], $item_kind);\n',
        id="email-array"),
    pytest.param(
        [cv.EmailListInDomain(path=["value"], domains=["foo.com"])],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^{_LOCAL}@(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm])'
          f'(?:, ?{_LOCAL}@(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm]))*$") or mcp:listing(true);\n',
        id="email-list"),
    pytest.param(
        [cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("https", "http"),
                      ports=[443, 80])],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^(?:[Hh][Tt][Tt][Pp][Ss]|[Hh][Tt][Tt][Pp])://'
          f'(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm])(?::(?:443|80))?(?:[/?#][!-~]*)?$") '
          f'or mcp:listing(true);\n',
        id="url-ports"),
    pytest.param(
        [cv.UrlHostIn(path=["value"], hosts=["foo.com"], include_subdomains=True)],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^(?:[Hh][Tt][Tt][Pp][Ss])://(?:{_LABEL}\\.)*'
          f'(?:[Ff][Oo][Oo]\\.[Cc][Oo][Mm])(?::[1-9][0-9]*)?(?:[/?#][!-~]*)?$") '
          f'or mcp:listing(true);\n',
        id="url-subdomains"),
    pytest.param(
        [cv.PathBeneath(path=["value"], root="/data/my files/")],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^/data/my files(?:/{_SEGMENT})*$") or mcp:listing(true);\n',
        id="path"),
    pytest.param(
        [cv.PathBeneath(path=["value"], root="/")],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^/(?:{_SEGMENT}(?:/{_SEGMENT})*)?$") or mcp:listing(true);\n',
        id="path-root"),
    pytest.param(
        [cv.NamePrefix(path=["value"], prefix="agent/v1.")],
        _ALLOW
        + f'check if {_CHECK_GUARD} or mcp:arg(["value"], $v), '
          f'$v.matches("^agent/v1\\.[A-Za-z0-9._/-]*$") && !$v.contains("..") '
          f'&& !$v.contains("//") && !$v.ends_with(".lock") or mcp:listing(true);\n',
        id="prefix"),
    pytest.param(
        [cv.MaxLength(path=["value"], max=100, required=False)],
        _ALLOW
        + f'reject if {_GUARD}, mcp:arg(["value"], $v), !($v.length() <= 100);\n',
        id="max-length"),
    pytest.param(
        [cv.MaxItems(path=["values"], max=3)],
        _ALLOW
        + f'reject if {_GUARD}, mcp:arg(["values", 3], $item);\n'
        + f'reject if {_GUARD}, mcp:arg_container(["values", 3], $item_kind);\n',
        id="max-items"),
]


@pytest.mark.parametrize(("constraint_list", "expected"), GOLDEN_CASE_LIST)
def test_golden_datalog(constraint_list, expected):
    assert compile_source(constraint_list) == expected


@pytest.mark.parametrize(("constraint_list", "expected"), GOLDEN_CASE_LIST)
def test_matches_is_never_negated_alone(constraint_list, expected):
    """`.matches()` is positive in `check if`, negated as a whole in `reject if`.

    An invalid pattern evaluates to false: a positive `.matches()` in a
    `reject if` would let every call through.
    """
    for line in expected.splitlines():
        if ".matches(" not in line:
            continue
        if line.startswith("reject if"):
            assert re.search(r"!\(\$v\.matches\(", line)
        else:
            assert line.startswith("check if")
            assert "!$v.matches(" not in line
            assert "!($v.matches(" not in line


# regex cost budget

def get_cost(pattern):
    """Return the compiler's estimate for one evaluation of pattern (1/100 us)."""
    return cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST * len(pattern)


EMAIL_COST = get_cost(gr.build_email_pattern(["foo.com"], False))


def test_pattern_cost_counts_strings():
    count = int(cv.MAX_PATTERN_COST // EMAIL_COST)
    constraint_list = [cv.EmailInDomain(path=[f"string_{index}"], domains=["foo.com"])
                       for index in range(count)]
    compile_source(constraint_list)
    constraint_list.append(cv.EmailInDomain(path=["value"], domains=["foo.com"]))
    with pytest.raises(ValueError, match="ms per call"):
        compile_source(constraint_list)


def test_pattern_cost_counts_array_items():
    # each array at the default item bound
    count = int(cv.MAX_PATTERN_COST // (EMAIL_COST * cv.DEFAULT_MAX_ITEMS))
    constraint_list = [cv.EmailInDomain(path=[f"array_{index}"], domains=["foo.com"])
                       for index in range(count)]
    compile_source(constraint_list)
    with pytest.raises(ValueError, match="ms per call"):
        compile_source([*constraint_list,
                        cv.EmailInDomain(path=[f"array_{count}"], domains=["foo.com"])])


def test_pattern_cost_uses_explicit_max_items():
    count = int(cv.MAX_PATTERN_COST // get_cost(
        gr.build_url_pattern(["foo.com"], False, ["https"], None)))
    compile_source([cv.UrlHostIn(path=["values"], hosts=["foo.com"]),
                    cv.MaxItems(path=["values"], max=count)])
    with pytest.raises(ValueError, match="ms per call"):
        compile_source([cv.UrlHostIn(path=["values"], hosts=["foo.com"]),
                        cv.MaxItems(path=["values"], max=count + 1)])


def test_pattern_cost_grows_with_the_pattern():
    domain_list = [f"domain{index}.com" for index in range(20)]
    count = int(cv.MAX_PATTERN_COST // get_cost(
        gr.build_email_pattern(domain_list, False)))
    assert cv.DEFAULT_MAX_ITEMS <= count < 2 * cv.DEFAULT_MAX_ITEMS
    compile_source([cv.EmailInDomain(path=["values"], domains=domain_list)])
    with pytest.raises(ValueError, match="ms per call"):
        compile_source([cv.EmailInDomain(path=["values"], domains=domain_list),
                        cv.MaxItems(path=["values"], max=count + 1)])


def test_length_and_items_cost_nothing():
    constraint_list = [cv.MaxLength(path=[f"string_{index}"], max=10) for index in range(200)]
    compile_source(constraint_list)


# compile-time refusals

@pytest.mark.parametrize("constraint", [
    cv.EmailInDomain(path=["since"], domains=["foo.com"]),
    cv.EmailInDomain(path=["count"], domains=["foo.com"]),
    cv.EmailInDomain(path=["mixed"], domains=["foo.com"]),
    cv.EmailInDomain(path=["filter"], domains=["foo.com"]),
    cv.EmailInDomain(path=["numbers"], domains=["foo.com"]),
    cv.EmailInDomain(path=["nested"], domains=["foo.com"]),
    cv.EmailInDomain(path=["unknown"], domains=["foo.com"]),
    cv.EmailListInDomain(path=["values"], domains=["foo.com"]),
    cv.MaxLength(path=["values"], max=10),
    cv.MaxLength(path=["count"], max=10),
    cv.MaxItems(path=["value"], max=1),
    cv.PathBeneath(path=["count"], root="/data"),
])
def test_wrong_argument_type_is_rejected_at_compile_time(constraint):
    with pytest.raises(ValueError):
        compile_source([constraint])


@pytest.mark.parametrize("factory", [
    lambda: cv.EmailInDomain(path=["value"], domains=[]),
    lambda: cv.EmailInDomain(path=["value"], domains="foo.com"),
    lambda: cv.EmailInDomain(path=["value"], domains=["bücher.de"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo.com."]),
    lambda: cv.EmailInDomain(path=["value"], domains=[".foo.com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo..com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["-foo.com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo_bar.com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["127.0.0.1"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo.123"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["0x7f000001"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["a" * 64 + ".com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo.com|evil.com"]),
    lambda: cv.EmailInDomain(path=["value"], domains=["foo.com"], include_subdomains="yes"),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=()),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=("ht tp",)),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes="https"),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], ports=[0]),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], ports=[65536]),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], ports=[True]),
    lambda: cv.UrlHostIn(path=["value"], hosts=["foo.com"], ports=[]),
    lambda: cv.PathBeneath(path=["value"], root="data"),
    lambda: cv.PathBeneath(path=["value"], root="/data/../etc"),
    lambda: cv.PathBeneath(path=["value"], root="/data/./x"),
    lambda: cv.PathBeneath(path=["value"], root="/data//x"),
    lambda: cv.PathBeneath(path=["value"], root="/data\\x"),
    lambda: cv.PathBeneath(path=["value"], root="/data/café"),
    lambda: cv.NamePrefix(path=["value"], prefix=""),
    lambda: cv.NamePrefix(path=["value"], prefix="a..b"),
    lambda: cv.NamePrefix(path=["value"], prefix="a//b"),
    lambda: cv.NamePrefix(path=["value"], prefix="a b"),
    lambda: cv.NamePrefix(path=["value"], prefix='a"b'),
    lambda: cv.MaxLength(path=["value"], max=-1),
    lambda: cv.MaxLength(path=["value"], max=True),
    lambda: cv.MaxItems(path=["values"], max=1.5),
])
def test_invalid_parameter_is_rejected(factory):
    with pytest.raises(ValueError):
        factory()


def test_parameters_are_normalized():
    assert cv.EmailInDomain(path=["value"], domains=["FOO.com", "foo.com"]).domains == ["foo.com"]
    url = cv.UrlHostIn(path=["value"], hosts=["foo.com"], schemes=["HTTPS"], ports=[443, 443])
    assert url.schemes == ["https"]
    assert url.ports == [443]
    assert cv.PathBeneath(path=["value"], root="/data/").root == "/data"
    assert cv.PathBeneath(path=["value"], root="/").root == "/"


def test_ascii_domain_in_a_labels_is_accepted(token):
    restricted = restrict(token, [cv.EmailInDomain(path=["value"], domains=["xn--bcher-kva.de"])])
    assert is_allowed(restricted, {"value": "a@xn--bcher-kva.de"})
    assert not is_allowed(restricted, {"value": "a@bücher.de"})


# compiler version

def test_grant_block_carries_the_compiler_version():
    builder = cv.compile_grant_block([cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)],
                                     SCHEMA_BY_TOOL_DICT)
    assert f"lw:compiler({cv.COMPILER_VERSION});" in str(builder)


def _authorize_with_compiler_check(token, min_version=None):
    # the compiler check is a default of ts.authorize_call
    ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {}, SCHEMA,
                      min_compiler_version=min_version)


@pytest.fixture(scope="module")
def raw_token(root_key_pair):
    """Token granting the tool, without the compiler version fact."""
    return BiscuitBuilder("right({s}, {t});", {"s": SERVER_NAME, "t": TOOL_NAME}).build(
        root_key_pair.private_key)


def test_compiler_check(root_key_pair, raw_token):
    granted = cv.compile_grant_block([cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)],
                                     SCHEMA_BY_TOOL_DICT).build(root_key_pair.private_key)
    _authorize_with_compiler_check(granted)
    with pytest.raises(AuthorizationError):
        _authorize_with_compiler_check(granted, cv.COMPILER_VERSION + 1)
    # raw authority block without the fact
    with pytest.raises(AuthorizationError):
        _authorize_with_compiler_check(raw_token)


def test_compiler_fact_of_an_appended_block_does_not_count(raw_token):
    forged = raw_token.append(cv.compile_caveat_block(
        [cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)], SCHEMA_BY_TOOL_DICT))
    forged = forged.append(BlockBuilder("lw:compiler(99);"))
    with pytest.raises(AuthorizationError):
        _authorize_with_compiler_check(forged)


def test_compiler_check_is_recognized():
    assert ts.is_compiler_check(str(ts.get_compiler_check()))
    assert str(ts.get_compiler_check()) == (
        f"check if lw:compiler($v), $v >= {ts.MIN_COMPILER_VERSION}")
    assert not ts.is_compiler_check('check if lw:compiler($v), $v >= 1, "x"')


def test_resource_server_denies_tokens_without_compiler_version(raw_token):
    with pytest.raises(rs.CallDeniedError):
        rs.authorize_call(raw_token, SERVER_NAME, TOOL_NAME, {}, SCHEMA, "https://mcp.b.com/mcp")


def test_resource_server_lists_no_tool_for_tokens_without_compiler_version(
        raw_token, root_key_pair):
    resource_uri = "https://mcp.b.com/mcp"
    assert rs.get_listed_tool_set(raw_token, SERVER_NAME, {TOOL_NAME: SCHEMA}, resource_uri) == set()
    granted = cv.compile_grant_block([cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)],
                                     SCHEMA_BY_TOOL_DICT).build(root_key_pair.private_key)
    assert rs.get_listed_tool_set(granted, SERVER_NAME, {TOOL_NAME: SCHEMA}, resource_uri) == {
        TOOL_NAME}
