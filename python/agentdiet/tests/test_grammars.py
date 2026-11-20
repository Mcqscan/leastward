"""
Intention:
    Property-based tests of the strict grammars behind the typed string
    constraints (`agentdiet.caveats.grammars`, used by `caveats`):
    - differential: for generated strings, the decision of the compiled
      Datalog check (Biscuit's Rust regex) equals a reference predicate of
      the same grammar written by hand in Python, without regular
      expressions, and equals the constraint's own Python predicate
      (`accepts`, used in refusal messages);
    - parser agreement: every accepted string means the same to real
      parsers: `email.utils.getaddresses` and `email.headerregistry` find
      exactly the accepted addresses, all in an allowed domain;
      `urllib.parse.urlsplit` and a WHATWG parser (`ada_url`) find the same
      allowed host and port and no user info (a URL without a scheme,
      once its default scheme is added); `posixpath.normpath` leaves
      an accepted path unchanged and under the root;
    - pattern parsers: `parse_*_pattern` reads back the parameters of every
      pattern `build_*_pattern` writes, and nothing else;
    - `check_pattern` refuses an invalid pattern and a sample it does not
      match; `normalize_domain` accepts and refuses as documented.

Implementation details:
    - strategies mix structured strings (near-valid: an address, a URL, a
      path, built from pieces) with free text over an alphabet of the
      characters the grammars care about (separators, `@`, `%`, `\\`,
      controls, confusables), so both sides of each grammar are explored.
    - one token per constraint, built once per test; each example is one
      real authorization (`ts.authorize_call`).
    - reference predicates lower ASCII letters only: `str.lower()` would
      fold the Kelvin sign to `k`.
    - 300 examples per property in the normal run, the long profile's
      count in the long run (`conftest.py`).
    - needs the dev dependencies `hypothesis` and `ada-url`.

Usage tips:
    uv run pytest tests/test_grammars.py
    uv run pytest tests/test_grammars.py --hypothesis-show-statistics
"""

import email.policy
import posixpath
import string
from email import message_from_string
from email.headerregistry import Address
from email.utils import getaddresses
from urllib.parse import urlsplit

import ada_url
import pytest
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import grammars as gr
from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import AuthorizationError, BiscuitBuilder, KeyPair
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

SERVER_NAME = "s"
TOOL_NAME = "t"
SCHEMA = {"type": "object", "properties": {"value": {"type": "string"}}}

LOCAL_CHARACTER_SET = set(string.ascii_letters + string.digits + "_+-")
LABEL_CHARACTER_SET = set(string.ascii_letters + string.digits + "-")
PATH_CHARACTER_SET = set(string.ascii_letters + string.digits + "._ -")
NAME_CHARACTER_SET = set(string.ascii_letters + string.digits + "._/-")
URL_REST_CHARACTER_SET = {chr(code) for code in range(0x21, 0x7f)}
DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443, "ws": 80, "wss": 443}

DOMAIN_LIST = ["foo.com", "bar.org"]
HOST_LIST = ["foo.com"]
ROOT = "/data/alice"
PREFIX = "agent/"

# 300 examples in the normal run, the long profile's count in the long run
EXAMPLE_SETTINGS = settings(max_examples=max(300, settings.default.max_examples), deadline=None,
                            suppress_health_check=[HealthCheck.too_slow])

_key_pair = KeyPair()


def make_token(constraint):
    policy = cv.ToolPolicy(SERVER_NAME, TOOL_NAME, [constraint])
    builder = BiscuitBuilder(f"right({{s}}, {{t}}); ad:compiler({cv.COMPILER_VERSION});",
                             {"s": SERVER_NAME, "t": TOOL_NAME})
    token = builder.build(_key_pair.private_key)
    return token.append(cv.compile_caveat_block([policy], {(SERVER_NAME, TOOL_NAME): SCHEMA}))


def is_allowed(token, value):
    try:
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {"value": value}, SCHEMA)
    except AuthorizationError:
        return False
    return True


# reference predicates, written without regular expressions

def lower_ascii(text):
    return "".join(character.lower() if character.isascii() else character
                   for character in text)


def is_label(label):
    return (bool(label) and set(label) <= LABEL_CHARACTER_SET
            and not label.startswith("-") and not label.endswith("-"))


def is_allowed_domain(domain, domain_list, include_subdomains):
    lowered = lower_ascii(domain)
    if lowered in domain_list:
        return True
    if not include_subdomains:
        return False
    for allowed in domain_list:
        if lowered.endswith("." + allowed):
            subdomain = domain[:-len(allowed) - 1]
            if all(is_label(label) for label in subdomain.split(".")):
                return True
    return False


def is_address(value, domain_list, include_subdomains):
    if value.count("@") != 1:
        return False
    local, domain = value.split("@")
    atom_list = local.split(".")
    if not all(atom and set(atom) <= LOCAL_CHARACTER_SET for atom in atom_list):
        return False
    return is_allowed_domain(domain, domain_list, include_subdomains)


def is_address_list(value, domain_list, include_subdomains):
    item_list = value.split(",")
    for index, item in enumerate(item_list):
        if index and item.startswith(" "):
            item = item[1:]
        if not is_address(item, domain_list, include_subdomains):
            return False
    return True


def is_url(value, host_list, include_subdomains, scheme_list, port_list,
           default_scheme=None):
    scheme, separator, rest = value.partition("://")
    is_scheme = separator and lower_ascii(scheme) in scheme_list
    if is_scheme and is_url_rest(rest, host_list, include_subdomains, scheme_list, port_list):
        return True
    # without a scheme, the whole value is read as host, port and rest
    return default_scheme is not None and is_url_rest(value, host_list, include_subdomains,
                                                      scheme_list, port_list)


def is_url_rest(rest, host_list, include_subdomains, scheme_list, port_list):
    end = len(rest)
    for delimiter in ":/?#":
        position = rest.find(delimiter)
        if position != -1:
            end = min(end, position)
    host, after = rest[:end], rest[end:]
    if not is_allowed_domain(host, host_list, include_subdomains):
        return False

    if after.startswith(":"):
        end = len(after)
        for delimiter in "/?#":
            position = after.find(delimiter)
            if position != -1:
                end = min(end, position)
        port_text, after = after[1:end], after[end:]
        is_port = (bool(port_text) and set(port_text) <= set(string.digits)
                   and not port_text.startswith("0"))
        if not is_port or (port_list is not None and int(port_text) not in port_list):
            return False
    elif port_list is not None and not all(DEFAULT_PORT_BY_SCHEME.get(scheme) in port_list
                                           for scheme in scheme_list):
        return False

    return set(after) <= URL_REST_CHARACTER_SET


def is_path_beneath(value, root):
    if value == root:
        return True
    head = "/" if root == "/" else root + "/"
    if not value.startswith(head):
        return False
    segment_list = value[len(head):].split("/")
    return all(segment not in ("", ".", "..") and set(segment) <= PATH_CHARACTER_SET
               for segment in segment_list)


def is_name_under_prefix(value, prefix):
    return (value.startswith(prefix) and set(value) <= NAME_CHARACTER_SET
            and ".." not in value and "//" not in value and not value.endswith(".lock"))


# strategies

NOISE_ALPHABET = (string.ascii_letters + string.digits + "._+-@,;: /?#\\%[]<>\"'()"
                  + "\t\r\n\x00" + "Kı＠оé")
noise = st.text(alphabet=NOISE_ALPHABET, max_size=40)
local_atom = st.text(alphabet=string.ascii_letters + string.digits + "_+-", min_size=1,
                     max_size=6)
local_part = st.lists(local_atom, min_size=1, max_size=3).map(".".join)
label = st.from_regex(r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,4}[a-zA-Z0-9])?", fullmatch=True)
known_domain = st.sampled_from(["foo.com", "FOO.com", "bar.org", "foo.com.", "evilfoo.com",
                                "foo.com.evil.com", "fоo.com", "Koo.com"])
domain = st.one_of(
    known_domain,
    st.tuples(st.lists(label, max_size=2), known_domain).map(
        lambda pair: ".".join([*pair[0], pair[1]])),
    noise,
)
address = st.one_of(st.tuples(local_part, domain).map("@".join), noise)
address_list = st.one_of(
    st.lists(st.tuples(address, st.sampled_from([",", ", ", ",  ", ";", ""])),
             min_size=1, max_size=3).map(
        lambda pair_list: "".join(item + separator for item, separator in pair_list)
        .rstrip(",; ")),
    st.lists(address, min_size=1, max_size=3).map(", ".join),
)
url = st.one_of(
    st.tuples(st.sampled_from(["https", "HTTPS", "http", "ftp", "https:", ""]), domain,
              st.sampled_from(["", ":443", ":8443", ":0443", ":", ":x"]),
              st.sampled_from(["", "/", "/a?b#c", "?q", "#f", "/a b", "\\x", "@evil.com",
                               "/é"])).map(
        lambda part: f"{part[0]}://{part[1]}{part[2]}{part[3]}"),
    noise,
)
path_segment = st.one_of(
    st.sampled_from(["", ".", "..", "...", ".x", "..x", "a b", "x\\y", "%2e", "café"]),
    st.text(alphabet=string.ascii_letters + string.digits + "._ -", min_size=1, max_size=5),
)
path = st.one_of(
    st.tuples(st.sampled_from([ROOT, ROOT + "_evil", "/data", "data/alice", "/DATA/alice"]),
              st.lists(path_segment, max_size=3)).map(
        lambda pair: "/".join([pair[0], *pair[1]])),
    noise,
)
name = st.one_of(
    st.tuples(st.sampled_from([PREFIX, "Agent/", "main", ""]),
              st.text(alphabet=string.ascii_letters + string.digits + "._/-~^: ",
                      max_size=10),
              st.sampled_from(["", ".lock", "/..", "//"])).map("".join),
    noise,
)


valid_address = st.tuples(local_part, st.lists(label, max_size=2),
                          st.sampled_from(["foo.com", "FOO.COM", "bar.org"])).map(
    lambda part: f"{part[0]}@{'.'.join([*part[1], part[2]])}")
valid_url = st.tuples(
    st.sampled_from(["https", "HTTPS"]), st.lists(label, max_size=2),
    st.sampled_from(["foo.com", "Foo.Com"]), st.sampled_from(["", ":443", ":8443", ":1"]),
    st.sampled_from(["", "/", "/a/b", "?x=1", "#top", "/a?b=c#d", "/%41", "/a\\b", "/@x",
                     "/a:b@c"])).map(
    lambda part: f"{part[0]}://{'.'.join([*part[1], part[2]])}{part[3]}{part[4]}")
valid_path = st.lists(
    st.text(alphabet=string.ascii_letters + string.digits + "._ -", min_size=1, max_size=6)
    .filter(lambda segment: segment not in (".", "..")), max_size=4).map(
    lambda segment_list: "/".join([ROOT, *segment_list]))

valid_plain_url = st.tuples(
    st.sampled_from(["https", "http", "HTTP"]), st.sampled_from(["foo.com", "FOO.com"]),
    st.sampled_from(["", ":443", ":8443", ":80"]),
    st.sampled_from(["", "/", "/a?b#c"])).map(
    lambda part: f"{part[0]}://{part[1]}{part[2]}{part[3]}")
# without a scheme, as tools read with a default scheme
valid_schemeless_url = st.tuples(
    st.lists(label, max_size=2), st.sampled_from(["foo.com", "Foo.Com"]),
    st.sampled_from(["", ":443", ":8443", ":80"]),
    st.sampled_from(["", "/", "/a/b", "?x=1", "#top", "/a?b=c#d", "/x://y", "/@x"])).map(
    lambda part: f"{'.'.join([*part[0], part[1]])}{part[2]}{part[3]}")
schemeless_url = st.one_of(
    st.tuples(st.sampled_from(["", "//", "http:", "https:", "ftp://", ":", "@"]), domain,
              st.sampled_from(["", ":443", ":8443", ":", ":x", ":0443"]),
              st.sampled_from(["", "/", "/a?b#c", "?q", "/a b", "\\x", "@evil.com"])).map(
        "".join),
    noise,
)
valid_name = st.text(alphabet=string.ascii_letters + string.digits + "._/-",
                     max_size=10).map(lambda rest: PREFIX + rest)


# differential

EMAIL_CONSTRAINT = cv.EmailInDomain(["value"], DOMAIN_LIST)
EMAIL_TOKEN = make_token(EMAIL_CONSTRAINT)
SUBDOMAIN_CONSTRAINT = cv.EmailInDomain(["value"], DOMAIN_LIST, include_subdomains=True)
SUBDOMAIN_TOKEN = make_token(SUBDOMAIN_CONSTRAINT)
EMAIL_LIST_CONSTRAINT = cv.EmailListInDomain(["value"], DOMAIN_LIST)
EMAIL_LIST_TOKEN = make_token(EMAIL_LIST_CONSTRAINT)
URL_CONSTRAINT = cv.UrlHostIn(["value"], HOST_LIST, include_subdomains=True)
URL_TOKEN = make_token(URL_CONSTRAINT)
URL_PORT_CONSTRAINT = cv.UrlHostIn(["value"], HOST_LIST, scheme_list=("https", "http"),
                                   port_list=[443, 8443])
URL_PORT_TOKEN = make_token(URL_PORT_CONSTRAINT)
URL_DEFAULT_SCHEME_CONSTRAINT = cv.UrlHostIn(["value"], HOST_LIST, include_subdomains=True,
                                             scheme_list=("https", "http"),
                                             port_list=[443, 8443, 80], default_scheme="http")
URL_DEFAULT_SCHEME_TOKEN = make_token(URL_DEFAULT_SCHEME_CONSTRAINT)
PATH_CONSTRAINT = cv.PathBeneath(["value"], ROOT)
PATH_TOKEN = make_token(PATH_CONSTRAINT)
NAME_CONSTRAINT = cv.NamePrefix(["value"], PREFIX)
NAME_TOKEN = make_token(NAME_CONSTRAINT)


def check_same_decision(token, constraint, value, expected):
    assert is_allowed(token, value) is expected, value
    assert constraint.accepts(value) is expected, value


@EXAMPLE_SETTINGS
@given(st.one_of(valid_address, address))
def test_email_decision_matches_reference(value):
    check_same_decision(EMAIL_TOKEN, EMAIL_CONSTRAINT, value,
                        is_address(value, DOMAIN_LIST, False))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_address, address))
def test_email_with_subdomains_decision_matches_reference(value):
    check_same_decision(SUBDOMAIN_TOKEN, SUBDOMAIN_CONSTRAINT, value,
                        is_address(value, DOMAIN_LIST, True))


@EXAMPLE_SETTINGS
@given(address_list)
def test_email_list_decision_matches_reference(value):
    check_same_decision(EMAIL_LIST_TOKEN, EMAIL_LIST_CONSTRAINT, value,
                        is_address_list(value, DOMAIN_LIST, False))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_url, url))
def test_url_decision_matches_reference(value):
    check_same_decision(URL_TOKEN, URL_CONSTRAINT, value,
                        is_url(value, HOST_LIST, True, ["https"], None))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_plain_url, url))
def test_url_with_ports_decision_matches_reference(value):
    check_same_decision(URL_PORT_TOKEN, URL_PORT_CONSTRAINT, value,
                        is_url(value, HOST_LIST, False, ["https", "http"], [443, 8443]))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_schemeless_url, schemeless_url, valid_plain_url, url))
def test_url_with_default_scheme_decision_matches_reference(value):
    check_same_decision(URL_DEFAULT_SCHEME_TOKEN, URL_DEFAULT_SCHEME_CONSTRAINT, value,
                        is_url(value, HOST_LIST, True, ["http", "https"], [443, 8443, 80],
                               default_scheme="http"))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_schemeless_url, schemeless_url))
def test_url_without_default_scheme_refuses_schemeless(value):
    check_same_decision(URL_PORT_TOKEN, URL_PORT_CONSTRAINT, value,
                        is_url(value, HOST_LIST, False, ["https", "http"], [443, 8443]))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_path, path))
def test_path_decision_matches_reference(value):
    check_same_decision(PATH_TOKEN, PATH_CONSTRAINT, value, is_path_beneath(value, ROOT))


@EXAMPLE_SETTINGS
@given(st.one_of(valid_name, name))
def test_name_decision_matches_reference(value):
    check_same_decision(NAME_TOKEN, NAME_CONSTRAINT, value,
                        is_name_under_prefix(value, PREFIX))


# parser agreement, on accepted strings

def get_header_address_list(value):
    message = message_from_string(f"To: {value}\n\n", policy=email.policy.default)
    return [(item.username, item.domain) for item in message["to"].addresses]


def check_address_agreement(value, address_list):
    """Every parser finds exactly address_list, without display names."""
    parsed_list = getaddresses([value])
    assert parsed_list == [("", item) for item in address_list], value
    expected_pair_list = []
    for item in address_list:
        local, domain_part = item.split("@")
        parsed = Address(addr_spec=item)
        assert (parsed.username, parsed.domain) == (local, domain_part)
        assert parsed.display_name == ""
        assert is_allowed_domain(parsed.domain, DOMAIN_LIST, True)
        expected_pair_list.append((local, domain_part))
    assert get_header_address_list(value) == expected_pair_list, value


@EXAMPLE_SETTINGS
@given(valid_address)
def test_accepted_address_means_the_same_to_mail_parsers(value):
    assert SUBDOMAIN_CONSTRAINT.accepts(value)
    check_address_agreement(value, [value])


@EXAMPLE_SETTINGS
@given(st.lists(valid_address, min_size=1, max_size=4), st.sampled_from([",", ", "]))
def test_accepted_address_list_means_the_same_to_mail_parsers(address_list, separator):
    value = separator.join(address_list)
    constraint = cv.EmailListInDomain(["value"], DOMAIN_LIST, include_subdomains=True)
    assert constraint.accepts(value)
    check_address_agreement(value, address_list)


@EXAMPLE_SETTINGS
@given(valid_url)
def test_accepted_url_means_the_same_to_url_parsers(value):
    assert URL_CONSTRAINT.accepts(value)
    split = urlsplit(value)
    whatwg = ada_url.URL(value)
    assert split.username is None and split.password is None
    assert whatwg.username == "" and whatwg.password == ""
    assert split.hostname == whatwg.hostname
    assert is_allowed_domain(whatwg.hostname, HOST_LIST, True)
    # WHATWG leaves out a default port
    split_port = split.port if split.port != 443 else None
    whatwg_port = int(whatwg.port) if whatwg.port else None
    assert split_port == whatwg_port


@EXAMPLE_SETTINGS
@given(valid_schemeless_url)
def test_accepted_schemeless_url_means_the_same_with_its_default_scheme(value):
    assert URL_DEFAULT_SCHEME_CONSTRAINT.accepts(value)
    assert "://" not in value.split("/", 1)[0]
    url = "http://" + value
    split = urlsplit(url)
    whatwg = ada_url.URL(url)
    assert split.username is None and whatwg.username == ""
    assert split.hostname == whatwg.hostname
    assert is_allowed_domain(whatwg.hostname, HOST_LIST, True)


@EXAMPLE_SETTINGS
@given(valid_path)
def test_accepted_path_means_the_same_to_posixpath(value):
    assert PATH_CONSTRAINT.accepts(value)
    assert posixpath.normpath(value) == value
    assert posixpath.commonpath([ROOT, value]) == ROOT


@pytest.mark.parametrize("value", [
    "a@foo.com", "a.b+c_d-e@eu.foo.com", "a@x-y.foo.com",
])
def test_corpus_addresses_mean_the_same_to_mail_parsers(value):
    check_address_agreement(value, [value])


# pattern parsers

ascii_domain = st.lists(
    st.from_regex(r"[a-z0-9]([a-z0-9-]{0,5}[a-z0-9])?", fullmatch=True), max_size=3).flatmap(
    lambda label_list: st.from_regex(r"[a-z][a-z0-9]{0,5}", fullmatch=True).map(
        lambda last: ".".join([*label_list, last])))
domain_list = st.lists(ascii_domain, min_size=1, max_size=3, unique=True)


@EXAMPLE_SETTINGS
@given(domain_list, st.booleans())
def test_email_patterns_parse_back(domain_list_value, include_subdomains):
    pattern = gr.build_email_pattern(domain_list_value, include_subdomains)
    assert gr.parse_email_pattern(pattern) == (domain_list_value, include_subdomains)
    assert gr.parse_email_list_pattern(pattern) is None
    list_pattern = gr.build_email_list_pattern(domain_list_value, include_subdomains)
    assert gr.parse_email_list_pattern(list_pattern) == (domain_list_value, include_subdomains)
    assert gr.parse_email_pattern(list_pattern) is None


@EXAMPLE_SETTINGS
@given(domain_list, st.booleans(),
       st.lists(st.sampled_from(["https", "http", "wss", "git+ssh"]), min_size=1, max_size=3,
                unique=True),
       st.one_of(st.none(), st.lists(st.integers(1, 65535), min_size=1, max_size=3,
                                     unique=True)),
       st.booleans())
def test_url_patterns_parse_back(host_list, include_subdomains, scheme_list, port_list,
                                 optional_scheme):
    pattern = gr.build_url_pattern(host_list, include_subdomains, scheme_list, port_list,
                                   optional_scheme)
    default_scheme = scheme_list[0] if optional_scheme else None
    assert gr.parse_url_pattern(pattern) == (host_list, include_subdomains, scheme_list,
                                             port_list, default_scheme)
    assert gr.parse_email_pattern(pattern) is None
    assert gr.parse_path_pattern(pattern) is None


@EXAMPLE_SETTINGS
@given(st.lists(st.text(alphabet=string.ascii_letters + string.digits + "._ -", min_size=1,
                        max_size=6).filter(lambda segment: segment not in (".", "..")),
                max_size=3))
def test_path_patterns_parse_back(segment_list):
    root = gr.normalize_root("/" + "/".join(segment_list))
    pattern = gr.build_path_pattern(root)
    assert gr.parse_path_pattern(pattern) == root
    assert gr.parse_url_pattern(pattern) is None


@EXAMPLE_SETTINGS
@given(st.text(alphabet=string.ascii_letters + string.digits + "._/-", min_size=1,
               max_size=10).filter(lambda prefix: ".." not in prefix and "//" not in prefix))
def test_prefix_patterns_parse_back(prefix):
    pattern = gr.build_prefix_pattern(prefix)
    assert gr.parse_prefix_pattern(pattern) == prefix


@pytest.mark.parametrize("pattern", [
    "^.*$", "^a@(?:foo)$", "^[A-Za-z0-9_+-]+@(?:foo\\.com)$", "(", "",
    "^(?:[Hh][Tt][Tt][Pp][Ss])://(?:.*)(?::[1-9][0-9]*)?(?:[/?#][!-~]*)?$",
    "^/data/../x(?:/x)*$",
])
def test_foreign_patterns_are_not_parsed(pattern):
    assert gr.parse_email_pattern(pattern) is None
    assert gr.parse_email_list_pattern(pattern) is None
    assert gr.parse_url_pattern(pattern) is None
    assert gr.parse_path_pattern(pattern) is None
    assert gr.parse_prefix_pattern(pattern) is None


# self-test and normalization

@pytest.mark.parametrize(("pattern", "sample"), [
    ("(", "a"),
    ("^(?=a)a$", "a"),
    ("^a$", "b"),
    ("^a$", "a\n"),
])
def test_check_pattern_refuses(pattern, sample):
    with pytest.raises(ValueError):
        gr.check_pattern(pattern, sample)


def test_check_pattern_accepts():
    gr.check_pattern("^a+$", "aaa")


@pytest.mark.parametrize(("domain", "expected"), [
    ("Foo.COM", "foo.com"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("localhost", "localhost"),
    ("a-b.c1", "a-b.c1"),
])
def test_normalize_domain(domain, expected):
    assert gr.normalize_domain(domain) == expected


@pytest.mark.parametrize("domain", [
    "", "bücher.de", "foo.com.", ".foo.com", "foo..com", "-a.com", "a-.com", "a_b.com",
    "1.2.3.4", "foo.1com", "0x7f000001", "a" * 64 + ".com", ("a" * 60 + ".") * 5 + "com",
    "foo.com/x", "foo.com:443", "foo com", None, 5,
])
def test_normalize_domain_refuses(domain):
    with pytest.raises(ValueError):
        gr.normalize_domain(domain)
