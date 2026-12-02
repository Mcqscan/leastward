"""
Intention:
    Property tests of the typed string grammars (section 5.5 of the
    profile), widening `test_grammars.py`: Biscuit's decision on the
    compiled pattern (Rust's `regex`), Python's `re.fullmatch` of the same
    pattern (`constraint.accepts`) and the reference predicates of
    `test_grammars.py` (written without regular expressions) agree on
    strings mutated with arbitrary Unicode; the parameters of a pattern
    read back from it.

Implementation details:
    - mutations: valid strings of `test_grammars.py` with characters
      inserted, replaced or appended from `strategies.edge_text` (line
      breaks of UAX #14, NUL, the Kelvin sign, fullwidth and other
      lookalike letters, non-BMP characters, any UTF-8 character).
    - parameters: domains, schemes, ports, roots and prefixes drawn from
      their grammars; `grammars.parse_*_pattern` of the built pattern gives
      the normalised parameters back.

Usage tips:
    uv run pytest tests/test_properties_grammars.py
"""

import string

from hypothesis import given
from hypothesis import strategies as st
from leastward.caveats import caveats as cv
from leastward.caveats import grammars as gr
from reference_grammars import (
    is_address,
    is_address_list,
    is_name_under_prefix,
    is_path_beneath,
    is_url,
)
from strategies import edge_text
from test_grammars import (
    DOMAIN_LIST,
    EMAIL_CONSTRAINT,
    EMAIL_LIST_CONSTRAINT,
    EMAIL_LIST_TOKEN,
    EMAIL_TOKEN,
    HOST_LIST,
    NAME_CONSTRAINT,
    NAME_TOKEN,
    PATH_CONSTRAINT,
    PATH_TOKEN,
    PREFIX,
    ROOT,
    SUBDOMAIN_CONSTRAINT,
    SUBDOMAIN_TOKEN,
    URL_CONSTRAINT,
    URL_PORT_CONSTRAINT,
    URL_PORT_TOKEN,
    URL_TOKEN,
    check_same_decision,
    valid_address,
    valid_name,
    valid_path,
    valid_plain_url,
    valid_url,
)


@st.composite
def mutated(draw, valid):
    """Draw a valid string with up to three edits from arbitrary Unicode."""
    text = draw(valid)
    for _ in range(draw(st.integers(0, 3))):
        position = draw(st.integers(0, len(text)))
        piece = draw(edge_text(max_size=2))
        removed = draw(st.integers(0, 1))
        text = text[:position] + piece + text[position + removed:]
    return text


@given(mutated(valid_address))
def test_email_decisions_agree_on_unicode(value):
    check_same_decision(EMAIL_TOKEN, EMAIL_CONSTRAINT, value,
                        is_address(value, DOMAIN_LIST, False))
    check_same_decision(SUBDOMAIN_TOKEN, SUBDOMAIN_CONSTRAINT, value,
                        is_address(value, DOMAIN_LIST, True))


@given(st.lists(mutated(valid_address), min_size=1, max_size=3),
       st.sampled_from([",", ", ", ",  ", ";"]))
def test_email_list_decisions_agree_on_unicode(address_list, separator):
    value = separator.join(address_list)
    check_same_decision(EMAIL_LIST_TOKEN, EMAIL_LIST_CONSTRAINT, value,
                        is_address_list(value, DOMAIN_LIST, False))


@given(mutated(valid_url))
def test_url_decisions_agree_on_unicode(value):
    check_same_decision(URL_TOKEN, URL_CONSTRAINT, value,
                        is_url(value, HOST_LIST, True, ["https"], None))


@given(mutated(valid_plain_url))
def test_url_with_ports_decisions_agree_on_unicode(value):
    check_same_decision(URL_PORT_TOKEN, URL_PORT_CONSTRAINT, value,
                        is_url(value, HOST_LIST, False, ["https", "http"], [443, 8443]))


@given(mutated(valid_path))
def test_path_decisions_agree_on_unicode(value):
    check_same_decision(PATH_TOKEN, PATH_CONSTRAINT, value, is_path_beneath(value, ROOT))


@given(mutated(valid_name))
def test_name_decisions_agree_on_unicode(value):
    check_same_decision(NAME_TOKEN, NAME_CONSTRAINT, value, is_name_under_prefix(value, PREFIX))


# parameters read back from their pattern

label = st.from_regex(r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,5}[a-zA-Z0-9])?", fullmatch=True)
domain = st.tuples(st.lists(label, max_size=2),
                   st.from_regex(r"[a-zA-Z][a-zA-Z0-9-]{0,4}[a-zA-Z0-9]", fullmatch=True)).map(
    lambda part: ".".join([*part[0], part[1]]))
domain_list = st.lists(domain, min_size=1, max_size=3)
scheme_list = st.lists(st.from_regex(r"[a-zA-Z][a-zA-Z0-9+.-]{0,5}", fullmatch=True),
                       min_size=1, max_size=3)
port_list = st.none() | st.lists(st.integers(1, 65535), min_size=1, max_size=3)
segment = st.text(alphabet=string.ascii_letters + string.digits + "._ -", min_size=1,
                  max_size=6).filter(lambda text: text not in (".", ".."))
root = st.lists(segment, max_size=3).map(lambda segment_list: "/" + "/".join(segment_list))
prefix = st.text(alphabet=string.ascii_letters + string.digits + "._/-", min_size=1,
                 max_size=8).filter(lambda text: ".." not in text and "//" not in text)


@given(domain_list, st.booleans())
def test_email_parameters_read_back(domains, include_subdomains):
    constraint = cv.EmailInDomain(path=["v"], domains=domains,
                                  include_subdomains=include_subdomains)
    pattern = gr.build_email_pattern(constraint.domains, include_subdomains)
    assert gr.parse_email_pattern(pattern) == (constraint.domains, include_subdomains)
    list_pattern = gr.build_email_list_pattern(constraint.domains, include_subdomains)
    assert gr.parse_email_list_pattern(list_pattern) == (constraint.domains,
                                                         include_subdomains)


@given(domain_list, st.booleans(), scheme_list, port_list, st.data())
def test_url_parameters_read_back(hosts, include_subdomains, schemes, ports, data):
    default_scheme = data.draw(st.none() | st.sampled_from(schemes))
    constraint = cv.UrlHostIn(path=["v"], hosts=hosts, include_subdomains=include_subdomains,
                              schemes=schemes, ports=ports,
                              default_scheme=default_scheme)
    pattern = gr.build_url_pattern(constraint.hosts, include_subdomains,
                                   constraint.schemes, constraint.ports,
                                   default_scheme is not None)
    assert gr.parse_url_pattern(pattern) == (constraint.hosts, include_subdomains,
                                             constraint.schemes, constraint.ports,
                                             constraint.default_scheme)
    assert constraint.default_scheme in (None, constraint.schemes[0])


@given(root)
def test_root_reads_back(value):
    constraint = cv.PathBeneath(path=["v"], root=value)
    assert gr.parse_path_pattern(gr.build_path_pattern(constraint.root)) == constraint.root


@given(prefix)
def test_prefix_reads_back(value):
    constraint = cv.NamePrefix(path=["v"], prefix=value)
    assert gr.parse_prefix_pattern(gr.build_prefix_pattern(constraint.prefix)) == \
        constraint.prefix
