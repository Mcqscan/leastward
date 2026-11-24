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

    - every function wraps the core library, in Rust (`agentdiet._core`,
      the crate's `grammars` module); `matches` runs biscuit-auth's regex
      engine, the one `.matches()` runs in a check.

Usage tips:
    from agentdiet.caveats import grammars as gr

    pattern = gr.build_email_pattern(["foo.com"], include_subdomains=False)
    gr.matches(pattern, "alice@foo.com")          # True
    gr.parse_email_pattern(pattern)               # (["foo.com"], False)
"""

from agentdiet._core import (
    build_email_list_pattern,
    build_email_pattern,
    build_path_pattern,
    build_prefix_pattern,
    build_url_pattern,
    check_pattern,
    matches,
    normalize_default_scheme,
    normalize_domain,
    normalize_domain_list,
    normalize_port_list,
    normalize_prefix,
    normalize_root,
    normalize_scheme_list,
    parse_email_list_pattern,
    parse_email_pattern,
    parse_path_pattern,
    parse_prefix_pattern,
    parse_url_pattern,
)

__all__ = [
    "build_email_list_pattern",
    "build_email_pattern",
    "build_path_pattern",
    "build_prefix_pattern",
    "build_url_pattern",
    "check_pattern",
    "matches",
    "normalize_default_scheme",
    "normalize_domain",
    "normalize_domain_list",
    "normalize_port_list",
    "normalize_prefix",
    "normalize_root",
    "normalize_scheme_list",
    "parse_email_list_pattern",
    "parse_email_pattern",
    "parse_path_pattern",
    "parse_prefix_pattern",
    "parse_url_pattern",
]
