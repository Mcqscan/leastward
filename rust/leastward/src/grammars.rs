//! Strict grammars of the typed string constraints (section 5.5): one bare
//! email address in a domain, a comma-separated list of such addresses, a
//! URL on a host, an absolute POSIX path beneath a root, a name under a
//! prefix. Their parameters are validated, the regular expressions that
//! Biscuit's `.matches()` evaluates are built from them, checked against
//! Biscuit before use, and read back from a pattern (for the decompiler).
//!
//! Patterns are written for the `regex` crate, which Biscuit uses: anchored
//! `^...$`; ASCII classes only (`[0-9]`, never `\d`); no `(?i)` (Unicode
//! case folding makes the Kelvin sign match `k`), letters written as
//! `[Kk]`; no lookaround and no counted repetition; only characters
//! validated beforehand reach a pattern, so escaping is limited to `.` and
//! `+`.
//!
//! Domains are ASCII only, international ones in A-labels (`xn--...`):
//! lowered and checked as LDH labels (1 to 63 bytes, 253 in total), the last
//! one starting with a letter (WHATWG URL parsers read a numeric last label
//! as an IPv4 address), no trailing dot.

use std::sync::LazyLock;
use std::time::Duration;

use biscuit_auth::builder::{Check, Fact, Policy, Term};
use biscuit_auth::{AuthorizerBuilder, AuthorizerLimits};
use regex::Regex;

use crate::errors::{PolicyCode, PolicyError};
use crate::projection::{python_list_repr, python_str_repr};

const SUBDOMAINS: &str = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)*";
// dot-atom of RFC 5322, without the characters mail parsers disagree on
const LOCAL_PART: &str = r"[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*";
const LIST_SEPARATOR: &str = ", ?";
const ANY_PORT: &str = "(?::[1-9][0-9]*)?";
// after the host: path, query or fragment, printable ASCII without spaces
const URL_REST: &str = "(?:[/?#][!-~]*)?";
// any segment but `.` and `..`, written without lookaround
const PATH_SEGMENT: &str =
    r"(?:[A-Za-z0-9_ -][A-Za-z0-9._ -]*|\.[A-Za-z0-9_ -][A-Za-z0-9._ -]*|\.\.[A-Za-z0-9._ -]+)";
const NAME_REST: &str = "[A-Za-z0-9._/-]*";

// the self-test runs one regex: generous, so a loaded host does not fail it
const CHECK_MAX_TIME: Duration = Duration::from_millis(200);

fn full(pattern: &str) -> Regex {
    Regex::new(&format!("^(?:{pattern})$")).expect("a valid pattern")
}

static DOMAIN_LABEL: LazyLock<Regex> = LazyLock::new(|| full("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"));
static SCHEME: LazyLock<Regex> = LazyLock::new(|| full("[a-z][a-z0-9+.-]*"));
static PATH_SEGMENT_PATTERN: LazyLock<Regex> = LazyLock::new(|| full(PATH_SEGMENT));
static NAME: LazyLock<Regex> = LazyLock::new(|| full("[A-Za-z0-9._/-]+"));
static CASED_LETTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([A-Z])([a-z])\]").expect("a valid pattern"));
static EMAIL_PARSE: LazyLock<Regex> = LazyLock::new(|| {
    full(&format!(
        r"{}(?P<subdomains>{})?\(\?:(?P<domains>[^()]+)\)\$",
        regex::escape(&format!("^{LOCAL_PART}@")),
        regex::escape(SUBDOMAINS)
    ))
});
static URL_PARSE: LazyLock<Regex> = LazyLock::new(|| {
    full(&format!(
        r"\^(?:\(\?:(?P<schemes>[^()]+)\)://|\(\?:\(\?:(?P<optional_schemes>[^()]+)\)://\)\?)(?P<subdomains>{})?\(\?:(?P<hosts>[^()]+)\)(?:{}|\(\?::\(\?:(?P<optional_ports>[0-9|]+)\)\)\?|:\(\?:(?P<required_ports>[0-9|]+)\)){}\$",
        regex::escape(SUBDOMAINS),
        regex::escape(ANY_PORT),
        regex::escape(URL_REST)
    ))
});
static PATH_PARSE: LazyLock<Regex> = LazyLock::new(|| {
    full(&format!(
        r"\^(?P<root>/.+){}\$",
        regex::escape(&format!("(?:/{PATH_SEGMENT})*"))
    ))
});
static PREFIX_PARSE: LazyLock<Regex> =
    LazyLock::new(|| full(&format!(r"\^(?P<prefix>.+){}\$", regex::escape(NAME_REST))));

fn grammar_error(message: String) -> PolicyError {
    PolicyError::new(PolicyCode::ParameterGrammar, message)
}

/// An ASCII domain in lower case (see the module documentation).
pub fn normalize_domain(domain: &str) -> Result<String, PolicyError> {
    if domain.is_empty() {
        return Err(grammar_error(format!(
            "domain must be a non-empty string: {}",
            python_str_repr(domain)
        )));
    }
    if !domain.is_ascii() {
        return Err(grammar_error(format!(
            "domain must be ASCII; give international domains in A-labels (xn--...): {}",
            python_str_repr(domain)
        )));
    }
    let ascii_domain = domain.to_ascii_lowercase();
    let label_list: Vec<&str> = ascii_domain.split('.').collect();
    let is_valid = ascii_domain.len() <= 253
        && label_list
            .iter()
            .all(|label| label.len() <= 63 && DOMAIN_LABEL.is_match(label))
        && label_list
            .last()
            .and_then(|label| label.chars().next())
            .is_some_and(|first| first.is_ascii_alphabetic());
    if !is_valid {
        return Err(grammar_error(format!(
            "invalid domain {}: expected LDH labels, the last one starting with a letter",
            python_str_repr(domain)
        )));
    }
    Ok(ascii_domain)
}

/// Domains normalized, without duplicates, in their first order.
pub fn normalize_domain_list(domain_list: &[String]) -> Result<Vec<String>, PolicyError> {
    if domain_list.is_empty() {
        return Err(grammar_error(
            "expected a non-empty list of domains".to_owned(),
        ));
    }
    let mut result = Vec::new();
    for domain in domain_list {
        let domain = normalize_domain(domain)?;
        if !result.contains(&domain) {
            result.push(domain);
        }
    }
    Ok(result)
}

/// URL schemes in lower case, without duplicates.
pub fn normalize_scheme_list(scheme_list: &[String]) -> Result<Vec<String>, PolicyError> {
    if scheme_list.is_empty() {
        return Err(grammar_error(
            "expected a non-empty list of schemes".to_owned(),
        ));
    }
    let mut result = Vec::new();
    for scheme in scheme_list {
        // Python's `str.lower()`: Unicode lower case (the Kelvin sign is `k`)
        let lowered = scheme.to_lowercase();
        if !SCHEME.is_match(&lowered) {
            return Err(grammar_error(format!(
                "invalid URL scheme: {}",
                python_str_repr(scheme)
            )));
        }
        if !result.contains(&lowered) {
            result.push(lowered);
        }
    }
    Ok(result)
}

/// The default scheme in lower case; it must be one of `scheme_list`,
/// already normalized.
pub fn normalize_default_scheme(
    default_scheme: Option<&str>,
    scheme_list: &[String],
) -> Result<Option<String>, PolicyError> {
    let Some(default_scheme) = default_scheme else {
        return Ok(None);
    };
    let lowered = default_scheme.to_lowercase();
    if !scheme_list.contains(&lowered) {
        return Err(grammar_error(format!(
            "the default scheme must be one of the schemes {}: {}",
            python_list_repr(scheme_list.iter().map(|scheme| python_str_repr(scheme))),
            python_str_repr(default_scheme)
        )));
    }
    Ok(Some(lowered))
}

/// Ports from 1 to 65535, without duplicates.
pub fn normalize_port_list(port_list: Option<&[i128]>) -> Result<Option<Vec<u16>>, PolicyError> {
    let Some(port_list) = port_list else {
        return Ok(None);
    };
    if port_list.is_empty() {
        return Err(grammar_error(
            "expected a non-empty list of ports".to_owned(),
        ));
    }
    let mut result = Vec::new();
    for &port in port_list {
        let port = u16::try_from(port)
            .ok()
            .filter(|&port| port >= 1)
            .ok_or_else(|| grammar_error(format!("invalid port: {port}")))?;
        if !result.contains(&port) {
            result.push(port);
        }
    }
    Ok(Some(result))
}

/// An absolute POSIX root without its trailing slash: every segment in the
/// charset of `path_beneath`, neither `.` nor `..`; `/` alone is accepted.
pub fn normalize_root(root: &str) -> Result<String, PolicyError> {
    if !root.starts_with('/') {
        return Err(grammar_error(format!(
            "root must be an absolute POSIX path: {}",
            python_str_repr(root)
        )));
    }
    if root == "/" {
        return Ok(root.to_owned());
    }
    let root = root.strip_suffix('/').unwrap_or(root);
    for segment in root[1..].split('/') {
        if !PATH_SEGMENT_PATTERN.is_match(segment) {
            return Err(grammar_error(format!(
                "invalid root segment {} in {}",
                python_str_repr(segment),
                python_str_repr(root)
            )));
        }
    }
    Ok(root.to_owned())
}

/// A name prefix: letters, digits, `.`, `_`, `/` and `-`, without `..` or
/// `//`.
pub fn normalize_prefix(prefix: &str) -> Result<String, PolicyError> {
    if !NAME.is_match(prefix) || prefix.contains("..") || prefix.contains("//") {
        return Err(grammar_error(format!(
            "invalid name prefix: {}",
            python_str_repr(prefix)
        )));
    }
    Ok(prefix.to_owned())
}

/// The pattern of one bare address in one of the domains.
pub fn build_email_pattern(domain_list: &[String], include_subdomains: bool) -> String {
    format!("^{}$", address_pattern(domain_list, include_subdomains))
}

/// The pattern of addresses in the domains, separated by `,` and one space
/// at most.
pub fn build_email_list_pattern(domain_list: &[String], include_subdomains: bool) -> String {
    let address = address_pattern(domain_list, include_subdomains);
    format!("^{address}(?:{LIST_SEPARATOR}{address})*$")
}

/// The pattern of a URL on one of the hosts. With ports, the port may be
/// left out only when the default port of every scheme is listed. With
/// `optional_scheme`, `scheme://` may be left out.
pub fn build_url_pattern(
    host_list: &[String],
    include_subdomains: bool,
    scheme_list: &[String],
    port_list: Option<&[u16]>,
    optional_scheme: bool,
) -> String {
    let scheme_part = scheme_list
        .iter()
        .map(|scheme| case_insensitive(scheme))
        .collect::<Vec<_>>()
        .join("|");
    let mut scheme_part = format!("(?:{scheme_part})://");
    if optional_scheme {
        scheme_part = format!("(?:{scheme_part})?");
    }
    let host_part = host_list
        .iter()
        .map(|host| case_insensitive(host))
        .collect::<Vec<_>>()
        .join("|");
    let subdomain_part = if include_subdomains { SUBDOMAINS } else { "" };
    format!(
        "^{scheme_part}{subdomain_part}(?:{host_part}){}{URL_REST}$",
        port_pattern(scheme_list, port_list)
    )
}

/// The pattern of the root itself or a path beneath it.
pub fn build_path_pattern(root: &str) -> String {
    if root == "/" {
        return format!("^/(?:{PATH_SEGMENT}(?:/{PATH_SEGMENT})*)?$");
    }
    format!("^{}(?:/{PATH_SEGMENT})*$", literal(root))
}

/// The pattern of the prefix followed by name characters; `..`, `//` and
/// a `.lock` suffix are refused by separate conditions.
pub fn build_prefix_pattern(prefix: &str) -> String {
    format!("^{}{NAME_REST}$", literal(prefix))
}

fn address_pattern(domain_list: &[String], include_subdomains: bool) -> String {
    let domain_part = domain_list
        .iter()
        .map(|domain| case_insensitive(domain))
        .collect::<Vec<_>>()
        .join("|");
    let subdomain_part = if include_subdomains { SUBDOMAINS } else { "" };
    format!("{LOCAL_PART}@{subdomain_part}(?:{domain_part})")
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

fn port_pattern(scheme_list: &[String], port_list: Option<&[u16]>) -> String {
    let Some(port_list) = port_list else {
        return ANY_PORT.to_owned();
    };
    let port_part = port_list
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("|");
    let is_optional = scheme_list
        .iter()
        .all(|scheme| default_port(scheme).is_some_and(|port| port_list.contains(&port)));
    if is_optional {
        format!("(?::(?:{port_part}))?")
    } else {
        format!(":(?:{port_part})")
    }
}

/// Text as a pattern matching it in any ASCII letter case.
fn case_insensitive(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_ascii_alphabetic() {
                format!("[{}{character}]", character.to_ascii_uppercase())
            } else {
                literal(&character.to_string())
            }
        })
        .collect()
}

/// Text as a pattern; only `.` and `+` need escaping in validated input.
fn literal(text: &str) -> String {
    text.replace('.', r"\.").replace('+', r"\+")
}

/// The lower-case words of a `|`-separated case-insensitive pattern.
fn parse_alternatives(text: &str) -> Option<Vec<String>> {
    let mut word_list = Vec::new();
    for alternative in text.split('|') {
        let word = CASED_LETTER
            .replace_all(alternative, "${2}")
            .replace(r"\.", ".")
            .replace(r"\+", "+");
        if case_insensitive(&word) != alternative {
            return None;
        }
        word_list.push(word);
    }
    Some(word_list)
}

/// The domains and `include_subdomains` of an email pattern this module
/// wrote, None otherwise.
pub fn parse_email_pattern(pattern: &str) -> Option<(Vec<String>, bool)> {
    let captures = EMAIL_PARSE.captures(pattern)?;
    let domain_list = parse_alternatives(&captures["domains"])?;
    let include_subdomains = captures.name("subdomains").is_some();
    (build_email_pattern(&domain_list, include_subdomains) == pattern)
        .then_some((domain_list, include_subdomains))
}

/// The domains and `include_subdomains` of an email list pattern.
pub fn parse_email_list_pattern(pattern: &str) -> Option<(Vec<String>, bool)> {
    let (head, middle, tail) = ("^", format!("(?:{LIST_SEPARATOR}"), ")*$");
    let length = pattern
        .len()
        .checked_sub(head.len() + middle.len() + tail.len())?;
    if length % 2 != 0 || length == 0 {
        return None;
    }
    let address = pattern.get(head.len()..head.len() + length / 2)?;
    let (domain_list, include_subdomains) = parse_email_pattern(&format!("^{address}$"))?;
    (build_email_list_pattern(&domain_list, include_subdomains) == pattern)
        .then_some((domain_list, include_subdomains))
}

/// The parameters of a URL pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlParameters {
    pub host_list: Vec<String>,
    pub include_subdomains: bool,
    pub scheme_list: Vec<String>,
    pub port_list: Option<Vec<u16>>,
    /// The first scheme when the scheme part is optional.
    pub default_scheme: Option<String>,
}

/// The parameters of a URL pattern this module wrote, None otherwise.
pub fn parse_url_pattern(pattern: &str) -> Option<UrlParameters> {
    let captures = URL_PARSE.captures(pattern)?;
    let optional_scheme = captures.name("optional_schemes").is_some();
    let scheme_text = captures
        .name("optional_schemes")
        .or_else(|| captures.name("schemes"))?;
    let scheme_list = parse_alternatives(scheme_text.as_str())?;
    let host_list = parse_alternatives(&captures["hosts"])?;
    let port_list = match captures
        .name("optional_ports")
        .or_else(|| captures.name("required_ports"))
    {
        Some(text) => Some(
            text.as_str()
                .split('|')
                .map(|port| port.parse::<u16>().ok())
                .collect::<Option<Vec<_>>>()?,
        ),
        None => None,
    };
    let include_subdomains = captures.name("subdomains").is_some();
    let rebuilt = build_url_pattern(
        &host_list,
        include_subdomains,
        &scheme_list,
        port_list.as_deref(),
        optional_scheme,
    );
    if rebuilt != pattern {
        return None;
    }
    let default_scheme = optional_scheme.then(|| scheme_list[0].clone());
    Some(UrlParameters {
        host_list,
        include_subdomains,
        scheme_list,
        port_list,
        default_scheme,
    })
}

/// The root of a path pattern this module wrote, None otherwise.
pub fn parse_path_pattern(pattern: &str) -> Option<String> {
    if pattern == build_path_pattern("/") {
        return Some("/".to_owned());
    }
    let captures = PATH_PARSE.captures(pattern)?;
    let root = captures["root"].replace(r"\.", ".");
    (build_path_pattern(&root) == pattern).then_some(root)
}

/// The prefix of a name prefix pattern this module wrote, None otherwise.
pub fn parse_prefix_pattern(pattern: &str) -> Option<String> {
    let captures = PREFIX_PARSE.captures(pattern)?;
    let prefix = captures["prefix"].replace(r"\.", ".");
    (build_prefix_pattern(&prefix) == pattern).then_some(prefix)
}

/// Whether a pattern matches a value, as Biscuit's `.matches()` decides:
/// the same `regex` crate, so the same decision.
pub fn matches(pattern: &str, value: &str) -> bool {
    Regex::new(pattern).is_ok_and(|regex| regex.is_match(value))
}

/// Refuses a pattern unless Biscuit matches `sample` with it: Biscuit
/// evaluates an invalid pattern to false without an error, which would make
/// a check deny every call.
pub fn check_pattern(pattern: &str, sample: &str) -> Result<(), PolicyError> {
    let refused = || {
        grammar_error(format!(
            "generated pattern refused by biscuit: {}",
            python_str_repr(pattern)
        ))
    };
    let mut check =
        Check::try_from("check if sample($v), $v.matches({pattern})").map_err(|_| refused())?;
    check
        .set("pattern", Term::Str(pattern.to_owned()))
        .map_err(|_| refused())?;
    let limits = AuthorizerLimits {
        max_time: CHECK_MAX_TIME,
        ..AuthorizerLimits::default()
    };
    let mut authorizer = AuthorizerBuilder::new()
        .fact(Fact::new(
            "sample".to_owned(),
            vec![Term::Str(sample.to_owned())],
        ))
        .and_then(|builder| builder.check(check))
        .and_then(|builder| builder.policy(Policy::try_from("allow if true")?))
        .map(|builder| builder.set_limits(limits))
        .and_then(AuthorizerBuilder::build_unauthenticated)
        .map_err(|_| refused())?;
    authorizer.authorize().map_err(|_| refused())?;
    Ok(())
}

/// The words of an identifier, as `[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+`
/// finds them (ASCII classes): `sendEmailTo` gives `send`, `Email`, `To`,
/// `HTTPServer` gives `HTTP`, `Server`.
pub fn split_words(name: &str) -> Vec<String> {
    let character_list: Vec<char> = name.chars().collect();
    let is_upper = |index: usize| {
        character_list
            .get(index)
            .is_some_and(char::is_ascii_uppercase)
    };
    let is_lower = |index: usize| {
        character_list
            .get(index)
            .is_some_and(char::is_ascii_lowercase)
    };
    let is_digit = |index: usize| character_list.get(index).is_some_and(char::is_ascii_digit);
    let run = |start: usize, test: &dyn Fn(usize) -> bool| {
        (start..).take_while(|&index| test(index)).count()
    };

    let mut word_list = Vec::new();
    let mut index = 0;
    while index < character_list.len() {
        let length = if is_upper(index) && is_lower(index + 1) {
            1 + run(index + 1, &is_lower)
        } else if is_lower(index) {
            run(index, &is_lower)
        } else if is_upper(index) {
            // greedy, then one back if a lower-case letter follows
            let upper_count = run(index, &is_upper);
            if is_lower(index + upper_count) {
                upper_count - 1
            } else {
                upper_count
            }
        } else if is_digit(index) {
            run(index, &is_digit)
        } else {
            index += 1;
            continue;
        };
        word_list.push(character_list[index..index + length].iter().collect());
        index += length;
    }
    word_list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn domains() {
        assert_eq!(normalize_domain("Foo.COM").unwrap(), "foo.com");
        for domain in [
            "",
            "foo.com.",
            "foo..com",
            "-a.com",
            "a.123",
            "straße.de",
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(normalize_domain(domain).is_err(), "{domain}");
        }
        assert_eq!(
            normalize_scheme_list(&strings(&["\u{212a}"])).unwrap(),
            ["k"]
        );
    }

    #[test]
    fn patterns_read_back_and_match() {
        let domains = strings(&["foo.com", "xn--bcher-kva.de"]);
        let pattern = build_email_pattern(&domains, true);
        assert_eq!(parse_email_pattern(&pattern), Some((domains.clone(), true)));
        assert!(matches(&pattern, "a.b@eu.FOO.com"));
        assert!(!matches(&pattern, "a@foo.com.evil.com"));
        check_pattern(&pattern, "name@foo.com").unwrap();

        let list_pattern = build_email_list_pattern(&domains, false);
        assert_eq!(
            parse_email_list_pattern(&list_pattern),
            Some((domains.clone(), false))
        );

        let schemes = strings(&["https", "http"]);
        let url = build_url_pattern(&domains, false, &schemes, Some(&[443, 80]), true);
        let parameters = parse_url_pattern(&url).unwrap();
        assert_eq!(parameters.port_list, Some(vec![443, 80]));
        assert_eq!(parameters.default_scheme.as_deref(), Some("https"));
        assert!(matches(&url, "foo.com/x"));
        assert!(!matches(&url, "https://foo.com@evil.com/"));

        let path = build_path_pattern("/data/a.b");
        assert_eq!(parse_path_pattern(&path).as_deref(), Some("/data/a.b"));
        assert!(matches(&path, "/data/a.b/c d/e"));
        assert!(!matches(&path, "/data/a.b/../x"));
        assert_eq!(
            parse_path_pattern(&build_path_pattern("/")).as_deref(),
            Some("/")
        );

        let prefix = build_prefix_pattern("agent/");
        assert_eq!(parse_prefix_pattern(&prefix).as_deref(), Some("agent/"));
        assert!(check_pattern("^(unclosed$", "x").is_err());
    }

    #[test]
    fn words() {
        assert_eq!(split_words("sendEmailTo"), ["send", "Email", "To"]);
        assert_eq!(
            split_words("HTTPServer_url2x"),
            ["HTTP", "Server", "url", "2", "x"]
        );
        assert_eq!(split_words("ABCd"), ["AB", "Cd"]);
        assert_eq!(split_words("\u{212a}elvin"), ["elvin"]);
    }
}
