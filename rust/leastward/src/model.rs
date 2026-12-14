//! The constraint model (section 5.4) and its JSON form.
//!
//! A tool policy is `{"server", "tool", "constraints": [...]}`; a constraint
//! an object with a `type` and type-specific fields, `path` an `mcp:arg`
//! path (keys, and indexes from 0 to 2^53 - 1), `required` true by default
//! where it applies; `max_calls` alone has no path. The model owns the types, their validation and the
//! descriptions written for models choosing constraints; the JSON Schema of
//! the JSON form is derived from it (`policy_json_schema`), and the classes
//! of other languages are generated from that schema.
//!
//! The JSON form is read by a hand-written dispatch on `type`, in the order
//! Python's `json_form` reads it, so that the first refusal is the same:
//! the shape of the policy, the constraint's `type`, unknown keys, `path`,
//! then each field in order, then the constraint's own validation
//! (`parameter_rule`, `invalid_parameter`, `parameter_grammar`), then the
//! policy's names. The path of `total_at_most` has keys only
//! (`budget_path`): an index step reaches array items. Numeric bounds are exact decimals, read from a JSON
//! number or a decimal string (`-?[0-9]+(\.[0-9]+)?`); counts, indexes and
//! ports are integral JSON numbers (`5.0` is 5). A value list holding more
//! than one kind (strings, numbers, booleans) is refused.

use schemars::JsonSchema;

use crate::decimal::{Decimal, MAX_DECIMAL_DIGITS};
use crate::errors::{PolicyCode, PolicyError};
use crate::grammars;
use crate::json::{get_member, Members, Number, NumberKind, Value};
use crate::projection::{
    python_list_repr, python_path_repr, python_repr, python_str_repr, MAX_SAFE_INTEGER,
};
use crate::schema::PathStep;

/// Characters no string written into a block may hold: `"`, `\` and line
/// breaks (Biscuit renders strings unescaped).
pub const UNSAFE_CHARACTERS: &str = "\"\\\n\u{b}\u{c}\r\u{85}\u{2028}\u{2029}";

fn default_true() -> bool {
    true
}

fn default_schemes() -> Vec<String> {
    vec!["https".to_owned()]
}

/// The tool `tool` on server `server` is allowed, under `constraints`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ToolPolicy {
    #[schemars(length(min = 1))]
    pub server: String,
    #[schemars(length(min = 1))]
    pub tool: String,
    #[schemars(default, extend("default" = []))]
    pub constraints: Vec<Constraint>,
}

/// The tool `tool`, on a server implied by context, under `constraints`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ToolConstraints {
    #[schemars(length(min = 1))]
    pub tool: String,
    #[schemars(default, extend("default" = []))]
    pub constraints: Vec<Constraint>,
}

/// A constraint on the arguments of a call, by its `type`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(tag = "type", rename_all = "snake_case")]
pub enum Constraint {
    Equals(Equals),
    OneOf(OneOf),
    AtMost(AtMost),
    AtLeast(AtLeast),
    Between(Between),
    DateRange(DateRange),
    AllItemsIn(AllItemsIn),
    Forbid(Forbid),
    EmailInDomain(EmailInDomain),
    EmailListInDomain(EmailListInDomain),
    UrlHostIn(UrlHostIn),
    PathBeneath(PathBeneath),
    NamePrefix(NamePrefix),
    MaxLength(MaxLength),
    MaxItems(MaxItems),
    Absent(Absent),
    TotalAtMost(TotalAtMost),
    MaxCalls(MaxCalls),
}

/// An argument path: object keys and array indexes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArgumentPath(pub Vec<PathStep>);

impl JsonSchema for ArgumentPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ArgumentPath".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "array",
            "minItems": 1,
            "items": {"anyOf": [{"type": "string"},
                                {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER}]},
            "description": "mcp:arg path: object keys and array indexes, e.g. [\"to\"] or \
                            [\"filters\", \"max_price\"]",
        })
    }
}

/// A value compared with an argument: a string, a number or a boolean; or
/// a date read back from a compiled check (never from the JSON form, whose
/// date-times are strings).
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Bool(bool),
    Number(Number),
    String(String),
    /// A date as Biscuit renders it, `YYYY-MM-DDThh:mm:ssZ`.
    Date(String),
}

impl JsonSchema for Scalar {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Scalar".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [{"type": "string"}, {"type": "integer"}, {"type": "number"},
                      {"type": "boolean"}],
        })
    }
}

/// The kind of a value in a set: Biscuit sets hold one type of term.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueKind {
    Boolean,
    Number,
    String,
}

impl Scalar {
    pub fn kind(&self) -> ValueKind {
        match self {
            Scalar::Bool(_) => ValueKind::Boolean,
            Scalar::Number(_) => ValueKind::Number,
            // a date-time string and a date are one kind: on a date-time
            // argument, strings become dates
            Scalar::String(_) | Scalar::Date(_) => ValueKind::String,
        }
    }

    /// Whether two values are one member of a set (`1` and `1.0` are).
    fn same_member(&self, other: &Scalar) -> bool {
        match (self, other) {
            (Scalar::Number(left), Scalar::Number(right)) => {
                Decimal::from_number(left) == Decimal::from_number(right)
            }
            _ => self == other,
        }
    }
}

/// An exact numeric bound, given as a number or a decimal string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound(pub Decimal);

impl JsonSchema for Bound {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Bound".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [{"type": "integer"}, {"type": "number"},
                      {"type": "string", "pattern": "^-?[0-9]+(\\.[0-9]+)?$"}],
            "description": "number, or decimal string for exact values, e.g. \"0.1\"",
        })
    }
}

/// The argument equals `value` exactly.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "Equals")]
pub struct Equals {
    pub path: ArgumentPath,
    pub value: Scalar,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The argument is one of `values` exactly.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "OneOf")]
pub struct OneOf {
    pub path: ArgumentPath,
    #[schemars(length(min = 1))]
    pub values: Vec<Scalar>,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The numeric argument is at most `max`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "AtMost")]
pub struct AtMost {
    pub path: ArgumentPath,
    pub max: Bound,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The numeric argument is at least `min`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "AtLeast")]
pub struct AtLeast {
    pub path: ArgumentPath,
    pub min: Bound,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The numeric argument is between `min` and `max`, both included.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "Between")]
pub struct Between {
    pub path: ArgumentPath,
    pub min: Bound,
    pub max: Bound,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The date-time argument is between `after` and `before`, both included.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "DateRange")]
pub struct DateRange {
    pub path: ArgumentPath,
    /// RFC 3339 date-time, in whole seconds
    #[schemars(default, extend("format" = "date-time"))]
    pub after: Option<String>,
    /// RFC 3339 date-time, in whole seconds
    #[schemars(default, extend("format" = "date-time"))]
    pub before: Option<String>,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// Every item of the array argument is one of `values`; an empty array
/// passes.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "AllItemsIn")]
pub struct AllItemsIn {
    pub path: ArgumentPath,
    #[schemars(length(min = 1))]
    pub values: Vec<Scalar>,
}

/// The argument is anything but `value`. Avoid it for strings: a variant of
/// the value (letter case, spaces) would pass.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "Forbid")]
pub struct Forbid {
    pub path: ArgumentPath,
    pub value: Scalar,
}

/// The string argument, or every item of an array of strings, is one bare
/// email address (name@domain) in one of `domains`, any letter case.
/// Refused: display names ("Bob <b@foo.com>"), several addresses in one
/// string, quoted or commented addresses, IP literals, look-alike domains
/// (foo.com.evil.com, evilfoo.com). For a string holding comma-separated
/// recipients, use email_list_in_domain.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "EmailInDomain")]
pub struct EmailInDomain {
    pub path: ArgumentPath,
    /// ASCII domain names, e.g. ["foo.com"]; international domains in
    /// A-labels (xn--...)
    #[schemars(length(min = 1))]
    pub domains: Vec<String>,
    /// also allow subdomains, e.g. eu.foo.com for foo.com
    #[schemars(default)]
    pub include_subdomains: bool,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
    #[schemars(skip)]
    pub pattern: String,
}

/// The string argument is a list of bare email addresses in `domains`,
/// separated by a comma and at most one space ("a@foo.com, b@foo.com"), for
/// tools that take several recipients in one string. Refused as for
/// email_in_domain, and empty items, other separators, a trailing comma.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "EmailListInDomain")]
pub struct EmailListInDomain {
    pub path: ArgumentPath,
    /// ASCII domain names, e.g. ["foo.com"]; international domains in
    /// A-labels (xn--...)
    #[schemars(length(min = 1))]
    pub domains: Vec<String>,
    /// also allow subdomains, e.g. eu.foo.com for foo.com
    #[schemars(default)]
    pub include_subdomains: bool,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
    #[schemars(skip)]
    pub pattern: String,
}

/// The string argument, or every item of an array of strings, is a URL
/// `scheme://host[:port][/path][?query][#fragment]` on one of `hosts`, with
/// one of `schemes`. Refused: user info (`https://foo.com@evil.com`), IP
/// addresses, other hosts, percent-encoding or backslashes before the path,
/// spaces.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "UrlHostIn")]
pub struct UrlHostIn {
    pub path: ArgumentPath,
    /// ASCII domain names, e.g. ["foo.com"]; international domains in
    /// A-labels (xn--...)
    #[schemars(length(min = 1))]
    pub hosts: Vec<String>,
    /// also allow subdomains, e.g. eu.foo.com for foo.com
    #[schemars(default)]
    pub include_subdomains: bool,
    #[schemars(default = "default_schemes", length(min = 1))]
    pub schemes: Vec<String>,
    /// allowed ports, or null for any; a URL without a port is allowed only
    /// if the default port of every scheme is listed
    #[schemars(default)]
    pub ports: Option<Vec<u16>>,
    /// one of `schemes`, to also allow a URL without a scheme
    /// (www.foo.com/page), which the tool reads as this scheme; null
    /// (default) refuses such URLs. Set it only for a tool known to add this
    /// scheme before parsing the URL
    #[schemars(default)]
    pub default_scheme: Option<String>,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
    #[schemars(skip)]
    pub pattern: String,
}

/// The string argument, or every item of an array of strings, is `root` or
/// an absolute path beneath it, e.g. /data/alice/notes/a.txt for root
/// /data/alice. Refused: relative paths, `.` or `..` segments, `//`, `\`, a
/// trailing slash, characters other than letters, digits, `.`, `_`, `-` and
/// space. Precondition: the server must not follow symlinks out of `root`.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "PathBeneath")]
pub struct PathBeneath {
    pub path: ArgumentPath,
    /// absolute POSIX directory, e.g. /data/alice
    pub root: String,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
    #[schemars(skip)]
    pub pattern: String,
}

/// The string argument, or every item of an array of strings, is a name
/// starting with `prefix` (a git branch such as agent/fix-1 for prefix
/// agent/, or a resource name such as projects/p1/x). Allowed characters:
/// letters, digits, `.`, `_`, `/`, `-`. Refused: `..`, `//`, a `.lock`
/// suffix.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "NamePrefix")]
pub struct NamePrefix {
    pub path: ArgumentPath,
    #[schemars(length(min = 1))]
    pub prefix: String,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
    #[schemars(skip)]
    pub pattern: String,
}

/// The string argument is at most `max` bytes long in UTF-8 (an accented
/// letter counts 2, most emoji 4).
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "MaxLength")]
pub struct MaxLength {
    pub path: ArgumentPath,
    #[schemars(range(min = 0, max = MAX_SAFE_INTEGER))]
    pub max: u64,
    /// true: calls without this argument are denied; false: the constraint
    /// only applies when it is present
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// The array argument has at most `max` items; an absent array passes.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "MaxItems")]
pub struct MaxItems {
    pub path: ArgumentPath,
    #[schemars(range(min = 0, max = MAX_SAFE_INTEGER))]
    pub max: u64,
}

/// The argument is not sent: leaving it out, or sending null, passes; any
/// other value denies. For optional arguments the task never needs, which
/// could redirect the call (a recipient, a destination).
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "Absent")]
pub struct Absent {
    pub path: ArgumentPath,
}

/// Over the calls of the tool, the numeric argument adds up to at most
/// `max`: a budget, counted by the server from this token's block on and
/// shared by every token narrowed from it. A call without the argument
/// counts 0 when it is not required. Its path has object keys only.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "TotalAtMost")]
pub struct TotalAtMost {
    pub path: ArgumentPath,
    pub max: Bound,
    /// true: calls without this argument are denied; false: such calls
    /// count 0
    #[schemars(default = "default_true")]
    pub required: bool,
}

/// At most `max` calls of the tool: a budget, counted by the server from
/// this token's block on and shared by every token narrowed from it.
#[derive(Clone, Debug, PartialEq, JsonSchema)]
#[schemars(deny_unknown_fields, title = "MaxCalls")]
pub struct MaxCalls {
    #[schemars(range(min = 0, max = MAX_SAFE_INTEGER))]
    pub max: u64,
}

impl Constraint {
    /// The `type` of the constraint in the JSON form.
    pub fn type_name(&self) -> &'static str {
        match self {
            Constraint::Equals(_) => "equals",
            Constraint::OneOf(_) => "one_of",
            Constraint::AtMost(_) => "at_most",
            Constraint::AtLeast(_) => "at_least",
            Constraint::Between(_) => "between",
            Constraint::DateRange(_) => "date_range",
            Constraint::AllItemsIn(_) => "all_items_in",
            Constraint::Forbid(_) => "forbid",
            Constraint::EmailInDomain(_) => "email_in_domain",
            Constraint::EmailListInDomain(_) => "email_list_in_domain",
            Constraint::UrlHostIn(_) => "url_host_in",
            Constraint::PathBeneath(_) => "path_beneath",
            Constraint::NamePrefix(_) => "name_prefix",
            Constraint::MaxLength(_) => "max_length",
            Constraint::MaxItems(_) => "max_items",
            Constraint::Absent(_) => "absent",
            Constraint::TotalAtMost(_) => "total_at_most",
            Constraint::MaxCalls(_) => "max_calls",
        }
    }

    /// Whether the constraint is a budget, counted over calls.
    pub fn is_budget(&self) -> bool {
        matches!(self, Constraint::TotalAtMost(_) | Constraint::MaxCalls(_))
    }

    /// The argument path the constraint applies to; None for `max_calls`.
    pub fn path(&self) -> Option<&ArgumentPath> {
        Some(match self {
            Constraint::Equals(constraint) => &constraint.path,
            Constraint::OneOf(constraint) => &constraint.path,
            Constraint::AtMost(constraint) => &constraint.path,
            Constraint::AtLeast(constraint) => &constraint.path,
            Constraint::Between(constraint) => &constraint.path,
            Constraint::DateRange(constraint) => &constraint.path,
            Constraint::AllItemsIn(constraint) => &constraint.path,
            Constraint::Forbid(constraint) => &constraint.path,
            Constraint::EmailInDomain(constraint) => &constraint.path,
            Constraint::EmailListInDomain(constraint) => &constraint.path,
            Constraint::UrlHostIn(constraint) => &constraint.path,
            Constraint::PathBeneath(constraint) => &constraint.path,
            Constraint::NamePrefix(constraint) => &constraint.path,
            Constraint::MaxLength(constraint) => &constraint.path,
            Constraint::MaxItems(constraint) => &constraint.path,
            Constraint::Absent(constraint) => &constraint.path,
            Constraint::TotalAtMost(constraint) => &constraint.path,
            Constraint::MaxCalls(_) => return None,
        })
    }
}

/// Keys of each constraint type besides `type` and `path`.
pub fn constraint_keys(constraint_type: &str) -> Option<&'static [&'static str]> {
    Some(match constraint_type {
        "equals" => &["value", "required"],
        "forbid" => &["value"],
        "one_of" => &["values", "required"],
        "at_most" => &["max", "required"],
        "at_least" => &["min", "required"],
        "between" => &["min", "max", "required"],
        "date_range" => &["after", "before", "required"],
        "all_items_in" => &["values"],
        "email_in_domain" | "email_list_in_domain" => {
            &["domains", "include_subdomains", "required"]
        }
        "url_host_in" => &[
            "hosts",
            "include_subdomains",
            "schemes",
            "ports",
            "default_scheme",
            "required",
        ],
        "path_beneath" => &["root", "required"],
        "name_prefix" => &["prefix", "required"],
        "max_length" => &["max", "required"],
        "max_items" => &["max"],
        "absent" => &[],
        "total_at_most" => &["max", "required"],
        "max_calls" => &["max"],
        _ => return None,
    })
}

/// Keys of a tool policy.
pub const TOOL_POLICY_KEYS: [&str; 3] = ["server", "tool", "constraints"];

/// Refuses a string written into a block that holds a character of
/// `UNSAFE_CHARACTERS` or a lone surrogate.
pub fn check_text(text: &str, has_surrogate: bool, label: &str) -> Result<(), PolicyError> {
    if text
        .chars()
        .any(|character| UNSAFE_CHARACTERS.contains(character))
    {
        return Err(PolicyError::new(
            PolicyCode::ParameterRule,
            format!(
                "{label} must not contain '\"', '\\' or a line break: {}",
                python_str_repr(text)
            ),
        ));
    }
    if has_surrogate {
        return Err(PolicyError::new(
            PolicyCode::ParameterRule,
            format!(
                "{label} must be Unicode text, without a UTF-16 surrogate: {}",
                python_str_repr(text)
            ),
        ));
    }
    Ok(())
}

/// Whether values hold more than one kind: strings, numbers, booleans.
pub fn has_mixed_kinds<'a>(value_list: impl IntoIterator<Item = &'a Scalar>) -> bool {
    let mut kind_set = std::collections::HashSet::new();
    for value in value_list {
        kind_set.insert(value.kind());
    }
    kind_set.len() > 1
}

/// The tool policies of their JSON form (a list).
pub fn tool_policy_list_from_json(value: &Value) -> Result<Vec<ToolPolicy>, PolicyError> {
    let Value::Array(item_list) = value else {
        return Err(format_error("tool policies must be a list"));
    };
    item_list.iter().map(tool_policy_from_json).collect()
}

fn format_error(message: impl Into<String>) -> PolicyError {
    PolicyError::new(PolicyCode::JsonForm, message)
}

fn require_object<'a>(value: &'a Value, label: &str) -> Result<&'a Members, PolicyError> {
    value
        .as_object()
        .ok_or_else(|| format_error(format!("{label} must be an object")))
}

fn require_known_keys(
    members: &Members,
    key_list: &[&str],
    label: &str,
) -> Result<(), PolicyError> {
    let mut unknown: Vec<&str> = members
        .iter()
        .map(|(key, _)| key.as_str())
        .filter(|key| !key_list.contains(key))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(format_error(format!(
            "{label}: unknown keys {}",
            python_list_repr(unknown.iter().map(|key| python_str_repr(key)))
        )));
    }
    Ok(())
}

/// A string member and whether it held a lone surrogate.
fn get_str(members: &Members, key: &str) -> Result<(String, bool), PolicyError> {
    match get_member(members, key) {
        Some(Value::String(text)) if !text.as_str().is_empty() => {
            Ok((text.as_str().to_owned(), text.has_surrogate()))
        }
        _ => Err(format_error(format!("'{key}' must be a non-empty string"))),
    }
}

/// One tool policy of its JSON form.
pub fn tool_policy_from_json(value: &Value) -> Result<ToolPolicy, PolicyError> {
    let members = require_object(value, "tool policy")?;
    require_known_keys(members, &TOOL_POLICY_KEYS, "tool policy")?;
    let constraint_list = match get_member(members, "constraints") {
        None => &Vec::new(),
        Some(Value::Array(item_list)) => item_list,
        Some(_) => return Err(format_error("'constraints' must be a list")),
    };
    let (server, server_surrogate) = get_str(members, "server")?;
    let (tool, tool_surrogate) = get_str(members, "tool")?;
    let constraints = constraint_list
        .iter()
        .map(constraint_from_json)
        .collect::<Result<Vec<_>, _>>()?;
    // the policy's own validation of its names
    check_text(&server, server_surrogate, "server name")?;
    check_text(&tool, tool_surrogate, "tool name")?;
    Ok(ToolPolicy {
        server,
        tool,
        constraints,
    })
}

/// An integral JSON number (`5.0` is 5), None otherwise; booleans are not
/// numbers.
fn to_integer(value: &Value) -> Option<i128> {
    let Value::Number(number) = value else {
        return None;
    };
    if number.is_integer_text() {
        // beyond int128, out of every range this form accepts
        return Some(number.text().parse::<i128>().unwrap_or(i128::MAX));
    }
    let float = number.to_f64();
    if float.is_finite() && float.fract() == 0.0 {
        return Decimal::from_f64(float).and_then(|value| value.to_i128());
    }
    None
}

/// The path of a constraint, and which of its keys held a lone surrogate.
fn get_path(members: &Members) -> Result<(ArgumentPath, Vec<bool>), PolicyError> {
    let invalid = || {
        format_error(
            "'path' must be a non-empty list of keys / indexes (integers \
                                   from 0 to 2^53 - 1)",
        )
    };
    let Some(Value::Array(step_list)) = get_member(members, "path") else {
        return Err(invalid());
    };
    if step_list.is_empty() {
        return Err(invalid());
    }
    let mut path = Vec::new();
    let mut surrogate_list = Vec::new();
    for step in step_list {
        match step {
            Value::String(text) => {
                path.push(PathStep::Key(text.as_str().to_owned()));
                surrogate_list.push(text.has_surrogate());
            }
            _ => match to_integer(step) {
                Some(index) if (0..=i128::from(MAX_SAFE_INTEGER)).contains(&index) => {
                    path.push(PathStep::Index(index as u64));
                    surrogate_list.push(false);
                }
                _ => return Err(invalid()),
            },
        }
    }
    Ok((ArgumentPath(path), surrogate_list))
}

/// The constraint's own check of its path: every key safe to write.
fn check_path(path: &ArgumentPath, surrogate_list: &[bool]) -> Result<(), PolicyError> {
    for (step, has_surrogate) in path.0.iter().zip(surrogate_list) {
        if let PathStep::Key(key) = step {
            check_text(key, *has_surrogate, "argument path step")?;
        }
    }
    Ok(())
}

fn get_bool(members: &Members, key: &str, default: bool) -> Result<bool, PolicyError> {
    match get_member(members, key) {
        None => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format_error(format!("'{key}' must be a boolean"))),
    }
}

fn get_required(members: &Members) -> Result<bool, PolicyError> {
    get_bool(members, "required", true)
}

/// A value and whether it is a string holding a lone surrogate.
fn get_value(members: &Members, key: &str) -> Result<(Scalar, bool), PolicyError> {
    match get_member(members, key) {
        None => Err(format_error(format!("missing '{key}'"))),
        Some(value) => {
            if let Value::Number(number) = value {
                check_decimal_length(number, key)?;
            }
            to_scalar(value)
                .ok_or_else(|| format_error(format!("'{key}' must be a string, number or boolean")))
        }
    }
}

/// Refuses a `Decimal` of a Python caller longer than `MAX_DECIMAL_DIGITS`
/// digits positionally (`1E+999999999`): the JSON form and the messages
/// write numbers positionally.
fn check_decimal_length(number: &Number, key: &str) -> Result<(), PolicyError> {
    if number.kind() != &NumberKind::Decimal {
        return Ok(());
    }
    match Decimal::parse(number.text()) {
        Some(decimal) if decimal.positional_digit_count() > MAX_DECIMAL_DIGITS => {
            Err(format_error(format!(
                "'{key}' has more than {MAX_DECIMAL_DIGITS} digits written without an exponent"
            )))
        }
        _ => Ok(()),
    }
}

fn to_scalar(value: &Value) -> Option<(Scalar, bool)> {
    match value {
        Value::Bool(flag) => Some((Scalar::Bool(*flag), false)),
        Value::Number(number) => Some((Scalar::Number(number.clone()), false)),
        Value::String(text) => Some((
            Scalar::String(text.as_str().to_owned()),
            text.has_surrogate(),
        )),
        _ => None,
    }
}

/// The strings of a value list, each with whether it held a lone surrogate.
type TextList = Vec<(String, bool)>;

/// A value list, without duplicates, and its strings.
fn get_value_set(members: &Members) -> Result<(Vec<Scalar>, TextList), PolicyError> {
    let item_list = match get_member(members, "values") {
        Some(Value::Array(item_list)) if !item_list.is_empty() => item_list,
        _ => return Err(format_error("'values' must be a non-empty list")),
    };
    let mut value_list = Vec::new();
    let mut text_list = Vec::new();
    for item in item_list {
        if let Value::Number(number) = item {
            check_decimal_length(number, "values")?;
        }
        let (value, has_surrogate) = to_scalar(item)
            .ok_or_else(|| format_error("'values' items must be strings, numbers or booleans"))?;
        if let Scalar::String(text) = &value {
            text_list.push((text.clone(), has_surrogate));
        }
        value_list.push(value);
    }
    if has_mixed_kinds(&value_list) {
        return Err(format_error(
            "'values' must be strings only, numbers only or booleans \
                                 only",
        ));
    }
    Ok((dedupe(value_list), text_list))
}

fn dedupe(value_list: Vec<Scalar>) -> Vec<Scalar> {
    let mut result: Vec<Scalar> = Vec::new();
    for value in value_list {
        if !result.iter().any(|kept| kept.same_member(&value)) {
            result.push(value);
        }
    }
    result
}

fn is_decimal_text(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let (integer, fraction) = match digits.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction)),
        None => (digits, None),
    };
    let all_digits =
        |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    all_digits(integer) && fraction.is_none_or(all_digits)
}

fn get_decimal(members: &Members, key: &str) -> Result<Bound, PolicyError> {
    let not_decimal = |text: &str| {
        format_error(format!(
            "'{key}' is not a decimal number: {}",
            python_str_repr(text)
        ))
    };
    match get_member(members, key) {
        None | Some(Value::Null) => Err(format_error(format!("missing '{key}'"))),
        Some(Value::Number(number)) => {
            check_decimal_length(number, key)?;
            Decimal::from_number(number)
                .map(Bound)
                .ok_or_else(|| not_decimal(number.text()))
        }
        Some(Value::String(text)) => {
            if !is_decimal_text(text.as_str()) {
                return Err(not_decimal(text.as_str()));
            }
            Decimal::parse(text.as_str())
                .map(Bound)
                .ok_or_else(|| not_decimal(text.as_str()))
        }
        Some(_) => Err(format_error(format!(
            "'{key}' must be a number or a decimal string"
        ))),
    }
}

fn get_date(members: &Members, key: &str) -> Result<Option<String>, PolicyError> {
    match get_member(members, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str().to_owned())),
        Some(_) => Err(format_error(format!("'{key}' must be an RFC 3339 string"))),
    }
}

fn get_count(members: &Members, key: &str) -> Result<u64, PolicyError> {
    match get_member(members, key).and_then(to_integer) {
        Some(count) if (0..=i128::from(MAX_SAFE_INTEGER)).contains(&count) => Ok(count as u64),
        _ => Err(format_error(format!(
            "'{key}' must be an integer from 0 to 2^53 - 1"
        ))),
    }
}

/// A non-empty list of non-empty strings; `default` when absent.
fn get_str_list(
    members: &Members,
    key: &str,
    default: Option<Vec<String>>,
) -> Result<Vec<String>, PolicyError> {
    let item_list = match get_member(members, key) {
        None if default.is_some() => return Ok(default.unwrap_or_default()),
        Some(Value::Array(item_list)) if !item_list.is_empty() => item_list,
        _ => {
            return Err(format_error(format!(
                "'{key}' must be a non-empty list of non-empty strings"
            )))
        }
    };
    item_list
        .iter()
        .map(|item| match item {
            Value::String(text) if !text.as_str().is_empty() => Ok(text.as_str().to_owned()),
            _ => Err(format_error(format!(
                "'{key}' must be a non-empty list of non-empty strings"
            ))),
        })
        .collect()
}

fn get_port_list(members: &Members, key: &str) -> Result<Option<Vec<i128>>, PolicyError> {
    match get_member(members, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(item_list)) if !item_list.is_empty() => item_list
            .iter()
            .map(to_integer)
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or_else(|| format_error(format!("'{key}' must be a non-empty list of integers"))),
        Some(_) => Err(format_error(format!(
            "'{key}' must be a non-empty list of integers"
        ))),
    }
}

fn get_optional_str(members: &Members, key: &str) -> Result<Option<String>, PolicyError> {
    match get_member(members, key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => get_str(members, key).map(|(text, _)| Some(text)),
    }
}

/// One constraint of its JSON form, validated as the model requires.
pub fn constraint_from_json(value: &Value) -> Result<Constraint, PolicyError> {
    let members = require_object(value, "constraint")?;
    let constraint_type = match get_member(members, "type") {
        Some(Value::String(text)) if constraint_keys(text.as_str()).is_some() => {
            text.as_str().to_owned()
        }
        other => {
            return Err(format_error(format!(
                "unknown constraint type: {}",
                other.map_or_else(|| "None".to_owned(), python_repr)
            )))
        }
    };
    // max_calls counts calls: it has no path
    let has_path = constraint_type != "max_calls";
    let mut key_list = vec!["type"];
    if has_path {
        key_list.push("path");
    }
    key_list.extend_from_slice(constraint_keys(&constraint_type).expect("known type"));
    require_known_keys(members, &key_list, &constraint_type)?;
    let (path, surrogate_list) = if has_path {
        get_path(members)?
    } else {
        (ArgumentPath(Vec::new()), Vec::new())
    };

    parse_constraint(&constraint_type, members, path, &surrogate_list).map_err(|error| {
        if error.code == PolicyCode::JsonForm {
            error
        } else {
            PolicyError::new(error.code, format!("{constraint_type}: {}", error.message))
        }
    })
}

fn parse_constraint(
    constraint_type: &str,
    members: &Members,
    path: ArgumentPath,
    surrogate_list: &[bool],
) -> Result<Constraint, PolicyError> {
    Ok(match constraint_type {
        "equals" => {
            let (value, has_surrogate) = get_value(members, "value")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            check_scalar(&value, has_surrogate)?;
            Constraint::Equals(Equals {
                path,
                value,
                required,
            })
        }
        "forbid" => {
            let (value, has_surrogate) = get_value(members, "value")?;
            check_path(&path, surrogate_list)?;
            check_scalar(&value, has_surrogate)?;
            Constraint::Forbid(Forbid { path, value })
        }
        "one_of" | "all_items_in" => {
            let (values, text_list) = get_value_set(members)?;
            let required = if constraint_type == "one_of" {
                get_required(members)?
            } else {
                true
            };
            check_path(&path, surrogate_list)?;
            for (text, has_surrogate) in &text_list {
                check_text(text, *has_surrogate, "string value")?;
            }
            if constraint_type == "one_of" {
                Constraint::OneOf(OneOf {
                    path,
                    values,
                    required,
                })
            } else {
                Constraint::AllItemsIn(AllItemsIn { path, values })
            }
        }
        "at_most" => {
            let max = get_decimal(members, "max")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            Constraint::AtMost(AtMost {
                path,
                max,
                required,
            })
        }
        "at_least" => {
            let min = get_decimal(members, "min")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            Constraint::AtLeast(AtLeast {
                path,
                min,
                required,
            })
        }
        "between" => {
            let min = get_decimal(members, "min")?;
            let max = get_decimal(members, "max")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            Constraint::Between(Between {
                path,
                min,
                max,
                required,
            })
        }
        "date_range" => {
            let after = get_date(members, "after")?;
            let before = get_date(members, "before")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            Constraint::DateRange(DateRange {
                path,
                after,
                before,
                required,
            })
        }
        "email_in_domain" | "email_list_in_domain" => {
            let domains = get_str_list(members, "domains", None)?;
            let include_subdomains = get_bool(members, "include_subdomains", false)?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            let domains = grammars::normalize_domain_list(&domains)?;
            if constraint_type == "email_in_domain" {
                let pattern = grammars::build_email_pattern(&domains, include_subdomains);
                grammars::check_pattern(&pattern, &format!("name@{}", domains[0]))?;
                Constraint::EmailInDomain(EmailInDomain {
                    path,
                    domains,
                    include_subdomains,
                    required,
                    pattern,
                })
            } else {
                let pattern = grammars::build_email_list_pattern(&domains, include_subdomains);
                grammars::check_pattern(&pattern, &format!("name@{0}, other@{0}", domains[0]))?;
                Constraint::EmailListInDomain(EmailListInDomain {
                    path,
                    domains,
                    include_subdomains,
                    required,
                    pattern,
                })
            }
        }
        "url_host_in" => {
            let hosts = get_str_list(members, "hosts", None)?;
            let include_subdomains = get_bool(members, "include_subdomains", false)?;
            let schemes = get_str_list(members, "schemes", Some(default_schemes()))?;
            let ports = get_port_list(members, "ports")?;
            let required = get_required(members)?;
            let default_scheme = get_optional_str(members, "default_scheme")?;
            check_path(&path, surrogate_list)?;
            let hosts = grammars::normalize_domain_list(&hosts)?;
            let mut schemes = grammars::normalize_scheme_list(&schemes)?;
            let ports = grammars::normalize_port_list(ports.as_deref())?;
            let default_scheme =
                grammars::normalize_default_scheme(default_scheme.as_deref(), &schemes)?;
            if let Some(default_scheme) = &default_scheme {
                schemes.retain(|scheme| scheme != default_scheme);
                schemes.insert(0, default_scheme.clone());
            }
            let pattern = grammars::build_url_pattern(
                &hosts,
                include_subdomains,
                &schemes,
                ports.as_deref(),
                default_scheme.is_some(),
            );
            grammars::check_pattern(&pattern, &url_example(&hosts, &schemes, ports.as_deref()))?;
            Constraint::UrlHostIn(UrlHostIn {
                path,
                hosts,
                include_subdomains,
                schemes,
                ports,
                default_scheme,
                required,
                pattern,
            })
        }
        "path_beneath" => {
            let (root, _) = get_str(members, "root")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            let root = grammars::normalize_root(&root)?;
            let pattern = grammars::build_path_pattern(&root);
            let example = if root == "/" {
                "/name".to_owned()
            } else {
                format!("{root}/name")
            };
            grammars::check_pattern(&pattern, &example)?;
            Constraint::PathBeneath(PathBeneath {
                path,
                root,
                required,
                pattern,
            })
        }
        "name_prefix" => {
            let (prefix, _) = get_str(members, "prefix")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            let prefix = grammars::normalize_prefix(&prefix)?;
            let pattern = grammars::build_prefix_pattern(&prefix);
            grammars::check_pattern(&pattern, &format!("{prefix}name"))?;
            Constraint::NamePrefix(NamePrefix {
                path,
                prefix,
                required,
                pattern,
            })
        }
        "max_length" => {
            let max = get_count(members, "max")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            Constraint::MaxLength(MaxLength {
                path,
                max,
                required,
            })
        }
        "max_items" => {
            let max = get_count(members, "max")?;
            check_path(&path, surrogate_list)?;
            Constraint::MaxItems(MaxItems { path, max })
        }
        "absent" => {
            check_path(&path, surrogate_list)?;
            Constraint::Absent(Absent { path })
        }
        "total_at_most" => {
            let max = get_decimal(members, "max")?;
            let required = get_required(members)?;
            check_path(&path, surrogate_list)?;
            // an index step reaches array items: several amounts per call
            if path.0.iter().any(|step| matches!(step, PathStep::Index(_))) {
                return Err(PolicyError::new(
                    PolicyCode::BudgetPath,
                    format!(
                        "a budget's path names object keys only, not array items: {}",
                        python_path_repr(&path.0)
                    ),
                ));
            }
            Constraint::TotalAtMost(TotalAtMost {
                path,
                max,
                required,
            })
        }
        "max_calls" => {
            let max = get_count(members, "max")?;
            Constraint::MaxCalls(MaxCalls { max })
        }
        _ => unreachable!("type checked by constraint_from_json"),
    })
}

fn check_scalar(value: &Scalar, has_surrogate: bool) -> Result<(), PolicyError> {
    match value {
        Scalar::String(text) => check_text(text, has_surrogate, "string value"),
        _ => Ok(()),
    }
}

/// A URL the pattern of `url_host_in` accepts: a port only where one is
/// needed.
pub fn url_example(
    host_list: &[String],
    scheme_list: &[String],
    port_list: Option<&[u16]>,
) -> String {
    let mut url = format!("{}://{}", scheme_list[0], host_list[0]);
    let pattern = grammars::build_url_pattern(host_list, false, scheme_list, port_list, false);
    if !grammars::matches(&pattern, &format!("{url}/")) {
        if let Some(port_list) = port_list {
            url.push_str(&format!(":{}", port_list[0]));
        }
    }
    url + "/"
}

/// The JSON Schema of the JSON form, derived from the model: a list of tool
/// policies, with every type of the model under `$defs`.
pub fn policy_json_schema() -> serde_json::Value {
    let mut generator = schemars::generate::SchemaSettings::draft2020_12().into_generator();
    let root = generator.subschema_for::<Vec<ToolPolicy>>();
    generator.subschema_for::<ToolConstraints>();
    let definitions = generator.take_definitions(true);
    let mut document = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Leastward tool policies",
        "description": "The JSON form of tool policies: the tools a token allows and the \
                        constraints on their arguments.",
    });
    let object = document.as_object_mut().expect("an object");
    for (key, value) in root.as_object().expect("an object schema") {
        object.insert(key.clone(), value.clone());
    }
    object.insert("$defs".to_owned(), serde_json::Value::Object(definitions));
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{read_str, ReadOptions};

    fn parse(text: &str) -> Result<Vec<ToolPolicy>, PolicyError> {
        tool_policy_list_from_json(&read_str(text, &ReadOptions::lenient()).unwrap())
    }

    #[test]
    fn json_form() {
        let policy_list = parse(
            r#"[{"server": "s", "tool": "t", "constraints": [
            {"type": "at_most", "path": ["amount"], "max": "0.1"},
            {"type": "one_of", "path": ["n", 0], "values": [1, 1.0, 2]},
            {"type": "url_host_in", "path": ["u"], "hosts": ["Foo.com"], "schemes": ["http",
             "HTTPS"], "default_scheme": "https"}]}]"#,
        )
        .unwrap();
        let constraints = &policy_list[0].constraints;
        assert_eq!(
            constraints[0],
            Constraint::AtMost(AtMost {
                path: ArgumentPath(vec![PathStep::Key("amount".into())]),
                max: Bound(Decimal::parse("0.1").unwrap()),
                required: true,
            })
        );
        let Constraint::OneOf(one_of) = &constraints[1] else {
            panic!()
        };
        assert_eq!(one_of.values.len(), 2);
        let Constraint::UrlHostIn(url) = &constraints[2] else {
            panic!()
        };
        assert_eq!(url.schemes, ["https", "http"]);
        assert_eq!(url.hosts, ["foo.com"]);
    }

    #[test]
    fn refusals() {
        let code = |text: &str| parse(text).unwrap_err().code;
        assert_eq!(
            code(r#"[{"server": "s", "tool": "t", "constriants": []}]"#),
            PolicyCode::JsonForm
        );
        assert_eq!(
            code(r#"[{"server": "s", "tool": "t\n"}]"#),
            PolicyCode::ParameterRule
        );
        assert_eq!(
            code(
                r#"[{"server": "s", "tool": "t", "constraints": [
            {"type": "at_most", "path": ["a"], "max": "1e5"}]}]"#
            ),
            PolicyCode::JsonForm
        );
        assert_eq!(
            code(
                r#"[{"server": "s", "tool": "t", "constraints": [
            {"type": "equals", "path": ["a\""], "value": 1}]}]"#
            ),
            PolicyCode::ParameterRule
        );
        assert_eq!(
            code(
                r#"[{"server": "s", "tool": "t", "constraints": [
            {"type": "email_in_domain", "path": ["a"], "domains": ["a.123"]}]}]"#
            ),
            PolicyCode::ParameterGrammar
        );
    }

    #[test]
    fn json_schema_is_up_to_date() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/policy.schema.json");
        let generated = serde_json::to_string_pretty(&policy_json_schema()).unwrap() + "\n";
        if std::env::var("LEASTWARD_WRITE_SCHEMA").is_ok() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/schema")).unwrap();
            std::fs::write(path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            committed == generated,
            "schema/policy.schema.json is out of date: rerun with LEASTWARD_WRITE_SCHEMA=1"
        );
    }
}
