//! The JSON form written back from the constraint model, and the argument
//! list planners and consent pages choose constraints from.
//!
//! `constraint_to_json` is the inverse of `model::constraint_from_json`:
//! every key of the constraint's type, defaults included (`ports`,
//! `default_scheme` and the bounds of `date_range` only when set); `values`
//! in the order of refusals and listings (booleans, numbers by value,
//! strings by code point); bounds as an integer when integral, otherwise as
//! their exact positional decimal string; values as JSON numbers (a value
//! read back from a block, an exact decimal, as the binary64 nearest to it,
//! as Python's `float(Decimal)` writes it).
//!
//! `get_argument_list` lists the argument paths a constraint can target,
//! from the argument summary: paths of named properties whose parents are
//! objects, arrays of scalars as one `array` argument; each with its
//! `kind`, `format` (`item_kind` and `item_format` for arrays), the
//! constraint types offered for it, the suggested ones (by `format`, by
//! name, then by kind) and its `description`; `total_at_most` is offered on
//! numbers, `max_calls`, which limits the tool, on no argument. A schema
//! whose summary holds more than `MAX_ARGUMENT_LIST_STEPS` path steps lists
//! no arguments.
//! `get_unconstrained_argument_list`
//! reports the arguments with a `format` or name suggestion and no
//! constraint on their path but a size bound.

use std::cmp::Ordering;

use crate::compiler::ToolSchema;
use crate::date;
use crate::decimal::Decimal;
use crate::grammars;
use crate::json::{get_member, JsonString, Members, Number, NumberKind, Value};
use crate::model::{ArgumentPath, Bound, Constraint, Scalar, ToolPolicy};
use crate::schema::{self, PathStep};

/// Most path steps, summed over the argument summary, of a schema whose
/// arguments `get_argument_list` lists. Its lookups grow with the square of
/// the summary: a schema past this lists none rather than holding the
/// caller for seconds.
pub const MAX_ARGUMENT_LIST_STEPS: usize = 4_000;

/// Constraint types offered per argument kind.
pub fn constraint_types(kind: &str) -> &'static [&'static str] {
    match kind {
        "string" => &[
            "equals",
            "one_of",
            "email_in_domain",
            "email_list_in_domain",
            "url_host_in",
            "path_beneath",
            "name_prefix",
            "max_length",
        ],
        "integer" | "number" => &[
            "equals",
            "one_of",
            "at_most",
            "at_least",
            "between",
            "forbid",
            "total_at_most",
        ],
        "boolean" => &["equals"],
        "date-time" => &["date_range"],
        "array" => &["all_items_in", "max_items"],
        _ => &[],
    }
}

/// Types an array also gets for its items, by item kind.
pub fn item_constraint_types(item_kind: &str) -> &'static [&'static str] {
    match item_kind {
        "string" => &[
            "email_in_domain",
            "url_host_in",
            "path_beneath",
            "name_prefix",
        ],
        _ => &[],
    }
}

fn kind_suggestions(kind: &str) -> &'static [&'static str] {
    match kind {
        "string" => &["one_of"],
        "integer" | "number" => &["at_most"],
        "boolean" => &["equals"],
        "date-time" => &["date_range"],
        "array" => &["all_items_in", "max_items"],
        _ => &[],
    }
}

const RECIPIENT_NAMES: [&str; 3] = ["to", "cc", "bcc"];
const EMAIL_WORDS: [&str; 2] = ["email", "emails"];
const URL_WORDS: [&str; 9] = [
    "url",
    "urls",
    "uri",
    "uris",
    "link",
    "links",
    "endpoint",
    "endpoints",
    "href",
];
const PATH_WORDS: [&str; 8] = [
    "path",
    "paths",
    "dir",
    "dirs",
    "directory",
    "directories",
    "folder",
    "folders",
];
const BRANCH_NAMES: [&str; 4] = ["branch", "ref", "head", "base"];
const BRANCH_WORDS: [&str; 2] = ["branch", "branches"];

fn member(key: &str, value: Value) -> (JsonString, Value) {
    (JsonString::new(key), value)
}

fn string_list(item_list: &[String]) -> Value {
    Value::Array(
        item_list
            .iter()
            .map(|item| Value::string(item.clone()))
            .collect(),
    )
}

fn path_to_json(path: &ArgumentPath) -> Value {
    Value::Array(
        path.0
            .iter()
            .map(|step| match step {
                PathStep::Key(key) => Value::string(key.clone()),
                PathStep::Index(index) => Value::Number(Number::from_json_text(index.to_string())),
            })
            .collect(),
    )
}

fn integer(value: u64) -> Value {
    Value::Number(Number::from_json_text(value.to_string()))
}

/// A bound: an integer when integral, else its positional decimal string.
fn bound_to_json(bound: &Bound) -> Value {
    if bound.0.is_integral() {
        Value::Number(Number::from_json_text(bound.0.to_positional()))
    } else {
        Value::string(bound.0.to_positional())
    }
}

/// A value: JSON text as read; an exact decimal as an integer when
/// integral, else as the nearest binary64.
fn scalar_to_json(value: &Scalar) -> Value {
    match value {
        Scalar::Bool(flag) => Value::Bool(*flag),
        Scalar::String(text) | Scalar::Date(text) => Value::string(text.clone()),
        Scalar::Number(number) => match (number.kind(), Decimal::from_number(number)) {
            (NumberKind::Decimal, Some(decimal)) if decimal.is_integral() => {
                Value::Number(Number::from_json_text(decimal.to_positional()))
            }
            (NumberKind::Decimal, Some(decimal)) => Value::Number(nearest_binary64(&decimal)),
            _ => Value::Number(number.clone()),
        },
    }
}

/// The binary64 nearest to a decimal, as JSON number text: how the JSON form
/// holds a value with a fraction.
pub fn nearest_binary64(decimal: &Decimal) -> Number {
    let float: f64 = decimal.to_positional().parse().expect("decimal text");
    let mut buffer = ryu::Buffer::new();
    Number::from_json_text(buffer.format_finite(float))
}

/// The order of values in messages and listings: booleans (false first),
/// numbers by value (non-finite last), strings by code point, dates in time
/// order (sections 8.6 and 11.3).
pub fn compare_values(left: &Scalar, right: &Scalar) -> Ordering {
    let rank = |value: &Scalar| match value {
        Scalar::Bool(_) => 0,
        Scalar::Number(_) => 1,
        Scalar::String(_) => 2,
        Scalar::Date(_) => 3,
    };
    match (left, right) {
        (Scalar::Bool(left), Scalar::Bool(right)) => left.cmp(right),
        (Scalar::Number(left), Scalar::Number(right)) => {
            match (Decimal::from_number(left), Decimal::from_number(right)) {
                (Some(left), Some(right)) => left.cmp(&right),
                (left, right) => left.is_none().cmp(&right.is_none()),
            }
        }
        (Scalar::String(left), Scalar::String(right)) => left.cmp(right),
        (Scalar::Date(left), Scalar::Date(right)) => {
            let instant = |text: &str| date::parse_datalog_date(text).ok();
            instant(left)
                .cmp(&instant(right))
                .then_with(|| left.cmp(right))
        }
        _ => rank(left).cmp(&rank(right)),
    }
}

/// Values in the order of messages and listings.
pub fn sort_values(value_list: &[Scalar]) -> Vec<Scalar> {
    let mut sorted = value_list.to_vec();
    sorted.sort_by(compare_values);
    sorted
}

fn values_to_json(value_list: &[Scalar]) -> Value {
    Value::Array(sort_values(value_list).iter().map(scalar_to_json).collect())
}

/// The JSON form of one constraint.
pub fn constraint_to_json(constraint: &Constraint) -> Value {
    let mut members: Members = vec![member("type", Value::string(constraint.type_name()))];
    if let Some(path) = constraint.path() {
        members.push(member("path", path_to_json(path)));
    }
    let required = |required: bool| member("required", Value::Bool(required));
    match constraint {
        Constraint::Equals(equals) => {
            members.push(member("value", scalar_to_json(&equals.value)));
            members.push(required(equals.required));
        }
        Constraint::OneOf(one_of) => {
            members.push(member("values", values_to_json(&one_of.values)));
            members.push(required(one_of.required));
        }
        Constraint::AtMost(at_most) => {
            members.push(member("max", bound_to_json(&at_most.max)));
            members.push(required(at_most.required));
        }
        Constraint::AtLeast(at_least) => {
            members.push(member("min", bound_to_json(&at_least.min)));
            members.push(required(at_least.required));
        }
        Constraint::Between(between) => {
            members.push(member("min", bound_to_json(&between.min)));
            members.push(member("max", bound_to_json(&between.max)));
            members.push(required(between.required));
        }
        Constraint::DateRange(range) => {
            if let Some(after) = &range.after {
                members.push(member("after", Value::string(after.clone())));
            }
            if let Some(before) = &range.before {
                members.push(member("before", Value::string(before.clone())));
            }
            members.push(required(range.required));
        }
        Constraint::AllItemsIn(all_items_in) => {
            members.push(member("values", values_to_json(&all_items_in.values)));
        }
        Constraint::Forbid(forbid) => {
            members.push(member("value", scalar_to_json(&forbid.value)));
        }
        Constraint::EmailInDomain(email) => {
            members.push(member("domains", string_list(&email.domains)));
            members.push(member(
                "include_subdomains",
                Value::Bool(email.include_subdomains),
            ));
            members.push(required(email.required));
        }
        Constraint::EmailListInDomain(email) => {
            members.push(member("domains", string_list(&email.domains)));
            members.push(member(
                "include_subdomains",
                Value::Bool(email.include_subdomains),
            ));
            members.push(required(email.required));
        }
        Constraint::UrlHostIn(url) => {
            members.push(member("hosts", string_list(&url.hosts)));
            members.push(member(
                "include_subdomains",
                Value::Bool(url.include_subdomains),
            ));
            members.push(member("schemes", string_list(&url.schemes)));
            if let Some(ports) = &url.ports {
                members.push(member(
                    "ports",
                    Value::Array(ports.iter().map(|port| integer(u64::from(*port))).collect()),
                ));
            }
            if let Some(default_scheme) = &url.default_scheme {
                members.push(member(
                    "default_scheme",
                    Value::string(default_scheme.clone()),
                ));
            }
            members.push(required(url.required));
        }
        Constraint::PathBeneath(path_beneath) => {
            members.push(member("root", Value::string(path_beneath.root.clone())));
            members.push(required(path_beneath.required));
        }
        Constraint::NamePrefix(name) => {
            members.push(member("prefix", Value::string(name.prefix.clone())));
            members.push(required(name.required));
        }
        Constraint::MaxLength(max_length) => {
            members.push(member("max", integer(max_length.max)));
            members.push(required(max_length.required));
        }
        Constraint::MaxItems(max_items) => {
            members.push(member("max", integer(max_items.max)));
        }
        Constraint::Absent(_) => {}
        Constraint::TotalAtMost(total) => {
            members.push(member("max", bound_to_json(&total.max)));
            members.push(required(total.required));
        }
        Constraint::MaxCalls(max_calls) => {
            members.push(member("max", integer(max_calls.max)));
        }
    }
    Value::Object(members)
}

/// The JSON form of one tool policy.
pub fn tool_policy_to_json(policy: &ToolPolicy) -> Value {
    Value::Object(vec![
        member("server", Value::string(policy.server.clone())),
        member("tool", Value::string(policy.tool.clone())),
        member(
            "constraints",
            Value::Array(policy.constraints.iter().map(constraint_to_json).collect()),
        ),
    ])
}

/// The JSON form of a list of tool policies.
pub fn tool_policy_list_to_json(policy_list: &[ToolPolicy]) -> Value {
    Value::Array(policy_list.iter().map(tool_policy_to_json).collect())
}

/// The argument kind of a summary entry, None when no constraint fits it.
fn get_kind(entry: &Value) -> Option<&'static str> {
    let mut type_list: Vec<&str> = entry
        .get("type")
        .and_then(Value::as_array)
        .map(|item_list| item_list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    type_list.retain(|name| *name != "null");
    type_list.sort_unstable();
    type_list.dedup();
    match type_list.as_slice() {
        ["string"] if entry.get("format").and_then(Value::as_str) == Some("date-time") => {
            Some("date-time")
        }
        ["string"] => Some("string"),
        ["integer"] => Some("integer"),
        ["number"] | ["integer", "number"] => Some("number"),
        ["boolean"] => Some("boolean"),
        ["array"] => Some("array"),
        ["object"] => Some("object"),
        _ => None,
    }
}

fn format_types(string_format: Option<&str>) -> &'static [&'static str] {
    match string_format {
        Some("email" | "idn-email") => &["email_in_domain", "email_list_in_domain"],
        Some("uri" | "iri" | "url") => &["url_host_in"],
        _ => &[],
    }
}

fn name_types(name: &str) -> Vec<&'static str> {
    let word_list: Vec<String> = grammars::split_words(name)
        .iter()
        .map(|word| word.to_lowercase())
        .collect();
    let has_word = |word_set: &[&str]| {
        word_list
            .iter()
            .any(|word| word_set.contains(&word.as_str()))
    };
    let has_prefix = |prefix: &str| word_list.iter().any(|word| word.starts_with(prefix));
    let lower_name = name.to_lowercase();

    let mut type_list = Vec::new();
    if RECIPIENT_NAMES.contains(&lower_name.as_str())
        || has_word(&EMAIL_WORDS)
        || has_prefix("recipient")
    {
        type_list.extend(["email_in_domain", "email_list_in_domain"]);
    }
    if has_word(&URL_WORDS) || has_prefix("webhook") {
        type_list.push("url_host_in");
    }
    if has_word(&PATH_WORDS) || has_prefix("file") {
        type_list.push("path_beneath");
    }
    if BRANCH_NAMES.contains(&lower_name.as_str()) || has_word(&BRANCH_WORDS) {
        type_list.push("name_prefix");
    }
    type_list
}

/// The suggested types of an argument, by format, by name, then by kind,
/// without duplicates; `string_format` is the format of the string, or of
/// the items of an array of strings.
fn get_suggestion_list(
    name: &str,
    kind: &str,
    item_kind: Option<&str>,
    string_format: Option<&str>,
) -> Vec<(&'static str, &'static str)> {
    let mut suggestion_list = Vec::new();
    if kind == "string" || item_kind == Some("string") {
        for constraint_type in format_types(string_format) {
            suggestion_list.push((*constraint_type, "format"));
        }
        for constraint_type in name_types(name) {
            suggestion_list.push((constraint_type, "name"));
        }
    }
    for constraint_type in kind_suggestions(kind) {
        suggestion_list.push((*constraint_type, "kind"));
    }

    // an array checks its items: only the item types it is offered
    if kind == "array" {
        let item_types = item_constraint_types(item_kind.unwrap_or_default());
        suggestion_list.retain(|(constraint_type, _)| {
            constraint_types("array").contains(constraint_type)
                || item_types.contains(constraint_type)
        });
    }

    let mut result_list: Vec<(&str, &str)> = Vec::new();
    for suggestion in suggestion_list {
        if !result_list
            .iter()
            .any(|(constraint_type, _)| *constraint_type == suggestion.0)
        {
            result_list.push(suggestion);
        }
    }
    result_list
}

fn suggestions_to_json(suggestion_list: &[(&str, &str)]) -> Value {
    Value::Array(
        suggestion_list
            .iter()
            .map(|(constraint_type, reason)| {
                Value::Object(vec![
                    member("type", Value::string(*constraint_type)),
                    member("reason", Value::string(*reason)),
                ])
            })
            .collect(),
    )
}

fn type_list_to_json(type_list: &[&str]) -> Value {
    Value::Array(type_list.iter().map(|name| Value::string(*name)).collect())
}

/// The keys of a summary path, None unless every step is a key.
fn key_path(entry: &Value) -> Option<Vec<&JsonString>> {
    entry
        .get("path")
        .and_then(Value::as_array)?
        .iter()
        .map(|step| match step {
            Value::String(key) => Some(key),
            _ => None,
        })
        .collect()
}

fn find_entry<'a>(summary: &'a [Value], path: &[Value]) -> Option<&'a Value> {
    summary.iter().find(|entry| {
        entry
            .get("path")
            .and_then(Value::as_array)
            .is_some_and(|entry_path| entry_path.as_slice() == path)
    })
}

/// The argument of one summary entry, None when it is not offered.
fn get_argument(entry: &Value, summary: &[Value], normalized: &Value) -> Option<Value> {
    let key_list = key_path(entry)?;
    let path_list = entry.get("path").and_then(Value::as_array)?;
    for length in 1..path_list.len() {
        let parent = find_entry(summary, &path_list[..length])?;
        if get_kind(parent) != Some("object") {
            return None;
        }
    }
    let kind = get_kind(entry)?;
    if kind == "object" {
        return None;
    }

    let mut members: Members = vec![
        member("path", Value::Array(path_list.clone())),
        member("kind", Value::string(kind)),
    ];
    let mut type_list = constraint_types(kind).to_vec();
    let mut item_kind = None;
    let mut item_format = None;
    if kind == "array" {
        let mut item_path = path_list.clone();
        item_path.push(Value::Number(Number::from_i64(0)));
        let item_entry = find_entry(summary, &item_path);
        item_kind = item_entry.and_then(get_kind);
        if !matches!(item_kind, Some("string" | "integer" | "number" | "boolean")) {
            return None;
        }
        members.push(member(
            "item_kind",
            Value::string(item_kind.unwrap_or_default()),
        ));
        type_list.extend_from_slice(item_constraint_types(item_kind.unwrap_or_default()));
        item_format = item_entry
            .and_then(|item_entry| item_entry.get("format"))
            .and_then(Value::as_str);
        if let Some(item_format) = item_format {
            members.push(member("item_format", Value::string(item_format)));
        }
    }

    let argument_format = entry.get("format").and_then(Value::as_str);
    if let Some(argument_format) = argument_format {
        members.push(member("format", Value::string(argument_format)));
    }
    members.push(member("constraint_types", type_list_to_json(&type_list)));
    let string_format = if kind == "string" {
        argument_format
    } else {
        item_format
    };
    let name = key_list.last().map_or("", |key| key.as_str());
    members.push(member(
        "suggested_types",
        suggestions_to_json(&get_suggestion_list(name, kind, item_kind, string_format)),
    ));
    let path: Vec<PathStep> = key_list
        .iter()
        .map(|key| PathStep::Key(key.as_str().to_owned()))
        .collect();
    if let Some(description) = schema::get_sub_schema(normalized, &path)
        .and_then(Value::as_object)
        .and_then(|sub_schema| get_member(sub_schema, "description"))
    {
        members.push(member("description", description.clone()));
    }
    Some(Value::Object(members))
}

/// The constraint targets of a tool's `inputSchema`; none when its summary
/// paths hold more than `MAX_ARGUMENT_LIST_STEPS` steps in all.
pub fn get_argument_list(schema: &Value) -> Vec<Value> {
    let normalized = &schema::get_normalized(schema).value;
    let summary = schema::summarize(normalized);
    let step_count: usize = summary
        .iter()
        .filter_map(|entry| entry.get("path").and_then(Value::as_array))
        .map(Vec::len)
        .sum();
    if step_count > MAX_ARGUMENT_LIST_STEPS {
        return Vec::new();
    }

    summary
        .iter()
        .filter_map(|entry| get_argument(entry, &summary, normalized))
        .collect()
}

/// The arguments that look sensitive (a `format` or name suggestion) and
/// have no constraint on exactly their path but a size bound (`max_items`,
/// `max_length`) or a budget: `{"server", "tool", "path", "suggested_types"}` each,
/// with those suggestions only. Tools without a schema are skipped.
pub fn get_unconstrained_argument_list(
    policy_list: &[ToolPolicy],
    schema_list: &[ToolSchema],
) -> Vec<Value> {
    let mut result_list = Vec::new();
    for policy in policy_list {
        let Some(tool_schema) = schema_list
            .iter()
            .find(|entry| entry.server == policy.server && entry.tool == policy.tool)
        else {
            continue;
        };
        // a size bound does not limit what the argument holds, nor a budget
        // which value it takes
        let constrained_path_list: Vec<Value> = policy
            .constraints
            .iter()
            .filter(|constraint| {
                !matches!(
                    constraint,
                    Constraint::MaxItems(_) | Constraint::MaxLength(_)
                ) && !constraint.is_budget()
            })
            .filter_map(|constraint| constraint.path().map(path_to_json))
            .collect();
        for argument in get_argument_list(&tool_schema.schema) {
            let suggestion_list: Vec<Value> = argument
                .get("suggested_types")
                .and_then(Value::as_array)
                .map(|item_list| {
                    item_list
                        .iter()
                        .filter(|suggestion| {
                            suggestion.get("reason").and_then(Value::as_str) != Some("kind")
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let path = argument.get("path").cloned().unwrap_or(Value::Null);
            if suggestion_list.is_empty() || constrained_path_list.contains(&path) {
                continue;
            }
            result_list.push(Value::Object(vec![
                member("server", Value::string(policy.server.clone())),
                member("tool", Value::string(policy.tool.clone())),
                member("path", path),
                member("suggested_types", Value::Array(suggestion_list)),
            ]));
        }
    }
    result_list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{json_equal, read_str, ReadOptions};
    use crate::model::{constraint_from_json, tool_policy_list_from_json};

    fn read(text: &str) -> Value {
        read_str(text, &ReadOptions::lenient()).unwrap()
    }

    const SCHEMA: &str = r##"{"type": "object", "properties": {
        "customer": {"type": "string", "description": "customer id"},
        "limit": {"type": "integer"},
        "amount": {"type": ["number", "null"]},
        "urgent": {"type": "boolean"},
        "since": {"type": "string", "format": "date-time"},
        "status_list": {"type": "array", "items": {"type": "string"}},
        "line_list": {"type": "array", "items": {"type": "object"}},
        "filter": {"type": "object", "properties": {"region": {"type": "string"}}},
        "untyped": {},
        "opt_limit": {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": null,
                      "description": "page size"},
        "int_or_str": {"anyOf": [{"type": "integer"}, {"type": "string"}]},
        "model": {"anyOf": [{"$ref": "#/$defs/Filter"}, {"type": "null"}]}},
        "$defs": {"Filter": {"type": "object", "properties": {"max_price": {"type": "number"}}}}}"##;

    const MAIL_SCHEMA: &str = r#"{"type": "object", "properties": {
        "to": {"type": "array", "items": {"type": "string", "format": "email"}},
        "cc": {"type": "array", "items": {"type": "string"}},
        "replyTo": {"type": "string", "format": "email"},
        "recipientList": {"type": "string"},
        "callback_url": {"type": "string"},
        "webhookTarget": {"type": "string"},
        "file_path": {"type": "string"},
        "dir": {"type": "string"},
        "branch": {"type": "string"},
        "subject": {"type": "string"},
        "direction": {"type": "string"},
        "base_price": {"type": "number"},
        "ids": {"type": "array", "items": {"type": "integer"}}}}"#;

    fn argument(schema: &str, name: &str) -> Value {
        get_argument_list(&read(schema))
            .into_iter()
            .find(|argument| {
                argument
                    .get("path")
                    .and_then(Value::as_array)
                    .and_then(|path| path.last())
                    .and_then(Value::as_str)
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("no argument {name}"))
    }

    fn assert_json(actual: &Value, expected: &str) {
        assert!(
            json_equal(actual, &read(expected)),
            "{actual:?} != {expected}"
        );
    }

    #[test]
    fn constraint_to_json_is_the_inverse_of_from_json() {
        for text in [
            r#"{"type": "equals", "path": ["x"], "value": "a", "required": false}"#,
            r#"{"type": "all_items_in", "path": ["x"], "values": [1, 2]}"#,
            r#"{"type": "forbid", "path": ["x"], "value": true}"#,
            r#"{"type": "at_least", "path": ["x"], "min": "0.25", "required": true}"#,
            r#"{"type": "at_most", "path": ["x"], "max": "9223372036854.775807",
                "required": true}"#,
            r#"{"type": "at_most", "path": ["x"], "max": "0.1000000000000000000000000000000001",
                "required": true}"#,
            r#"{"type": "date_range", "path": ["x"], "before": "2026-01-01T00:00:00Z",
                "required": true}"#,
            r#"{"type": "email_in_domain", "path": ["x"], "domains": ["foo.com"],
                "include_subdomains": true, "required": true}"#,
            r#"{"type": "email_list_in_domain", "path": ["x"], "domains": ["foo.com"],
                "include_subdomains": false, "required": false}"#,
            r#"{"type": "path_beneath", "path": ["x"], "root": "/data", "required": true}"#,
            r#"{"type": "name_prefix", "path": ["x"], "prefix": "agent/", "required": true}"#,
            r#"{"type": "max_length", "path": ["x"], "max": 10, "required": true}"#,
            r#"{"type": "max_items", "path": ["to"], "max": 5}"#,
            r#"{"type": "absent", "path": ["cc"]}"#,
        ] {
            let constraint = constraint_from_json(&read(text)).unwrap();
            assert_json(&constraint_to_json(&constraint), text);
        }
    }

    #[test]
    fn constraint_to_json_writes_defaults_and_canonical_values() {
        for (text, expected) in [
            (
                r#"{"type": "one_of", "path": ["s"], "values": ["b", "c", "a"]}"#,
                r#"{"type": "one_of", "path": ["s"], "values": ["a", "b", "c"],
                    "required": true}"#,
            ),
            (
                r#"{"type": "at_least", "path": ["a"], "min": "007.50"}"#,
                r#"{"type": "at_least", "path": ["a"], "min": "7.5", "required": true}"#,
            ),
            (
                r#"{"type": "at_most", "path": ["a"], "max": "1.0000000"}"#,
                r#"{"type": "at_most", "path": ["a"], "max": 1, "required": true}"#,
            ),
            (
                r#"{"type": "url_host_in", "path": ["url"], "hosts": ["Foo.com"]}"#,
                r#"{"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
                    "include_subdomains": false, "schemes": ["https"], "required": true}"#,
            ),
            (
                r#"{"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
                    "schemes": ["https", "http"], "default_scheme": "http"}"#,
                r#"{"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
                    "include_subdomains": false, "schemes": ["http", "https"],
                    "default_scheme": "http", "required": true}"#,
            ),
        ] {
            let constraint = constraint_from_json(&read(text)).unwrap();
            assert_json(&constraint_to_json(&constraint), expected);
        }
    }

    #[test]
    fn argument_list_kinds() {
        let argument_list = get_argument_list(&read(SCHEMA));
        let kind_list: Vec<(Value, &str)> = argument_list
            .iter()
            .map(|argument| {
                (
                    argument.get("path").unwrap().clone(),
                    argument.get("kind").and_then(Value::as_str).unwrap(),
                )
            })
            .collect();
        let expected = [
            (r#"["customer"]"#, "string"),
            (r#"["limit"]"#, "integer"),
            (r#"["amount"]"#, "number"),
            (r#"["urgent"]"#, "boolean"),
            (r#"["since"]"#, "date-time"),
            (r#"["status_list"]"#, "array"),
            (r#"["filter", "region"]"#, "string"),
            (r#"["opt_limit"]"#, "integer"),
            (r#"["model", "max_price"]"#, "number"),
        ];
        assert_eq!(kind_list.len(), expected.len(), "{kind_list:?}");
        for ((path, kind), (expected_path, expected_kind)) in kind_list.iter().zip(expected) {
            assert!(json_equal(path, &read(expected_path)), "{path:?}");
            assert_eq!(*kind, expected_kind);
        }

        let schema = SCHEMA;
        assert_json(
            &argument(schema, "status_list")
                .get("item_kind")
                .unwrap()
                .clone(),
            r#""string""#,
        );
        assert_json(
            &argument(schema, "customer")
                .get("description")
                .unwrap()
                .clone(),
            r#""customer id""#,
        );
        assert_json(
            &argument(schema, "opt_limit")
                .get("description")
                .unwrap()
                .clone(),
            r#""page size""#,
        );
        assert_json(
            &argument(schema, "since")
                .get("constraint_types")
                .unwrap()
                .clone(),
            r#"["date_range"]"#,
        );
    }

    #[test]
    fn argument_list_offers_and_formats() {
        let get = |name: &str, key: &str| argument(MAIL_SCHEMA, name).get(key).cloned();
        assert_json(
            &get("subject", "constraint_types").unwrap(),
            r#"["equals", "one_of", "email_in_domain", "email_list_in_domain", "url_host_in",
                "path_beneath", "name_prefix", "max_length"]"#,
        );
        assert_json(
            &get("cc", "constraint_types").unwrap(),
            r#"["all_items_in", "max_items", "email_in_domain", "url_host_in",
                "path_beneath", "name_prefix"]"#,
        );
        assert_json(
            &get("ids", "constraint_types").unwrap(),
            r#"["all_items_in", "max_items"]"#,
        );
        assert_json(&get("replyTo", "format").unwrap(), r#""email""#);
        assert_json(&get("to", "item_format").unwrap(), r#""email""#);
        assert!(get("subject", "format").is_none());
    }

    #[test]
    fn suggested_types() {
        for (name, expected) in [
            (
                "to",
                "email_in_domain format, all_items_in kind, max_items kind",
            ),
            (
                "cc",
                "email_in_domain name, all_items_in kind, max_items kind",
            ),
            (
                "replyTo",
                "email_in_domain format, email_list_in_domain format, one_of kind",
            ),
            (
                "recipientList",
                "email_in_domain name, email_list_in_domain name, one_of kind",
            ),
            ("callback_url", "url_host_in name, one_of kind"),
            ("webhookTarget", "url_host_in name, one_of kind"),
            ("file_path", "path_beneath name, one_of kind"),
            ("dir", "path_beneath name, one_of kind"),
            ("branch", "name_prefix name, one_of kind"),
            ("subject", "one_of kind"),
            ("direction", "one_of kind"),
            ("base_price", "at_most kind"),
            ("ids", "all_items_in kind, max_items kind"),
        ] {
            let suggestion_list = argument(MAIL_SCHEMA, name)
                .get("suggested_types")
                .and_then(Value::as_array)
                .unwrap()
                .iter()
                .map(|suggestion| {
                    format!(
                        "{} {}",
                        suggestion.get("type").and_then(Value::as_str).unwrap(),
                        suggestion.get("reason").and_then(Value::as_str).unwrap()
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            assert_eq!(suggestion_list, expected, "{name}");
        }
    }

    #[test]
    fn unconstrained_argument_list() {
        let policy_list = tool_policy_list_from_json(&read(
            r#"[{"server": "mail", "tool": "send", "constraints": [
                {"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"]},
                {"type": "max_items", "path": ["cc"], "max": 3}]}]"#,
        ))
        .unwrap();
        let schema_list = [ToolSchema {
            server: "mail".to_owned(),
            tool: "send".to_owned(),
            schema: read(MAIL_SCHEMA),
        }];
        let result_list = get_unconstrained_argument_list(&policy_list, &schema_list);
        let path_list: Vec<Value> = result_list
            .iter()
            .map(|result| result.get("path").unwrap().clone())
            .collect();
        assert_json(
            &Value::Array(path_list),
            r#"[["cc"], ["replyTo"], ["recipientList"], ["callback_url"], ["webhookTarget"],
                ["file_path"], ["dir"], ["branch"]]"#,
        );
        assert_json(
            &result_list[0],
            r#"{"server": "mail", "tool": "send", "path": ["cc"],
                "suggested_types": [{"type": "email_in_domain", "reason": "name"}]}"#,
        );
        assert!(get_unconstrained_argument_list(&policy_list, &[]).is_empty());
    }

    /// An object schema of `count` string properties.
    fn object_schema(count: usize) -> String {
        let property_list: Vec<String> = (0..count)
            .map(|index| format!(r#""p{index}": {{"type": "string"}}"#))
            .collect();
        format!(
            r#"{{"type": "object", "properties": {{{}}}}}"#,
            property_list.join(", ")
        )
    }

    #[test]
    fn argument_list_step_limit() {
        let argument_list = get_argument_list(&read(&object_schema(MAX_ARGUMENT_LIST_STEPS)));
        assert_eq!(argument_list.len(), MAX_ARGUMENT_LIST_STEPS);
        assert!(get_argument_list(&read(&object_schema(MAX_ARGUMENT_LIST_STEPS + 1))).is_empty());

        // steps, not entries: 2,000 properties two steps deep and their
        // parent hold 4,001 steps
        let nested = format!(
            r#"{{"type": "object", "properties": {{"outer": {}}}}}"#,
            object_schema(MAX_ARGUMENT_LIST_STEPS / 2)
        );
        assert!(get_argument_list(&read(&nested)).is_empty());
    }
}
