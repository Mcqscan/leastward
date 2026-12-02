//! Messages of refusals and listings: argument paths, quoted values
//! (section 8.6), what a constraint requires (`describe`, for listings),
//! why a value breaks it (`explain_violation`, for refusals), and the JSON
//! Schema keywords no stricter than it (`to_schema_fragment`, for
//! listings).
//!
//! Values are quoted as data, never as free text: strings as JSON with
//! every character from U+007F up escaped, numbers positionally (no
//! exponent, no fraction when integral), dates bare, lists of values
//! between brackets, objects as Python's `json.dumps` writes them; at most
//! `QUOTE_LENGTH` characters. A block written by another holder cannot
//! turn a message into instructions.
//!
//! The constraints described are read back from compiled checks
//! (`decompiler`): their dates (`Scalar::Date`, the bounds of
//! `date_range`) are written as Biscuit renders them.

use crate::decimal::{Decimal, MAX_DECIMAL_DIGITS};
use crate::grammars;
use crate::json::{Number, NumberKind, Value};
use crate::json_form::sort_values;
use crate::model::{self, Constraint, Scalar};
use crate::projection::{self, Leaf};
use crate::schema::PathStep;

/// The longest quoted value, in characters.
pub const QUOTE_LENGTH: usize = 80;

/// An argument path for messages: `to`, `filters.max_price`, `to[1]`.
pub fn format_path(path: &[PathStep]) -> String {
    let mut text = String::new();
    for step in path {
        match step {
            PathStep::Index(index) => text.push_str(&format!("[{index}]")),
            PathStep::Key(key) if text.is_empty() => text.push_str(key),
            PathStep::Key(key) => {
                text.push('.');
                text.push_str(key);
            }
        }
    }
    text
}

/// Cuts a rendered value to `QUOTE_LENGTH` characters, `...` included.
fn cut(text: String) -> String {
    if text.chars().count() <= QUOTE_LENGTH {
        return text;
    }
    let mut cut: String = text.chars().take(QUOTE_LENGTH - 3).collect();
    cut.push_str("...");
    cut
}

/// A string quoted as data.
pub fn quote_text(text: &str) -> String {
    cut(render_text(text))
}

/// A value of a constraint quoted as data.
pub fn quote_scalar(value: &Scalar) -> String {
    cut(render_scalar(value))
}

/// Values of a constraint quoted as one list, in the order of messages.
pub fn quote_scalar_list(value_list: &[Scalar]) -> String {
    let item_list: Vec<String> = sort_values(value_list).iter().map(render_scalar).collect();
    cut(format!("[{}]", item_list.join(", ")))
}

/// Strings quoted as one list, in their order.
pub fn quote_text_list(text_list: &[&str]) -> String {
    let item_list: Vec<String> = text_list.iter().map(|text| render_text(text)).collect();
    cut(format!("[{}]", item_list.join(", ")))
}

/// An argument value quoted as data; `None` is an absent argument.
pub fn quote_value(value: Option<&Value>) -> String {
    match value {
        // as Python renders its marker of an absent value
        None => "\"MISSING\"".to_owned(),
        Some(value) => cut(render_value(value)),
    }
}

/// A bound quoted as data.
pub fn quote_decimal(value: &Decimal) -> String {
    cut(value.to_positional())
}

fn render_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len() + 2);
    write_ascii_string(text, &mut output);
    output
}

fn render_scalar(value: &Scalar) -> String {
    match value {
        Scalar::Bool(flag) => flag.to_string(),
        Scalar::Number(number) => render_number(number),
        Scalar::String(text) => render_text(text),
        Scalar::Date(text) => text.clone(),
    }
}

/// A value as JSON-like text: numbers positionally, strings escaped, lists
/// item by item, objects as `json.dumps` writes them.
fn render_value(value: &Value) -> String {
    match value {
        Value::Number(number) => render_number(number),
        Value::Array(item_list) => {
            let item_list: Vec<String> = item_list.iter().map(render_value).collect();
            format!("[{}]", item_list.join(", "))
        }
        Value::Object(_) => python_json_dumps(value, false),
        _ => python_json_dumps(value, false),
    }
}

/// A number positionally: integral values without a fraction, no exponent;
/// `inf` beyond the binary64 range; a number longer than
/// `MAX_DECIMAL_DIGITS` digits positionally (a `Decimal` of a Python caller,
/// `1E+999999999`) by its text.
pub fn render_number(number: &Number) -> String {
    match Decimal::from_number(number) {
        Some(decimal) if decimal.positional_digit_count() <= MAX_DECIMAL_DIGITS => {
            decimal.to_positional()
        }
        Some(_) => number.text().to_owned(),
        None if number.kind() == &NumberKind::Json && number.text().starts_with('-') => {
            "-inf".to_owned()
        }
        None => "inf".to_owned(),
    }
}

/// A JSON value as Python's `json.dumps` writes it with its default
/// separators (`, ` and `: `) and `ensure_ascii`: floats as `repr` writes
/// them, members in their order or sorted by code point.
pub fn python_json_dumps(value: &Value, sort_keys: bool) -> String {
    let mut output = String::new();
    write_python_json(value, sort_keys, &mut output);
    output
}

fn write_python_json(value: &Value, sort_keys: bool, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => output.push_str(&python_number_text(number)),
        Value::String(text) => write_ascii_string(text.as_str(), output),
        Value::Array(item_list) => {
            output.push('[');
            for (index, item) in item_list.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                write_python_json(item, sort_keys, output);
            }
            output.push(']');
        }
        Value::Object(members) => {
            let mut member_list: Vec<_> = members.iter().collect();
            if sort_keys {
                member_list.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
            }
            output.push('{');
            for (index, (key, item)) in member_list.into_iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                write_ascii_string(key.as_str(), output);
                output.push_str(": ");
                write_python_json(item, sort_keys, output);
            }
            output.push('}');
        }
    }
}

/// A number as Python's `json.dumps` writes the object it reads it into:
/// an integer exactly, a float as `repr`; a `Decimal` of a Python caller
/// as its text in quotes (`default=str`).
fn python_number_text(number: &Number) -> String {
    match number.kind() {
        NumberKind::Json if number.is_integer_text() => Decimal::parse(number.text())
            .map(|decimal| decimal.to_positional())
            .unwrap_or_else(|| number.text().to_owned()),
        NumberKind::Json => python_float_repr(number.to_f64()),
        NumberKind::Decimal => render_text(number.text()),
        NumberKind::NonFinite => "Infinity".to_owned(),
    }
}

/// A binary64 as Python's `repr` writes it (and `json.dumps`, for non-finite
/// values): the shortest digits, positional from 1e-4 up to 1e16, else
/// `d.ddde+XX`.
pub fn python_float_repr(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value < 0.0 { "-Infinity" } else { "Infinity" }.to_owned();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let decimal = Decimal::from_f64(value).expect("finite");
    let (digits, point) = decimal.significand();
    if digits.is_empty() {
        return format!("{sign}0.0");
    }

    if point > -4 && point <= 16 {
        return if point <= 0 {
            format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
        } else if point as usize >= digits.len() {
            format!(
                "{sign}{digits}{}.0",
                "0".repeat(point as usize - digits.len())
            )
        } else {
            let (integer, fraction) = digits.split_at(point as usize);
            format!("{sign}{integer}.{fraction}")
        };
    }
    let exponent = point - 1;
    let exponent_sign = if exponent < 0 { '-' } else { '+' };
    let mantissa = if digits.len() == 1 {
        digits
    } else {
        format!("{}.{}", &digits[..1], &digits[1..])
    };
    format!("{sign}{mantissa}e{exponent_sign}{:02}", exponent.abs())
}

/// Writes a string as JSON with every character from U+007F up escaped
/// (`\uxxxx`, lower case; surrogate pairs beyond U+FFFF), as Python's
/// `json.dumps` does with `ensure_ascii`.
fn write_ascii_string(text: &str, output: &mut String) {
    output.push('"');
    for character in text.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\u{8}' => output.push_str("\\b"),
            '\u{c}' => output.push_str("\\f"),
            ' '..='~' => output.push(character),
            _ => {
                let mut units = [0; 2];
                for unit in character.encode_utf16(&mut units) {
                    output.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    output.push('"');
}

/// `1 noun` or `N nouns`.
fn count(count: u64, noun: &str) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

fn domain_text(domain_list: &[String], include_subdomains: bool) -> String {
    let mut text = domain_list.join(" or ");
    if include_subdomains {
        text.push_str(" (or a subdomain)");
    }
    text
}

/// What a constraint requires of its argument, for the messages that
/// share it (`describe` and `explain_violation`).
fn requirement(constraint: &Constraint) -> String {
    match constraint {
        Constraint::Equals(equals) => format!("equal to {}", quote_scalar(&equals.value)),
        Constraint::OneOf(one_of) => format!("one of {}", quote_scalar_list(&one_of.values)),
        Constraint::AtMost(at_most) => format!("at most {}", quote_decimal(&at_most.max.0)),
        Constraint::AtLeast(at_least) => format!("at least {}", quote_decimal(&at_least.min.0)),
        Constraint::Between(between) => format!(
            "between {} and {}",
            quote_decimal(&between.min.0),
            quote_decimal(&between.max.0)
        ),
        Constraint::DateRange(range) => match (&range.after, &range.before) {
            (None, Some(before)) => format!("a date-time at or before {before}"),
            (Some(after), None) => format!("a date-time at or after {after}"),
            (Some(after), Some(before)) => format!("a date-time between {after} and {before}"),
            (None, None) => "a date-time".to_owned(),
        },
        Constraint::AllItemsIn(all_items_in) => {
            format!("one of {}", quote_scalar_list(&all_items_in.values))
        }
        Constraint::EmailInDomain(email) => format!(
            "one bare email address in {}",
            domain_text(&email.domains, email.include_subdomains)
        ),
        Constraint::EmailListInDomain(email) => format!(
            "bare email addresses in {}, separated by commas",
            domain_text(&email.domains, email.include_subdomains)
        ),
        Constraint::UrlHostIn(url) => {
            let mut scheme_text = url.schemes.join(" or ");
            if let Some(default_scheme) = &url.default_scheme {
                scheme_text.push_str(&format!(", or without a scheme for {default_scheme}"));
            }
            let port_text = match &url.ports {
                Some(port_list) => {
                    let port_list: Vec<String> = port_list.iter().map(u16::to_string).collect();
                    format!(", port {}", port_list.join(" or "))
                }
                None => String::new(),
            };
            format!(
                "a URL ({scheme_text}) on {}{port_text}, without user info",
                domain_text(&url.hosts, url.include_subdomains)
            )
        }
        Constraint::PathBeneath(path_beneath) => format!(
            "{} or an absolute path beneath it, without `.` or `..` segments, `//`, `\\` or a \
             trailing slash",
            quote_text(&path_beneath.root)
        ),
        Constraint::NamePrefix(name_prefix) => format!(
            "a name starting with {}, made of letters, digits, `.`, `_`, `/` and `-`, without \
             `..`, `//` or a `.lock` suffix",
            quote_text(&name_prefix.prefix)
        ),
        Constraint::MaxLength(max_length) => {
            format!("at most {} long (UTF-8)", count(max_length.max, "byte"))
        }
        Constraint::TotalAtMost(total) => {
            format!(
                "at most {} in total over calls",
                quote_decimal(&total.max.0)
            )
        }
        Constraint::MaxCalls(max_calls) => format!("at most {}", count(max_calls.max, "call")),
        Constraint::Forbid(_) | Constraint::MaxItems(_) | Constraint::Absent(_) => String::new(),
    }
}

/// Whether a constraint checks every item of an array argument with the
/// same grammar as a single string.
pub fn is_item_string_type(constraint: &Constraint) -> bool {
    matches!(
        constraint,
        Constraint::EmailInDomain(_)
            | Constraint::UrlHostIn(_)
            | Constraint::PathBeneath(_)
            | Constraint::NamePrefix(_)
    )
}

/// Whether a constraint denies a call without its argument; false for the
/// types that have no such choice.
pub fn is_required(constraint: &Constraint) -> bool {
    match constraint {
        Constraint::Equals(item) => item.required,
        Constraint::OneOf(item) => item.required,
        Constraint::AtMost(item) => item.required,
        Constraint::AtLeast(item) => item.required,
        Constraint::Between(item) => item.required,
        Constraint::DateRange(item) => item.required,
        Constraint::EmailInDomain(item) => item.required,
        Constraint::EmailListInDomain(item) => item.required,
        Constraint::UrlHostIn(item) => item.required,
        Constraint::PathBeneath(item) => item.required,
        Constraint::NamePrefix(item) => item.required,
        Constraint::MaxLength(item) => item.required,
        Constraint::TotalAtMost(item) => item.required,
        Constraint::AllItemsIn(_)
        | Constraint::Forbid(_)
        | Constraint::MaxItems(_)
        | Constraint::Absent(_)
        | Constraint::MaxCalls(_) => false,
    }
}

/// Marks a constraint as required, for the types whose requirement is a
/// check of its own.
pub fn set_required(constraint: &mut Constraint) {
    match constraint {
        Constraint::TotalAtMost(item) => item.required = true,
        Constraint::EmailInDomain(item) => item.required = true,
        Constraint::UrlHostIn(item) => item.required = true,
        Constraint::PathBeneath(item) => item.required = true,
        Constraint::NamePrefix(item) => item.required = true,
        _ => {}
    }
}

/// `` `path`: requirement``, with the array and required notes.
fn describe_requirement(
    path: &[PathStep],
    requirement: &str,
    required: bool,
    is_array: bool,
) -> String {
    let mut text = format!("`{}`: {requirement}", format_path(path));
    if is_array {
        text.push_str(" (every item)");
    }
    text.push_str(if required {
        " (required)"
    } else {
        " (when present)"
    });
    text
}

/// What a constraint requires, as one line of a listing; `is_array` says
/// that the argument of a string type is an array, whose items it checks.
pub fn describe(constraint: &Constraint, is_array: bool) -> String {
    let path: &[PathStep] = constraint.path().map_or(&[], |path| &path.0);
    let path_text = format_path(path);
    let requirement = requirement(constraint);
    let required = is_required(constraint);
    match constraint {
        Constraint::MaxCalls(_) => format!("{requirement} of this tool"),
        Constraint::AllItemsIn(_) => format!("`{path_text}`: every item {requirement}"),
        Constraint::Forbid(forbid) => {
            format!(
                "`{path_text}`: anything but {}",
                quote_scalar(&forbid.value)
            )
        }
        Constraint::Absent(_) => format!("`{path_text}`: must be left out"),
        Constraint::MaxItems(max_items) => {
            format!("`{path_text}`: at most {}", count(max_items.max, "item"))
        }
        Constraint::PathBeneath(path_beneath) => format!(
            "{}; holds only if the server does not follow symlinks out of {}",
            describe_requirement(path, &requirement, required, is_array),
            quote_text(&path_beneath.root)
        ),
        _ if is_item_string_type(constraint) => {
            describe_requirement(path, &requirement, required, is_array)
        }
        _ => describe_requirement(path, &requirement, required, false),
    }
}

/// Whether a value passes the grammar of a string constraint (one item of
/// an array, for the types that check items).
pub fn accepts(constraint: &Constraint, value: &Value) -> bool {
    let Value::String(text) = value else {
        return false;
    };
    let text = text.as_str();
    match constraint {
        Constraint::EmailInDomain(email) => grammars::matches(&email.pattern, text),
        Constraint::EmailListInDomain(email) => grammars::matches(&email.pattern, text),
        Constraint::UrlHostIn(url) => grammars::matches(&url.pattern, text),
        Constraint::PathBeneath(path_beneath) => grammars::matches(&path_beneath.pattern, text),
        Constraint::NamePrefix(name_prefix) => {
            grammars::matches(&name_prefix.pattern, text)
                && !text.contains("..")
                && !text.contains("//")
                && !text.ends_with(".lock")
        }
        Constraint::MaxLength(max_length) => text.len() as u64 <= max_length.max,
        _ => false,
    }
}

/// Whether an argument value equals an allowed value in real units: numbers
/// by value, a date-time string and a date by the instant, in whole seconds.
pub fn is_same_value(value: &Value, allowed: &Scalar) -> bool {
    match (value, allowed) {
        (Value::Bool(left), Scalar::Bool(right)) => left == right,
        (Value::Number(left), Scalar::Number(right)) => {
            match (Decimal::from_number(left), Decimal::from_number(right)) {
                (Some(left), Some(right)) => left == right,
                _ => false,
            }
        }
        (Value::String(text), Scalar::Date(allowed)) => {
            let schema = Value::Object(vec![("format".into(), Value::string("date-time"))]);
            let instant = projection::convert_leaf_value(&Leaf::String(text.as_str()), &schema);
            match (instant, crate::date::parse_datalog_date(allowed)) {
                (Ok(biscuit_auth::builder::Term::Date(left)), Ok(right)) => left == right,
                _ => false,
            }
        }
        (Value::String(text), Scalar::String(allowed)) => text.as_str() == allowed,
        _ => false,
    }
}

/// The hint of a string constraint's refusal: an example that passes.
fn hint(constraint: &Constraint) -> String {
    match constraint {
        Constraint::EmailInDomain(email) => format!(
            "send one bare address per item or argument, e.g. name@{}",
            email.domains[0]
        ),
        Constraint::EmailListInDomain(email) => {
            let domain = &email.domains[0];
            format!("e.g. name@{domain}, other@{domain}")
        }
        Constraint::UrlHostIn(url) => format!(
            "e.g. {}",
            model::url_example(&url.hosts, &url.schemes, url.ports.as_deref())
        ),
        Constraint::PathBeneath(path_beneath) => {
            let example = if path_beneath.root == "/" {
                "/name".to_owned()
            } else {
                format!("{}/name", path_beneath.root)
            };
            format!("e.g. {}", quote_text(&example))
        }
        Constraint::NamePrefix(name_prefix) => {
            format!(
                "e.g. {}",
                quote_text(&format!("{}name", name_prefix.prefix))
            )
        }
        Constraint::MaxLength(_) => "shorten it".to_owned(),
        _ => String::new(),
    }
}

fn is_container(value: &Value) -> bool {
    matches!(value, Value::Array(_) | Value::Object(_))
}

/// Why an argument value (`None` when absent) breaks a constraint, and how
/// to fix the call, without saying where the check comes from.
pub fn explain_violation(constraint: &Constraint, value: Option<&Value>) -> String {
    let path_text = format_path(constraint.path().map_or(&[], |path| &path.0));
    match constraint {
        Constraint::MaxCalls(_) => return format!("{} of this tool", requirement(constraint)),
        Constraint::Forbid(_) => {
            return match value {
                Some(value) if is_container(value) => {
                    format!("`{path_text}` must be a single value")
                }
                _ => format!("`{path_text}` = {} is forbidden", quote_value(value)),
            };
        }
        Constraint::Absent(_) => {
            return format!("`{path_text}` must be left out; this token does not allow it");
        }
        Constraint::MaxItems(max_items) => {
            return match value {
                Some(Value::Array(item_list)) => format!(
                    "`{path_text}` has {}, more than {max}; send at most {max}, in several \
                     calls if needed",
                    count(item_list.len() as u64, "item"),
                    max = max_items.max
                ),
                _ => format!(
                    "`{path_text}` must have at most {}",
                    count(max_items.max, "item")
                ),
            };
        }
        _ => {}
    }

    let requirement = requirement(constraint);
    let hint = hint(constraint);
    let suffix = if hint.is_empty() {
        String::new()
    } else {
        format!("; {hint}")
    };
    let checks_items = is_item_string_type(constraint);
    let has_grammar = checks_items
        || matches!(
            constraint,
            Constraint::EmailListInDomain(_) | Constraint::MaxLength(_)
        );
    let value = match value {
        None if is_required(constraint) => {
            return format!("`{path_text}` is missing; this token requires it: {requirement}");
        }
        None => return format!("`{path_text}` must be {requirement}"),
        Some(Value::Null) => return format!("`{path_text}` is null; it must be {requirement}"),
        Some(value) => value,
    };

    if let (Value::Array(item_list), true) = (
        value,
        checks_items || matches!(constraint, Constraint::AllItemsIn(_)),
    ) {
        for (index, item) in item_list.iter().enumerate() {
            if is_container(item) {
                return format!("`{path_text}[{index}]` must be a single value: {requirement}");
            }
            let item_passes = match constraint {
                Constraint::AllItemsIn(all_items_in) => all_items_in
                    .values
                    .iter()
                    .any(|allowed| is_same_value(item, allowed)),
                _ => accepts(constraint, item),
            };
            if !item_passes {
                return format!(
                    "`{path_text}[{index}]` = {} is not {requirement}{suffix}",
                    quote_value(Some(item))
                );
            }
        }
        return format!("`{path_text}`: every item must be {requirement}");
    }

    if is_container(value) {
        return format!("`{path_text}` must be a single value: {requirement}");
    }
    if has_grammar && accepts(constraint, value) {
        return format!("`{path_text}` must be {requirement}");
    }
    format!(
        "`{path_text}` = {} is not {requirement}{suffix}",
        quote_value(Some(value))
    )
}

/// A bound as a JSON number: an integer when integral, else the nearest
/// binary64 (which keeps its order with the arguments, also read as
/// binary64 by validators).
fn schema_number(value: &Decimal) -> Value {
    if value.is_integral() {
        return Value::Number(Number::from_json_text(value.to_positional()));
    }
    let float: f64 = value.to_positional().parse().expect("decimal text");
    let mut buffer = ryu::Buffer::new();
    Value::Number(Number::from_json_text(buffer.format_finite(float)))
}

/// Values as JSON values for `const` / `enum`, None when one has no exact
/// JSON form (a date would be compared as a string, stricter than the
/// instant the check compares).
fn schema_value_list(value_list: &[Scalar]) -> Option<Vec<Value>> {
    value_list
        .iter()
        .map(|value| match value {
            Scalar::Bool(flag) => Some(Value::Bool(*flag)),
            Scalar::String(text) => Some(Value::string(text.clone())),
            Scalar::Number(number) => match Decimal::from_number(number) {
                Some(decimal) if number.kind() == &NumberKind::Decimal => {
                    Some(schema_number(&decimal))
                }
                Some(_) => Some(Value::Number(number.clone())),
                None => None,
            },
            Scalar::Date(_) => None,
        })
        .collect()
}

fn fragment(members: Vec<(&str, Value)>) -> Option<Value> {
    Some(Value::Object(
        members
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    ))
}

/// The JSON Schema keywords of a constraint never stricter than its
/// compiled check, for a listing that reflects the token; None when no such
/// keyword exists (dates, string grammars, byte lengths).
pub fn to_schema_fragment(constraint: &Constraint) -> Option<Value> {
    match constraint {
        Constraint::Equals(equals) => {
            let value_list = schema_value_list(std::slice::from_ref(&equals.value))?;
            fragment(vec![("const", value_list.into_iter().next()?)])
        }
        Constraint::OneOf(one_of) => {
            let value_list = schema_value_list(&sort_values(&one_of.values))?;
            fragment(vec![("enum", Value::Array(value_list))])
        }
        Constraint::AtMost(at_most) => fragment(vec![("maximum", schema_number(&at_most.max.0))]),
        Constraint::AtLeast(at_least) => {
            fragment(vec![("minimum", schema_number(&at_least.min.0))])
        }
        Constraint::Between(between) => fragment(vec![
            ("minimum", schema_number(&between.min.0)),
            ("maximum", schema_number(&between.max.0)),
        ]),
        Constraint::AllItemsIn(all_items_in) => {
            let value_list = schema_value_list(&sort_values(&all_items_in.values))?;
            fragment(vec![(
                "items",
                Value::Object(vec![("enum".into(), Value::Array(value_list))]),
            )])
        }
        Constraint::MaxItems(max_items) => fragment(vec![(
            "maxItems",
            Value::Number(Number::from_json_text(max_items.max.to_string())),
        )]),
        // what is left of the budget is the server's: only what no call
        // may pass, whatever was spent
        Constraint::TotalAtMost(total) => fragment(vec![
            ("minimum", Value::Number(Number::from_json_text("0"))),
            ("maximum", schema_number(&total.max.0)),
        ]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OneOf;
    use crate::model::{ArgumentPath, Equals};

    fn number(text: &str) -> Value {
        Value::Number(Number::from_json_text(text))
    }

    #[test]
    fn python_repr_of_floats() {
        for (value, text) in [
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1e-7, "1e-07"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5, "1.5"),
            (-0.0, "-0.0"),
            (123.0, "123.0"),
            (1.2345e100, "1.2345e+100"),
            (f64::INFINITY, "Infinity"),
        ] {
            assert_eq!(python_float_repr(value), text);
        }
    }

    #[test]
    fn numbers_render_positionally() {
        for (text, rendered) in [
            ("1e16", "10000000000000000"),
            ("1.0", "1"),
            ("-0.0", "0"),
            ("1e-7", "0.0000001"),
            ("150.50", "150.5"),
            ("1e400", "inf"),
            ("-1e400", "-inf"),
            (
                "123456789012345678901234567890",
                "123456789012345678901234567890",
            ),
        ] {
            assert_eq!(quote_value(Some(&number(text))), rendered);
        }
    }

    #[test]
    fn strings_are_escaped_and_cut() {
        assert_eq!(
            quote_text("é\u{7f}\"\n😀/"),
            r#""\u00e9\u007f\"\n\ud83d\ude00/""#
        );
        let long = "a".repeat(100);
        let quoted = quote_text(&long);
        assert_eq!(quoted.chars().count(), QUOTE_LENGTH);
        assert!(quoted.ends_with("..."));
    }

    #[test]
    fn objects_render_as_json_dumps() {
        let value = Value::Object(vec![
            ("b".into(), number("1.0")),
            ("a".into(), Value::Array(vec![number("1e16"), Value::Null])),
        ]);
        assert_eq!(
            quote_value(Some(&value)),
            r#"{"b": 1.0, "a": [1e+16, null]}"#
        );
        assert_eq!(
            python_json_dumps(&value, true),
            r#"{"a": [1e+16, null], "b": 1.0}"#
        );
    }

    #[test]
    fn dates_are_listed_after_strings_and_bare() {
        let one_of = Constraint::OneOf(OneOf {
            path: ArgumentPath(vec![PathStep::Key("when".into())]),
            values: vec![
                Scalar::String("b".into()),
                Scalar::Date("2026-01-01T00:00:00Z".into()),
                Scalar::String("3".into()),
            ],
            required: true,
        });
        let Constraint::OneOf(inner) = &one_of else {
            unreachable!()
        };
        assert_eq!(
            quote_scalar_list(&inner.values),
            r#"["3", "b", 2026-01-01T00:00:00Z]"#
        );
        let json = crate::json_form::constraint_to_json(&one_of);
        let values: Vec<&str> = json
            .get("values")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(values, ["3", "b", "2026-01-01T00:00:00Z"]);
    }

    #[test]
    fn explanations_name_the_value_and_the_requirement() {
        let equals = Constraint::Equals(Equals {
            path: ArgumentPath(vec![PathStep::Key("a".into()), PathStep::Index(1)]),
            value: Scalar::Number(Number::from_json_text("5")),
            required: true,
        });
        assert_eq!(
            explain_violation(&equals, None),
            "`a[1]` is missing; this token requires it: equal to 5"
        );
        assert_eq!(
            explain_violation(&equals, Some(&number("6"))),
            "`a[1]` = 6 is not equal to 5"
        );
        assert_eq!(
            explain_violation(&equals, Some(&Value::Null)),
            "`a[1]` is null; it must be equal to 5"
        );
        assert_eq!(describe(&equals, false), "`a[1]`: equal to 5 (required)");
    }
}
