//! The projection of a call into authorizer facts (section 2), and the
//! reading of requests before it.
//!
//! Every projection gets `mcp:server`, `mcp:tool`, `time`,
//! `mcp:projection(PROJECTION_VERSION)` and `mcp:schema(server, tool,
//! hash)`; a call also gets one `mcp:arg(path, value)` per JSON leaf of its
//! arguments and one `mcp:arg_container(path, kind)` per object or array
//! below the root. Arguments are projected depth first, object members in
//! code point order of their keys, array items by index, a container's type
//! checked before its children; the first unprojectable value is reported.

use std::sync::LazyLock;

use biscuit_auth::builder::{Fact, Term};
use regex::Regex;

use crate::date::{self, DateError, DateTime};
use crate::decimal::{Decimal, ScaleError};
use crate::errors::{InvalidRequestCode, InvalidRequestError, ProjectionCode, ProjectionError};
use crate::json::{self, get_member, Number, NumberKind, ReadError, ReadOptions, Value, MAX_DEPTH};
use crate::messages::python_float_repr;
use crate::schema::{self, PathStep, TypeSet};

/// Version of the projection: which facts the authorizer emits.
pub const PROJECTION_VERSION: i64 = 2;
/// JSON `number` values are projected as integers in millionths.
pub const NUMBER_SCALE: i64 = 1_000_000;
/// Deepest nesting of the arguments: their depth in a body at `MAX_DEPTH`.
pub const MAX_ARGUMENTS_DEPTH: usize = MAX_DEPTH - 2;
/// Integers beyond are not exact in a double.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Characters Python's `repr` escapes: those `str.isprintable` rejects, by
/// general category (other but surrogates, which a `str` cannot hold; line
/// and paragraph separators; spaces but the ASCII one).
static NON_PRINTABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}--\x20]").expect("valid pattern")
});

/// Why a request body is not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// Not JSON (`NaN` and `Infinity` included).
    NotJson(String),
    Invalid(InvalidRequestError),
}

impl From<InvalidRequestError> for RequestError {
    fn from(error: InvalidRequestError) -> Self {
        RequestError::Invalid(error)
    }
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::NotJson(message) => formatter.write_str(message),
            RequestError::Invalid(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RequestError {}

fn map_read_error(error: ReadError) -> RequestError {
    match error {
        ReadError::Syntax { .. } => RequestError::NotJson(error.to_string()),
        ReadError::DuplicateName(name) => InvalidRequestError::new(
            InvalidRequestCode::DuplicateName,
            format!("duplicate member name {}", python_str_repr(&name)),
        )
        .into(),
        ReadError::TooDeep => InvalidRequestError::new(
            InvalidRequestCode::TooDeep,
            format!("the request is nested deeper than {MAX_DEPTH} levels"),
        )
        .into(),
        ReadError::Surrogate => InvalidRequestError::new(
            InvalidRequestCode::Surrogate,
            "a string of the request holds a UTF-16 surrogate",
        )
        .into(),
    }
}

/// Parses a request body, refusing what two parsers may read apart: two
/// members of the same name, nesting deeper than `MAX_DEPTH`, a lone
/// surrogate.
pub fn parse_request_body(body: &str) -> Result<Value, RequestError> {
    json::read_str(body, &ReadOptions::request()).map_err(map_read_error)
}

/// `parse_request_body` for a body as received, in bytes.
pub fn parse_request_bytes(body: &[u8]) -> Result<Value, RequestError> {
    json::read_bytes(body, &ReadOptions::request()).map_err(map_read_error)
}

/// The tool name and arguments of `tools/call` params; the arguments are
/// an empty object when absent.
pub fn read_call_params(params: &Value) -> Result<(String, Value), InvalidRequestError> {
    let invalid =
        |message: &str| InvalidRequestError::new(InvalidRequestCode::InvalidParams, message);
    let members = params
        .as_object()
        .ok_or_else(|| invalid("params must be an object"))?;
    let tool = match get_member(members, "name") {
        Some(Value::String(name)) => name.clone(),
        _ => return Err(invalid("params.name must be a string")),
    };
    let arguments = match get_member(members, "arguments") {
        None => Value::Object(Vec::new()),
        Some(arguments @ Value::Object(_)) => arguments.clone(),
        Some(_) => return Err(invalid("params.arguments must be an object")),
    };
    check_arguments_depth(&arguments)?;
    if tool.has_surrogate() || arguments.holds_surrogate() {
        return Err(InvalidRequestError::new(
            InvalidRequestCode::Surrogate,
            "a string of the call holds a UTF-16 surrogate",
        ));
    }
    Ok((tool.as_str().to_owned(), arguments))
}

fn check_arguments_depth(arguments: &Value) -> Result<(), InvalidRequestError> {
    if arguments.depth() > MAX_ARGUMENTS_DEPTH {
        return Err(InvalidRequestError::new(
            InvalidRequestCode::TooDeep,
            format!("the arguments are nested deeper than {MAX_ARGUMENTS_DEPTH} levels"),
        ));
    }
    Ok(())
}

/// Why a call is not projected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactError {
    InvalidRequest(InvalidRequestError),
    Projection(ProjectionError),
    /// The schema hash cannot be written (a lone surrogate in the schema).
    Schema(crate::canonical::CanonicalJsonError),
}

impl From<InvalidRequestError> for FactError {
    fn from(error: InvalidRequestError) -> Self {
        FactError::InvalidRequest(error)
    }
}

impl From<ProjectionError> for FactError {
    fn from(error: ProjectionError) -> Self {
        FactError::Projection(error)
    }
}

/// A fact from its name and terms.
pub fn make_fact(name: &str, terms: Vec<Term>) -> Fact {
    Fact::new(name.to_owned(), terms)
}

/// The term of an argument path.
pub fn path_term(path: &[PathStep]) -> Term {
    Term::Array(
        path.iter()
            .map(|step| match step {
                PathStep::Key(key) => Term::Str(key.clone()),
                PathStep::Index(index) => Term::Integer(*index as i64),
            })
            .collect(),
    )
}

/// The facts of a call or listing that do not depend on arguments.
pub fn get_context_fact_list(server: &str, tool: &str, schema_hash: &[u8], now: u64) -> Vec<Fact> {
    vec![
        make_fact("mcp:server", vec![Term::Str(server.to_owned())]),
        make_fact("mcp:tool", vec![Term::Str(tool.to_owned())]),
        make_fact("time", vec![Term::Date(now)]),
        make_fact("mcp:projection", vec![Term::Integer(PROJECTION_VERSION)]),
        make_fact(
            "mcp:schema",
            vec![
                Term::Str(server.to_owned()),
                Term::Str(tool.to_owned()),
                Term::Bytes(schema_hash.to_vec()),
            ],
        ),
    ]
}

/// Projects one call into authorizer facts (see the module documentation).
///
/// `now` is the time of the call, as a Datalog date.
pub fn get_fact_list(
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    now: u64,
) -> Result<Vec<Fact>, FactError> {
    let members = arguments.as_object().ok_or_else(|| {
        InvalidRequestError::new(
            InvalidRequestCode::InvalidParams,
            "arguments must be an object",
        )
    })?;
    check_arguments_depth(arguments)?;
    if arguments.holds_surrogate() {
        return Err(InvalidRequestError::new(
            InvalidRequestCode::Surrogate,
            "a string of the call holds a UTF-16 surrogate",
        )
        .into());
    }

    // a schema that is not an object types nothing and hashes as `{}`
    let normalized = schema::get_normalized(schema);
    let schema_hash = normalized.hash.clone().map_err(FactError::Schema)?;
    let mut fact_list = get_context_fact_list(server, tool, &schema_hash, now);
    let empty = Value::Object(Vec::new());
    for (key, value) in sorted_members(members) {
        let child_schema = get_property_schema(&normalized.value, key.as_str()).unwrap_or(&empty);
        collect_arg_facts(
            value,
            child_schema,
            &mut vec![PathStep::Key(key.as_str().to_owned())],
            &mut fact_list,
        )?;
    }
    Ok(fact_list)
}

fn sorted_members(members: &json::Members) -> Vec<&(json::JsonString, Value)> {
    let mut sorted: Vec<_> = members.iter().collect();
    sorted.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));
    sorted
}

/// The sub-schema of an object property: `properties`, then
/// `additionalProperties`; None when missing or not an object.
fn get_property_schema<'a>(schema: &'a Value, key: &str) -> Option<&'a Value> {
    let sub_schema = match schema
        .get("properties")
        .and_then(Value::as_object)
        .and_then(|properties| properties.iter().find(|(name, _)| name.as_str() == key))
    {
        Some((_, sub_schema)) => Some(sub_schema),
        None => schema.get("additionalProperties"),
    };
    sub_schema.filter(|sub_schema| matches!(sub_schema, Value::Object(_)))
}

/// The JSON Schema types of a value (both numeric ones if integral).
fn get_json_type_list(value: &Value) -> &'static [&'static str] {
    match value {
        Value::Null => &["null"],
        Value::Bool(_) => &["boolean"],
        Value::Number(number) if is_integral(number) => &["integer", "number"],
        Value::Number(_) => &["number"],
        Value::String(_) => &["string"],
        Value::Object(_) => &["object"],
        Value::Array(_) => &["array"],
    }
}

fn collect_arg_facts(
    value: &Value,
    schema: &Value,
    path: &mut Vec<PathStep>,
    fact_list: &mut Vec<Fact>,
) -> Result<(), ProjectionError> {
    let type_set = schema::get_type_set(schema);
    let error = |code, message: String, path: &[PathStep]| ProjectionError {
        code,
        message,
        path: Some(path.to_vec()),
        type_list: type_set.iter().copied().collect(),
    };
    // a JSON number beyond binary64 (`1e400`), on any node
    if let Value::Number(number) = value {
        if Decimal::from_number(number).is_none() {
            return Err(error(
                ProjectionCode::OutOfRange,
                format!("argument {}: number out of range", python_path_repr(path)),
                path,
            ));
        }
    }
    if !type_set.is_empty()
        && !get_json_type_list(value)
            .iter()
            .any(|name| type_set.contains(name))
    {
        return Err(error(
            ProjectionCode::WrongType,
            format!(
                "argument {} is not of type {}",
                python_path_repr(path),
                python_list_repr(type_set.iter().map(|name| python_str_repr(name)))
            ),
            path,
        ));
    }

    let empty = Value::Object(Vec::new());
    match value {
        Value::Object(members) => {
            fact_list.push(container_fact(path, "object"));
            for (key, child) in sorted_members(members) {
                let child_schema = get_property_schema(schema, key.as_str()).unwrap_or(&empty);
                path.push(PathStep::Key(key.as_str().to_owned()));
                collect_arg_facts(child, child_schema, path, fact_list)?;
                path.pop();
            }
        }
        Value::Array(items) => {
            fact_list.push(container_fact(path, "array"));
            let item_schema = schema
                .get("items")
                .filter(|items| matches!(items, Value::Object(_)))
                .unwrap_or(&empty);
            for (index, child) in items.iter().enumerate() {
                path.push(PathStep::Index(index as u64));
                collect_arg_facts(child, item_schema, path, fact_list)?;
                path.pop();
            }
        }
        Value::Null => fact_list.push(make_fact("mcp:arg", vec![path_term(path), Term::Null])),
        _ => {
            let leaf = convert_leaf_value(&Leaf::from_value(value), schema).map_err(|inner| {
                error(
                    inner.code,
                    format!("argument {}: {inner}", python_path_repr(path)),
                    path,
                )
            })?;
            fact_list.push(make_fact("mcp:arg", vec![path_term(path), leaf]));
        }
    }
    Ok(())
}

fn container_fact(path: &[PathStep], kind: &str) -> Fact {
    make_fact(
        "mcp:arg_container",
        vec![path_term(path), Term::Str(kind.to_owned())],
    )
}

/// A leaf value: a JSON scalar, or a date-time of a caller (a bound).
#[derive(Clone, Debug)]
pub enum Leaf<'a> {
    Bool(bool),
    Number(&'a Number),
    /// An exact decimal (a bound of a policy).
    Decimal(&'a Decimal),
    String(&'a str),
    DateTime(DateTime),
}

impl<'a> Leaf<'a> {
    fn from_value(value: &'a Value) -> Self {
        match value {
            Value::Bool(flag) => Leaf::Bool(*flag),
            Value::Number(number) => Leaf::Number(number),
            Value::String(text) => Leaf::String(text.as_str()),
            _ => unreachable!("containers and null are not leaves"),
        }
    }
}

/// Whether a number has an integral finite value (`5`, `5.0`).
pub fn is_integral(number: &Number) -> bool {
    Decimal::from_number(number).is_some_and(|value| value.is_integral())
}

/// Converts a leaf into the term the authorizer compares (section 2.4):
/// booleans and strings unchanged; numbers scaled under a `number` type,
/// otherwise integral ones as plain integers and other ones scaled;
/// `format: date-time` strings and date-times as dates. The JSON type is
/// not checked here.
pub fn convert_leaf_value(leaf: &Leaf, schema: &Value) -> Result<Term, ProjectionError> {
    match leaf {
        Leaf::Bool(flag) => Ok(Term::Bool(*flag)),
        Leaf::Number(number) => {
            let value = Decimal::from_number(number).ok_or_else(|| {
                ProjectionError::new(
                    ProjectionCode::OutOfRange,
                    format!("number out of range: {}", number.text()),
                )
            })?;
            convert_number(&value, &schema::get_type_set(schema)).map(Term::Integer)
        }
        Leaf::Decimal(value) => {
            convert_number(value, &schema::get_type_set(schema)).map(Term::Integer)
        }
        Leaf::DateTime(date_time) => {
            if date_time.offset_seconds.is_none() {
                return Err(ProjectionError::new(
                    ProjectionCode::InvalidDateTime,
                    "datetime without timezone",
                ));
            }
            date::to_datalog_date(date_time)
                .map(Term::Date)
                .map_err(date_error)
        }
        Leaf::String(text) => {
            if schema.get("format").and_then(Value::as_str) == Some("date-time") {
                return date::parse_datalog_date(text)
                    .map(Term::Date)
                    .map_err(date_error);
            }
            Ok(Term::Str((*text).to_owned()))
        }
    }
}

fn date_error(error: DateError) -> ProjectionError {
    match error {
        DateError::Invalid => {
            ProjectionError::new(ProjectionCode::InvalidDateTime, "not an RFC 3339 date-time")
        }
        DateError::OutOfRange => {
            ProjectionError::new(ProjectionCode::OutOfRange, "date-time out of range")
        }
    }
}

fn convert_number(value: &Decimal, type_set: &TypeSet) -> Result<i64, ProjectionError> {
    let text = value.to_string();
    let scale = |value: &Decimal| {
        value.scale().map_err(|error| match error {
            ScaleError::TooPrecise => ProjectionError::new(
                ProjectionCode::TooPrecise,
                format!("number not representable in millionths: {text}"),
            ),
            ScaleError::OutOfRange => ProjectionError::new(
                ProjectionCode::OutOfRange,
                format!("scaled number out of int64 range: {text}"),
            ),
        })
    };

    if type_set.contains("number") {
        return scale(value);
    }
    if value.is_integral() {
        // JSON parsers may decode `5.0` as a float: 5 whatever the text
        return match value.to_i128() {
            Some(integer) if integer.abs() <= i128::from(MAX_SAFE_INTEGER) => Ok(integer as i64),
            _ => Err(ProjectionError::new(
                ProjectionCode::OutOfRange,
                format!("integer out of range (2^53 - 1): {}", text),
            )),
        };
    }
    if type_set.contains("integer") {
        let mut error = ProjectionError::new(
            ProjectionCode::WrongType,
            format!("non-integral value for integer schema: {}", text),
        );
        error.type_list = type_set.iter().copied().collect();
        return Err(error);
    }
    scale(value)
}

/// A path as Python's `repr` of its list writes it (`['items', 0]`), for
/// messages.
pub fn python_path_repr(path: &[PathStep]) -> String {
    python_list_repr(path.iter().map(|step| match step {
        PathStep::Key(key) => python_str_repr(key),
        PathStep::Index(index) => index.to_string(),
    }))
}

/// A list of items already written, as Python's `repr` of a list writes it.
pub fn python_list_repr(item_list: impl Iterator<Item = String>) -> String {
    format!("[{}]", item_list.collect::<Vec<_>>().join(", "))
}

/// A JSON value as Python's `repr` writes what `json.loads` reads it into
/// (`None`, `True`, `'text'`, `[1, 2.5]`, `{'a': 1}`), for messages; a
/// `Decimal` of a Python caller as `Decimal('1.5')`, a non-finite number as
/// `inf`. Lone surrogates are written as the replacement characters the
/// value holds.
pub fn python_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(flag) => if *flag { "True" } else { "False" }.to_owned(),
        Value::Number(number) => match number.kind() {
            NumberKind::Json if number.is_integer_text() => Decimal::parse(number.text())
                .map(|decimal| decimal.to_positional())
                .unwrap_or_else(|| number.text().to_owned()),
            NumberKind::Json => match number.to_f64() {
                float if float.is_infinite() && float < 0.0 => "-inf".to_owned(),
                float if float.is_infinite() => "inf".to_owned(),
                float => python_float_repr(float),
            },
            NumberKind::Decimal => format!("Decimal({})", python_str_repr(number.text())),
            NumberKind::NonFinite => "inf".to_owned(),
        },
        Value::String(text) => python_str_repr(text.as_str()),
        Value::Array(item_list) => python_list_repr(item_list.iter().map(python_repr)),
        Value::Object(members) => {
            let member_list: Vec<String> = members
                .iter()
                .map(|(key, item)| {
                    format!("{}: {}", python_str_repr(key.as_str()), python_repr(item))
                })
                .collect();
            format!("{{{}}}", member_list.join(", "))
        }
    }
}

/// A string as Python's `repr` writes it: characters `str.isprintable`
/// rejects escaped (`\x..`, `\u....`, `\U........`), by the Unicode
/// version of the `regex` crate, which may differ from Python's on
/// characters assigned in between.
pub fn python_str_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut output = String::from(quote);
    for character in text.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            _ if character == quote => {
                output.push('\\');
                output.push(character);
            }
            _ if character.is_ascii_graphic() || character == ' ' => output.push(character),
            _ if is_non_printable(character) => {
                let code = character as u32;
                if code < 0x100 {
                    output.push_str(&format!("\\x{code:02x}"));
                } else if code < 0x10000 {
                    output.push_str(&format!("\\u{code:04x}"));
                } else {
                    output.push_str(&format!("\\U{code:08x}"));
                }
            }
            _ => output.push(character),
        }
    }
    output.push(quote);
    output
}

fn is_non_printable(character: char) -> bool {
    let mut buffer = [0; 4];
    NON_PRINTABLE.is_match(character.encode_utf8(&mut buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_repr_of_json_values() {
        let value = parse_request_body(
            r#"{"a": [null, true, false, 0, -3, 1.5, 1e2, "it's", "x"], "b": {}}"#,
        )
        .unwrap();
        assert_eq!(
            python_repr(&value),
            r#"{'a': [None, True, False, 0, -3, 1.5, 100.0, "it's", 'x'], 'b': {}}"#
        );
        assert_eq!(
            python_repr(&Value::Number(Number::from_decimal_text("1.50"))),
            "Decimal('1.50')"
        );
        assert_eq!(python_repr(&Value::Number(Number::non_finite())), "inf");
        assert_eq!(python_repr(&parse_request_body("-1e400").unwrap()), "-inf");
        assert_eq!(
            python_str_repr("\u{7f}\u{a0}é\u{200b}\u{2028}😀\u{e0001}\u{10ffff}"),
            r"'\x7f\xa0é\u200b\u2028😀\U000e0001\U0010ffff'"
        );
        assert_eq!(
            python_path_repr(&[PathStep::Key("a".to_owned()), PathStep::Index(0)]),
            "['a', 0]"
        );
    }

    #[test]
    fn call_params() {
        let body = parse_request_body(
            r#"{"params": {"name": "t", "arguments": {"a": [1, {"b": null}]}}}"#,
        )
        .unwrap();
        let (tool, arguments) = read_call_params(body.get("params").unwrap()).unwrap();
        assert_eq!(tool, "t");
        let schema = Value::Object(Vec::new());
        let fact_list = get_fact_list("s", &tool, &arguments, &schema, 0).unwrap();
        let mut text_list: Vec<String> = fact_list.iter().map(|fact| fact.to_string()).collect();
        text_list.sort();
        assert_eq!(text_list[0], r#"mcp:arg(["a", 0], 1)"#);
        assert_eq!(text_list[1], r#"mcp:arg(["a", 1, "b"], null)"#);
    }
}
