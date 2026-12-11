//! Constraint-aware tool listing (section 11): `tools/list` shows the
//! constraints the token puts on each listed tool, as a suffix to its
//! description in plain words and as JSON Schema keywords added to a copy
//! of its `inputSchema`, both switched separately by the operator.
//! Informational only: calls are still authorized against the token.
//!
//! - Constraints come from the checks of the authority block and of the
//!   appended blocks made of checks only (an appended block with facts or
//!   rules can make its own checks pass, or hide a fake check in a string:
//!   its checks count as unrecognized; budget declarations are the facts it
//!   may hold, since no check reads them), read by
//!   `decompiler::recognize_check` with the tool's schema and the block's
//!   index (a declaration stating another block is unrecognized). Only
//!   statements of a listed tool count: constraints, budgets, and required
//!   arrays and arguments for the `required` keyword.
//! - Unrecognized checks cannot be tied to a tool: when the token has one,
//!   every listed tool's description ends with `OTHER_CHECKS_LINE`.
//! - Description: `DESCRIPTION_HEADER`, then one line per constraint
//!   (`messages::describe`), grouped by argument in order of first
//!   appearance, duplicates removed; a line for an argument whose values
//!   have none in common; at most `description_max_length` characters, the
//!   lines left out counted.
//! - Keywords, never stricter than the token: only where the argument's
//!   path goes through `properties` of plain object schemas (`type:
//!   object`, no `$ref`, `anyOf`, `oneOf`, `allOf`); several constraints
//!   and the server's own keywords intersected (smallest `maximum` and
//!   `maxItems`, largest `minimum`, `const` / `enum` values in common by
//!   JSON equality); a required constraint adds the name to `required` at
//!   every step of its path.
//! - Tools with nothing to show are returned as None: the caller keeps the
//!   tool it gave.

use std::cmp::Ordering;
use std::collections::HashMap;

use biscuit_auth::Biscuit;

use crate::compiler::ToolSchema;
use crate::decimal::Decimal;
use crate::decompiler::{self, CheckKind};
use crate::json::{get_member, set_member, Number, NumberKind, Value};
use crate::messages::{self, format_path, python_json_dumps};
use crate::model::Constraint;
use crate::schema::{self, PathStep, SCHEMA_HASH_LENGTH};

pub const DESCRIPTION_HEADER: &str = "Limits of this token (calls outside them are refused):";
pub const OTHER_CHECKS_LINE: &str = "this token has other checks that may refuse some calls";
/// Characters of the description suffix, header included.
pub const DESCRIPTION_MAX_LENGTH: usize = 600;

const CHECK_PREFIXES: [&str; 3] = ["check if ", "check all ", "reject if "];
const COMBINATOR_KEYS: [&str; 4] = ["$ref", "anyOf", "oneOf", "allOf"];

/// What the listing shows: the description suffix, the keywords, and the
/// length of the suffix.
#[derive(Clone, Copy, Debug)]
pub struct ListingOptions {
    pub description: bool,
    pub keywords: bool,
    pub description_max_length: usize,
}

impl Default for ListingOptions {
    fn default() -> Self {
        ListingOptions {
            description: true,
            keywords: true,
            description_max_length: DESCRIPTION_MAX_LENGTH,
        }
    }
}

/// The intersected keywords of one argument.
#[derive(Clone, Debug, Default)]
struct Limits {
    maximum: Option<Value>,
    minimum: Option<Value>,
    max_items: Option<Value>,
    values: Option<Vec<Value>>,
    item_values: Option<Vec<Value>>,
    required: bool,
}

/// The listed tools with the token's constraints shown: per input tool (a
/// JSON object as the server lists it: `name`, `description`,
/// `inputSchema`, ...), its annotated copy, or None when there is nothing
/// to show.
pub fn annotate_tool_list(
    token: &Biscuit,
    server: &str,
    tool_list: &[Value],
    options: &ListingOptions,
) -> Result<Vec<Option<Value>>, biscuit_auth::error::Token> {
    if !options.description && !options.keywords {
        return Ok(vec![None; tool_list.len()]);
    }

    let tool_name = |tool: &Value| tool.get("name").and_then(Value::as_str).map(str::to_owned);
    let mut schema_list: Vec<ToolSchema> = Vec::new();
    for tool in tool_list {
        let Some(name) = tool_name(tool) else {
            continue;
        };
        // the last tool of a name wins, as in a dictionary
        schema_list.retain(|entry| entry.tool != name);
        schema_list.push(ToolSchema {
            server: server.to_owned(),
            tool: name,
            schema: tool.get("inputSchema").cloned().unwrap_or(Value::Null),
        });
    }
    let reading = read_token(token, server, &schema_list)?;

    let mut annotated_list = Vec::new();
    for tool in tool_list {
        let name = tool_name(tool).unwrap_or_default();
        let required_path_list: Vec<&Vec<PathStep>> = reading
            .required_list
            .iter()
            .filter(|(tool, _)| *tool == name)
            .map(|(_, path)| path)
            .collect();
        let constraint_list: Vec<Constraint> = reading
            .constraint_list
            .iter()
            .filter(|(tool, _)| *tool == name)
            .map(|(_, constraint)| mark_required(constraint, &required_path_list))
            .collect();
        if constraint_list.is_empty() && required_path_list.is_empty() && !reading.has_other_check {
            annotated_list.push(None);
            continue;
        }

        let limit_list = get_limit_list(&constraint_list);
        let mut annotated = tool.clone();
        let input_schema = tool
            .get("inputSchema")
            .filter(|schema| schema.as_object().is_some());
        if let (true, Some(input_schema)) = (options.keywords, input_schema) {
            let mut schema = input_schema.clone();
            add_keywords(&mut schema, &limit_list, &required_path_list);
            set_key(&mut annotated, "inputSchema", schema);
        }

        let line_list = get_line_list(
            &constraint_list,
            &limit_list,
            reading.has_other_check,
            input_schema,
        );
        if options.description && !line_list.is_empty() {
            let suffix = build_suffix(&line_list, options.description_max_length);
            // a description that is no string (MCP says it is one) counts
            // as none
            let description = match tool.get("description") {
                Some(Value::String(text)) if !text.as_str().is_empty() => {
                    format!("{}\n\n{suffix}", text.as_str())
                }
                _ => suffix,
            };
            set_key(&mut annotated, "description", Value::string(description));
        }
        annotated_list.push(Some(annotated));
    }
    Ok(annotated_list)
}

fn set_key(value: &mut Value, key: &str, item: Value) {
    if let Value::Object(members) = value {
        set_member(members, key, item);
    }
}

struct TokenReading {
    /// Per tool name, its constraints in block and check order.
    constraint_list: Vec<(String, Constraint)>,
    /// Per tool name, the paths of its required arrays.
    required_list: Vec<(String, Vec<PathStep>)>,
    has_other_check: bool,
}

fn read_token(
    token: &Biscuit,
    server: &str,
    schema_list: &[ToolSchema],
) -> Result<TokenReading, biscuit_auth::error::Token> {
    let mut reading = TokenReading {
        constraint_list: Vec::new(),
        required_list: Vec::new(),
        has_other_check: false,
    };
    for (block_index, statement_list) in decompiler::get_block_statement_list(token)?
        .into_iter()
        .enumerate()
    {
        let check_list: Vec<&String> = statement_list
            .iter()
            .filter(|statement| {
                CHECK_PREFIXES
                    .iter()
                    .any(|prefix| statement.starts_with(prefix))
            })
            .collect();
        let budget_list: Vec<&String> = statement_list
            .iter()
            .filter(|statement| decompiler::is_budget_fact(statement))
            .collect();
        // an appended block with other facts or rules may change its own
        // checks, or hide a fake one in a string; no check reads a budget
        if block_index > 0 && check_list.len() + budget_list.len() != statement_list.len() {
            reading.has_other_check |= !check_list.is_empty();
            continue;
        }

        let block_index = block_index as u32;
        let drifted_tool_list = get_drifted_tool_list(&check_list, server, schema_list);
        for source in check_list.into_iter().chain(budget_list) {
            // a block compiled against another schema of the tool cannot
            // round-trip on this one: read as written
            let recognized = decompiler::recognize_check_as_written(
                source,
                schema_list,
                block_index,
            )
            .filter(|recognized| {
                recognized
                    .tool
                    .as_ref()
                    .is_some_and(|tool| drifted_tool_list.contains(tool))
                    || decompiler::is_compiled_as(source, recognized, schema_list, block_index)
            });
            let Some(recognized) = recognized else {
                reading.has_other_check = true;
                continue;
            };
            let (Some(check_server), Some(tool)) = (&recognized.server, &recognized.tool) else {
                continue;
            };
            if check_server != server || !schema_list.iter().any(|entry| entry.tool == *tool) {
                continue;
            }
            match recognized.kind {
                CheckKind::Constraint | CheckKind::Budget => reading
                    .constraint_list
                    .push((tool.clone(), recognized.constraint.expect("constraint"))),
                CheckKind::RequiredArray | CheckKind::RequiredArgument => reading
                    .required_list
                    .push((tool.clone(), recognized.path.expect("path"))),
                _ => {}
            }
        }
    }
    Ok(reading)
}

/// The tools of `server` a block binds to another schema hash than their
/// schema's.
fn get_drifted_tool_list(
    check_list: &[&String],
    server: &str,
    schema_list: &[ToolSchema],
) -> Vec<String> {
    let mut drifted_tool_list = Vec::new();
    // a block may name a tool in many alternatives: hash each schema once
    let mut hash_by_tool: HashMap<&str, Option<[u8; SCHEMA_HASH_LENGTH]>> = HashMap::new();
    for source in check_list {
        let Some(binding_list) = decompiler::recognize_check(source, &[], 0)
            .and_then(|recognized| recognized.binding_list)
        else {
            continue;
        };
        for (binding_server, tool, schema_hash) in binding_list {
            let Some(entry) = schema_list
                .iter()
                .find(|entry| binding_server == server && entry.tool == tool)
            else {
                continue;
            };
            let actual = *hash_by_tool
                .entry(entry.tool.as_str())
                .or_insert_with(|| schema::get_schema_hash(&entry.schema).ok());
            if actual != Some(schema_hash) {
                drifted_tool_list.push(tool);
            }
        }
    }
    drifted_tool_list
}

/// A string type on an array, marked required when its array is; a budget
/// on an argument, when the argument is.
fn mark_required(constraint: &Constraint, required_path_list: &[&Vec<PathStep>]) -> Constraint {
    let mut constraint = constraint.clone();
    let has_required_check = messages::is_item_string_type(&constraint)
        || matches!(constraint, Constraint::TotalAtMost(_));
    if has_required_check
        && !messages::is_required(&constraint)
        && required_path_list.contains(&&constraint_path(&constraint))
    {
        messages::set_required(&mut constraint);
    }
    constraint
}

/// The path a constraint is listed under: its argument's, or the empty path
/// for `max_calls`, which limits the tool.
fn constraint_path(constraint: &Constraint) -> Vec<PathStep> {
    constraint
        .path()
        .map_or_else(Vec::new, |path| path.0.clone())
}

/// The intersected limits per argument path, in order of first appearance.
fn get_limit_list(constraint_list: &[Constraint]) -> Vec<(Vec<PathStep>, Limits)> {
    let mut limit_list: Vec<(Vec<PathStep>, Limits)> = Vec::new();
    for constraint in constraint_list {
        let path = &constraint_path(constraint);
        let index = match limit_list.iter().position(|(known, _)| known == path) {
            Some(index) => index,
            None => {
                limit_list.push((path.clone(), Limits::default()));
                limit_list.len() - 1
            }
        };
        let limits = &mut limit_list[index].1;
        if messages::is_required(constraint) {
            limits.required = true;
        }
        if let Some(Value::Object(fragment)) = messages::to_schema_fragment(constraint) {
            merge_fragment(limits, fragment);
        }
    }
    limit_list
}

fn merge_fragment(limits: &mut Limits, fragment: Vec<(crate::json::JsonString, Value)>) {
    for (key, value) in fragment {
        match key.as_str() {
            "const" => limits.values = Some(intersect(limits.values.as_deref(), &[value])),
            "enum" => {
                let value_list = value.as_array().cloned().unwrap_or_default();
                limits.values = Some(intersect(limits.values.as_deref(), &value_list));
            }
            "items" => {
                let value_list = value
                    .get("enum")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                limits.item_values = Some(intersect(limits.item_values.as_deref(), &value_list));
            }
            "maximum" => limits.maximum = Some(pick(limits.maximum.take(), value, Ordering::Less)),
            "maxItems" => {
                limits.max_items = Some(pick(limits.max_items.take(), value, Ordering::Less));
            }
            "minimum" => {
                limits.minimum = Some(pick(limits.minimum.take(), value, Ordering::Greater));
            }
            _ => {}
        }
    }
}

/// Python's `min` (`Less`) or `max` (`Greater`) of a kept value and a new
/// one: the kept one on a tie.
fn pick(kept: Option<Value>, value: Value, wanted: Ordering) -> Value {
    match kept {
        Some(kept) if compare_numbers(&value, &kept) != Some(wanted) => kept,
        _ => value,
    }
}

/// The exact order of two JSON numbers, as Python compares an `int` and a
/// `float`; None if one is not a number.
fn compare_numbers(left: &Value, right: &Value) -> Option<Ordering> {
    let (Value::Number(left), Value::Number(right)) = (left, right) else {
        return None;
    };
    match (exact_value(left), exact_value(right)) {
        (Some(left), Some(right)) => Some(left.cmp(&right)),
        _ => left.to_f64().partial_cmp(&right.to_f64()),
    }
}

/// The exact value of a JSON number as Python reads it: an integer exactly,
/// a float as its binary64; None beyond the binary64 range.
fn exact_value(number: &Number) -> Option<Decimal> {
    match number.kind() {
        NumberKind::Json if number.is_integer_text() => Decimal::parse(number.text()),
        NumberKind::Json => Decimal::from_f64_exact(number.to_f64()),
        _ => Decimal::from_number(number),
    }
}

/// Whether two values are equal as JSON values: `1` and `1.0`, not `true`.
fn json_value_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Bool(left), Value::Bool(right)) => left == right,
        (Value::Number(_), Value::Number(_)) => {
            compare_numbers(left, right) == Some(Ordering::Equal)
        }
        (Value::Bool(_) | Value::Number(_), _) | (_, Value::Bool(_) | Value::Number(_)) => false,
        _ => python_json_dumps(left, true) == python_json_dumps(right, true),
    }
}

/// The values of `value_list` also in `other_list`; all of `other_list`
/// when there is no list yet.
fn intersect(value_list: Option<&[Value]>, other_list: &[Value]) -> Vec<Value> {
    match value_list {
        None => other_list.to_vec(),
        Some(value_list) => value_list
            .iter()
            .filter(|value| {
                other_list
                    .iter()
                    .any(|other| json_value_equal(value, other))
            })
            .cloned()
            .collect(),
    }
}

/// Writes the limits into a copy of an `inputSchema`, where the path allows.
fn add_keywords(
    schema: &mut Value,
    limit_list: &[(Vec<PathStep>, Limits)],
    required_path_list: &[&Vec<PathStep>],
) {
    for path in required_path_list {
        add_required(schema, path);
    }

    for (path, limits) in limit_list {
        if !has_property_chain(schema, path) {
            continue;
        }
        if limits.required {
            add_required(schema, path);
        }
        if let Some(argument) = get_property_mut(schema, path) {
            write_limits(argument, limits);
        }
    }
}

fn is_plain_object(node: &Value) -> bool {
    let Value::Object(members) = node else {
        return false;
    };
    get_member(members, "type").and_then(Value::as_str) == Some("object")
        && !members
            .iter()
            .any(|(key, _)| COMBINATOR_KEYS.contains(&key.as_str()))
}

/// The `properties` of a plain object schema holding `name` as an object.
fn property<'a>(node: &'a Value, name: &str) -> Option<&'a Value> {
    if !is_plain_object(node) {
        return None;
    }
    node.get("properties")
        .and_then(|properties| properties.get(name))
        .filter(|child| child.as_object().is_some())
}

/// Whether every step of a non-empty path is a property of a plain object
/// schema (no array index).
fn has_property_chain(schema: &Value, path: &[PathStep]) -> bool {
    let mut node = schema;
    for step in path {
        let PathStep::Key(key) = step else {
            return false;
        };
        let Some(child) = property(node, key) else {
            return false;
        };
        node = child;
    }
    !path.is_empty()
}

fn property_mut<'a>(node: &'a mut Value, name: &str) -> Option<&'a mut Value> {
    let Value::Object(members) = node else {
        return None;
    };
    let (_, properties) = members
        .iter_mut()
        .find(|(key, _)| key.as_str() == "properties")?;
    let Value::Object(properties) = properties else {
        return None;
    };
    properties
        .iter_mut()
        .find(|(key, _)| key.as_str() == name)
        .map(|(_, child)| child)
}

fn get_property_mut<'a>(schema: &'a mut Value, path: &[PathStep]) -> Option<&'a mut Value> {
    let mut node = schema;
    for step in path {
        let PathStep::Key(key) = step else {
            return None;
        };
        node = property_mut(node, key)?;
    }
    Some(node)
}

/// Adds every step of a property chain to its parent's `required`.
fn add_required(schema: &mut Value, path: &[PathStep]) {
    if !has_property_chain(schema, path) {
        return;
    }
    let mut node = schema;
    for step in path {
        let PathStep::Key(key) = step else {
            return;
        };
        if let Value::Object(members) = node {
            if get_member(members, "required").is_none() {
                members.push(("required".into(), Value::Array(Vec::new())));
            }
            let (_, required) = members
                .iter_mut()
                .find(|(name, _)| name.as_str() == "required")
                .expect("required set");
            if let Value::Array(name_list) = required {
                if !name_list.iter().any(|name| name.as_str() == Some(key)) {
                    name_list.push(Value::string(key.clone()));
                }
            }
        }
        node = property_mut(node, key).expect("property chain");
    }
}

fn is_number(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Number(_)))
}

/// Writes intersected limits next to an argument's own keywords.
fn write_limits(argument: &mut Value, limits: &Limits) {
    let Value::Object(members) = argument else {
        return;
    };
    for (key, limit, wanted) in [
        ("maximum", &limits.maximum, Ordering::Less),
        ("minimum", &limits.minimum, Ordering::Greater),
        ("maxItems", &limits.max_items, Ordering::Less),
    ] {
        let Some(limit) = limit else {
            continue;
        };
        let existing = get_member(members, key);
        let value = if is_number(existing) {
            pick(existing.cloned(), limit.clone(), wanted)
        } else {
            limit.clone()
        };
        set_member(members, key, value);
    }

    if let Some(value_list) = &limits.values {
        write_values(members, value_list);
    }
    if let Some(value_list) = &limits.item_values {
        if get_member(members, "items").is_none() {
            members.push(("items".into(), Value::Object(Vec::new())));
        }
        let (_, items) = members
            .iter_mut()
            .find(|(key, _)| key.as_str() == "items")
            .expect("items set");
        if let Value::Object(item_members) = items {
            write_values(item_members, value_list);
        }
    }
}

/// Writes `const` or `enum`: the values also allowed by the node's own.
fn write_values(members: &mut crate::json::Members, value_list: &[Value]) {
    let value_list = if let Some(constant) = get_member(members, "const") {
        intersect(Some(std::slice::from_ref(constant)), value_list)
    } else if let Some(Value::Array(enum_list)) = get_member(members, "enum") {
        intersect(Some(enum_list), value_list)
    } else {
        value_list.to_vec()
    };
    match value_list.len() {
        0 => {}
        1 => set_member(members, "const", value_list.into_iter().next().unwrap()),
        _ => set_member(members, "enum", Value::Array(value_list)),
    }
}

/// The description lines: constraints by argument, then notices.
fn get_line_list(
    constraint_list: &[Constraint],
    limit_list: &[(Vec<PathStep>, Limits)],
    has_other_check: bool,
    schema: Option<&Value>,
) -> Vec<String> {
    let normalized = schema.map(schema::get_normalized);
    let mut line_by_path: Vec<(Vec<PathStep>, Vec<String>)> = limit_list
        .iter()
        .map(|(path, _)| (path.clone(), Vec::new()))
        .collect();
    for constraint in constraint_list {
        let path = &constraint_path(constraint);
        let is_array = messages::is_item_string_type(constraint)
            && normalized
                .as_ref()
                .is_some_and(|normalized| is_array(&normalized.value, path));
        let line = messages::describe(constraint, is_array);
        let (_, path_line_list) = line_by_path
            .iter_mut()
            .find(|(known, _)| known == path)
            .expect("path of a limit");
        if !path_line_list.contains(&line) {
            path_line_list.push(line);
        }
    }

    let mut line_list = Vec::new();
    for ((path, path_line_list), (_, limits)) in line_by_path.into_iter().zip(limit_list) {
        line_list.extend(path_line_list);
        let is_empty =
            |value_list: &Option<Vec<Value>>| value_list.as_ref().is_some_and(Vec::is_empty);
        if is_empty(&limits.values) || is_empty(&limits.item_values) {
            line_list.push(format!(
                "`{}`: no value passes every limit of this token",
                format_path(&path)
            ));
        }
    }
    if has_other_check {
        line_list.push(OTHER_CHECKS_LINE.to_owned());
    }
    line_list
}

/// Whether the schema types the argument at a path as an array.
fn is_array(normalized: &Value, path: &[PathStep]) -> bool {
    schema::get_sub_schema(normalized, path).is_some_and(|sub_schema| {
        let mut type_set = schema::get_type_set(sub_schema);
        type_set.remove("null");
        type_set.len() == 1 && type_set.contains("array")
    })
}

/// The header and the lines that fit in `max_length` characters.
fn build_suffix(line_list: &[String], max_length: usize) -> String {
    let length = |text: &str| text.chars().count();
    let mut text = DESCRIPTION_HEADER.to_owned();
    for (index, line) in line_list.iter().enumerate() {
        let remaining_count = line_list.len() - index;
        let more = if remaining_count > 1 {
            format!("\n- (and {} more)", remaining_count - 1)
        } else {
            String::new()
        };
        let candidate = format!("{text}\n- {line}");
        if length(&candidate) + length(&more) > max_length {
            return format!("{text}\n- (and {remaining_count} more)");
        }
        text = candidate;
    }
    text
}
