//! The compiler's checks of policies against their tools' schemas, and the
//! conditions each constraint compiles to (section 5).
//!
//! A constraint compiles to one or more conditions: Datalog with
//! placeholders and the parameters that fill them, before its tool guard is
//! added. Every value and bound is converted as the projection converts call
//! arguments, against the normalized schema, so that both type an argument
//! the same way: a value of another JSON type than its argument, an untyped
//! argument, a scalar constraint on an argument that may be a container,
//! a bound that does not project, a sub-second date-time are refused.
//! Arrays checked item by item by a regex get `max_items(path, 20)` unless
//! the policy bounds them, and the regex checks of a block are bounded by a
//! cost budget (`MAX_PATTERN_COST`).
//!
//! Refusals come in the order of Python's compiler: an empty block, the
//! user, then per policy its schema and its constraints in order, then the
//! cost of the block, then the expiry.

use biscuit_auth::builder::Term;

use crate::date::{self, DateTime};
use crate::errors::{PolicyCode, PolicyError};
use crate::json::Value;
use crate::model::{self, ArgumentPath, Bound, Constraint, Scalar, ToolPolicy};
use crate::projection::{self, Leaf};
use crate::schema::{self, PathStep, SCHEMA_HASH_LENGTH};

/// Version of the compiler, written as `ad:compiler(3)` in grant blocks.
pub const COMPILER_VERSION: i64 = 3;
/// Oldest projection version emitting every fact compiled checks read.
pub const REQUIRED_PROJECTION_VERSION: i64 = 2;
/// Estimated cost of one regex evaluation, in hundredths of a microsecond:
/// a base, plus a cost per character of the pattern.
pub const PATTERN_BASE_COST: u64 = 2800;
pub const PATTERN_CHARACTER_COST: u64 = 36;
/// The budget of the regex checks of one block (10 ms per call).
pub const MAX_PATTERN_COST: u64 = 1_000_000;
/// The item bound given to arrays checked by a regex without `max_items`.
pub const DEFAULT_MAX_ITEMS: u64 = 20;

pub const ARG_PREDICATE: &str = "mcp:arg({path}, $v)";
pub const ITEM_PREDICATE: &str = "mcp:arg($p, $v)";
pub const CONTAINER_PREDICATE: &str = "mcp:arg_container({path}, $k)";
pub const FORBID_PREDICATE: &str = "mcp:arg({path}, {value})";
pub const MAX_ITEMS_LEAF_PREDICATE: &str = "mcp:arg({path}, $item)";
pub const MAX_ITEMS_CONTAINER_PREDICATE: &str = "mcp:arg_container({path}, $item_kind)";
pub const ABSENT_LEAF_PREDICATE: &str = "mcp:arg({path}, $absent)";
pub const ABSENT_LEAF_EXPRESSION: &str = "$absent != null";
pub const ABSENT_CONTAINER_PREDICATE: &str = "mcp:arg_container({path}, $absent_kind)";
pub const EQUALS_EXPRESSION: &str = "$v == {value}";
pub const ONE_OF_EXPRESSION: &str = "{value_set}.contains($v)";
pub const MIN_EXPRESSION: &str = "$v >= {min_value}";
pub const MAX_EXPRESSION: &str = "$v <= {max_value}";
pub const BOUND_SEPARATOR: &str = " && ";
pub const ALL_ITEMS_IN_EXPRESSION: &str = "$p.starts_with({prefix}), !{value_set}.contains($v)";
pub const ITEM_PREFIX_EXPRESSION: &str = "$p.starts_with({prefix}), ";
pub const ARRAY_PRESENT_EXPRESSION: &str = "$k == {array_kind}";
pub const MATCHES_EXPRESSION: &str = "$v.matches({pattern})";
pub const NAME_EXPRESSION: &str = "$v.matches({pattern}) && !$v.contains(\"..\") && \
                                   !$v.contains(\"//\") && !$v.ends_with(\".lock\")";
pub const LENGTH_EXPRESSION: &str = "$v.length() <= {max_length}";
pub const ARRAY_KIND: &str = "array";

/// How a condition denies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantifier {
    /// The expression must hold for a match (`check if`).
    Exists,
    /// A match satisfying the expression denies (`reject if`).
    Reject,
}

/// One compiled check, before its tool guard is added.
#[derive(Clone, Debug, PartialEq)]
pub struct Condition {
    pub quantifier: Quantifier,
    pub predicate: &'static str,
    pub expression: String,
    pub parameters: Vec<(&'static str, Term)>,
    /// Estimated cost of one evaluation of its regex (0: none), counted
    /// once per item of `item_path` if set.
    pub pattern_cost: u64,
    pub item_path: Option<Vec<PathStep>>,
}

impl Condition {
    fn new(
        quantifier: Quantifier,
        predicate: &'static str,
        expression: impl Into<String>,
        parameters: Vec<(&'static str, Term)>,
    ) -> Self {
        Condition {
            quantifier,
            predicate,
            expression: expression.into(),
            parameters,
            pattern_cost: 0,
            item_path: None,
        }
    }
}

/// A tool's schema, as `tools/list` gives it.
#[derive(Clone, Debug)]
pub struct ToolSchema {
    pub server: String,
    pub tool: String,
    pub schema: Value,
}

/// The block a policy list compiles into.
#[derive(Clone, Debug)]
pub enum BlockKind<'a> {
    /// The authority block, granting the tools, with an optional user.
    Grant { user: Option<&'a str> },
    /// An attenuation block.
    Caveat,
}

/// The checks of one policy: its tool's schema hash and its conditions.
#[derive(Clone, Debug)]
pub struct PolicyConditions {
    pub server: String,
    pub tool: String,
    pub schema_hash: [u8; SCHEMA_HASH_LENGTH],
    pub condition_list: Vec<Condition>,
}

/// Everything a block holds besides its fixed statements.
#[derive(Clone, Debug)]
pub struct CheckedBlock {
    pub policy_list: Vec<PolicyConditions>,
    /// The expiry, as a Datalog date.
    pub expires_at: Option<u64>,
}

/// Refuses an audience (resource URI) that cannot be written into a block.
pub fn check_resource(resource: &str) -> Result<(), PolicyError> {
    model::check_text(resource, false, "resource URI")
}

/// Checks policies against their tools' schemas and compiles their
/// conditions (see the module documentation).
pub fn check_block(
    policy_list: &[ToolPolicy],
    schema_list: &[ToolSchema],
    expires_at: Option<&DateTime>,
    kind: &BlockKind,
) -> Result<CheckedBlock, PolicyError> {
    if policy_list.is_empty() {
        let block = if matches!(kind, BlockKind::Grant { .. }) {
            "grant"
        } else {
            "caveat"
        };
        return Err(PolicyError::new(
            PolicyCode::EmptyBlock,
            format!("a {block} block needs at least one ToolPolicy"),
        ));
    }
    if let BlockKind::Grant { user: Some(user) } = kind {
        if user.is_empty() {
            return Err(PolicyError::new(
                PolicyCode::InvalidParameter,
                "user must be a non-empty string",
            ));
        }
        model::check_text(user, false, "user")?;
    }

    let mut checked_list = Vec::new();
    let mut cost = 0;
    for policy in policy_list {
        let tool_schema = schema_list
            .iter()
            .find(|entry| entry.server == policy.server && entry.tool == policy.tool)
            .ok_or_else(|| {
                PolicyError::new(
                    PolicyCode::NoSchema,
                    format!(
                        "no inputSchema for tool: ({:?}, {:?})",
                        policy.server, policy.tool
                    ),
                )
            })?;
        let schema_hash = schema::get_schema_hash(&tool_schema.schema).map_err(|error| {
            PolicyError::new(PolicyCode::ParameterRule, format!("schema: {error}"))
        })?;

        // typed as the projection types call arguments
        let normalized = schema::normalize_schema(&tool_schema.schema);
        let mut condition_list = Vec::new();
        for constraint in &policy.constraints {
            condition_list.extend(compile_constraint(constraint, &normalized)?);
        }
        let policy_cost =
            bound_pattern_cost(&policy.constraints, &mut condition_list, &normalized)?;
        cost += policy_cost;
        checked_list.push(PolicyConditions {
            server: policy.server.clone(),
            tool: policy.tool.clone(),
            schema_hash,
            condition_list,
        });
    }

    if cost > MAX_PATTERN_COST {
        return Err(PolicyError::new(
            PolicyCode::CostLimit,
            format!(
            "the regex checks of one block could take about {:.1} ms per call, more than {} ms: \
             lower max_items, list fewer domains or hosts, or use fewer typed constraints",
            cost as f64 / 100_000.0, MAX_PATTERN_COST / 100_000),
        ));
    }
    let expires_at = match expires_at {
        None => None,
        Some(date_time) => {
            if date_time.offset_seconds.is_none() {
                return Err(PolicyError::new(
                    PolicyCode::BadExpiry,
                    "expires_at must be an aware datetime",
                ));
            }
            Some(date::to_datalog_date(date_time).map_err(|error| {
                PolicyError::new(PolicyCode::BadExpiry, format!("expires_at: {error}"))
            })?)
        }
    };
    Ok(CheckedBlock {
        policy_list: checked_list,
        expires_at,
    })
}

/// Adds the default item bound of arrays checked by a regex; returns the
/// worst-case regex cost of the policy, in hundredths of a microsecond.
fn bound_pattern_cost(
    constraint_list: &[Constraint],
    condition_list: &mut Vec<Condition>,
    schema: &Value,
) -> Result<u64, PolicyError> {
    let mut max_count_by_path: Vec<(Vec<PathStep>, u64)> = Vec::new();
    for constraint in constraint_list {
        if let Constraint::MaxItems(max_items) = constraint {
            match max_count_by_path
                .iter_mut()
                .find(|(path, _)| *path == max_items.path.0)
            {
                Some((_, count)) => *count = (*count).min(max_items.max),
                None => max_count_by_path.push((max_items.path.0.clone(), max_items.max)),
            }
        }
    }

    let mut added_list = Vec::new();
    let mut cost: u64 = 0;
    for condition in condition_list.iter() {
        if condition.pattern_cost == 0 {
            continue;
        }
        let Some(item_path) = &condition.item_path else {
            cost += condition.pattern_cost;
            continue;
        };
        let count = match max_count_by_path.iter().find(|(path, _)| path == item_path) {
            Some((_, count)) => *count,
            None => {
                max_count_by_path.push((item_path.clone(), DEFAULT_MAX_ITEMS));
                added_list.extend(compile_max_items(
                    &ArgumentPath(item_path.clone()),
                    DEFAULT_MAX_ITEMS,
                    schema,
                )?);
                DEFAULT_MAX_ITEMS
            }
        };
        cost = cost.saturating_add(condition.pattern_cost.saturating_mul(count));
    }
    condition_list.extend(added_list);
    Ok(cost)
}

fn path_parameter(path: &ArgumentPath) -> (&'static str, Term) {
    ("path", projection::path_term(&path.0))
}

/// The sub-schema at a path, or `unknown_path`.
fn get_argument_schema<'a>(
    schema: &'a Value,
    path: &ArgumentPath,
) -> Result<&'a Value, PolicyError> {
    schema::get_sub_schema(schema, &path.0).ok_or_else(|| {
        PolicyError::new(
            PolicyCode::UnknownPath,
            format!("unknown argument path: {:?}", path.0),
        )
    })
}

fn non_null_types(schema: &Value) -> schema::TypeSet {
    let mut type_set = schema::get_type_set(schema);
    type_set.remove("null");
    type_set
}

/// The sub-schema at a path, refused unless scalar-typed: a type besides
/// `null`, none of them `object` or `array`.
fn get_scalar_schema<'a>(schema: &'a Value, path: &ArgumentPath) -> Result<&'a Value, PolicyError> {
    let sub_schema = get_argument_schema(schema, path)?;
    let type_set = non_null_types(sub_schema);
    if type_set.is_empty() || type_set.contains("object") || type_set.contains("array") {
        let code = if type_set.is_empty() {
            PolicyCode::UntypedArgument
        } else {
            PolicyCode::NotScalar
        };
        return Err(PolicyError::new(
            code,
            format!("constraint needs a scalar-typed argument: {:?}", path.0),
        ));
    }
    Ok(sub_schema)
}

/// `wrong_type` for a typed argument, `untyped_argument` otherwise.
fn type_error(sub_schema: &Value, message: String) -> PolicyError {
    let code = if non_null_types(sub_schema).is_empty() {
        PolicyCode::UntypedArgument
    } else {
        PolicyCode::WrongType
    };
    PolicyError::new(code, message)
}

fn is_string_schema(schema: &Value) -> bool {
    let type_set = non_null_types(schema);
    type_set.len() == 1
        && type_set.contains("string")
        && schema.get("format").and_then(Value::as_str) != Some("date-time")
}

fn is_array_schema(schema: &Value) -> bool {
    let type_set = non_null_types(schema);
    type_set.len() == 1 && type_set.contains("array")
}

/// Whether a string constraint's path is a string (false) or an array of
/// strings (true); refused otherwise.
fn get_string_kind(
    schema: &Value,
    path: &ArgumentPath,
    allow_array: bool,
) -> Result<bool, PolicyError> {
    let sub_schema = get_argument_schema(schema, path)?;
    if is_string_schema(sub_schema) {
        return Ok(false);
    }
    if allow_array && is_array_schema(sub_schema) {
        let item = schema::get_sub_schema(sub_schema, &[PathStep::Index(0)]);
        if item.is_some_and(is_string_schema) {
            return Ok(true);
        }
    }
    let expected = if allow_array {
        "a string argument or an array of strings"
    } else {
        "a string argument"
    };
    Err(type_error(
        sub_schema,
        format!("constraint needs {expected} (not date-time): {:?}", path.0),
    ))
}

fn leaf_of(value: &Scalar) -> Leaf<'_> {
    match value {
        Scalar::Bool(flag) => Leaf::Bool(*flag),
        Scalar::Number(number) => Leaf::Number(number),
        Scalar::String(text) => Leaf::String(text),
    }
}

/// Converts a value like a projected argument; its JSON type must be one of
/// the argument's.
fn convert_value(value: &Scalar, schema: &Value, path: &ArgumentPath) -> Result<Term, PolicyError> {
    let (kind, type_list, expected): (&str, &[&str], &str) = match value {
        Scalar::Bool(_) => ("boolean", &["boolean"], "a boolean"),
        Scalar::Number(_) => ("numeric", &["integer", "number"], "an integer/number"),
        Scalar::String(_) => ("string", &["string"], "a string"),
    };
    let type_set = schema::get_type_set(schema);
    if !type_list.iter().any(|name| type_set.contains(name)) {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!("{kind} value needs {expected} argument: {:?}", path.0),
        ));
    }
    convert_leaf(&leaf_of(value), schema)
}

/// Converts a value or bound like a projected argument; a date-time must be
/// whole seconds, read from its text.
fn convert_leaf(leaf: &Leaf, schema: &Value) -> Result<Term, PolicyError> {
    let term = projection::convert_leaf_value(leaf, schema)
        .map_err(|error| PolicyError::new(PolicyCode::UnprojectableValue, error.message))?;
    if let (Term::Date(_), Leaf::String(text)) = (&term, leaf) {
        let fraction = date::parse_rfc3339(text)
            .map(|parsed| parsed.fraction)
            .unwrap_or_default();
        if fraction.bytes().any(|digit| digit != b'0') {
            return Err(PolicyError::new(
                PolicyCode::SubSecondDateTime,
                format!("sub-second date-time: {text:?}"),
            ));
        }
    }
    if let (Term::Date(_), Leaf::DateTime(date_time)) = (&term, leaf) {
        if date_time.microsecond != 0 {
            return Err(PolicyError::new(
                PolicyCode::SubSecondDateTime,
                "sub-second date-time",
            ));
        }
    }
    Ok(term)
}

fn convert_value_set(
    value_list: &[Scalar],
    schema: &Value,
    path: &ArgumentPath,
) -> Result<Term, PolicyError> {
    let mut term_set = std::collections::BTreeSet::new();
    for value in value_list {
        term_set.insert(convert_value(value, schema, path)?);
    }
    Ok(Term::Set(term_set))
}

/// The conditions on the single argument at a path (as `$v`): a required
/// argument must exist and satisfy the expression; otherwise only a present
/// argument violating it denies.
fn make_value_condition(
    path: &ArgumentPath,
    expression: &str,
    mut parameters: Vec<(&'static str, Term)>,
    required: bool,
    pattern_cost: u64,
) -> Vec<Condition> {
    parameters.insert(0, path_parameter(path));
    let mut condition = if required {
        Condition::new(Quantifier::Exists, ARG_PREDICATE, expression, parameters)
    } else {
        Condition::new(
            Quantifier::Reject,
            ARG_PREDICATE,
            format!("!({expression})"),
            parameters,
        )
    };
    condition.pattern_cost = pattern_cost;
    vec![condition]
}

/// The conditions of a typed string constraint: on the string, or on every
/// item of an array of strings (and the array's presence when required).
fn make_string_conditions(
    schema: &Value,
    path: &ArgumentPath,
    expression: &str,
    parameters: Vec<(&'static str, Term)>,
    required: bool,
    allow_array: bool,
) -> Result<Vec<Condition>, PolicyError> {
    let pattern_cost = parameters
        .iter()
        .find(|(name, _)| *name == "pattern")
        .map_or(0, |(_, term)| match term {
            Term::Str(pattern) => {
                PATTERN_BASE_COST + PATTERN_CHARACTER_COST * pattern.chars().count() as u64
            }
            _ => 0,
        });
    if !get_string_kind(schema, path, allow_array)? {
        return Ok(make_value_condition(
            path,
            expression,
            parameters,
            required,
            pattern_cost,
        ));
    }

    let mut item_parameters = vec![("prefix", projection::path_term(&path.0))];
    item_parameters.extend(parameters);
    let mut item_condition = Condition::new(
        Quantifier::Reject,
        ITEM_PREDICATE,
        format!("{ITEM_PREFIX_EXPRESSION}!({expression})"),
        item_parameters,
    );
    item_condition.pattern_cost = pattern_cost;
    item_condition.item_path = Some(path.0.clone());
    let mut condition_list = vec![item_condition];
    if required {
        condition_list.push(Condition::new(
            Quantifier::Exists,
            CONTAINER_PREDICATE,
            ARRAY_PRESENT_EXPRESSION,
            vec![
                path_parameter(path),
                ("array_kind", Term::Str(ARRAY_KIND.to_owned())),
            ],
        ));
    }
    Ok(condition_list)
}

/// A bound to compare: an exact number, or a date-time text.
enum BoundValue<'a> {
    Number(&'a Bound),
    Date(&'a str),
}

/// The condition `min <= $v <= max`, either bound optional.
fn make_bound_condition(
    schema: &Value,
    path: &ArgumentPath,
    min: Option<BoundValue>,
    max: Option<BoundValue>,
    required: bool,
    is_date: bool,
) -> Result<Vec<Condition>, PolicyError> {
    if min.is_none() && max.is_none() {
        return Err(PolicyError::new(
            PolicyCode::NoBounds,
            format!("bound constraint without bounds: {:?}", path.0),
        ));
    }
    let sub_schema = get_scalar_schema(schema, path)?;
    let type_set = non_null_types(sub_schema);
    let is_date_time = type_set.len() == 1
        && type_set.contains("string")
        && sub_schema.get("format").and_then(Value::as_str) == Some("date-time");
    if is_date && !is_date_time {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!("DateRange needs a date-time string argument: {:?}", path.0),
        ));
    }
    if !is_date
        && !type_set
            .iter()
            .all(|name| *name == "integer" || *name == "number")
    {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!(
                "numeric bound needs an argument typed integer or number only: {:?}",
                path.0
            ),
        ));
    }

    let convert = |bound: &BoundValue| match bound {
        BoundValue::Number(bound) => convert_leaf(&Leaf::Decimal(&bound.0), sub_schema),
        BoundValue::Date(text) => convert_leaf(&Leaf::String(text), sub_schema),
    };
    let mut expression_list = Vec::new();
    let mut parameters = Vec::new();
    if let Some(min) = &min {
        expression_list.push(MIN_EXPRESSION);
        parameters.push(("min_value", convert(min)?));
    }
    if let Some(max) = &max {
        expression_list.push(MAX_EXPRESSION);
        parameters.push(("max_value", convert(max)?));
    }

    // compared in projected units: no call could pass
    if let [(_, low), (_, high)] = parameters.as_slice() {
        if low > high {
            return Err(PolicyError::new(
                PolicyCode::EmptyRange,
                format!("lower bound above the upper bound: {:?}", path.0),
            ));
        }
    }
    Ok(make_value_condition(
        path,
        &expression_list.join(BOUND_SEPARATOR),
        parameters,
        required,
        0,
    ))
}

fn compile_max_items(
    path: &ArgumentPath,
    max_count: u64,
    schema: &Value,
) -> Result<Vec<Condition>, PolicyError> {
    let sub_schema = get_argument_schema(schema, path)?;
    if !is_array_schema(sub_schema) {
        return Err(type_error(
            sub_schema,
            format!("MaxItems needs an array argument: {:?}", path.0),
        ));
    }
    // indexes are contiguous: an item at max_count means one too many
    let mut item_path = path.0.clone();
    item_path.push(PathStep::Index(max_count));
    let item_term = projection::path_term(&item_path);
    Ok(vec![
        Condition::new(
            Quantifier::Reject,
            MAX_ITEMS_LEAF_PREDICATE,
            "",
            vec![("path", item_term.clone())],
        ),
        Condition::new(
            Quantifier::Reject,
            MAX_ITEMS_CONTAINER_PREDICATE,
            "",
            vec![("path", item_term)],
        ),
    ])
}

/// The conditions of one constraint against a normalized schema.
pub fn compile_constraint(
    constraint: &Constraint,
    schema: &Value,
) -> Result<Vec<Condition>, PolicyError> {
    let pattern = |pattern: &str| vec![("pattern", Term::Str(pattern.to_owned()))];
    match constraint {
        Constraint::Equals(equals) => {
            let sub_schema = get_scalar_schema(schema, &equals.path)?;
            let value = convert_value(&equals.value, sub_schema, &equals.path)?;
            Ok(make_value_condition(
                &equals.path,
                EQUALS_EXPRESSION,
                vec![("value", value)],
                equals.required,
                0,
            ))
        }
        Constraint::OneOf(one_of) => {
            let sub_schema = get_scalar_schema(schema, &one_of.path)?;
            let value_set = convert_value_set(&one_of.values, sub_schema, &one_of.path)?;
            Ok(make_value_condition(
                &one_of.path,
                ONE_OF_EXPRESSION,
                vec![("value_set", value_set)],
                one_of.required,
                0,
            ))
        }
        Constraint::AtMost(at_most) => make_bound_condition(
            schema,
            &at_most.path,
            None,
            Some(BoundValue::Number(&at_most.max)),
            at_most.required,
            false,
        ),
        Constraint::AtLeast(at_least) => make_bound_condition(
            schema,
            &at_least.path,
            Some(BoundValue::Number(&at_least.min)),
            None,
            at_least.required,
            false,
        ),
        Constraint::Between(between) => make_bound_condition(
            schema,
            &between.path,
            Some(BoundValue::Number(&between.min)),
            Some(BoundValue::Number(&between.max)),
            between.required,
            false,
        ),
        Constraint::DateRange(range) => make_bound_condition(
            schema,
            &range.path,
            range.after.as_deref().map(BoundValue::Date),
            range.before.as_deref().map(BoundValue::Date),
            range.required,
            true,
        ),
        Constraint::AllItemsIn(all_items_in) => {
            let path = &all_items_in.path;
            let sub_schema = get_argument_schema(schema, path)?;
            // only an array (or null): a scalar in its place would be no item
            if !is_array_schema(sub_schema) {
                return Err(type_error(
                    sub_schema,
                    format!("AllItemsIn needs an array argument: {:?}", path.0),
                ));
            }
            let mut item_path = path.0.clone();
            item_path.push(PathStep::Index(0));
            let item_schema = get_scalar_schema(schema, &ArgumentPath(item_path))?;
            let value_set = convert_value_set(&all_items_in.values, item_schema, path)?;
            // variables cannot appear inside array terms: select items by prefix
            Ok(vec![Condition::new(
                Quantifier::Reject,
                ITEM_PREDICATE,
                ALL_ITEMS_IN_EXPRESSION,
                vec![
                    ("prefix", projection::path_term(&path.0)),
                    ("value_set", value_set),
                ],
            )])
        }
        Constraint::Forbid(forbid) => {
            let sub_schema = get_scalar_schema(schema, &forbid.path)?;
            let value = convert_value(&forbid.value, sub_schema, &forbid.path)?;
            Ok(vec![Condition::new(
                Quantifier::Reject,
                FORBID_PREDICATE,
                "",
                vec![path_parameter(&forbid.path), ("value", value)],
            )])
        }
        Constraint::Absent(absent) => {
            get_argument_schema(schema, &absent.path)?;
            Ok(vec![
                Condition::new(
                    Quantifier::Reject,
                    ABSENT_LEAF_PREDICATE,
                    ABSENT_LEAF_EXPRESSION,
                    vec![path_parameter(&absent.path)],
                ),
                Condition::new(
                    Quantifier::Reject,
                    ABSENT_CONTAINER_PREDICATE,
                    "",
                    vec![path_parameter(&absent.path)],
                ),
            ])
        }
        Constraint::EmailInDomain(email) => make_string_conditions(
            schema,
            &email.path,
            MATCHES_EXPRESSION,
            pattern(&email.pattern),
            email.required,
            true,
        ),
        Constraint::EmailListInDomain(email) => make_string_conditions(
            schema,
            &email.path,
            MATCHES_EXPRESSION,
            pattern(&email.pattern),
            email.required,
            false,
        ),
        Constraint::UrlHostIn(url) => make_string_conditions(
            schema,
            &url.path,
            MATCHES_EXPRESSION,
            pattern(&url.pattern),
            url.required,
            true,
        ),
        Constraint::PathBeneath(path_beneath) => make_string_conditions(
            schema,
            &path_beneath.path,
            MATCHES_EXPRESSION,
            pattern(&path_beneath.pattern),
            path_beneath.required,
            true,
        ),
        Constraint::NamePrefix(name) => make_string_conditions(
            schema,
            &name.path,
            NAME_EXPRESSION,
            pattern(&name.pattern),
            name.required,
            true,
        ),
        Constraint::MaxLength(max_length) => make_string_conditions(
            schema,
            &max_length.path,
            LENGTH_EXPRESSION,
            vec![("max_length", Term::Integer(max_length.max as i64))],
            max_length.required,
            false,
        ),
        Constraint::MaxItems(max_items) => {
            compile_max_items(&max_items.path, max_items.max, schema)
        }
    }
}
