//! The compiler's checks of policies against their tools' schemas, and the
//! conditions each constraint compiles to (section 5).
//!
//! A constraint compiles to one or more conditions: Datalog with
//! placeholders and the parameters that fill them, before its tool guard is
//! added. Every value and bound is converted as the projection converts call
//! arguments, against the normalized schema, so that both type an argument
//! the same way: a value of another JSON type than its argument, an untyped
//! argument, a scalar constraint on an argument that may be a container,
//! a bound that does not project, a sub-second date-time are refused, and
//! so is a date value (given as a date by a Python caller) on an argument
//! without the `date-time` format.
//! Arrays checked item by item by a regex get `max_items(path, 20)` unless
//! the policy bounds them, and the regex checks of a block are bounded by a
//! cost budget (`MAX_PATTERN_COST`).
//!
//! Refusals come in the order of Python's compiler: an empty block, the
//! user, then per policy its schema and its constraints in order, then the
//! cost of the block, then the expiry.
//!
//! Budgets (`total_at_most`, `max_calls`) compile to a declaration, the
//! fact `lw:budget(I, S, T, PATH, MAX)` (`I` the index the block has in
//! its token, 0 for a grant block and given by the caller for a caveat
//! block, `PATH` the string `calls` for `max_calls`, `MAX` converted as a
//! bound is), and conditions: the first
//! budget of a policy writes the ledger presence check (`lw:ledger(true)`,
//! which only an authorizer keeping a budget ledger states), and a required
//! `total_at_most` the presence of its argument. No check reads a total:
//! the ledger decides (`budget`). Two budgets of one block on the same
//! tool and path are refused (`duplicate_budget`).
//!
//! Blocks are assembled as biscuit-auth builders (section 6): a grant block
//! holds `lw:compiler(3)`, the `user` fact if any and one `right(S, T)` per
//! policy; every block then holds the budget declarations of its policies
//! in order, checks the projection version, binds its tools to their
//! schemas (one `mcp:schema(S, T, H)` alternative per policy, in policy
//! order), holds the guarded conditions of each policy in order and ends
//! with the expiry check. Each statement is parsed from a fixed
//! template of placeholders, the values set as parameters: no value is ever
//! written into Datalog text.

use std::str::FromStr;
use std::sync::LazyLock;

use biscuit_auth::builder::{BiscuitBuilder, BlockBuilder, Check, Term};
use regex::Regex;

use crate::date::{self, DateTime};
use crate::errors::{PolicyCode, PolicyError, ProjectionCode};
use crate::json::Value;
use crate::model::{self, ArgumentPath, Bound, Constraint, Scalar, ToolPolicy};
use crate::projection::{self, python_path_repr, python_str_repr, Leaf};
use crate::schema::{self, PathStep, SCHEMA_HASH_LENGTH};

/// Version of the compiler, written as `lw:compiler(3)` in grant blocks.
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
/// The presence of a required budgeted argument, and of the ledger.
pub const REQUIRED_ARGUMENT_PREDICATE: &str = "mcp:arg({path}, $v)";
pub const LEDGER_PREDICATE: &str = "lw:ledger(true)";
/// The declaration of a budget, and the path of `max_calls` in it.
pub const BUDGET_PREDICATE: &str = "lw:budget";
pub const LEDGER_FACT_PREDICATE: &str = "lw:ledger";
pub const CALLS_PATH: &str = "calls";

const GUARD_PREDICATES: &str = "mcp:server($s), mcp:tool($t)";
const GUARD_EXPRESSION: &str = "($s != {guard_server} || $t != {guard_tool})";
const LISTING_ALTERNATIVE: &str = "mcp:listing(true)";
const REJECT_GUARD: &str = "mcp:server({guard_server}), mcp:tool({guard_tool})";
/// One alternative of the binding check, per policy.
pub const BINDING_ALTERNATIVE_CODE: &str = "mcp:schema({server}, {tool}, {schema_hash})";
pub const BINDING_SEPARATOR: &str = " or ";

const EXPIRY_CHECK_CODE: &str = "check if time($t), $t <= {expires_at}";
const PROJECTION_CHECK_CODE: &str = "check if mcp:projection($v), $v >= {min_version}";
const RESOURCE_CHECK_CODE: &str = "check if mcp:resource({resource})";
const COMPILER_CHECK_CODE: &str = "check if lw:compiler($v), $v >= {min_version}";

fn full_match(pattern: &str) -> Regex {
    Regex::new(&format!("^(?:{pattern})$")).expect("fixed pattern")
}

// the fixed checks as Biscuit renders them (dates in whole seconds, UTC)
static EXPIRY_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    full_match(
        r"check if time\(\$t\), \$t <= [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    )
});
static PROJECTION_CHECK: LazyLock<Regex> =
    LazyLock::new(|| full_match(r"check if mcp:projection\(\$v\), \$v >= -?[0-9]+"));
static RESOURCE_CHECK: LazyLock<Regex> =
    LazyLock::new(|| full_match(r#"check if mcp:resource\("[^"]*"\)"#));
static COMPILER_CHECK: LazyLock<Regex> =
    LazyLock::new(|| full_match(r"check if lw:compiler\(\$v\), \$v >= -?[0-9]+"));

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

/// The checks of one policy: its tool's schema hash, its conditions and its
/// budget declarations (path term, limit).
#[derive(Clone, Debug)]
pub struct PolicyConditions {
    pub server: String,
    pub tool: String,
    pub schema_hash: [u8; SCHEMA_HASH_LENGTH],
    pub condition_list: Vec<Condition>,
    pub budget_list: Vec<(Term, i64)>,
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

    let mut checked_list: Vec<PolicyConditions> = Vec::new();
    let mut cost = 0;
    for policy in policy_list {
        let tool_schema = schema_list
            .iter()
            .find(|entry| entry.server == policy.server && entry.tool == policy.tool)
            .ok_or_else(|| {
                PolicyError::new(
                    PolicyCode::NoSchema,
                    format!(
                        "no inputSchema for tool: ({}, {})",
                        python_str_repr(&policy.server),
                        python_str_repr(&policy.tool)
                    ),
                )
            })?;
        let normalized = schema::get_normalized(&tool_schema.schema);
        let schema_hash = normalized.hash.clone().map_err(|error| {
            PolicyError::new(PolicyCode::ParameterRule, format!("schema: {error}"))
        })?;

        // typed as the projection types call arguments
        let normalized = &normalized.value;
        let mut condition_list = Vec::new();
        let mut budget_list: Vec<(Term, i64)> = Vec::new();
        for constraint in &policy.constraints {
            if let Some((path, max)) = compile_budget(constraint, normalized)? {
                let is_duplicate = budget_list.iter().any(|(known, _)| *known == path)
                    || checked_list.iter().any(|checked| {
                        checked.server == policy.server
                            && checked.tool == policy.tool
                            && checked.budget_list.iter().any(|(known, _)| *known == path)
                    });
                if is_duplicate {
                    return Err(PolicyError::new(
                        PolicyCode::DuplicateBudget,
                        format!(
                            "two budgets of one block on the same tool and argument: ({}, {}, {})",
                            python_str_repr(&policy.server),
                            python_str_repr(&policy.tool),
                            budget_path_repr(constraint)
                        ),
                    ));
                }
                if budget_list.is_empty() {
                    condition_list.push(Condition::new(
                        Quantifier::Exists,
                        LEDGER_PREDICATE,
                        "",
                        Vec::new(),
                    ));
                }
                budget_list.push((path, max));
            }
            condition_list.extend(compile_constraint(constraint, normalized)?);
        }
        let policy_cost = bound_pattern_cost(&policy.constraints, &mut condition_list, normalized)?;
        cost += policy_cost;
        checked_list.push(PolicyConditions {
            server: policy.server.clone(),
            tool: policy.tool.clone(),
            schema_hash,
            condition_list,
            budget_list,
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
            format!("unknown argument path: {}", python_path_repr(&path.0)),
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
            format!(
                "constraint needs a scalar-typed argument: {}",
                python_path_repr(&path.0)
            ),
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
        format!(
            "constraint needs {expected} (not date-time): {}",
            python_path_repr(&path.0)
        ),
    ))
}

fn leaf_of(value: &Scalar) -> Leaf<'_> {
    match value {
        Scalar::Bool(flag) => Leaf::Bool(*flag),
        Scalar::Number(number) => Leaf::Number(number),
        Scalar::String(text) => Leaf::String(text),
        Scalar::Date(text) => match date::parse_rfc3339(text) {
            Ok(parsed) => Leaf::DateTime(parsed.date_time),
            // not a date: compared as the text it is
            Err(_) => Leaf::String(text),
        },
    }
}

/// Converts a value like a projected argument; its JSON type must be one of
/// the argument's.
fn convert_value(value: &Scalar, schema: &Value, path: &ArgumentPath) -> Result<Term, PolicyError> {
    let (kind, type_list, expected): (&str, &[&str], &str) = match value {
        Scalar::Bool(_) => ("boolean", &["boolean"], "a boolean"),
        Scalar::Number(_) => ("numeric", &["integer", "number"], "an integer/number"),
        // a date is a date-time string
        Scalar::String(_) | Scalar::Date(_) => ("string", &["string"], "a string"),
    };
    let type_set = schema::get_type_set(schema);
    if !type_list.iter().any(|name| type_set.contains(name)) {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!(
                "{kind} value needs {expected} argument: {}",
                python_path_repr(&path.0)
            ),
        ));
    }

    // a date compares with date-time arguments only: on another string it
    // would never equal the argument's string term
    let is_date_time = schema.get("format").and_then(Value::as_str) == Some("date-time");
    if matches!(value, Scalar::Date(_)) && !is_date_time {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!(
                "date value needs a date-time argument: {}",
                python_path_repr(&path.0)
            ),
        ));
    }
    convert_leaf(&leaf_of(value), schema)
}

/// Converts a value or bound like a projected argument; a date-time must be
/// whole seconds, read from its text.
fn convert_leaf(leaf: &Leaf, schema: &Value) -> Result<Term, PolicyError> {
    let term = projection::convert_leaf_value(leaf, schema).map_err(|error| {
        let message = match (error.code, leaf) {
            (ProjectionCode::InvalidDateTime, Leaf::String(text)) => {
                format!("{}: {}", error.message, python_str_repr(text))
            }
            _ => error.message,
        };
        PolicyError::new(PolicyCode::UnprojectableValue, message)
    })?;
    if let (Term::Date(_), Leaf::String(text)) = (&term, leaf) {
        let fraction = date::parse_rfc3339(text)
            .map(|parsed| parsed.fraction)
            .unwrap_or_default();
        if fraction.bytes().any(|digit| digit != b'0') {
            return Err(PolicyError::new(
                PolicyCode::SubSecondDateTime,
                format!("sub-second date-time: {}", python_str_repr(text)),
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
            format!(
                "bound constraint without bounds: {}",
                python_path_repr(&path.0)
            ),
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
            format!(
                "DateRange needs a date-time string argument: {}",
                python_path_repr(&path.0)
            ),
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
                "numeric bound needs an argument typed integer or number only: {}",
                python_path_repr(&path.0)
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
                format!(
                    "lower bound above the upper bound: {}",
                    python_path_repr(&path.0)
                ),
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

/// A budget's path as a refusal names it: the path, or `'calls'`.
fn budget_path_repr(constraint: &Constraint) -> String {
    match constraint.path() {
        Some(path) => python_path_repr(&path.0),
        None => python_str_repr(CALLS_PATH),
    }
}

/// The sub-schema of a numeric bound: scalar-typed, `integer` or `number`
/// only.
fn get_numeric_schema<'a>(
    schema: &'a Value,
    path: &ArgumentPath,
) -> Result<&'a Value, PolicyError> {
    let sub_schema = get_scalar_schema(schema, path)?;
    if !non_null_types(sub_schema)
        .iter()
        .all(|name| *name == "integer" || *name == "number")
    {
        return Err(PolicyError::new(
            PolicyCode::WrongType,
            format!(
                "numeric bound needs an argument typed integer or number only: {}",
                python_path_repr(&path.0)
            ),
        ));
    }
    Ok(sub_schema)
}

/// The declaration of a budget, its path term and limit, typed against the
/// schema; None for another constraint.
pub fn compile_budget(
    constraint: &Constraint,
    schema: &Value,
) -> Result<Option<(Term, i64)>, PolicyError> {
    match constraint {
        Constraint::TotalAtMost(total) => {
            let sub_schema = get_numeric_schema(schema, &total.path)?;
            let Term::Integer(max) = convert_leaf(&Leaf::Decimal(&total.max.0), sub_schema)? else {
                unreachable!("a numeric bound converts to an integer");
            };
            Ok(Some((projection::path_term(&total.path.0), max)))
        }
        Constraint::MaxCalls(max_calls) => Ok(Some((
            Term::Str(CALLS_PATH.to_owned()),
            max_calls.max as i64,
        ))),
        _ => Ok(None),
    }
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
            format!(
                "MaxItems needs an array argument: {}",
                python_path_repr(&path.0)
            ),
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
                    format!(
                        "AllItemsIn needs an array argument: {}",
                        python_path_repr(&path.0)
                    ),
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
        // the declaration and the ledger presence check come from check_block;
        // the budget is typed here too, for a constraint compiled on its own
        Constraint::TotalAtMost(total) => {
            compile_budget(constraint, schema)?;
            if !total.required {
                return Ok(Vec::new());
            }
            Ok(vec![Condition::new(
                Quantifier::Exists,
                REQUIRED_ARGUMENT_PREDICATE,
                "",
                vec![path_parameter(&total.path)],
            )])
        }
        Constraint::MaxCalls(_) => Ok(Vec::new()),
    }
}

/// Parses a fixed template and sets its parameters. Templates are the
/// module's own constants: a failure is a bug of this module.
fn make_check(code: &str, parameters: Vec<(String, Term)>) -> Check {
    let mut check = Check::from_str(code).expect("check template parses");
    for (name, term) in parameters {
        check.set(&name, term).expect("template parameter");
    }
    check
}

fn named(parameters: Vec<(&'static str, Term)>) -> Vec<(String, Term)> {
    parameters
        .into_iter()
        .map(|(name, term)| (name.to_owned(), term))
        .collect()
}

/// The code of a condition guarded by its tool, with placeholders: a
/// `reject if` matches calls of the tool only; a `check if` passes for
/// other tools, when the condition holds, or for a listing.
pub fn get_guarded_code(quantifier: Quantifier, predicate: &str, expression: &str) -> String {
    match quantifier {
        Quantifier::Reject if expression.is_empty() => {
            format!("reject if {REJECT_GUARD}, {predicate}")
        }
        Quantifier::Reject => format!("reject if {REJECT_GUARD}, {predicate}, {expression}"),
        Quantifier::Exists if expression.is_empty() => format!(
            "check if {GUARD_PREDICATES}, {GUARD_EXPRESSION} or {predicate} or {LISTING_ALTERNATIVE}"
        ),
        Quantifier::Exists => format!(
            "check if {GUARD_PREDICATES}, {GUARD_EXPRESSION} or {predicate}, {expression} \
             or {LISTING_ALTERNATIVE}"
        ),
    }
}

/// The (quantifier, predicate, expression) shapes of a typed string
/// constraint: required string, optional string, items of an array.
pub fn get_string_shape_list(expression: &str) -> Vec<(Quantifier, &'static str, String)> {
    vec![
        (Quantifier::Exists, ARG_PREDICATE, expression.to_owned()),
        (
            Quantifier::Reject,
            ARG_PREDICATE,
            format!("!({expression})"),
        ),
        (
            Quantifier::Reject,
            ITEM_PREDICATE,
            format!("{ITEM_PREFIX_EXPRESSION}!({expression})"),
        ),
    ]
}

/// A condition as a check that applies to calls of one tool only.
pub(crate) fn make_guarded_check(condition: &Condition, server: &str, tool: &str) -> Check {
    let mut parameters = named(condition.parameters.clone());
    parameters.push(("guard_server".to_owned(), Term::Str(server.to_owned())));
    parameters.push(("guard_tool".to_owned(), Term::Str(tool.to_owned())));
    make_check(
        &get_guarded_code(
            condition.quantifier,
            condition.predicate,
            &condition.expression,
        ),
        parameters,
    )
}

/// The check every compiled block starts with:
/// `check if mcp:projection($v), $v >= <min_version>`.
pub fn get_projection_check(min_version: i64) -> Check {
    make_check(
        PROJECTION_CHECK_CODE,
        vec![("min_version".to_owned(), Term::Integer(min_version))],
    )
}

/// The authorizer's check of the compiler version of the authority block:
/// `check if lw:compiler($v), $v >= <min_version>`.
pub fn get_compiler_check(min_version: i64) -> Check {
    make_check(
        COMPILER_CHECK_CODE,
        vec![("min_version".to_owned(), Term::Integer(min_version))],
    )
}

/// The audience check binding a token to one endpoint:
/// `check if mcp:resource(<resource>)`.
pub fn get_resource_check(resource: &str) -> Result<Check, PolicyError> {
    check_resource(resource)?;
    Ok(make_check(
        RESOURCE_CHECK_CODE,
        vec![("resource".to_owned(), Term::Str(resource.to_owned()))],
    ))
}

/// The binding check of a block: `check if mcp:schema(S1, T1, H1) or ...`,
/// one alternative per `(server, tool, schema hash)`, in order.
pub fn get_binding_check(binding_list: &[(String, String, [u8; SCHEMA_HASH_LENGTH])]) -> Check {
    let mut alternative_list = Vec::new();
    let mut parameters = Vec::new();
    for (index, (server, tool, schema_hash)) in binding_list.iter().enumerate() {
        // only placeholder names are formatted here; values are parameters
        alternative_list.push(
            BINDING_ALTERNATIVE_CODE
                .replace("{server}", &format!("{{server_{index}}}"))
                .replace("{tool}", &format!("{{tool_{index}}}"))
                .replace("{schema_hash}", &format!("{{schema_hash_{index}}}")),
        );
        parameters.push((format!("server_{index}"), Term::Str(server.clone())));
        parameters.push((format!("tool_{index}"), Term::Str(tool.clone())));
        parameters.push((
            format!("schema_hash_{index}"),
            Term::Bytes(schema_hash.to_vec()),
        ));
    }
    make_check(
        &format!("check if {}", alternative_list.join(BINDING_SEPARATOR)),
        parameters,
    )
}

/// The expiry check, the only shape the compiler writes for expiry:
/// `check if time($t), $t <= <date>`.
pub fn get_expiry_check(expires_at: u64) -> Check {
    make_check(
        EXPIRY_CHECK_CODE,
        vec![("expires_at".to_owned(), Term::Date(expires_at))],
    )
}

/// Whether a check, as Biscuit renders it, is the projection check.
pub fn is_projection_check(source: &str) -> bool {
    PROJECTION_CHECK.is_match(source)
}

/// Whether a check, as Biscuit renders it, is an audience check.
pub fn is_resource_check(source: &str) -> bool {
    RESOURCE_CHECK.is_match(source)
}

/// Whether a check, as Biscuit renders it, is the expiry check the compiler
/// writes; expiry written in any other form is not recognized.
pub fn is_expiry_check(source: &str) -> bool {
    EXPIRY_CHECK.is_match(source)
}

/// Whether a check, as Biscuit renders it, is the authorizer's compiler
/// check.
pub fn is_compiler_check(source: &str) -> bool {
    COMPILER_CHECK.is_match(source)
}

/// The checks of a checked block, in order: projection, binding, the
/// guarded conditions of each policy, expiry.
fn get_check_list(block: &CheckedBlock) -> Vec<Check> {
    let binding_list: Vec<_> = block
        .policy_list
        .iter()
        .map(|policy| {
            (
                policy.server.clone(),
                policy.tool.clone(),
                policy.schema_hash,
            )
        })
        .collect();
    let mut check_list = vec![
        get_projection_check(REQUIRED_PROJECTION_VERSION),
        get_binding_check(&binding_list),
    ];
    for policy in &block.policy_list {
        for condition in &policy.condition_list {
            check_list.push(make_guarded_check(condition, &policy.server, &policy.tool));
        }
    }
    if let Some(expires_at) = block.expires_at {
        check_list.push(get_expiry_check(expires_at));
    }
    check_list
}

/// The budget declarations of a checked block, in policy order:
/// `lw:budget(I, S, T, PATH, MAX)`, `I` the block's index in its token.
pub fn get_budget_fact_list(
    block: &CheckedBlock,
    block_index: u32,
) -> Vec<biscuit_auth::builder::Fact> {
    let mut fact_list = Vec::new();
    for policy in &block.policy_list {
        for (path, max) in &policy.budget_list {
            fact_list.push(projection::make_fact(
                BUDGET_PREDICATE,
                vec![
                    Term::Integer(i64::from(block_index)),
                    Term::Str(policy.server.clone()),
                    Term::Str(policy.tool.clone()),
                    path.clone(),
                    Term::Integer(*max),
                ],
            ));
        }
    }
    fact_list
}

/// Compiles policies into an attenuation block, which any holder can
/// append; tools without a policy are denied by it. Its budgets limit the
/// calls made through it and through the tokens narrowed from it.
///
/// `block_index` is the index the block will have in its token (the
/// token's block count before it is appended), written in its budget
/// declarations: required when a policy holds a budget (`block_index`
/// refusal, after every other), ignored otherwise.
pub fn compile_caveat_block(
    policy_list: &[ToolPolicy],
    schema_list: &[ToolSchema],
    expires_at: Option<&DateTime>,
    block_index: Option<u32>,
) -> Result<BlockBuilder, PolicyError> {
    let block = check_block(policy_list, schema_list, expires_at, &BlockKind::Caveat)?;
    let has_budget = block
        .policy_list
        .iter()
        .any(|policy| !policy.budget_list.is_empty());
    let block_index = match block_index {
        Some(block_index) => block_index,
        None if has_budget => {
            return Err(PolicyError::new(
                PolicyCode::BlockIndex,
                "a caveat block declaring a budget needs the index it will have in its token \
                 (its block count)",
            ))
        }
        None => 0,
    };

    let mut builder = BlockBuilder::new();
    for fact in get_budget_fact_list(&block, block_index) {
        builder = builder.fact(fact).expect("compiled fact");
    }
    for check in get_check_list(&block) {
        builder = builder.check(check).expect("compiled check");
    }
    Ok(builder)
}

/// Compiles policies into an authority block that grants their tools, to
/// sign with the root key: `lw:compiler`, the user, one `right(S, T)` per
/// policy, then the budget declarations and checks of
/// `compile_caveat_block`.
pub fn compile_grant_block(
    policy_list: &[ToolPolicy],
    schema_list: &[ToolSchema],
    expires_at: Option<&DateTime>,
    user: Option<&str>,
) -> Result<BiscuitBuilder, PolicyError> {
    let block = check_block(
        policy_list,
        schema_list,
        expires_at,
        &BlockKind::Grant { user },
    )?;
    let mut fact_list = vec![projection::make_fact(
        "lw:compiler",
        vec![Term::Integer(COMPILER_VERSION)],
    )];
    if let Some(user) = user {
        fact_list.push(projection::make_fact(
            "user",
            vec![Term::Str(user.to_owned())],
        ));
    }
    for policy in policy_list {
        fact_list.push(projection::make_fact(
            "right",
            vec![
                Term::Str(policy.server.clone()),
                Term::Str(policy.tool.clone()),
            ],
        ));
    }
    fact_list.extend(get_budget_fact_list(&block, 0));

    let mut builder = BiscuitBuilder::new();
    for fact in fact_list {
        builder = builder.fact(fact).expect("compiled fact");
    }
    for check in get_check_list(&block) {
        builder = builder.check(check).expect("compiled check");
    }
    Ok(builder)
}
