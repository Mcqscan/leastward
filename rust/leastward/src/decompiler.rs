//! Reading a block back (section 8): the statements of a block, and what a
//! check the compiler writes means, from its text as Biscuit renders it.
//!
//! Each compiled shape is matched by a regular expression generated from
//! the compiler's own templates (`compiler::get_guarded_code` and the
//! predicate and expression constants), one group per placeholder matching
//! one literal (section 8.2); a placeholder written twice must match the
//! same text twice. Biscuit renders strings unescaped; the compiler refuses
//! `"` in the strings it writes, so a string literal is exactly `"[^"]*"`.
//!
//! A matched constraint is rebuilt through the JSON form
//! (`model::constraint_from_json`), so it satisfies the parameter rules of
//! its type or the check is unrecognised: a hand-written string holding
//! `\`, a pattern no compiler writes, a set mixing kinds. With the tool's
//! schema, integers at a `number` path are divided by 10^6, exactly. The
//! path of a required array follows the same rules: keys under the
//! parameter rule, indexes from 0 to 2^53 - 1 (`[true]`, `[-1]` or a key
//! holding `\` leave it unrecognised).
//!
//! A budget declaration, the fact `lw:budget(I, S, T, PATH, MAX)`, reads
//! back as its constraint (`CheckKind::Budget`) only in the block whose
//! index is `I` (the reader gives the index of the block it reads; another
//! `I` leaves it unrecognised): `max_calls` for the path `"calls"`, else
//! `total_at_most`, not required (the fact does not say; a
//! `required_argument` check on its path does).
//!
//! Recognized blocks (section 7.1): a token is read whole, before any
//! authorizer is built on it, by `read_blocks`. Every statement of every
//! block must be a check or budget declaration `recognize_check` reads
//! (without the tools' schemas), or, in the authority block, a fact the
//! issuer writes (`is_grant_fact`). Biscuit renders strings unescaped, so a
//! block whose symbols hold `"` or a line break is unrecognized whatever
//! its text: the compiler writes neither (the parameter rule), and without
//! them each string of the text is one string of the block and each
//! statement one statement. The reading gives the token's pattern checks,
//! which bound the cost of a call (section 7.5).
//!
//! Round trip (section 8.3): with the tool's schema, a check is read as a
//! constraint only when compiling that constraint for that tool and schema
//! writes the same statement (sets compared as sets); otherwise it is
//! unrecognised. A block compiled against another schema of the tool
//! (drift) is read as written instead (`recognize_check_as_written`): its
//! checks would not round-trip on the current schema.

use std::str::FromStr;
use std::sync::LazyLock;

use regex::Regex;

use crate::compiler::{self, Quantifier, ToolSchema};
use crate::date;
use crate::decimal::Decimal;
use crate::grammars;
use crate::json::{JsonString, Members, Number, Value};
use crate::json_form;
use crate::model::{self, Constraint, Scalar, ToolPolicy};
use crate::projection::MAX_SAFE_INTEGER;
use crate::schema::{self, PathStep, SCHEMA_HASH_LENGTH};

/// What kind of check was recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    Constraint,
    RequiredArray,
    RequiredArgument,
    Ledger,
    Budget,
    SchemaBinding,
    Expiry,
    Compiler,
    Projection,
    Resource,
}

impl CheckKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckKind::Constraint => "constraint",
            CheckKind::RequiredArray => "required_array",
            CheckKind::RequiredArgument => "required_argument",
            CheckKind::Ledger => "ledger",
            CheckKind::Budget => "budget",
            CheckKind::SchemaBinding => "schema_binding",
            CheckKind::Expiry => "expiry",
            CheckKind::Compiler => "compiler",
            CheckKind::Projection => "projection",
            CheckKind::Resource => "resource",
        }
    }
}

/// One `(server, tool, schema hash)` alternative of a binding check.
pub type Binding = (String, String, [u8; SCHEMA_HASH_LENGTH]);

/// What one compiled check means.
#[derive(Clone, Debug, PartialEq)]
pub struct RecognizedCheck {
    pub kind: CheckKind,
    /// The tool a guarded check applies to.
    pub server: Option<String>,
    pub tool: Option<String>,
    /// The argument path, for argument checks.
    pub path: Option<Vec<PathStep>>,
    pub constraint: Option<Constraint>,
    /// The alternatives of a binding check, in order.
    pub binding_list: Option<Vec<Binding>>,
    /// The pattern a typed string check evaluates.
    pub pattern: Option<String>,
    /// Whether the check reads every value beneath its path (the items of
    /// an array), not the value at it.
    pub is_item_check: bool,
}

impl RecognizedCheck {
    fn of_kind(kind: CheckKind) -> Self {
        RecognizedCheck {
            kind,
            server: None,
            tool: None,
            path: None,
            constraint: None,
            binding_list: None,
            pattern: None,
            is_item_check: false,
        }
    }
}

/// A check of a token that evaluates a pattern, on the values of a call of
/// its tool at its path (or beneath it, for an item check).
#[derive(Clone, Debug, PartialEq)]
pub struct PatternCheck {
    pub server: String,
    pub tool: String,
    pub path: Vec<PathStep>,
    pub is_item_check: bool,
    pub pattern: String,
}

impl PatternCheck {
    fn from_recognized(recognized: RecognizedCheck) -> Option<Self> {
        Some(PatternCheck {
            server: recognized.server?,
            tool: recognized.tool?,
            path: recognized.path?,
            is_item_check: recognized.is_item_check,
            pattern: recognized.pattern?,
        })
    }
}

/// How the blocks of a token read.
#[derive(Clone, Debug, PartialEq)]
pub enum BlockReading {
    /// Every block is compiler output; its pattern checks, in block order.
    Recognized(Vec<PatternCheck>),
    /// The index of the first block that is not.
    Unrecognized(usize),
}

/// The statements of a block's text (section 8.1): split at every `;`
/// followed by a line feed, trimmed, empty pieces dropped.
pub fn get_statement_list(source: &str) -> Vec<String> {
    // the last statement ends in `;` and a line break; make sure of it
    let source = format!("{}\n", source.trim_end());
    source
        .split(";\n")
        .map(str::trim)
        .filter(|statement| !statement.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The facts an issuer writes in an authority block: the compiler version,
/// the user, the rights, and the catalog facts of catalog tokens.
static GRANT_FACT: LazyLock<Regex> = LazyLock::new(|| {
    let alternative_list = [
        r"lw:compiler\(-?[0-9]+\)".to_owned(),
        format!(r"user\({STRING_LITERAL}\)"),
        format!(r"right\({STRING_LITERAL}, {STRING_LITERAL}\)"),
        format!(r"catalog\({STRING_LITERAL}\)"),
        r"catalog_index\(true\)".to_owned(),
    ];
    Regex::new(&format!("^(?:{})$", alternative_list.join("|"))).expect("fixed pattern")
});

/// Whether a statement of an authority block is a fact an issuer writes:
/// `lw:compiler(N)`, `user(U)`, `right(S, T)`, `catalog(S)` or
/// `catalog_index(true)`.
pub fn is_grant_fact(source: &str) -> bool {
    GRANT_FACT.is_match(source)
}

/// Reads every block of `token` (section 7.1): `Unrecognized` with the
/// index of the first block that is not compiler output (a statement
/// neither `recognize_check`, without schemas, nor, in the authority block,
/// `is_grant_fact` reads, or a symbol holding `"` or a line break), else
/// the token's pattern checks.
pub fn read_blocks(
    token: &biscuit_auth::Biscuit,
) -> Result<BlockReading, biscuit_auth::error::Token> {
    let mut pattern_check_list = Vec::new();
    for index in 0..token.block_count() {
        let symbol_list = token.block_symbols(index)?;
        let is_printable = symbol_list.iter().all(|symbol| {
            !symbol
                .chars()
                .any(|character| character != '\\' && model::UNSAFE_CHARACTERS.contains(character))
        });
        if !is_printable || !read_block(token, index, true, &mut pattern_check_list)? {
            return Ok(BlockReading::Unrecognized(index));
        }
    }
    Ok(BlockReading::Recognized(pattern_check_list))
}

/// The pattern checks of a token that was not read by `read_blocks`: those
/// among the statements `recognize_check` reads, in block order, other
/// statements skipped.
pub fn get_pattern_check_list(
    token: &biscuit_auth::Biscuit,
) -> Result<Vec<PatternCheck>, biscuit_auth::error::Token> {
    let mut pattern_check_list = Vec::new();
    for index in 0..token.block_count() {
        read_block(token, index, false, &mut pattern_check_list)?;
    }
    Ok(pattern_check_list)
}

/// Reads the statements of one block, adding its pattern checks to
/// `pattern_check_list`; false at a statement not read, where it stops if
/// `stop_at_unrecognized`.
fn read_block(
    token: &biscuit_auth::Biscuit,
    index: usize,
    stop_at_unrecognized: bool,
    pattern_check_list: &mut Vec<PatternCheck>,
) -> Result<bool, biscuit_auth::error::Token> {
    let source = token.print_block_source(index)?;
    let mut is_recognized = true;
    for statement in get_statement_list(&source) {
        if index == 0 && is_grant_fact(&statement) {
            continue;
        }

        match recognize_check(&statement, &[], index as u32) {
            Some(recognized) => {
                pattern_check_list.extend(PatternCheck::from_recognized(recognized));
            }
            None if stop_at_unrecognized => return Ok(false),
            None => is_recognized = false,
        }
    }
    Ok(is_recognized)
}

/// The statements of every block of a token, the authority block first.
pub fn get_block_statement_list(
    token: &biscuit_auth::Biscuit,
) -> Result<Vec<Vec<String>>, biscuit_auth::error::Token> {
    (0..token.block_count())
        .map(|index| {
            token
                .print_block_source(index)
                .map(|source| get_statement_list(&source))
        })
        .collect()
}

const STRING_LITERAL: &str = r#""[^"]*""#;
const DATE_LITERAL: &str = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z";

fn scalar_literal() -> String {
    format!("(?:{STRING_LITERAL}|{DATE_LITERAL}|-?[0-9]+|true|false|null)")
}

fn literal() -> String {
    let scalar = scalar_literal();
    format!(r"(?:{scalar}|\[(?:{scalar}(?:, {scalar})*)?\]|\{{(?:{scalar}(?:, {scalar})*)?\}})")
}

static SCALAR_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&scalar_literal()).expect("fixed pattern"));
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{([A-Za-z0-9_]+)\}").expect("fixed pattern"));

fn binding_alternative() -> String {
    regex::escape(compiler::BINDING_ALTERNATIVE_CODE)
        .replace(&regex::escape("{server}"), &format!("({STRING_LITERAL})"))
        .replace(&regex::escape("{tool}"), &format!("({STRING_LITERAL})"))
        .replace(
            &regex::escape("{schema_hash}"),
            &format!("hex:([0-9a-f]{{{}}})", 2 * SCHEMA_HASH_LENGTH),
        )
}

static BINDING_ALTERNATIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&binding_alternative()).expect("fixed pattern"));
static BINDING_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    let alternative = binding_alternative();
    let separator = regex::escape(compiler::BINDING_SEPARATOR);
    Regex::new(&format!(
        "^check if {alternative}(?:{separator}{alternative})*$"
    ))
    .expect("fixed pattern")
});

/// One literal of a compiled statement (section 8.2).
#[derive(Clone, Debug, PartialEq)]
enum Literal {
    Str(String),
    /// A date, by its text (`YYYY-MM-DDThh:mm:ssZ`, a valid date).
    Date(String),
    /// An integer, by its canonical text.
    Integer(String),
    Bool(bool),
    Null,
    Array(Vec<Literal>),
    Set(Vec<Literal>),
}

/// The canonical text of an integer literal: no leading zeros, `0` for
/// `-0`.
fn canonical_integer(text: &str) -> String {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text),
    };
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        "0".to_owned()
    } else if negative {
        format!("-{digits}")
    } else {
        digits.to_owned()
    }
}

fn parse_literal(text: &str) -> Option<Literal> {
    if let Some(inner) = text.strip_prefix('[') {
        return parse_sequence(&inner[..inner.len() - 1]).map(Literal::Array);
    }
    if let Some(inner) = text.strip_prefix('{') {
        let mut item_list: Vec<Literal> = Vec::new();
        for item in parse_sequence(&inner[..inner.len() - 1])? {
            if !item_list.contains(&item) {
                item_list.push(item);
            }
        }
        return Some(Literal::Set(item_list));
    }
    if let Some(inner) = text.strip_prefix('"') {
        return Some(Literal::Str(inner[..inner.len() - 1].to_owned()));
    }
    match text {
        "true" => return Some(Literal::Bool(true)),
        "false" => return Some(Literal::Bool(false)),
        "null" => return Some(Literal::Null),
        _ => {}
    }
    if text.contains('T') {
        // the instant it names, in UTC: a date naming no instant, or one
        // Biscuit cannot hold (before 1970, after year 9999), is no literal
        date::parse_datalog_date(text).ok()?;
        return Some(Literal::Date(text.to_owned()));
    }
    Some(Literal::Integer(canonical_integer(text)))
}

/// The scalars of a list literal's inner text, separated by `, ` exactly.
fn parse_sequence(text: &str) -> Option<Vec<Literal>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let item_list: Vec<&str> = SCALAR_LITERAL
        .find_iter(text)
        .map(|found| found.as_str())
        .collect();
    // strings hold no `"`, so the items read back the same text
    if item_list.join(", ") != text {
        return None;
    }
    item_list.into_iter().map(parse_literal).collect()
}

/// How a matched shape reads back.
#[derive(Clone, Copy, Debug)]
enum Builder {
    /// A value or bound condition, by its expression, required or not.
    Value(&'static str, bool),
    /// A typed string condition, by its expression and form.
    String(&'static str, StringForm),
    AllItemsIn,
    Forbid,
    MaxItems,
    Absent,
    RequiredArray,
    RequiredArgument,
    Ledger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StringForm {
    Required,
    Optional,
    Items,
}

struct Shape {
    pattern: Regex,
    /// Group names in order, with the placeholder each one fills.
    group_list: Vec<(String, String)>,
    builder: Builder,
}

/// The regular expression of a guarded condition, a group per placeholder.
fn make_shape(
    quantifier: Quantifier,
    predicate: &str,
    expression: &str,
    builder: Builder,
) -> Shape {
    let code = compiler::get_guarded_code(quantifier, predicate, expression);
    let literal = literal();
    let mut pattern = String::from("^");
    let mut group_list: Vec<(String, String)> = Vec::new();
    let mut position = 0;
    for found in PLACEHOLDER.captures_iter(&code) {
        let whole = found.get(0).expect("match");
        pattern.push_str(&regex::escape(&code[position..whole.start()]));
        let name = found[1].to_owned();
        let group = format!("g{}", group_list.len());
        pattern.push_str(&format!("(?P<{group}>{literal})"));
        group_list.push((group, name));
        position = whole.end();
    }
    pattern.push_str(&regex::escape(&code[position..]));
    pattern.push('$');
    Shape {
        pattern: Regex::new(&pattern).expect("shape pattern"),
        group_list,
        builder,
    }
}

static SHAPE_LIST: LazyLock<Vec<Shape>> = LazyLock::new(|| {
    let mut shape_list = Vec::new();
    let bound_expression_list: [&'static str; 3] = [
        compiler::MIN_EXPRESSION,
        compiler::MAX_EXPRESSION,
        "$v >= {min_value} && $v <= {max_value}",
    ];
    debug_assert_eq!(
        bound_expression_list[2],
        format!(
            "{}{}{}",
            compiler::MIN_EXPRESSION,
            compiler::BOUND_SEPARATOR,
            compiler::MAX_EXPRESSION
        )
    );
    let value_expression_list = [compiler::EQUALS_EXPRESSION, compiler::ONE_OF_EXPRESSION];
    for expression in value_expression_list
        .into_iter()
        .chain(bound_expression_list)
    {
        shape_list.push(make_shape(
            Quantifier::Exists,
            compiler::ARG_PREDICATE,
            expression,
            Builder::Value(expression, true),
        ));
        shape_list.push(make_shape(
            Quantifier::Reject,
            compiler::ARG_PREDICATE,
            &format!("!({expression})"),
            Builder::Value(expression, false),
        ));
    }

    let string_expression_list = [
        compiler::MATCHES_EXPRESSION,
        compiler::NAME_EXPRESSION,
        compiler::LENGTH_EXPRESSION,
    ];
    for expression in string_expression_list {
        let form_list = [
            StringForm::Required,
            StringForm::Optional,
            StringForm::Items,
        ];
        for ((quantifier, predicate, code), form) in compiler::get_string_shape_list(expression)
            .into_iter()
            .zip(form_list)
        {
            shape_list.push(make_shape(
                quantifier,
                predicate,
                &code,
                Builder::String(expression, form),
            ));
        }
    }

    let fixed_list = [
        (
            Quantifier::Reject,
            compiler::ITEM_PREDICATE,
            compiler::ALL_ITEMS_IN_EXPRESSION,
            Builder::AllItemsIn,
        ),
        (
            Quantifier::Reject,
            compiler::FORBID_PREDICATE,
            "",
            Builder::Forbid,
        ),
        (
            Quantifier::Reject,
            compiler::MAX_ITEMS_LEAF_PREDICATE,
            "",
            Builder::MaxItems,
        ),
        (
            Quantifier::Reject,
            compiler::MAX_ITEMS_CONTAINER_PREDICATE,
            "",
            Builder::MaxItems,
        ),
        (
            Quantifier::Reject,
            compiler::ABSENT_LEAF_PREDICATE,
            compiler::ABSENT_LEAF_EXPRESSION,
            Builder::Absent,
        ),
        (
            Quantifier::Reject,
            compiler::ABSENT_CONTAINER_PREDICATE,
            "",
            Builder::Absent,
        ),
        (
            Quantifier::Exists,
            compiler::CONTAINER_PREDICATE,
            compiler::ARRAY_PRESENT_EXPRESSION,
            Builder::RequiredArray,
        ),
        (
            Quantifier::Exists,
            compiler::REQUIRED_ARGUMENT_PREDICATE,
            "",
            Builder::RequiredArgument,
        ),
        (
            Quantifier::Exists,
            compiler::LEDGER_PREDICATE,
            "",
            Builder::Ledger,
        ),
    ];
    for (quantifier, predicate, expression, builder) in fixed_list {
        shape_list.push(make_shape(quantifier, predicate, expression, builder));
    }
    shape_list
});

/// The template of a budget declaration, a group per placeholder.
fn budget_fact_shape() -> Shape {
    let code = format!(
        "{}({{block}}, {{guard_server}}, {{guard_tool}}, {{path}}, {{max}})",
        compiler::BUDGET_PREDICATE
    );
    let literal = literal();
    let mut pattern = String::from("^");
    let mut group_list = Vec::new();
    let mut position = 0;
    for found in PLACEHOLDER.captures_iter(&code) {
        let whole = found.get(0).expect("match");
        pattern.push_str(&regex::escape(&code[position..whole.start()]));
        let group = format!("g{}", group_list.len());
        pattern.push_str(&format!("(?P<{group}>{literal})"));
        group_list.push((group, found[1].to_owned()));
        position = whole.end();
    }
    pattern.push_str(&regex::escape(&code[position..]));
    pattern.push('$');
    Shape {
        pattern: Regex::new(&pattern).expect("budget pattern"),
        group_list,
        builder: Builder::Ledger,
    }
}

static BUDGET_FACT: LazyLock<Shape> = LazyLock::new(budget_fact_shape);

/// What a statement the compiler writes means, None for a statement of
/// another shape (section 8.3): a check, or a budget declaration of the
/// block at `block_index` (the index of the block `source` is read from).
/// `schema_list` gives the tools' schemas, to convert projected values back
/// to real units.
pub fn recognize_check(
    source: &str,
    schema_list: &[ToolSchema],
    block_index: u32,
) -> Option<RecognizedCheck> {
    read_check(source, schema_list, block_index, true)
}

/// Whether a statement is a budget declaration (`lw:budget(...)`), read
/// back or not.
pub fn is_budget_fact(source: &str) -> bool {
    source.starts_with(&format!("{}(", compiler::BUDGET_PREDICATE))
}

/// `recognize_check` without the round trip, for the checks of a block
/// whose binding check names the tool with another schema hash.
pub fn recognize_check_as_written(
    source: &str,
    schema_list: &[ToolSchema],
    block_index: u32,
) -> Option<RecognizedCheck> {
    read_check(source, schema_list, block_index, false)
}

fn read_check(
    source: &str,
    schema_list: &[ToolSchema],
    block_index: u32,
    is_round_trip: bool,
) -> Option<RecognizedCheck> {
    if compiler::is_expiry_check(source) {
        return Some(RecognizedCheck::of_kind(CheckKind::Expiry));
    }
    if compiler::is_compiler_check(source) {
        return Some(RecognizedCheck::of_kind(CheckKind::Compiler));
    }
    if compiler::is_projection_check(source) {
        return Some(RecognizedCheck::of_kind(CheckKind::Projection));
    }
    if compiler::is_resource_check(source) {
        return Some(RecognizedCheck::of_kind(CheckKind::Resource));
    }
    if let Some(binding_list) = parse_binding_check(source) {
        return Some(RecognizedCheck {
            binding_list: Some(binding_list),
            ..RecognizedCheck::of_kind(CheckKind::SchemaBinding)
        });
    }
    if is_budget_fact(source) {
        let recognized = read_budget_fact(source, schema_list, block_index)?;
        if is_round_trip && !is_compiled_as(source, &recognized, schema_list, block_index) {
            return None;
        }
        return Some(recognized);
    }

    for shape in SHAPE_LIST.iter() {
        let Some(captures) = shape.pattern.captures(source) else {
            continue;
        };
        let mut parameters: Vec<(&str, Literal, &str)> = Vec::new();
        for (group, name) in &shape.group_list {
            let text = &captures[group.as_str()];
            // a placeholder written twice must match the same text twice
            if let Some((_, _, seen)) = parameters.iter().find(|(seen, _, _)| seen == name) {
                if *seen != text {
                    return None;
                }
                continue;
            }
            parameters.push((name.as_str(), parse_literal(text)?, text));
        }
        let parameters: Vec<(&str, Literal)> = parameters
            .into_iter()
            .map(|(name, literal, _)| (name, literal))
            .collect();
        let recognized = recognize_shape(shape.builder, &parameters, schema_list)?;
        if is_round_trip && !is_compiled_as(source, &recognized, schema_list, block_index) {
            return None;
        }
        return Some(recognized);
    }
    None
}

/// Whether a recognised constraint, compiled for its tool on the tool's
/// schema in the block at `block_index`, writes `source` among its
/// statements; true without a schema.
pub fn is_compiled_as(
    source: &str,
    recognized: &RecognizedCheck,
    schema_list: &[ToolSchema],
    block_index: u32,
) -> bool {
    let (Some(constraint), Some(server), Some(tool)) =
        (&recognized.constraint, &recognized.server, &recognized.tool)
    else {
        return true;
    };
    let Some(tool_schema) = schema_list
        .iter()
        .find(|entry| entry.server == *server && entry.tool == *tool)
    else {
        return true;
    };

    let policy = ToolPolicy {
        server: server.clone(),
        tool: tool.clone(),
        constraints: vec![constraint.clone()],
    };
    let Ok(block) = compiler::check_block(
        &[policy],
        std::slice::from_ref(tool_schema),
        None,
        &compiler::BlockKind::Caveat,
    ) else {
        return false;
    };
    if recognized.kind == CheckKind::Budget {
        return compiler::get_budget_fact_list(&block, block_index)
            .iter()
            .any(|fact| fact.to_string() == source);
    }
    let source = canonical_text(source);
    block.policy_list.iter().any(|policy| {
        policy.condition_list.iter().any(|condition| {
            let check = compiler::make_guarded_check(condition, &policy.server, &policy.tool);
            canonical_text(&check.to_string()) == source
        })
    })
}

/// A check's text as Biscuit renders it (sets in Biscuit's order), or the
/// text itself when Biscuit does not parse it.
fn canonical_text(source: &str) -> String {
    biscuit_auth::builder::Check::from_str(source)
        .map(|check| check.to_string())
        .unwrap_or_else(|_| source.to_owned())
}

/// A budget declaration read back as its constraint, None unless it has
/// the compiled shape, names the block at `block_index` and its constraint
/// has the parameter rules.
fn read_budget_fact(
    source: &str,
    schema_list: &[ToolSchema],
    block_index: u32,
) -> Option<RecognizedCheck> {
    let captures = BUDGET_FACT.pattern.captures(source)?;
    let mut parameters: Vec<(&str, Literal)> = Vec::new();
    for (group, name) in &BUDGET_FACT.group_list {
        parameters.push((name.as_str(), parse_literal(&captures[group.as_str()])?));
    }
    let get = |name: &str| {
        parameters
            .iter()
            .find(|(parameter, _)| *parameter == name)
            .map(|(_, literal)| literal)
    };
    let (
        Some(Literal::Integer(block)),
        Some(Literal::Str(server)),
        Some(Literal::Str(tool)),
        Some(Literal::Integer(max)),
    ) = (
        get("block"),
        get("guard_server"),
        get("guard_tool"),
        get("max"),
    )
    else {
        return None;
    };
    if *block != block_index.to_string() {
        return None;
    }
    let schema = schema_list
        .iter()
        .find(|entry| entry.server == *server && entry.tool == *tool)
        .map(|entry| schema::get_normalized(&entry.schema));
    let reader = Reader {
        get: &get,
        schema: schema.as_ref().map(|normalized| &normalized.value),
    };

    let mut members = Vec::new();
    let path = match get("path")? {
        Literal::Str(text) if text == compiler::CALLS_PATH => {
            members.push(member("type", Value::string("max_calls")));
            members.push(member(
                "max",
                Value::Number(Number::from_json_text(max.clone())),
            ));
            None
        }
        Literal::Array(_) => {
            let path = reader.path("path")?;
            members.push(member("type", Value::string("total_at_most")));
            members.push(member("path", path_to_json(&path)));
            members.push(member("max", reader.bound(get("max")?, &path)?));
            members.push(member("required", Value::Bool(false)));
            Some(path)
        }
        _ => return None,
    };
    let constraint = model::constraint_from_json(&Value::Object(members)).ok()?;
    Some(RecognizedCheck {
        server: Some(server.clone()),
        tool: Some(tool.clone()),
        path,
        constraint: Some(constraint),
        ..RecognizedCheck::of_kind(CheckKind::Budget)
    })
}

fn recognize_shape(
    builder: Builder,
    parameters: &[(&str, Literal)],
    schema_list: &[ToolSchema],
) -> Option<RecognizedCheck> {
    let get = |name: &str| {
        parameters
            .iter()
            .find(|(parameter, _)| *parameter == name)
            .map(|(_, literal)| literal)
    };
    let (Some(Literal::Str(server)), Some(Literal::Str(tool))) =
        (get("guard_server"), get("guard_tool"))
    else {
        return None;
    };
    let schema = schema_list
        .iter()
        .find(|entry| entry.server == *server && entry.tool == *tool)
        .map(|entry| schema::get_normalized(&entry.schema));
    let reader = Reader {
        get: &get,
        schema: schema.as_ref().map(|normalized| &normalized.value),
    };

    let (kind, path, constraint) = match builder {
        Builder::Ledger => {
            return Some(RecognizedCheck {
                server: Some(server.clone()),
                tool: Some(tool.clone()),
                ..RecognizedCheck::of_kind(CheckKind::Ledger)
            })
        }
        Builder::RequiredArray | Builder::RequiredArgument => {
            let kind = if matches!(builder, Builder::RequiredArray) {
                if get("array_kind") != Some(&Literal::Str(compiler::ARRAY_KIND.to_owned())) {
                    return None;
                }
                CheckKind::RequiredArray
            } else {
                CheckKind::RequiredArgument
            };
            let path = reader.path("path")?;
            // the path rules of a constraint's path: keys under the parameter rule
            let is_safe = path.iter().all(|step| match step {
                PathStep::Key(key) => model::check_text(key, false, "argument path step").is_ok(),
                PathStep::Index(_) => true,
            });
            if !is_safe {
                return None;
            }
            (kind, path, None)
        }
        _ => {
            let (path, json) = reader.constraint_json(builder)?;
            let mut constraint = model::constraint_from_json(&Value::Object(json)).ok()?;
            keep_dates(&mut constraint, &get);
            (CheckKind::Constraint, path, Some(constraint))
        }
    };
    let (pattern, is_item_check) = match builder {
        Builder::String(_, form) => {
            let pattern = match get("pattern") {
                Some(Literal::Str(pattern)) => Some(pattern.clone()),
                _ => None,
            };
            (pattern, form == StringForm::Items)
        }
        Builder::AllItemsIn => (None, true),
        _ => (None, false),
    };
    Some(RecognizedCheck {
        server: Some(server.clone()),
        tool: Some(tool.clone()),
        path: Some(path),
        constraint,
        pattern,
        is_item_check,
        ..RecognizedCheck::of_kind(kind)
    })
}

/// Gives back their kind to the values of a constraint that were date
/// literals: the JSON form it was rebuilt through writes them as strings.
fn keep_dates<'a>(constraint: &mut Constraint, get: &dyn Fn(&str) -> Option<&'a Literal>) {
    let date_list: Vec<&str> = match (get("value"), get("value_set")) {
        (Some(Literal::Date(text)), _) => vec![text],
        (_, Some(Literal::Set(item_list))) => item_list
            .iter()
            .filter_map(|item| match item {
                Literal::Date(text) => Some(text.as_str()),
                _ => None,
            })
            .collect(),
        _ => return,
    };
    if date_list.is_empty() {
        return;
    }

    let is_string = |text: &str| match get("value_set") {
        Some(Literal::Set(item_list)) => item_list.contains(&Literal::Str(text.to_owned())),
        _ => false,
    };
    let restore = |value_list: &mut Vec<Scalar>| {
        for text in &date_list {
            let date = Scalar::Date((*text).to_owned());
            let position = value_list
                .iter()
                .position(|value| *value == Scalar::String((*text).to_owned()));
            match position {
                // a string of the same text is a member of its own
                Some(_) if is_string(text) => value_list.push(date),
                Some(index) => value_list[index] = date,
                None => {}
            }
        }
    };
    match constraint {
        Constraint::Equals(equals) => restore_one(&mut equals.value, &date_list),
        Constraint::Forbid(forbid) => restore_one(&mut forbid.value, &date_list),
        Constraint::OneOf(one_of) => restore(&mut one_of.values),
        Constraint::AllItemsIn(all_items_in) => restore(&mut all_items_in.values),
        _ => {}
    }
}

fn restore_one(value: &mut Scalar, date_list: &[&str]) {
    if let Scalar::String(text) = value {
        if date_list.contains(&text.as_str()) {
            *value = Scalar::Date(text.clone());
        }
    }
}

type Getter<'a> = dyn Fn(&str) -> Option<&'a Literal> + 'a;

struct Reader<'a, 'b> {
    get: &'b Getter<'a>,
    schema: Option<&'b Value>,
}

fn member(key: &str, value: Value) -> (JsonString, Value) {
    (JsonString::new(key), value)
}

/// The steps of a path literal as argument path steps: keys, and indexes
/// from 0 to 2^53 - 1.
fn to_path(item_list: &[Literal]) -> Option<Vec<PathStep>> {
    if item_list.is_empty() {
        return None;
    }
    item_list
        .iter()
        .map(|item| match item {
            Literal::Str(key) => Some(PathStep::Key(key.clone())),
            Literal::Integer(text) => text
                .parse::<u64>()
                .ok()
                .filter(|index| *index <= MAX_SAFE_INTEGER as u64)
                .map(PathStep::Index),
            _ => None,
        })
        .collect()
}

fn path_to_json(path: &[PathStep]) -> Value {
    Value::Array(
        path.iter()
            .map(|step| match step {
                PathStep::Key(key) => Value::string(key.clone()),
                PathStep::Index(index) => Value::Number(Number::from_json_text(index.to_string())),
            })
            .collect(),
    )
}

impl Reader<'_, '_> {
    fn path(&self, name: &str) -> Option<Vec<PathStep>> {
        match (self.get)(name)? {
            Literal::Array(item_list) => to_path(item_list),
            _ => None,
        }
    }

    /// Whether the node at a path has `number` in its type set.
    fn is_number_path(&self, path: &[PathStep]) -> bool {
        self.schema
            .and_then(|schema| schema::get_sub_schema(schema, path))
            .is_some_and(|sub_schema| schema::get_type_set(sub_schema).contains("number"))
    }

    /// An integer in real units: divided by 10^6 at a `number` path.
    fn real_number(&self, text: &str, path: &[PathStep]) -> Decimal {
        let scale = if self.is_number_path(path) { "e-6" } else { "" };
        Decimal::parse(&format!("{text}{scale}")).expect("integer literal")
    }

    /// A value read back: a string, a number, a boolean or a date. A number
    /// with a fraction is the binary64 nearest to it, as the constraint's JSON
    /// form holds it: one that binary64 cannot hold does not round-trip.
    fn value(&self, literal: &Literal, path: &[PathStep]) -> Option<Value> {
        Some(match literal {
            Literal::Str(text) | Literal::Date(text) => Value::string(text.clone()),
            Literal::Bool(flag) => Value::Bool(*flag),
            Literal::Integer(text) => {
                let decimal = self.real_number(text, path);
                Value::Number(if decimal.is_integral() {
                    Number::from_decimal_text(decimal.to_positional())
                } else {
                    json_form::nearest_binary64(&decimal)
                })
            }
            _ => return None,
        })
    }

    /// A non-empty set of values.
    fn value_set(&self, name: &str, path: &[PathStep]) -> Option<Value> {
        match (self.get)(name)? {
            Literal::Set(item_list) if !item_list.is_empty() => item_list
                .iter()
                .map(|item| self.value(item, path))
                .collect::<Option<Vec<_>>>()
                .map(Value::Array),
            _ => None,
        }
    }

    /// A bound read back: an integer (in real units) or a date.
    fn bound(&self, literal: &Literal, path: &[PathStep]) -> Option<Value> {
        match literal {
            Literal::Date(text) => Some(Value::string(text.clone())),
            Literal::Integer(text) => {
                let decimal = self.real_number(text, path);
                Some(if decimal.is_integral() {
                    Value::Number(Number::from_decimal_text(decimal.to_positional()))
                } else {
                    Value::string(decimal.to_positional())
                })
            }
            _ => None,
        }
    }

    /// The path and JSON form of the constraint of a matched shape.
    fn constraint_json(&self, builder: Builder) -> Option<(Vec<PathStep>, Members)> {
        let mut members = Vec::new();
        let path = match builder {
            Builder::Value(expression, required) => {
                let path = self.path("path")?;
                if expression == compiler::EQUALS_EXPRESSION {
                    members.push(member("type", Value::string("equals")));
                    members.push(member("value", self.value((self.get)("value")?, &path)?));
                } else if expression == compiler::ONE_OF_EXPRESSION {
                    members.push(member("type", Value::string("one_of")));
                    members.push(member("values", self.value_set("value_set", &path)?));
                } else {
                    self.bounds(&path, &mut members)?;
                }
                members.push(member("required", Value::Bool(required)));
                path
            }
            Builder::String(expression, form) => {
                let name = if form == StringForm::Items {
                    "prefix"
                } else {
                    "path"
                };
                let path = self.path(name)?;
                self.string_constraint(expression, form, &mut members)?;
                members.push(member(
                    "required",
                    Value::Bool(form == StringForm::Required),
                ));
                path
            }
            Builder::AllItemsIn => {
                let path = self.path("prefix")?;
                let mut item_path = path.clone();
                item_path.push(PathStep::Index(0));
                members.push(member("type", Value::string("all_items_in")));
                members.push(member("values", self.value_set("value_set", &item_path)?));
                path
            }
            Builder::Forbid => {
                let path = self.path("path")?;
                members.push(member("type", Value::string("forbid")));
                members.push(member("value", self.value((self.get)("value")?, &path)?));
                path
            }
            Builder::MaxItems => {
                let Literal::Array(item_list) = (self.get)("path")? else {
                    return None;
                };
                let (Literal::Integer(max), [_, ..]) = item_list.split_last()? else {
                    return None;
                };
                let path = to_path(&item_list[..item_list.len() - 1])?;
                members.push(member("type", Value::string("max_items")));
                members.push(member(
                    "max",
                    Value::Number(Number::from_json_text(max.clone())),
                ));
                path
            }
            Builder::Absent => {
                members.push(member("type", Value::string("absent")));
                self.path("path")?
            }
            Builder::RequiredArray | Builder::RequiredArgument | Builder::Ledger => return None,
        };
        members.insert(1, member("path", path_to_json(&path)));
        Some((path, members))
    }

    /// The bounds of a bound shape: `between` when both are integers,
    /// `date_range` when they are dates; one of each is no shape.
    fn bounds(&self, path: &[PathStep], members: &mut Members) -> Option<()> {
        let min = (self.get)("min_value");
        let max = (self.get)("max_value");
        let is_date = |literal: Option<&Literal>| matches!(literal, Some(Literal::Date(_)));
        let is_integer = |literal: Option<&Literal>| matches!(literal, Some(Literal::Integer(_)));
        let all = |test: &dyn Fn(Option<&Literal>) -> bool| {
            [min, max].into_iter().filter(Option::is_some).all(test)
        };
        if all(&is_date) {
            members.push(member("type", Value::string("date_range")));
            if let Some(min) = min {
                members.push(member("after", self.bound(min, path)?));
            }
            if let Some(max) = max {
                members.push(member("before", self.bound(max, path)?));
            }
            return Some(());
        }
        if !all(&is_integer) {
            return None;
        }
        let constraint_type = match (min, max) {
            (Some(_), Some(_)) => "between",
            (Some(_), None) => "at_least",
            _ => "at_most",
        };
        members.push(member("type", Value::string(constraint_type)));
        if let Some(min) = min {
            members.push(member("min", self.bound(min, path)?));
        }
        if let Some(max) = max {
            members.push(member("max", self.bound(max, path)?));
        }
        Some(())
    }

    /// The type and parameters of a typed string constraint.
    fn string_constraint(
        &self,
        expression: &str,
        form: StringForm,
        members: &mut Members,
    ) -> Option<()> {
        if expression == compiler::LENGTH_EXPRESSION {
            let Literal::Integer(max) = (self.get)("max_length")? else {
                return None;
            };
            members.push(member("type", Value::string("max_length")));
            members.push(member(
                "max",
                Value::Number(Number::from_json_text(max.clone())),
            ));
            return Some(());
        }

        let Literal::Str(pattern) = (self.get)("pattern")? else {
            return None;
        };
        let strings = |item_list: &[String]| {
            Value::Array(
                item_list
                    .iter()
                    .map(|item| Value::string(item.clone()))
                    .collect(),
            )
        };
        if expression == compiler::NAME_EXPRESSION {
            let prefix = grammars::parse_prefix_pattern(pattern)?;
            members.push(member("type", Value::string("name_prefix")));
            members.push(member("prefix", Value::string(prefix)));
            return Some(());
        }
        if let Some((domains, include_subdomains)) = grammars::parse_email_pattern(pattern) {
            members.push(member("type", Value::string("email_in_domain")));
            members.push(member("domains", strings(&domains)));
            members.push(member(
                "include_subdomains",
                Value::Bool(include_subdomains),
            ));
            return Some(());
        }
        if form != StringForm::Items {
            if let Some((domains, include_subdomains)) = grammars::parse_email_list_pattern(pattern)
            {
                members.push(member("type", Value::string("email_list_in_domain")));
                members.push(member("domains", strings(&domains)));
                members.push(member(
                    "include_subdomains",
                    Value::Bool(include_subdomains),
                ));
                return Some(());
            }
        }
        if let Some(url) = grammars::parse_url_pattern(pattern) {
            members.push(member("type", Value::string("url_host_in")));
            members.push(member("hosts", strings(&url.host_list)));
            members.push(member(
                "include_subdomains",
                Value::Bool(url.include_subdomains),
            ));
            members.push(member("schemes", strings(&url.scheme_list)));
            if let Some(port_list) = &url.port_list {
                members.push(member(
                    "ports",
                    Value::Array(
                        port_list
                            .iter()
                            .map(|port| Value::Number(Number::from_json_text(port.to_string())))
                            .collect(),
                    ),
                ));
            }
            if let Some(default_scheme) = &url.default_scheme {
                members.push(member(
                    "default_scheme",
                    Value::string(default_scheme.clone()),
                ));
            }
            return Some(());
        }
        let root = grammars::parse_path_pattern(pattern)?;
        members.push(member("type", Value::string("path_beneath")));
        members.push(member("root", Value::string(root)));
        Some(())
    }
}

/// The `(server, tool, hash)` alternatives of a binding check, or None.
fn parse_binding_check(source: &str) -> Option<Vec<Binding>> {
    if !BINDING_CHECK.is_match(source) {
        return None;
    }
    BINDING_ALTERNATIVE
        .captures_iter(source)
        .map(|captures| {
            let unquote = |text: &str| text[1..text.len() - 1].to_owned();
            let hex = &captures[3];
            let mut hash = [0; SCHEMA_HASH_LENGTH];
            for (index, byte) in hash.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).ok()?;
            }
            Some((unquote(&captures[1]), unquote(&captures[2]), hash))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{read_str, ReadOptions};
    use crate::model::Scalar;

    fn schema_list() -> Vec<ToolSchema> {
        let schema = r#"{"type": "object", "properties": {"amount": {"type": "number"},
                         "count": {"type": "integer"}}}"#;
        vec![ToolSchema {
            server: "s".to_owned(),
            tool: "t".to_owned(),
            schema: read_str(schema, &ReadOptions::lenient()).unwrap(),
        }]
    }

    fn guarded(condition: &str) -> String {
        format!(
            "check if mcp:server($s), mcp:tool($t), ($s != \"s\" || $t != \"t\") or {condition} \
             or mcp:listing(true)"
        )
    }

    #[test]
    fn values_read_back_in_real_units_as_binary64() {
        let source = |value: &str| guarded(&format!(r#"mcp:arg(["amount"], $v), $v == {value}"#));
        for (value, expected) in [
            ("12500000", "12.5"),
            ("1500001", "1.500001"),
            ("7000000", "7"),
        ] {
            let recognized = recognize_check(&source(value), &schema_list(), 0).unwrap();
            let Some(Constraint::Equals(equals)) = recognized.constraint else {
                panic!("not equals: {recognized:?}");
            };
            let Scalar::Number(number) = equals.value else {
                panic!("not a number");
            };
            assert_eq!(number.text(), expected);
        }

        // a value binary64 cannot hold: its constraint compiles to another
        // value, so the check is unrecognised
        let source = source("1234567890123456789");
        assert_eq!(recognize_check(&source, &schema_list(), 0), None);

        // without the schema, the projected value
        let recognized = recognize_check(&source, &[], 0).unwrap();
        let Some(Constraint::Equals(equals)) = recognized.constraint else {
            panic!("not equals");
        };
        assert_eq!(
            equals.value,
            Scalar::Number(Number::from_decimal_text("1234567890123456789"))
        );
    }

    #[test]
    fn integer_literals_are_read_by_value() {
        let source = guarded(r#"mcp:arg(["count"], $v), $v <= 007"#);
        let recognized = recognize_check(&source, &schema_list(), 0).unwrap();
        let Some(Constraint::AtMost(at_most)) = recognized.constraint else {
            panic!("not at_most");
        };
        assert_eq!(at_most.max.0, Decimal::parse("7").unwrap());
    }

    #[test]
    fn a_set_mixing_kinds_is_unrecognised() {
        let source = guarded(r#"mcp:arg(["count"], $v), {1, true}.contains($v)"#);
        assert_eq!(recognize_check(&source, &schema_list(), 0), None);
    }

    #[test]
    fn an_invalid_date_is_no_literal() {
        let source = "check if mcp:server($s), mcp:tool($t), ($s != \"s\" || $t != \"t\") or \
                      mcp:arg([\"when\"], $v), $v >= 2026-13-01T00:00:00Z or mcp:listing(true)";
        assert_eq!(recognize_check(source, &[], 0), None);
    }

    #[test]
    fn a_date_out_of_range_is_no_literal() {
        for date in [
            "0001-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "9999-12-31T23:59:59-01:00",
        ] {
            let source = format!(
                "reject if mcp:server(\"s\"), mcp:tool(\"t\"), mcp:arg([\"when\"], $v), \
                 !($v == {date})"
            );
            assert_eq!(recognize_check(&source, &[], 0), None, "{date}");
        }
    }

    #[test]
    fn a_required_array_path_naming_no_argument_is_unrecognised() {
        let source =
            |path: &str| guarded(&format!(r#"mcp:arg_container({path}, $k), $k == "array""#));
        for path in [
            "[true]",
            "[-1]",
            r#"["to", null]"#,
            "[2026-01-01T00:00:00Z]",
            "[9007199254740992]",
            r#"["a\b"]"#,
            "[\"a\nb\"]",
        ] {
            assert_eq!(recognize_check(&source(path), &[], 0), None, "{path}");
        }

        let recognized = recognize_check(&source(r#"["to", 0]"#), &[], 0).unwrap();
        assert_eq!(recognized.kind, CheckKind::RequiredArray);
        assert_eq!(
            recognized.path,
            Some(vec![PathStep::Key("to".to_owned()), PathStep::Index(0)])
        );
    }

    #[test]
    fn a_check_its_constraint_does_not_compile_to_is_unrecognised() {
        // an optional email_in_domain on a string, at a path typed as an
        // array of strings: the compiler writes the item form there
        let schema = r#"{"type": "object", "properties": {"strs": {"type": "array",
                         "items": {"type": "string"}}, "count": {"type": "integer"}}}"#;
        let schema_list = vec![ToolSchema {
            server: "s".to_owned(),
            tool: "t".to_owned(),
            schema: read_str(schema, &ReadOptions::lenient()).unwrap(),
        }];
        let pattern = grammars::build_email_pattern(&["example.com".to_owned()], false);
        let source = format!(
            "reject if mcp:server(\"s\"), mcp:tool(\"t\"), mcp:arg([\"strs\"], $v), \
             !($v.matches(\"{pattern}\"))"
        );
        assert_eq!(recognize_check(&source, &schema_list, 0), None);
        // as written, and without the schema, it reads as what it says
        for recognized in [
            recognize_check_as_written(&source, &schema_list, 0),
            recognize_check(&source, &[], 0),
        ] {
            assert!(matches!(
                recognized.and_then(|recognized| recognized.constraint),
                Some(Constraint::EmailInDomain(_))
            ));
        }

        // sets compared as sets: the order of a hand-written set is free
        let source = guarded(r#"mcp:arg(["count"], $v), {3, 1, 2}.contains($v)"#);
        assert!(recognize_check(&source, &schema_list, 0).is_some());
        // a path the schema lacks
        let source = guarded(r#"mcp:arg(["other"], $v), $v <= 7"#);
        assert_eq!(recognize_check(&source, &schema_list, 0), None);
    }

    #[test]
    fn statements_split_at_semicolon_and_line_feed() {
        assert_eq!(
            get_statement_list("a(1);\n  check if b(2);\n\n"),
            vec!["a(1)".to_owned(), "check if b(2)".to_owned()]
        );
    }
}
