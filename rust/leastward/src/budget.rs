//! Budgets (section 7.6): the entries a call spends, read from the
//! declarations of the token's blocks, and the refusals of the budget step.
//!
//! - Blocks are read as written, from the token's signed bytes (Biscuit's
//!   protobuf form, decoded with the token's symbol table), never from their
//!   rendered text, where a string of a holder's block could forge a
//!   statement: the facts of each block, the head of each of its rules,
//!   its expiry (the earliest check of the expiry shape,
//!   `compiler::is_expiry_check`, rendered alone; only checks no larger
//!   than that shape are rendered), and the operations of its longest
//!   expression (section 7.1).
//! - A declaration is a fact `lw:budget(S, T, PATH, MAX)` of a block; those
//!   of the called server and tool give the call's entries, in chain order
//!   (the authority block first), in the order written within a block. Two
//!   declarations of one block on one path are one entry, of the smallest
//!   limit. A declaration of the called tool whose path is neither `"calls"`
//!   nor an array of keys and indexes, or whose limit is no integer, denies
//!   (`BudgetError::Unreadable`): a budget is never ignored.
//! - An entry's key is the canonical JSON (RFC 8785) of `[revocation id of
//!   the declaring block in lower-case hex, server, tool, path or "calls"]`;
//!   its amount the integer projected at its path (0 when the argument is
//!   absent; a negative one or `null` denies), or 1 for `calls`; its
//!   expiry the earliest expiry of the blocks from the authority block up
//!   to the declaring one.
//! - The ledger is the binding's: the core lists the entries, the binding
//!   spends them all or none, and `get_budget_denial` writes the refusal of
//!   an exhausted entry from the ledger's answer.

use biscuit_auth::builder::{Convert, Fact, Rule, Term};
use biscuit_auth::datalog::{self, Op, SymbolTable};
use biscuit_auth::error::{Format, Token};
use biscuit_auth::format::{convert, schema as proto};
use biscuit_auth::{Biscuit, PublicKey};
use prost::Message;

use crate::authorization::Origin;
use crate::canonical;
use crate::compiler;
use crate::date;
use crate::decimal::Decimal;
use crate::json::{Number, Value};
use crate::messages::{format_path, quote_decimal, quote_text};
use crate::projection;
use crate::schema::{self, PathStep};

/// The reason of a call refused because the ledger could not be reached.
pub const LEDGER_UNAVAILABLE_REASON: &str = "this server cannot count the token's budgets right \
                                             now; try the call again later";

/// One block of a token, as written.
#[derive(Clone, Debug, Default)]
pub struct BlockContent {
    pub fact_list: Vec<Fact>,
    /// The predicate names of its rules' heads.
    pub rule_head_list: Vec<String>,
    /// Its earliest expiry check, as a Datalog date.
    pub expires_at: Option<u64>,
    /// The operations of its longest expression (`count_operations`), in
    /// its rules and checks; 0 without any.
    pub longest_expression: usize,
}

/// One budget a call spends against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetEntry {
    /// The ledger key (see the module documentation).
    pub key: String,
    /// The index of the declaring block, 0 for the authority block.
    pub block: u32,
    pub server: String,
    pub tool: String,
    /// The argument's path; None for `max_calls`.
    pub path: Option<Vec<PathStep>>,
    /// Whether amounts and limit are in millionths (a `number` argument).
    pub is_scaled: bool,
    /// This call's amount, at least 0.
    pub amount: i64,
    pub limit: i64,
    /// When the entry can be deleted, as a Datalog date; None: never.
    pub expires_at: Option<u64>,
}

/// Why the budget step denies a call before the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The budgeted argument is negative.
    Negative(Vec<PathStep>),
    /// The budgeted argument is `null`.
    Null(Vec<PathStep>),
    /// A declaration of the called tool this core cannot read.
    Unreadable(u32),
}

fn format_error(message: String) -> Token {
    Token::Format(Format::BlockDeserializationError(message))
}

/// The blocks of a verified token, as written, the authority block first.
pub fn read_block_list(token: &Biscuit) -> Result<Vec<BlockContent>, Token> {
    let data = token.to_vec()?;
    let container = proto::Biscuit::decode(&data[..])
        .map_err(|error| format_error(format!("token: {error}")))?;
    // the token's table: the symbols and keys of every block without an
    // external signature, in order
    let mut symbol_list: Vec<String> = Vec::new();
    let mut key_list: Vec<PublicKey> = Vec::new();
    let mut content_list = Vec::new();
    for signed in std::iter::once(&container.authority).chain(&container.blocks) {
        let block = proto::Block::decode(&signed.block[..])
            .map_err(|error| format_error(format!("block: {error}")))?;
        let block_key_list = block
            .public_keys
            .iter()
            .map(PublicKey::from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        // a third-party block has a table of its own
        let table = if signed.external_signature.is_some() {
            SymbolTable::from_symbols_and_public_keys(block.symbols.clone(), block_key_list)?
        } else {
            symbol_list.extend(block.symbols.iter().cloned());
            key_list.extend(block_key_list);
            SymbolTable::from_symbols_and_public_keys(symbol_list.clone(), key_list.clone())?
        };
        let table = &table;
        let written = convert::proto_block_to_token_block(&block, None)?;
        let longest_expression = written
            .rules
            .iter()
            .chain(written.checks.iter().flat_map(|check| &check.queries))
            .flat_map(|rule| &rule.expressions)
            .map(|expression| count_operations(&expression.ops))
            .max()
            .unwrap_or(0);

        let fact_list = written
            .facts
            .iter()
            .map(|fact| Fact::convert_from(fact, table))
            .collect::<Result<Vec<_>, _>>()?;
        let rule_head_list = written
            .rules
            .iter()
            .map(|rule| Rule::convert_from(rule, table).map(|rule| rule.head.name))
            .collect::<Result<Vec<_>, _>>()?;
        let expires_at = written
            .checks
            .iter()
            .filter(|check| is_small_check(check))
            .filter_map(|check| get_expiry(&table.print_check(check)))
            .min();
        content_list.push(BlockContent {
            fact_list,
            rule_head_list,
            expires_at,
            longest_expression,
        });
    }
    Ok(content_list)
}

/// The operations of an expression, a closure counting one and those of
/// its body (section 7.5).
pub fn count_operations(op_list: &[Op]) -> usize {
    op_list
        .iter()
        .map(|op| match op {
            Op::Closure(_, body) => 1 + count_operations(body),
            _ => 1,
        })
        .sum()
}

/// Whether a check is no larger than the expiry checks the compiler
/// writes: one query of one predicate and at most one expression of three
/// operations. A larger check cannot have the expiry shape, so it is
/// never rendered.
fn is_small_check(check: &datalog::Check) -> bool {
    match check.queries.as_slice() {
        [query] => {
            query.body.len() == 1
                && query.expressions.len() <= 1
                && query
                    .expressions
                    .iter()
                    .all(|expression| count_operations(&expression.ops) <= 3)
        }
        _ => false,
    }
}

/// The date of a check of the expiry shape.
fn get_expiry(source: &str) -> Option<u64> {
    if !compiler::is_expiry_check(source) {
        return None;
    }
    let (_, text) = source.rsplit_once(" <= ")?;
    date::parse_datalog_date(text).ok()
}

/// Whether a block states `lw:ledger`, as a fact or a rule's head.
pub fn states_ledger(block: &BlockContent) -> bool {
    block
        .fact_list
        .iter()
        .any(|fact| fact.predicate.name == compiler::LEDGER_FACT_PREDICATE)
        || block
            .rule_head_list
            .iter()
            .any(|name| name == compiler::LEDGER_FACT_PREDICATE)
}

/// A declared path: a key and index array, or `calls`.
fn read_path(term: &Term) -> Option<Option<Vec<PathStep>>> {
    match term {
        Term::Str(text) if text == compiler::CALLS_PATH => Some(None),
        Term::Array(step_list) if !step_list.is_empty() => step_list
            .iter()
            .map(|step| match step {
                Term::Str(key) => Some(PathStep::Key(key.clone())),
                Term::Integer(index) if *index >= 0 => Some(PathStep::Index(*index as u64)),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .map(Some),
        _ => None,
    }
}

fn path_to_json(path: &Option<Vec<PathStep>>) -> Value {
    match path {
        None => Value::string(compiler::CALLS_PATH),
        Some(path) => Value::Array(
            path.iter()
                .map(|step| match step {
                    PathStep::Key(key) => Value::string(key.clone()),
                    PathStep::Index(index) => {
                        Value::Number(Number::from_json_text(index.to_string()))
                    }
                })
                .collect(),
        ),
    }
}

/// The ledger key of a declaration.
pub fn get_key(
    revocation_id: &[u8],
    server: &str,
    tool: &str,
    path: &Option<Vec<PathStep>>,
) -> String {
    let hex: String = revocation_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = Value::Array(vec![
        Value::string(hex),
        Value::string(server),
        Value::string(tool),
        path_to_json(path),
    ]);
    canonical::to_canonical_json(&key).expect("a key of Unicode strings and integers")
}

/// The entries a call of `server`'s `tool` spends against, in chain order;
/// `arguments` are projected against `schema` as the call was authorized.
pub fn get_entry_list(
    token: &Biscuit,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    now: u64,
) -> Result<Result<Vec<BudgetEntry>, BudgetError>, Token> {
    let block_list = read_block_list(token)?;
    let revocation_id_list = token.revocation_identifiers();
    let mut entry_list: Vec<BudgetEntry> = Vec::new();
    let mut expires_at: Option<u64> = None;
    let mut fact_list: Option<Vec<Fact>> = None;
    let normalized = schema::get_normalized(schema);
    let normalized = &normalized.value;

    for (index, block) in block_list.iter().enumerate() {
        expires_at = match (expires_at, block.expires_at) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        };
        let block_index = index as u32;
        let first_of_block = entry_list.len();
        for fact in &block.fact_list {
            let terms = &fact.predicate.terms;
            let [Term::Str(fact_server), Term::Str(fact_tool), path, limit] = terms.as_slice()
            else {
                continue;
            };
            if fact.predicate.name != compiler::BUDGET_PREDICATE
                || fact_server != server
                || fact_tool != tool
            {
                continue;
            }
            let (Some(path), Term::Integer(limit)) = (read_path(path), limit) else {
                return Ok(Err(BudgetError::Unreadable(block_index)));
            };

            // one entry per path in a block: the smallest limit
            if let Some(known) = entry_list[first_of_block..]
                .iter_mut()
                .find(|entry| entry.path == path)
            {
                known.limit = known.limit.min(*limit);
                continue;
            }

            let (amount, is_scaled) = match &path {
                None => (1, false),
                Some(path) => {
                    let fact_list = match &fact_list {
                        Some(fact_list) => fact_list,
                        None => fact_list.insert(
                            projection::get_fact_list(server, tool, arguments, schema, now)
                                .unwrap_or_default(),
                        ),
                    };
                    let amount = match get_projected(fact_list, path) {
                        None => 0,
                        Some(Term::Integer(amount)) if *amount < 0 => {
                            return Ok(Err(BudgetError::Negative(path.clone())))
                        }
                        Some(Term::Integer(amount)) => *amount,
                        Some(Term::Null) => return Ok(Err(BudgetError::Null(path.clone()))),
                        Some(_) => return Ok(Err(BudgetError::Unreadable(block_index))),
                    };
                    let is_scaled =
                        schema::get_sub_schema(normalized, path).is_some_and(|sub_schema| {
                            schema::get_type_set(sub_schema).contains("number")
                        });
                    (amount, is_scaled)
                }
            };
            let revocation_id = revocation_id_list
                .get(index)
                .ok_or_else(|| format_error("a block without revocation id".to_owned()))?;
            entry_list.push(BudgetEntry {
                key: get_key(revocation_id, server, tool, &path),
                block: block_index,
                server: server.to_owned(),
                tool: tool.to_owned(),
                path,
                is_scaled,
                amount,
                limit: *limit,
                expires_at,
            });
        }
    }
    Ok(Ok(entry_list))
}

/// The value projected at a path (`mcp:arg(PATH, V)`), None when absent.
fn get_projected<'a>(fact_list: &'a [Fact], path: &[PathStep]) -> Option<&'a Term> {
    let path_term = projection::path_term(path);
    fact_list
        .iter()
        .find_map(|fact| match fact.predicate.terms.as_slice() {
            [fact_path, value] if fact.predicate.name == "mcp:arg" && *fact_path == path_term => {
                Some(value)
            }
            _ => None,
        })
}

/// Where a budget comes from, as a reason names it.
fn origin_text(block: u32) -> String {
    crate::resource_server::origin_text(Origin::Block(block))
}

/// An amount in real units.
fn real(entry: &BudgetEntry, amount: i64) -> String {
    let scale = if entry.is_scaled { "e-6" } else { "" };
    let decimal = Decimal::parse(&format!("{amount}{scale}")).expect("integer text");
    quote_decimal(&decimal)
}

/// The reason of a call refused by the budget step before the ledger.
pub fn get_error_reason(error: &BudgetError, tool: &str) -> String {
    match error {
        BudgetError::Negative(path) => format!(
            "argument rejected: `{}` is negative, and a budget of this token adds it up; send \
             0 or more",
            format_path(path)
        ),
        BudgetError::Null(_) => crate::resource_server::TYPE_ERROR_REASON.to_owned(),
        BudgetError::Unreadable(block) => format!(
            "{}: a budget of the tool {} this server cannot read",
            origin_text(*block),
            quote_text(tool)
        ),
    }
}

/// The reason of a call the ledger refused: `entry` would pass its limit,
/// `spent` its total before the call.
pub fn get_exhausted_reason(entry: &BudgetEntry, spent: i64) -> String {
    let origin = origin_text(entry.block);
    match &entry.path {
        None => format!(
            "{origin}: budget exhausted: at most {} calls of this tool, {} made",
            entry.limit, spent
        ),
        Some(path) => format!(
            "{origin}: budget exhausted: `{}` at most {} in total over calls, {} spent, this call \
             {}",
            format_path(path),
            real(entry, entry.limit),
            real(entry, spent),
            real(entry, entry.amount)
        ),
    }
}
