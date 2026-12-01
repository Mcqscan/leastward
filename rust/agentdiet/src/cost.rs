//! The cost estimate of an authorization (section 7.6): an upper bound, in
//! hundredths of a microsecond, of the work Biscuit does to evaluate the
//! checks of a token for one listing or call, computed before evaluating
//! them.
//!
//! The token's part (`TokenCost::new`) reads every block from the
//! authorizer's snapshot, in Biscuit's serialized form with its symbols
//! resolved (never from the printed source, which leaves string literals
//! unescaped): it refuses a token holding a rule or a pattern other than the
//! compiler's grammars (a `.matches()` takes the literal written just
//! before it, checked once per distinct pattern), and indexes the token's
//! facts. The call's part
//! (`TokenCost::estimate`) adds the authorizer's facts and sums, over every
//! query of every check:
//!
//! ```text
//! cost(query) = QUERY_COST
//!             + SCAN_COST × facts_in_scope × (bindings_0 + ... + bindings_{k-1})
//!             + BINDING_COST × (bindings_1 + ... + bindings_k)
//!             + bindings_k × expression_cost(query)
//! bindings_0 = 1, bindings_i = bindings_{i-1} × matching(P_i)
//! ```
//!
//! as Biscuit evaluates a query: a fixed cost, then nested loops, each
//! scanning every fact in scope once per binding kept so far and building
//! the bindings it keeps, the expressions run once per complete binding. `matching(P)` is the number of facts in scope with
//! `P`'s name and arity and, for each constant term of `P`, that term at its
//! position: the smallest of these counts over `P`'s constants. Shared
//! variables are ignored; they only remove bindings.
//!
//! Expressions run in order and stop at the first false one, so those after
//! a guard, `$variable.starts_with([...])` as compiled item checks begin
//! with, are counted for the call's facts whose array at that position
//! starts with the prefix (the token's facts all count).
//!
//! An expression costs `OP_COST` per operation, plus what its operands' sizes
//! add: characters read (`INPUT_CHARACTER_COST`), collection elements read
//! (`ELEMENT_COST`), a pattern's compilation (`PATTERN_BASE_COST` and
//! `PATTERN_CHARACTER_COST`, as section 5.6), a closure's body once per
//! element. An operand's size is bounded from the facts its variable can
//! bind to (the longest string and the largest collection at that position),
//! or, for closure parameters, from every known term and literal.
//!
//! Scopes are Biscuit's: by default a block's queries see the authority
//! block, their own block and the authorizer; `trusting previous` every
//! block up to their own; a query trusting a public key is counted over
//! every block (an upper bound). Arithmetic saturates at `u64::MAX`.
//!
//! The values of `QUERY_COST`, `SCAN_COST`, `BINDING_COST`, `OP_COST`,
//! `INPUT_CHARACTER_COST` and `ELEMENT_COST` are provisional, fitted on the
//! development laptop (`benchmarks/overhead`, `calibration`); the profile
//! takes those fitted on the reference runner.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};

use biscuit_auth::builder::{self, Fact};
use biscuit_auth::datalog::SymbolTable;
use biscuit_auth::format::convert::proto_check_to_token_check;
use biscuit_auth::format::schema;
use biscuit_auth::{AuthorizerBuilder, Biscuit, PublicKey};

use crate::compiler::{self, MAX_PATTERN_COST, PATTERN_BASE_COST, PATTERN_CHARACTER_COST};
use crate::grammars;

/// Cost of evaluating one query, before its body and expressions.
pub const QUERY_COST: u64 = 242;
/// Cost of one fact scanned at one level of a body.
pub const SCAN_COST: u64 = 2;
/// Cost of one binding a level of a body keeps.
pub const BINDING_COST: u64 = 1;
/// Cost of one operation of an expression.
pub const OP_COST: u64 = 21;
/// Cost of one character an operation reads.
pub const INPUT_CHARACTER_COST: u64 = 1;
/// Cost of one collection element an operation reads.
pub const ELEMENT_COST: u64 = 48;
/// The most one authorization may cost, over every block of the token:
/// room for two blocks at the compiler's processing-time budget of a block
/// (`MAX_PATTERN_COST`), short of calls that fill both to their item
/// bounds.
pub const MAX_AUTHORIZATION_COST: u64 = 2 * MAX_PATTERN_COST;

/// Why a token's cost cannot be estimated: it is refused as too costly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CostError {
    /// A block holds a rule.
    Rule { block: usize },
    /// A `.matches()` whose pattern is not a literal of the compiler's
    /// grammars.
    Pattern { block: usize },
    /// The token's blocks could not be read.
    Format(String),
}

impl fmt::Display for CostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CostError::Rule { block } => write!(formatter, "block {block} holds a rule"),
            CostError::Pattern { block } => write!(
                formatter,
                "block {block} matches a pattern outside the compiler's grammars"
            ),
            CostError::Format(message) => write!(formatter, "unreadable block: {message}"),
        }
    }
}

impl std::error::Error for CostError {}

/// A term, with its strings resolved; sets, arrays and maps in a canonical
/// order, so that equal terms compare equal whichever side wrote them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Value {
    Variable(u32),
    Integer(i64),
    Str(String),
    Date(u64),
    Bytes(Vec<u8>),
    Bool(bool),
    Null,
    Set(Vec<Value>),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
}

impl Value {
    /// The longest string the term holds, in characters.
    fn length(&self) -> u64 {
        match self {
            Value::Str(text) => text.chars().count() as u64,
            Value::Set(item_list) | Value::Array(item_list) => {
                item_list.iter().map(Value::length).max().unwrap_or(0)
            }
            Value::Map(entry_list) => entry_list
                .iter()
                .map(|(key, value)| key.length().max(value.length()))
                .max()
                .unwrap_or(0),
            _ => 0,
        }
    }

    /// The largest collection the term holds, in elements.
    fn size(&self) -> u64 {
        match self {
            Value::Set(item_list) | Value::Array(item_list) => item_list
                .iter()
                .map(Value::size)
                .max()
                .unwrap_or(0)
                .max(item_list.len() as u64),
            Value::Map(entry_list) => entry_list
                .iter()
                .map(|(_, value)| value.size())
                .max()
                .unwrap_or(0)
                .max(entry_list.len() as u64),
            _ => 0,
        }
    }

    fn is_variable(&self) -> bool {
        matches!(self, Value::Variable(_))
    }
}

fn read_symbol(symbols: &SymbolTable, index: u64) -> Result<String, CostError> {
    symbols
        .get_symbol(index)
        .map(str::to_owned)
        .ok_or_else(|| CostError::Format(format!("unknown symbol {index}")))
}

fn read_term(term: &schema::Term, symbols: &SymbolTable) -> Result<Value, CostError> {
    use schema::term::Content;

    let content = term
        .content
        .as_ref()
        .ok_or_else(|| CostError::Format("empty term".to_owned()))?;
    Ok(match content {
        Content::Variable(index) => Value::Variable(*index),
        Content::Integer(value) => Value::Integer(*value),
        Content::String(index) => Value::Str(read_symbol(symbols, *index)?),
        Content::Date(value) => Value::Date(*value),
        Content::Bytes(value) => Value::Bytes(value.clone()),
        Content::Bool(value) => Value::Bool(*value),
        Content::Null(_) => Value::Null,
        Content::Set(set) => {
            let mut item_list = set
                .set
                .iter()
                .map(|item| read_term(item, symbols))
                .collect::<Result<Vec<_>, _>>()?;
            item_list.sort();
            Value::Set(item_list)
        }
        Content::Array(array) => Value::Array(
            array
                .array
                .iter()
                .map(|item| read_term(item, symbols))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Content::Map(map) => {
            let mut entry_list = Vec::with_capacity(map.entries.len());
            for entry in &map.entries {
                let key = match &entry.key.content {
                    Some(schema::map_key::Content::Integer(value)) => Value::Integer(*value),
                    Some(schema::map_key::Content::String(index)) => {
                        Value::Str(read_symbol(symbols, *index)?)
                    }
                    None => return Err(CostError::Format("empty map key".to_owned())),
                };
                entry_list.push((key, read_term(&entry.value, symbols)?));
            }
            entry_list.sort();
            Value::Map(entry_list)
        }
    })
}

/// A term of the authorizer's facts; a parameter is read as the value the
/// fact gives it (Biscuit applies them when the fact is added).
type ParameterDict = Option<HashMap<String, Option<builder::Term>>>;

fn read_builder_term(term: &builder::Term, parameter_dict: &ParameterDict) -> Value {
    match term {
        builder::Term::Parameter(name) => match parameter_dict
            .as_ref()
            .and_then(|dict| dict.get(name).and_then(Option::as_ref))
        {
            Some(value) => read_builder_term(value, &None),
            None => Value::Null,
        },
        builder::Term::Variable(_) | builder::Term::Null => Value::Null,
        builder::Term::Integer(value) => Value::Integer(*value),
        builder::Term::Str(text) => Value::Str(text.clone()),
        builder::Term::Date(value) => Value::Date(*value),
        builder::Term::Bytes(value) => Value::Bytes(value.clone()),
        builder::Term::Bool(value) => Value::Bool(*value),
        builder::Term::Set(set) => {
            let mut item_list: Vec<Value> = set
                .iter()
                .map(|item| read_builder_term(item, parameter_dict))
                .collect();
            item_list.sort();
            Value::Set(item_list)
        }
        builder::Term::Array(array) => Value::Array(
            array
                .iter()
                .map(|item| read_builder_term(item, parameter_dict))
                .collect(),
        ),
        builder::Term::Map(map) => {
            let mut entry_list: Vec<(Value, Value)> = map
                .iter()
                .map(|(key, value)| {
                    let key = match key {
                        builder::MapKey::Integer(value) => Value::Integer(*value),
                        builder::MapKey::Str(text) => Value::Str(text.clone()),
                        builder::MapKey::Parameter(_) => Value::Null,
                    };
                    (key, read_builder_term(value, parameter_dict))
                })
                .collect();
            entry_list.sort();
            Value::Map(entry_list)
        }
    }
}

/// What facts are counted under: every fact, a name and arity, a name,
/// arity and one term at one position, or (the authorizer's facts only) a
/// name, arity and an array at one position starting with a prefix, by the
/// prefix's hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    All,
    Name(String, usize),
    Constant(String, usize, usize, Value),
    ArrayPrefix(String, usize, usize, u64),
}

/// The hashes of every non-empty prefix of an array, shortest first; one
/// pass, the hasher's state carried from one prefix to the next.
fn get_prefix_hash_list(item_list: &[Value]) -> Vec<u64> {
    let mut hasher = DefaultHasher::new();
    item_list
        .iter()
        .map(|item| {
            item.hash(&mut hasher);
            hasher.clone().finish()
        })
        .collect()
}

/// A count of facts, with the longest string and the largest collection at
/// each position.
#[derive(Clone, Debug, Default)]
struct Stats {
    count: u64,
    length_list: Vec<u64>,
    size_list: Vec<u64>,
}

impl Stats {
    fn of_terms(term_list: &[Value]) -> Stats {
        Stats {
            count: 1,
            length_list: term_list.iter().map(Value::length).collect(),
            size_list: term_list.iter().map(Value::size).collect(),
        }
    }

    fn add(&mut self, other: &Stats) {
        self.count = self.count.saturating_add(other.count);
        merge_max(&mut self.length_list, &other.length_list);
        merge_max(&mut self.size_list, &other.size_list);
    }

    fn length(&self, position: usize) -> u64 {
        self.length_list.get(position).copied().unwrap_or(0)
    }

    fn size(&self, position: usize) -> u64 {
        self.size_list.get(position).copied().unwrap_or(0)
    }
}

fn merge_max(target: &mut Vec<u64>, source: &[u64]) {
    if target.len() < source.len() {
        target.resize(source.len(), 0);
    }
    for (target_value, source_value) in target.iter_mut().zip(source) {
        *target_value = (*target_value).max(*source_value);
    }
}

fn get_key_list(name: &str, term_list: &[Value], with_prefixes: bool) -> Vec<Key> {
    let arity = term_list.len();
    let mut key_list = vec![Key::All, Key::Name(name.to_owned(), arity)];
    for (position, term) in term_list.iter().enumerate() {
        key_list.push(Key::Constant(
            name.to_owned(),
            arity,
            position,
            term.clone(),
        ));
        if let (true, Value::Array(item_list)) = (with_prefixes, term) {
            for hash in get_prefix_hash_list(item_list) {
                key_list.push(Key::ArrayPrefix(name.to_owned(), arity, position, hash));
            }
        }
    }
    key_list
}

fn add_fact(
    stats_by_key: &mut HashMap<Key, Stats>,
    name: &str,
    term_list: &[Value],
    with_prefixes: bool,
) {
    let fact_stats = Stats::of_terms(term_list);
    for key in get_key_list(name, term_list, with_prefixes) {
        stats_by_key.entry(key).or_default().add(&fact_stats);
    }
}

/// Which blocks a query sees, besides the authorizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// The authority block and the query's own block.
    Authority,
    /// Every block up to the query's own.
    Previous,
    /// Every block.
    All,
}

fn read_scope(scope_list: &[schema::Scope]) -> Option<Scope> {
    use schema::scope::Content;

    if scope_list.is_empty() {
        return None;
    }
    let mut scope = Scope::Authority;
    for item in scope_list {
        match item.content {
            Some(Content::PublicKey(_)) | None => return Some(Scope::All),
            Some(Content::ScopeType(kind)) if kind == schema::scope::ScopeType::Previous as i32 => {
                scope = Scope::Previous
            }
            Some(Content::ScopeType(_)) => {}
        }
    }
    Some(scope)
}

/// The token's facts by key: per block that has some, their stats and the
/// stats of every block up to it.
#[derive(Debug, Default)]
struct TokenIndex {
    entry_list_by_key: HashMap<Key, Vec<(usize, Stats, Stats)>>,
}

impl TokenIndex {
    fn push_block(&mut self, block: usize, stats_by_key: HashMap<Key, Stats>) {
        for (key, stats) in stats_by_key {
            let entry_list = self.entry_list_by_key.entry(key).or_default();
            let mut cumulative = entry_list
                .last()
                .map(|(_, _, cumulative)| cumulative.clone())
                .unwrap_or_default();
            cumulative.add(&stats);
            entry_list.push((block, stats, cumulative));
        }
    }

    fn get(&self, key: &Key, scope: Scope, block: usize) -> Stats {
        let Some(entry_list) = self.entry_list_by_key.get(key) else {
            return Stats::default();
        };
        match scope {
            Scope::All => entry_list
                .last()
                .map(|(_, _, cumulative)| cumulative.clone())
                .unwrap_or_default(),
            Scope::Previous => {
                let end = entry_list.partition_point(|(index, _, _)| *index <= block);
                if end == 0 {
                    return Stats::default();
                }
                entry_list[end - 1].2.clone()
            }
            Scope::Authority => {
                let wanted_list: &[usize] = if block == 0 { &[0] } else { &[0, block] };
                let mut stats = Stats::default();
                for wanted in wanted_list {
                    if let Ok(position) =
                        entry_list.binary_search_by_key(wanted, |(index, _, _)| *index)
                    {
                        stats.add(&entry_list[position].1);
                    }
                }
                stats
            }
        }
    }
}

/// One predicate of a body.
#[derive(Debug)]
struct BodyPredicate {
    name: String,
    term_list: Vec<Value>,
}

/// One operation of an expression, as the estimate needs it: a variable,
/// a literal's bounds (and its length in characters when it is a string, a
/// pattern's length for `.matches()`), an operator, or a closure.
#[derive(Debug)]
enum Op {
    Variable(u32),
    Literal(Bounds, Option<u64>),
    Unary(i32),
    Binary(i32),
    Closure(Vec<u32>, Vec<Op>),
}

/// One expression of a query, and the guard it is, if any: a variable and
/// the hash of the array prefix it must start with.
#[derive(Debug)]
struct Expression {
    op_list: Vec<Op>,
    guard: Option<(u32, u64)>,
}

/// One query of a check: its block, scope, body and expressions.
#[derive(Debug)]
struct Query {
    block: usize,
    scope: Scope,
    body: Vec<BodyPredicate>,
    expression_list: Vec<Expression>,
}

/// What reading a token's expressions gathers: the bounds of its literals,
/// and whether each pattern seen is one of the compiler's grammars.
#[derive(Debug, Default)]
struct ReadState {
    literal_bounds: Bounds,
    is_grammar_by_pattern: HashMap<String, bool>,
}

/// Reads the operations of an expression. A `.matches()` must take a literal
/// pattern, the operation just before it, that the compiler's grammars
/// write.
fn read_op_list(
    op_list: &[schema::Op],
    symbols: &SymbolTable,
    state: &mut ReadState,
) -> Result<Vec<Op>, CostError> {
    use schema::op::Content;
    use schema::op_binary::Kind as BinaryKind;

    let mut result = Vec::with_capacity(op_list.len());
    let mut last_string: Option<String> = None;
    for op in op_list {
        let content = op
            .content
            .as_ref()
            .ok_or_else(|| CostError::Format("empty operation".to_owned()))?;
        let mut string = None;
        result.push(match content {
            Content::Value(term) => match read_term(term, symbols)? {
                Value::Variable(index) => Op::Variable(index),
                value => {
                    let mut bounds = Bounds::default();
                    bounds.include(&value);
                    state.literal_bounds.merge(bounds);
                    let length = match &value {
                        Value::Str(text) => Some(text.chars().count() as u64),
                        _ => None,
                    };
                    if let Value::Str(text) = value {
                        string = Some(text);
                    }
                    Op::Literal(bounds, length)
                }
            },
            Content::Unary(unary) => Op::Unary(unary.kind),
            Content::Binary(binary) => {
                if binary.kind == BinaryKind::Regex as i32 {
                    let Some(pattern) = last_string.take() else {
                        return Err(CostError::Pattern { block: 0 });
                    };
                    let is_grammar = *state
                        .is_grammar_by_pattern
                        .entry(pattern)
                        .or_insert_with_key(|pattern| is_grammar_pattern(pattern));
                    if !is_grammar {
                        return Err(CostError::Pattern { block: 0 });
                    }
                }
                Op::Binary(binary.kind)
            }
            Content::Closure(closure) => Op::Closure(
                closure.params.clone(),
                read_op_list(&closure.ops, symbols, state)?,
            ),
        });
        last_string = string;
    }
    Ok(result)
}

/// The guard an expression is, if it is only
/// `$variable.starts_with([...])`, the guard compiled item checks begin
/// with: the variable and the hash of the array.
fn read_guard(
    op_list: &[schema::Op],
    symbols: &SymbolTable,
) -> Result<Option<(u32, u64)>, CostError> {
    use schema::op::Content;
    use schema::op_binary::Kind as BinaryKind;

    let [first, second, third] = op_list else {
        return Ok(None);
    };
    let (
        Some(Content::Value(variable)),
        Some(Content::Value(array)),
        Some(Content::Binary(binary)),
    ) = (&first.content, &second.content, &third.content)
    else {
        return Ok(None);
    };
    if binary.kind != BinaryKind::Prefix as i32 {
        return Ok(None);
    }
    let (Value::Variable(index), Value::Array(item_list)) =
        (read_term(variable, symbols)?, read_term(array, symbols)?)
    else {
        return Ok(None);
    };
    Ok(get_prefix_hash_list(&item_list)
        .last()
        .map(|hash| (index, *hash)))
}

/// The longest string and the largest collection of a set of terms.
#[derive(Clone, Copy, Debug, Default)]
struct Bounds {
    length: u64,
    size: u64,
}

impl Bounds {
    fn include(&mut self, value: &Value) {
        self.length = self.length.max(value.length());
        self.size = self.size.max(value.size());
    }

    fn merge(&mut self, other: Bounds) {
        self.length = self.length.max(other.length);
        self.size = self.size.max(other.size);
    }
}

/// Whether a pattern is one the compiler's grammars write.
pub fn is_grammar_pattern(pattern: &str) -> bool {
    if let Some((domain_list, include_subdomains)) = grammars::parse_email_pattern(pattern) {
        if grammars::build_email_pattern(&domain_list, include_subdomains) == pattern {
            return true;
        }
    }
    if let Some((domain_list, include_subdomains)) = grammars::parse_email_list_pattern(pattern) {
        if grammars::build_email_list_pattern(&domain_list, include_subdomains) == pattern {
            return true;
        }
    }

    grammars::parse_url_pattern(pattern).is_some()
        || grammars::parse_path_pattern(pattern).is_some()
        || grammars::parse_prefix_pattern(pattern).is_some()
}

/// An operand on the stack of an expression being priced: the length of
/// the literal string it is, if any, and bounds of what it can hold; a
/// closure carries the cost of one run of its body.
#[derive(Clone, Copy, Debug, Default)]
struct Operand {
    literal_length: Option<u64>,
    bounds: Bounds,
    closure_cost: u64,
}

impl Operand {
    fn of_bounds(bounds: Bounds) -> Operand {
        Operand {
            bounds,
            ..Operand::default()
        }
    }
}

fn add(left: u64, right: u64) -> u64 {
    left.saturating_add(right)
}

fn mul(left: u64, right: u64) -> u64 {
    left.saturating_mul(right)
}

/// The cost of one run of an expression, its variables bounded by
/// `bounds_by_variable` and, when unbound or the parameter of an enclosing
/// closure (`shadowed`), by `default_bounds`. Its patterns were checked when
/// the token was read.
fn get_expression_cost(
    op_list: &[Op],
    bounds_by_variable: &HashMap<u32, Bounds>,
    shadowed: &mut Vec<u32>,
    default_bounds: Bounds,
) -> u64 {
    use schema::op_binary::Kind as BinaryKind;
    use schema::op_unary::Kind as UnaryKind;

    let mut stack: Vec<Operand> = Vec::new();
    let mut cost = 0u64;
    let pop = |stack: &mut Vec<Operand>| {
        stack
            .pop()
            .unwrap_or_else(|| Operand::of_bounds(default_bounds))
    };

    for op in op_list {
        cost = add(cost, OP_COST);
        match op {
            Op::Variable(index) => {
                let bounds = if shadowed.contains(index) {
                    default_bounds
                } else {
                    bounds_by_variable
                        .get(index)
                        .copied()
                        .unwrap_or(default_bounds)
                };
                stack.push(Operand::of_bounds(bounds));
            }
            Op::Literal(bounds, literal_length) => stack.push(Operand {
                literal_length: *literal_length,
                bounds: *bounds,
                closure_cost: 0,
            }),
            Op::Unary(kind) => {
                let operand = pop(&mut stack);
                if *kind == UnaryKind::Length as i32 {
                    cost = add(cost, mul(INPUT_CHARACTER_COST, operand.bounds.length));
                }
                if *kind == UnaryKind::Parens as i32 {
                    stack.push(operand);
                } else {
                    stack.push(Operand::default());
                }
            }
            Op::Binary(kind) => {
                let right = pop(&mut stack);
                let left = pop(&mut stack);
                let read = add(
                    mul(
                        INPUT_CHARACTER_COST,
                        add(left.bounds.length, right.bounds.length),
                    ),
                    mul(ELEMENT_COST, add(left.bounds.size, right.bounds.size)),
                );
                let mut joined = left.bounds;
                joined.merge(right.bounds);
                let kind = *kind;

                if kind == BinaryKind::Regex as i32 {
                    // a pattern of unknown length cannot come from a token
                    // that was read: priced at the most, to stay an upper bound
                    let pattern_length = right.literal_length.unwrap_or(u64::MAX);
                    cost = add(
                        cost,
                        add(
                            add(
                                PATTERN_BASE_COST,
                                mul(PATTERN_CHARACTER_COST, pattern_length),
                            ),
                            mul(INPUT_CHARACTER_COST, left.bounds.length),
                        ),
                    );
                    stack.push(Operand::default());
                } else if kind == BinaryKind::Add as i32 {
                    cost = add(cost, read);
                    stack.push(Operand::of_bounds(Bounds {
                        length: add(left.bounds.length, right.bounds.length),
                        size: 0,
                    }));
                } else if kind == BinaryKind::Union as i32 {
                    cost = add(cost, read);
                    stack.push(Operand::of_bounds(Bounds {
                        length: joined.length,
                        size: add(left.bounds.size, right.bounds.size),
                    }));
                } else if kind == BinaryKind::Intersection as i32 || kind == BinaryKind::Get as i32
                {
                    cost = add(cost, read);
                    stack.push(Operand::of_bounds(joined));
                } else if [
                    BinaryKind::Equal,
                    BinaryKind::NotEqual,
                    BinaryKind::HeterogeneousEqual,
                    BinaryKind::HeterogeneousNotEqual,
                    BinaryKind::Contains,
                    BinaryKind::Prefix,
                    BinaryKind::Suffix,
                ]
                .iter()
                .any(|candidate| *candidate as i32 == kind)
                {
                    cost = add(cost, read);
                    stack.push(Operand::default());
                } else if [BinaryKind::LazyAnd, BinaryKind::LazyOr, BinaryKind::TryOr]
                    .iter()
                    .any(|candidate| *candidate as i32 == kind)
                {
                    cost = add(cost, add(left.closure_cost, right.closure_cost));
                    stack.push(Operand::of_bounds(joined));
                } else if kind == BinaryKind::All as i32 || kind == BinaryKind::Any as i32 {
                    let element_count = left.bounds.size.max(right.bounds.size).max(1);
                    cost = add(
                        cost,
                        mul(element_count, add(left.closure_cost, right.closure_cost)),
                    );
                    stack.push(Operand::default());
                } else {
                    stack.push(Operand::default());
                }
            }
            Op::Closure(parameter_list, body) => {
                let depth = shadowed.len();
                shadowed.extend(parameter_list);
                let body_cost =
                    get_expression_cost(body, bounds_by_variable, shadowed, default_bounds);
                shadowed.truncate(depth);
                stack.push(Operand {
                    closure_cost: body_cost,
                    ..Operand::default()
                });
            }
        }
    }

    cost
}

/// The token's part of the estimate: its queries and its facts, read once
/// per request.
#[derive(Debug)]
pub struct TokenCost {
    query_list: Vec<Query>,
    index: TokenIndex,
    bounds: Bounds,
    fixed_check_list: Vec<String>,
}

/// Whether a check is no larger than the expiry and audience checks the
/// compiler writes: one query of one predicate and at most one expression
/// of three operations.
fn is_small_check(check: &schema::Check) -> bool {
    match check.queries.as_slice() {
        [query] => {
            query.body.len() == 1
                && query.expressions.len() <= 1
                && query
                    .expressions
                    .iter()
                    .all(|expression| expression.ops.len() <= 3)
        }
        _ => false,
    }
}

impl TokenCost {
    /// Reads a verified token's blocks.
    ///
    /// Errors: `CostError::Rule` or `CostError::Pattern` for a token the
    /// estimate refuses, `CostError::Format` for blocks that do not read.
    pub fn new(token: &Biscuit) -> Result<TokenCost, CostError> {
        let authorizer = AuthorizerBuilder::new()
            .build(token)
            .map_err(|error| CostError::Format(error.to_string()))?;
        let snapshot = authorizer
            .snapshot()
            .map_err(|error| CostError::Format(error.to_string()))?;
        let world = snapshot.world;
        let format_error =
            |error: biscuit_auth::error::Format| CostError::Format(error.to_string());
        let key_list = world
            .public_keys
            .iter()
            .map(PublicKey::from_proto)
            .collect::<Result<Vec<_>, _>>()
            .map_err(format_error)?;
        let symbols = SymbolTable::from_symbols_and_public_keys(world.symbols, key_list)
            .map_err(format_error)?;
        let mut fixed_check_list = Vec::new();

        let mut query_list = Vec::new();
        let mut index = TokenIndex::default();
        let mut bounds = Bounds::default();
        let mut state = ReadState::default();
        for (block, snapshot_block) in world.blocks.iter().enumerate() {
            if !snapshot_block.rules.is_empty() {
                return Err(CostError::Rule { block });
            }

            let mut stats_by_key = HashMap::new();
            for fact in &snapshot_block.facts {
                let name = read_symbol(&symbols, fact.predicate.name)?;
                let term_list = fact
                    .predicate
                    .terms
                    .iter()
                    .map(|term| read_term(term, &symbols))
                    .collect::<Result<Vec<_>, _>>()?;
                for term in &term_list {
                    bounds.include(term);
                }
                add_fact(&mut stats_by_key, &name, &term_list, false);
            }
            index.push_block(block, stats_by_key);

            let block_scope = read_scope(&snapshot_block.scope).unwrap_or(Scope::Authority);
            for check in &snapshot_block.checks {
                // Biscuit prints long expressions in quadratic time: only
                // checks the size of the expiry or audience check are printed
                if is_small_check(check) {
                    let rendered =
                        proto_check_to_token_check(check, snapshot_block.version.unwrap_or(0))
                            .map(|check| symbols.print_check(&check))
                            .map_err(format_error)?;
                    if compiler::is_expiry_check(&rendered)
                        || compiler::is_resource_check(&rendered)
                    {
                        fixed_check_list.push(rendered);
                    }
                }

                for rule in &check.queries {
                    let mut body = Vec::with_capacity(rule.body.len());
                    for predicate in &rule.body {
                        let term_list = predicate
                            .terms
                            .iter()
                            .map(|term| read_term(term, &symbols))
                            .collect::<Result<Vec<_>, _>>()?;
                        for term in &term_list {
                            bounds.include(term);
                        }
                        body.push(BodyPredicate {
                            name: read_symbol(&symbols, predicate.name)?,
                            term_list,
                        });
                    }
                    let mut expression_list = Vec::with_capacity(rule.expressions.len());
                    for expression in &rule.expressions {
                        let op_list = read_op_list(&expression.ops, &symbols, &mut state).map_err(
                            |error| match error {
                                CostError::Pattern { .. } => CostError::Pattern { block },
                                other => other,
                            },
                        )?;
                        expression_list.push(Expression {
                            op_list,
                            guard: read_guard(&expression.ops, &symbols)?,
                        });
                    }
                    query_list.push(Query {
                        block,
                        scope: read_scope(&rule.scope).unwrap_or(block_scope),
                        body,
                        expression_list,
                    });
                }
            }
        }

        bounds.merge(state.literal_bounds);

        Ok(TokenCost {
            query_list,
            index,
            bounds,
            fixed_check_list,
        })
    }

    /// The token's checks of the expiry and audience shapes (section 6.4),
    /// as Biscuit renders them, in block order: what verification evaluates.
    pub fn fixed_check_list(&self) -> &[String] {
        &self.fixed_check_list
    }

    /// The estimate of one authorization with the authorizer's facts (the
    /// projection's, the context's, any extra facts).
    pub fn estimate(&self, fact_list: &[Fact]) -> u64 {
        let mut authorizer_stats = HashMap::new();
        let mut bounds = self.bounds;
        for fact in fact_list {
            let term_list: Vec<Value> = fact
                .predicate
                .terms
                .iter()
                .map(|term| read_builder_term(term, &fact.parameters))
                .collect();
            for term in &term_list {
                bounds.include(term);
            }
            add_fact(
                &mut authorizer_stats,
                &fact.predicate.name,
                &term_list,
                true,
            );
        }

        let mut total = 0u64;
        for query in &self.query_list {
            total = add(total, self.get_query_cost(query, &authorizer_stats, bounds));
        }
        total
    }

    /// The token's and the authorizer's stats of a key, in a query's scope.
    fn get_stats(
        &self,
        key: &Key,
        query: &Query,
        authorizer_stats: &HashMap<Key, Stats>,
    ) -> (Stats, Stats) {
        let token = self.index.get(key, query.scope, query.block);
        let authorizer = authorizer_stats.get(key).cloned().unwrap_or_default();
        (token, authorizer)
    }

    /// The facts a body predicate can bind to, as the token's part and the
    /// whole: the tightest over its constant terms, or its name and arity.
    fn get_matching(
        &self,
        predicate: &BodyPredicate,
        query: &Query,
        authorizer_stats: &HashMap<Key, Stats>,
    ) -> (Stats, Stats) {
        let arity = predicate.term_list.len();
        let mut matching: Option<(Stats, Stats)> = None;
        for (position, term) in predicate.term_list.iter().enumerate() {
            if term.is_variable() {
                continue;
            }
            let key = Key::Constant(predicate.name.clone(), arity, position, term.clone());
            let (token, authorizer) = self.get_stats(&key, query, authorizer_stats);
            let mut whole = token.clone();
            whole.add(&authorizer);
            matching = Some(match matching {
                None => (token, whole),
                Some((previous_token, previous_whole)) => {
                    (narrow(previous_token, token), narrow(previous_whole, whole))
                }
            });
        }

        matching.unwrap_or_else(|| {
            let key = Key::Name(predicate.name.clone(), arity);
            let (token, authorizer) = self.get_stats(&key, query, authorizer_stats);
            let mut whole = token.clone();
            whole.add(&authorizer);
            (token, whole)
        })
    }

    fn get_query_cost(
        &self,
        query: &Query,
        authorizer_stats: &HashMap<Key, Stats>,
        default_bounds: Bounds,
    ) -> u64 {
        let (token_all, authorizer_all) = self.get_stats(&Key::All, query, authorizer_stats);
        let facts_in_scope = add(token_all.count, authorizer_all.count);

        let matching_list: Vec<(Stats, Stats)> = query
            .body
            .iter()
            .map(|predicate| self.get_matching(predicate, query, authorizer_stats))
            .collect();
        let mut bindings = 1u64;
        let mut scanned = 0u64;
        let mut bound = 0u64;
        for (_, whole) in &matching_list {
            scanned = add(scanned, bindings);
            bindings = mul(bindings, whole.count);
            bound = add(bound, bindings);
        }
        let mut cost = add(
            QUERY_COST,
            add(
                mul(mul(SCAN_COST, facts_in_scope), scanned),
                mul(BINDING_COST, bound),
            ),
        );

        // expressions run in order and stop at the first false one: those
        // after a guard run only for the bindings it lets through
        let mut current_list: Vec<Stats> = matching_list
            .iter()
            .map(|(_, whole)| whole.clone())
            .collect();
        let mut shadowed = Vec::new();
        for expression in &query.expression_list {
            let bounds_by_variable = get_variable_bounds(&query.body, &current_list);
            let run_count = current_list
                .iter()
                .fold(1u64, |count, stats| mul(count, stats.count));
            let expression_cost = get_expression_cost(
                &expression.op_list,
                &bounds_by_variable,
                &mut shadowed,
                default_bounds,
            );
            cost = add(cost, mul(run_count, expression_cost));

            let Some((variable, prefix_hash)) = expression.guard else {
                continue;
            };
            let found = query
                .body
                .iter()
                .enumerate()
                .find_map(|(index, predicate)| {
                    predicate
                        .term_list
                        .iter()
                        .position(|term| *term == Value::Variable(variable))
                        .map(|position| (index, position))
                });
            if let Some((index, position)) = found {
                let predicate = &query.body[index];
                let key = Key::ArrayPrefix(
                    predicate.name.clone(),
                    predicate.term_list.len(),
                    position,
                    prefix_hash,
                );
                // the token's facts are not indexed by prefix: all of them count
                let mut passing = matching_list[index].0.clone();
                if let Some(authorizer) = authorizer_stats.get(&key) {
                    passing.add(authorizer);
                }
                current_list[index] = narrow(current_list[index].clone(), passing);
            }
        }

        cost
    }
}

/// The bounds of each variable of a body: at each of its positions, the
/// longest string and largest collection the facts there hold, the
/// smallest over its positions.
fn get_variable_bounds(body: &[BodyPredicate], stats_list: &[Stats]) -> HashMap<u32, Bounds> {
    let mut bounds_by_variable: HashMap<u32, Bounds> = HashMap::new();
    for (predicate, stats) in body.iter().zip(stats_list) {
        for (position, term) in predicate.term_list.iter().enumerate() {
            if let Value::Variable(index) = term {
                let bounds = Bounds {
                    length: stats.length(position),
                    size: stats.size(position),
                };
                bounds_by_variable
                    .entry(*index)
                    .and_modify(|previous| {
                        previous.length = previous.length.min(bounds.length);
                        previous.size = previous.size.min(bounds.size);
                    })
                    .or_insert(bounds);
            }
        }
    }
    bounds_by_variable
}

/// The tighter of two upper bounds of the same facts: the smaller count, the
/// smaller bound at each position.
fn narrow(left: Stats, right: Stats) -> Stats {
    let length_list = left
        .length_list
        .iter()
        .zip(&right.length_list)
        .map(|(left, right)| (*left).min(*right))
        .collect();
    let size_list = left
        .size_list
        .iter()
        .zip(&right.size_list)
        .map(|(left, right)| (*left).min(*right))
        .collect();
    Stats {
        count: left.count.min(right.count),
        length_list,
        size_list,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{read_str, ReadOptions};
    use crate::projection;
    use biscuit_auth::builder::{BiscuitBuilder, BlockBuilder, Term};
    use biscuit_auth::KeyPair;

    const SCHEMA: &str = r#"{"type": "object", "properties": {
        "to": {"type": "array", "items": {"type": "string"}},
        "cc": {"type": "array", "items": {"type": "string"}}}}"#;

    fn email_pattern() -> String {
        grammars::build_email_pattern(&["foo.com".to_owned()], false)
    }

    fn item_check(path: &str) -> String {
        format!(
            "reject if mcp:server(\"mail\"), mcp:tool(\"send\"), mcp:arg($p, $v), \
             $p.starts_with([\"{path}\"]), !($v.matches({{pattern}}));"
        )
    }

    fn block(source: &str) -> BlockBuilder {
        let parameter_dict = HashMap::from([("pattern".to_owned(), Term::Str(email_pattern()))]);
        BlockBuilder::new()
            .code_with_params(source, parameter_dict, HashMap::new())
            .expect("block source")
    }

    fn token(authority: &str, block_list: &[&str]) -> Biscuit {
        let key_pair = KeyPair::new();
        let parameter_dict = HashMap::from([("pattern".to_owned(), Term::Str(email_pattern()))]);
        let mut token = BiscuitBuilder::new()
            .code_with_params(authority, parameter_dict, HashMap::new())
            .expect("authority source")
            .build(&key_pair)
            .expect("token");
        for source in block_list {
            token = token.append(block(source)).expect("appended block");
        }
        token
    }

    fn call_facts(to_count: usize, cc_count: usize) -> Vec<Fact> {
        let address_list = |count: usize| {
            (0..count)
                .map(|index| format!("\"user{index}@foo.com\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let arguments = format!(
            "{{\"to\": [{}], \"cc\": [{}]}}",
            address_list(to_count),
            address_list(cc_count)
        );
        let arguments = read_str(&arguments, &ReadOptions::request()).expect("arguments");
        let schema = read_str(SCHEMA, &ReadOptions::request()).expect("schema");
        projection::get_fact_list("mail", "send", &arguments, &schema, 0).expect("facts")
    }

    fn pattern_cost() -> u64 {
        PATTERN_BASE_COST + PATTERN_CHARACTER_COST * email_pattern().chars().count() as u64
    }

    #[test]
    fn a_guarded_item_check_prices_its_own_items_only() {
        let source = format!(
            "right(\"mail\", \"send\");\n{}\n{}",
            item_check("to"),
            item_check("cc")
        );
        let cost = TokenCost::new(&token(&source, &[])).expect("readable token");
        let items = 50;

        let to_only = cost.estimate(&call_facts(items, 0));
        let both = cost.estimate(&call_facts(items, items));
        let added = both - to_only;
        // the `cc` check now evaluates its pattern on 50 items; the `to`
        // check only scans and guards the new facts
        assert!(added > items as u64 * pattern_cost(), "{added}");
        assert!(added < items as u64 * pattern_cost() * 13 / 10, "{added}");
        assert!(to_only > items as u64 * pattern_cost());
        assert!(
            to_only < items as u64 * pattern_cost() * 13 / 10,
            "{to_only}"
        );
    }

    #[test]
    fn a_compiled_block_at_the_budget_stays_within_the_authorization_budget() {
        let items = (MAX_PATTERN_COST / (2 * pattern_cost())) as usize;
        let source = format!(
            "right(\"mail\", \"send\");\n{}\n{}",
            item_check("to"),
            item_check("cc")
        );
        let cost = TokenCost::new(&token(&source, &[])).expect("readable token");
        let estimate = cost.estimate(&call_facts(items, items));
        assert!(estimate > MAX_PATTERN_COST * 9 / 10, "{estimate}");
        assert!(
            estimate < MAX_AUTHORIZATION_COST / 2 * 12 / 10,
            "{estimate}"
        );

        let twice = token(
            &source,
            &[&format!("{}\n{}", item_check("to"), item_check("cc"))],
        );
        let estimate = TokenCost::new(&twice)
            .expect("readable")
            .estimate(&call_facts(items, items));
        assert!(estimate < MAX_AUTHORIZATION_COST * 12 / 10, "{estimate}");
    }

    #[test]
    fn many_matches_in_one_check_are_past_the_budget() {
        // Biscuit's parser recurses once per `&&`: the token is written on
        // a thread with room for it, the estimate runs on this one
        let bomb = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(|| {
                let expression = vec!["\"user@foo.com\".matches({pattern})"; 3000].join(" && ");
                token(
                    "right(\"mail\", \"send\");",
                    &[&format!("check if {expression};")],
                )
            })
            .expect("thread")
            .join()
            .expect("token");
        let estimate = TokenCost::new(&bomb)
            .expect("readable")
            .estimate(&call_facts(1, 0));
        assert!(estimate > MAX_AUTHORIZATION_COST, "{estimate}");
    }

    #[test]
    fn a_join_in_one_check_is_past_the_budget() {
        let fact_text: String = (0..100).map(|index| format!("a({index});")).collect();
        let join = token(
            "right(\"mail\", \"send\");",
            &[&format!("{fact_text}check if a($x), a($y), a($z), $x < 0;")],
        );
        let estimate = TokenCost::new(&join)
            .expect("readable")
            .estimate(&call_facts(1, 0));
        assert!(estimate > MAX_AUTHORIZATION_COST, "{estimate}");

        // a five-way join saturates instead of overflowing
        let fact_text: String = (0..1000).map(|index| format!("a({index});")).collect();
        let body = (0..5)
            .map(|index| format!("a($x{index})"))
            .collect::<Vec<_>>()
            .join(", ");
        let wide = token(
            "right(\"mail\", \"send\");",
            &[&format!("{fact_text}check if {body};")],
        );
        let estimate = TokenCost::new(&wide).expect("readable").estimate(&[]);
        assert!(estimate > MAX_AUTHORIZATION_COST, "{estimate}");
    }

    #[test]
    fn a_constant_term_narrows_the_facts_a_predicate_binds() {
        let fact_text: String = (0..1000).map(|index| format!("a({index});")).collect();
        let constant = token(&format!("{fact_text}check if a(5), \"x\" == \"x\";"), &[]);
        let variable = token(&format!("{fact_text}check if a($x), $x == 5;"), &[]);
        let constant = TokenCost::new(&constant).expect("readable").estimate(&[]);
        let variable = TokenCost::new(&variable).expect("readable").estimate(&[]);
        assert!(variable > constant + 900 * OP_COST, "{variable} {constant}");
    }

    #[test]
    fn a_block_sees_the_facts_of_its_scope_only() {
        let fact_text: String = (0..500).map(|index| format!("a({index});")).collect();
        let check = "check if b($x), $x == 1;";
        let default_scope = token("right(\"mail\", \"send\");", &[&fact_text, check]);
        let previous = token(
            "right(\"mail\", \"send\");",
            &[&fact_text, "check if b($x), $x == 1 trusting previous;"],
        );
        let default_scope = TokenCost::new(&default_scope)
            .expect("readable")
            .estimate(&[]);
        let previous = TokenCost::new(&previous).expect("readable").estimate(&[]);
        // scanning `b` goes over every fact in scope: 500 more with `previous`
        assert_eq!(
            previous - default_scope,
            500 * SCAN_COST,
            "{previous} {default_scope}"
        );
    }

    #[test]
    fn rules_and_other_patterns_are_refused() {
        let rule = token("right(\"mail\", \"send\");", &["b($x) <- a($x);"]);
        assert_eq!(
            TokenCost::new(&rule).unwrap_err(),
            CostError::Rule { block: 1 }
        );

        let other = token(
            "right(\"mail\", \"send\");",
            &["check if \"aaa\".matches(\"^(a{100}){100}$\");"],
        );
        assert_eq!(
            TokenCost::new(&other).unwrap_err(),
            CostError::Pattern { block: 1 }
        );

        let computed = token(
            "right(\"mail\", \"send\"); p(\"^a$\");",
            &["check if p($p), \"a\".matches($p);"],
        );
        assert_eq!(
            TokenCost::new(&computed).unwrap_err(),
            CostError::Pattern { block: 1 }
        );
    }

    #[test]
    fn a_fact_parameter_counts_as_its_value() {
        let audience = token(
            "right(\"mail\", \"send\");\ncheck if mcp:resource(\"u\");",
            &[],
        );
        let cost = TokenCost::new(&audience).expect("readable");
        let written = Fact::new("mcp:resource".to_owned(), vec![Term::Str("u".to_owned())]);
        let mut parameterized = Fact::new(
            "mcp:resource".to_owned(),
            vec![Term::Parameter("uri".to_owned())],
        );
        parameterized.parameters = Some(HashMap::from([(
            "uri".to_owned(),
            Some(Term::Str("u".to_owned())),
        )]));
        assert_eq!(cost.estimate(&[written]), cost.estimate(&[parameterized]));
    }

    #[test]
    fn grammar_patterns_are_recognised() {
        assert!(is_grammar_pattern(&email_pattern()));
        assert!(is_grammar_pattern(&grammars::build_path_pattern("/data")));
        assert!(is_grammar_pattern(&grammars::build_prefix_pattern(
            "feature/"
        )));
        assert!(!is_grammar_pattern("^a$"));
        assert!(!is_grammar_pattern(&format!("{}x", email_pattern())));
    }
}
