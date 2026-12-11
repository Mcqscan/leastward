//! Budgets (section 7.6): the entries a call spends, read from the
//! declarations the authorizer holds once the call is allowed, and the
//! refusals of the budget step.
//!
//! - A declaration is a fact `lw:budget(I, S, T, PATH, MAX)` among the
//!   facts of the authorizer that allowed the call (`Authorizer::dump`):
//!   written in any block, a third-party block's included, or derived by a
//!   rule. Every `lw:budget` fact is read: one of another number of terms
//!   denies every call (`BudgetError::Unreadable(None)`), since which tool
//!   it limits cannot be read; one whose `S` and `T` are not the called
//!   server and tool is no declaration of the call. For the called tool,
//!   `I` must be an integer naming a block of the token (else
//!   `Unreadable(None)`), `PATH` the string `"calls"` or an array of keys
//!   and indexes and `MAX` a non-negative integer (else `Unreadable(I)`):
//!   a budget is never ignored. Declarations that cannot be read deny
//!   before any amount is read; `Unreadable(None)` first, then the
//!   smallest `I`.
//! - A declaration counts against the block `I` names: its key holds that
//!   block's revocation id (`Biscuit::revocation_identifiers`), never read
//!   from the block's bytes; an ECDSA signature in its low-s form
//!   (`get_budget_id`), so that a copy of the token whose signature was
//!   flipped counts against the same total. A block naming another block can only tighten
//!   the tokens that carry it: every declaration holds, the smallest limit
//!   per key wins, and the declaring block's own checks still bind it.
//! - An entry per key (`I` and `PATH`), of the smallest `MAX`, in chain
//!   order: by `I`, then by key (code points of its canonical JSON).
//! - An entry's key is the canonical JSON (RFC 8785) of `[revocation id of
//!   block I in lower-case hex, server, tool, path or "calls"]`; its amount
//!   the integer projected at its path (0 when the argument is absent; a
//!   negative one or `null` denies), or 1 for `calls`; its expiry the
//!   authority block's (`get_root_expiry`), the same for every entry of a
//!   token, or None: the binding's ledger then applies the deployment's
//!   retention.
//! - The ledger is the binding's: the core lists the entries, the binding
//!   spends them all or none, and `get_budget_denial` writes the refusal of
//!   an exhausted entry from the ledger's answer.

use biscuit_auth::builder::{Fact, Term};
use biscuit_auth::error::Token;
use biscuit_auth::{Authorizer, Biscuit};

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
/// Where a declaration whose block cannot be read comes from, in a reason.
pub const UNKNOWN_BLOCK_ORIGIN: &str = "token";
/// The number of terms of a declaration.
const DECLARATION_TERM_COUNT: usize = 5;

/// One budget a call spends against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetEntry {
    /// The ledger key (see the module documentation).
    pub key: String,
    /// The index of the block the declaration names, 0 for the authority
    /// block.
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
    /// When the entry can be deleted, as a Datalog date; None: when the
    /// deployment's retention says.
    pub expires_at: Option<u64>,
}

/// Why the budget step denies a call before the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The budgeted argument is negative.
    Negative(Vec<PathStep>),
    /// The budgeted argument is `null`.
    Null(Vec<PathStep>),
    /// A declaration this core cannot read, with the block it names; None
    /// when that block cannot be read.
    Unreadable(Option<u32>),
}

/// The latest date of the lines of the authority block's rendered text
/// that have the expiry shape exactly (`compiler::is_expiry_check`, a
/// line's leading and trailing spaces and its final `;` left aside).
///
/// The block's expiry is the earliest of its real expiry checks; a line
/// forged by a string holding a line break can only be later than that,
/// so an entry is kept longer, never deleted while a token can spend
/// against it. The compiler writes one expiry check per block.
pub fn get_root_expiry(token: &Biscuit) -> Result<Option<u64>, Token> {
    let source = token.print_block_source(0)?;
    Ok(source
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            get_expiry(line.strip_suffix(';').unwrap_or(line))
        })
        .max())
}

/// The date of a check of the expiry shape.
fn get_expiry(source: &str) -> Option<u64> {
    if !compiler::is_expiry_check(source) {
        return None;
    }
    let (_, text) = source.rsplit_once(" <= ")?;
    date::parse_datalog_date(text).ok()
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

/// The form of a block's revocation id in a ledger key: a P-256 or P-384
/// signature (DER, as Biscuit writes it) re-encoded with its low `s`, any
/// other signature as is.
///
/// An ECDSA signature `(r, s)` also verifies as `(r, n - s)`, and the
/// holder of a token can flip the signature of the last block it received
/// without any key; both forms give one id here. The algorithm is read
/// from the signature, as Biscuit reads it for its alternate ids: the key
/// that signed a block is not exposed. An Ed25519 signature does not flip.
pub fn get_budget_id(revocation_id: &[u8]) -> Vec<u8> {
    if let Ok(signature) = p256::ecdsa::Signature::from_der(revocation_id) {
        return signature.normalize_s().to_der().as_bytes().to_vec();
    }
    if let Ok(signature) = p384::ecdsa::Signature::from_der(revocation_id) {
        return signature.normalize_s().to_der().as_bytes().to_vec();
    }
    revocation_id.to_vec()
}

/// The ledger key of a declaration; `revocation_id` as Biscuit gives it.
pub fn get_key(
    revocation_id: &[u8],
    server: &str,
    tool: &str,
    path: &Option<Vec<PathStep>>,
) -> String {
    let hex: String = get_budget_id(revocation_id)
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

/// One declaration of the called tool: the block it names, its path and
/// its limit.
struct Declaration {
    block: u32,
    path: Option<Vec<PathStep>>,
    limit: i64,
}

/// The declarations of the called tool among `fact_list`, one per block
/// and path (the smallest limit), in chain order but for the key; a
/// `BudgetError::Unreadable` if one cannot be read.
fn read_declaration_list(
    fact_list: &[Fact],
    server: &str,
    tool: &str,
    block_count: usize,
) -> Result<Vec<Declaration>, BudgetError> {
    let mut declaration_list: Vec<Declaration> = Vec::new();
    let mut unreadable_block: Option<u32> = None;
    for fact in fact_list {
        if fact.predicate.name != compiler::BUDGET_PREDICATE {
            continue;
        }
        let [block, Term::Str(fact_server), Term::Str(fact_tool), path, limit] =
            fact.predicate.terms.as_slice()
        else {
            if fact.predicate.terms.len() != DECLARATION_TERM_COUNT {
                return Err(BudgetError::Unreadable(None));
            }
            // a server or tool that is no string names no tool
            continue;
        };
        if fact_server != server || fact_tool != tool {
            continue;
        }
        let block = match block {
            Term::Integer(block)
                if usize::try_from(*block).is_ok_and(|block| block < block_count) =>
            {
                *block as u32
            }
            _ => return Err(BudgetError::Unreadable(None)),
        };
        let (Some(path), Term::Integer(limit)) = (read_path(path), limit) else {
            unreadable_block = Some(unreadable_block.map_or(block, |known| known.min(block)));
            continue;
        };
        if *limit < 0 {
            unreadable_block = Some(unreadable_block.map_or(block, |known| known.min(block)));
            continue;
        }

        // one entry per block and path: the smallest limit
        match declaration_list
            .iter_mut()
            .find(|known| known.block == block && known.path == path)
        {
            Some(known) => known.limit = known.limit.min(*limit),
            None => declaration_list.push(Declaration {
                block,
                path,
                limit: *limit,
            }),
        }
    }
    match unreadable_block {
        Some(block) => Err(BudgetError::Unreadable(Some(block))),
        None => Ok(declaration_list),
    }
}

/// The entries a call of `server`'s `tool` spends against, in chain order,
/// read from `authorizer`, which allowed the call on `token`; `arguments`
/// are projected against `schema` as the call was authorized.
pub fn get_entry_list(
    authorizer: &Authorizer,
    token: &Biscuit,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    now: u64,
) -> Result<Result<Vec<BudgetEntry>, BudgetError>, Token> {
    let (fact_list, _, _, _) = authorizer.dump();
    let declaration_list =
        match read_declaration_list(&fact_list, server, tool, token.block_count()) {
            Ok(declaration_list) => declaration_list,
            Err(error) => return Ok(Err(error)),
        };
    if declaration_list.is_empty() {
        return Ok(Ok(Vec::new()));
    }

    let revocation_id_list = token.revocation_identifiers();
    let mut keyed_list: Vec<(String, Declaration)> = declaration_list
        .into_iter()
        .map(|declaration| {
            let revocation_id = &revocation_id_list[declaration.block as usize];
            let key = get_key(revocation_id, server, tool, &declaration.path);
            (key, declaration)
        })
        .collect();
    keyed_list.sort_by(|(left_key, left), (right_key, right)| {
        (left.block, left_key).cmp(&(right.block, right_key))
    });

    let expires_at = get_root_expiry(token)?;
    let projected_list =
        projection::get_fact_list(server, tool, arguments, schema, now).unwrap_or_default();
    let normalized = schema::get_normalized(schema);
    let normalized = &normalized.value;
    let mut entry_list = Vec::new();
    for (key, declaration) in keyed_list {
        let (amount, is_scaled) = match &declaration.path {
            None => (1, false),
            Some(path) => {
                let amount = match get_projected(&projected_list, path) {
                    None => 0,
                    Some(Term::Integer(amount)) if *amount < 0 => {
                        return Ok(Err(BudgetError::Negative(path.clone())))
                    }
                    Some(Term::Integer(amount)) => *amount,
                    Some(Term::Null) => return Ok(Err(BudgetError::Null(path.clone()))),
                    Some(_) => return Ok(Err(BudgetError::Unreadable(Some(declaration.block)))),
                };
                let is_scaled = schema::get_sub_schema(normalized, path)
                    .is_some_and(|sub_schema| schema::get_type_set(sub_schema).contains("number"));
                (amount, is_scaled)
            }
        };
        entry_list.push(BudgetEntry {
            key,
            block: declaration.block,
            server: server.to_owned(),
            tool: tool.to_owned(),
            path: declaration.path,
            is_scaled,
            amount,
            limit: declaration.limit,
            expires_at,
        });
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
fn origin_text(block: Option<u32>) -> String {
    match block {
        Some(block) => crate::resource_server::origin_text(Origin::Block(block)),
        None => UNKNOWN_BLOCK_ORIGIN.to_owned(),
    }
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
    let origin = origin_text(Some(entry.block));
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

#[cfg(test)]
mod tests {
    use biscuit_auth::builder::Algorithm;
    use biscuit_auth::{Biscuit, PrivateKey};

    use super::get_budget_id;

    /// The revocation ids of a one-block token rooted at a key of
    /// `algorithm`: its own, then Biscuit's alternate of an ECDSA signature.
    fn get_id_list(algorithm: Algorithm) -> Vec<Vec<u8>> {
        let root = PrivateKey::new_with_algorithm(algorithm);
        let token = Biscuit::builder()
            .fact("x(1)")
            .unwrap()
            .build(&root)
            .unwrap();
        token.revocation_identifiers()
    }

    #[test]
    fn both_ecdsa_forms_give_one_id() {
        for algorithm in [Algorithm::Secp256r1, Algorithm::Secp384r1] {
            let id_list = get_id_list(algorithm);
            assert_eq!(id_list.len(), 2);
            assert_ne!(id_list[0], id_list[1]);
            assert_eq!(get_budget_id(&id_list[0]), get_budget_id(&id_list[1]));
            assert!(id_list.contains(&get_budget_id(&id_list[0])));
        }
    }

    #[test]
    fn ed25519_id_unchanged() {
        let id_list = get_id_list(Algorithm::Ed25519);
        assert_eq!(id_list.len(), 1);
        assert_eq!(get_budget_id(&id_list[0]), id_list[0]);
    }
}
