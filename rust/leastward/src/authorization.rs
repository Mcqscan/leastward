//! Authorization of a call or a listing against a verified token (section
//! 7): the authorizer's facts (the projection of the call, `mcp:listing`
//! for a listing, the caller's own), its checks (the compiler version
//! check, then the caller's), its policies, and the failed checks of a
//! denial.
//!
//! Signature, issuer and revocation checks are the caller's
//! (`resource_server`). A denial is biscuit-auth's error as it is: the
//! failed checks are read from its structured list, in the order Biscuit
//! reports them, each with the index of its block or the authorizer and
//! its source as Biscuit renders it; nothing is parsed from the error's
//! text, which a string constant of a check could forge.

use std::time::Duration;

use biscuit_auth::builder::{AuthorizerBuilder, Check, Fact, Policy, Term};
use biscuit_auth::error::{Expression, FailedCheck, Logic, MatchedPolicy, RunLimit, Token};
use biscuit_auth::{Authorizer, Biscuit};

use crate::compiler;
use crate::json::Value;
use crate::projection::{self, FactError};
use crate::schema;

/// The oldest `lw:compiler` version accepted at listings and calls.
pub const MIN_COMPILER_VERSION: i64 = 3;
/// The default time limit of an authorization (section 7.5): about ten
/// times `cost::MAX_AUTHORIZATION_COST` on the reference machine, for hosts whose
/// CPU quota pauses the process; a safety net, the step limit and the cost
/// of a call bounding the work.
pub const AUTHORIZER_MAX_TIME: Duration = Duration::from_millis(200);
/// The longest time limit an authorizer takes, about 136 years; a longer
/// one is cut to it. Biscuit adds the limit to the current instant and
/// panics on an overflow, which a limit near `Duration::MAX` causes, and on
/// `wasm32-unknown-unknown`, whose instants are microseconds in a `u64`,
/// one above about 580,000 years.
pub const AUTHORIZER_MAX_TIME_LIMIT: Duration = Duration::from_secs(u32::MAX as u64);
/// The most Datalog steps an authorizer takes over all its runs and
/// queries (section 7.5): about 2.4 times the most a compiled token takes.
pub const AUTHORIZER_MAX_STEPS: u64 = 100_000;

/// Where a failed check comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// A block of the token, 0 for the authority block.
    Block(u32),
    /// The authorizer's own checks.
    Authorizer,
}

impl Origin {
    /// Its JSON form in vectors and audit events: the block index, or
    /// `"authorizer"`.
    pub fn to_json(&self) -> Value {
        match self {
            Origin::Block(index) => {
                Value::Number(crate::json::Number::from_json_text(index.to_string()))
            }
            Origin::Authorizer => Value::string("authorizer"),
        }
    }
}

/// One failed check of a denial, as Biscuit reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedCheckSource {
    pub origin: Origin,
    /// The check as Biscuit renders it, e.g.
    /// `check if time($t), $t <= 2026-01-01T00:00:00Z`.
    pub source: String,
}

/// The caller's part of an authorization.
#[derive(Clone, Debug)]
pub struct AuthorizeOptions {
    /// Server-side facts, e.g. `mcp:resource(uri)` or `lw:ledger(true)`.
    pub extra_fact_list: Vec<Fact>,
    /// Authorizer checks, after the compiler check.
    pub extra_check_list: Vec<Check>,
    /// The time limit; None means `AUTHORIZER_MAX_TIME`, at most
    /// `AUTHORIZER_MAX_TIME_LIMIT`.
    pub max_time: Option<Duration>,
    /// The oldest `lw:compiler` version accepted; None means
    /// `MIN_COMPILER_VERSION`.
    pub min_compiler_version: Option<i64>,
    /// The time of the call, as a Datalog date (`time`).
    pub now: u64,
}

impl AuthorizeOptions {
    /// Options at a time, with nothing else.
    pub fn at(now: u64) -> Self {
        AuthorizeOptions {
            extra_fact_list: Vec::new(),
            extra_check_list: Vec::new(),
            max_time: None,
            min_compiler_version: None,
            now,
        }
    }
}

/// Why an authorization did not allow.
#[derive(Clone, Debug, PartialEq)]
pub enum AuthorizeError {
    /// The call is not projected (an invalid request, an unprojectable
    /// argument, a schema whose hash cannot be written).
    Facts(FactError),
    /// Biscuit denied: failed checks, a deny policy or no allow policy, a
    /// run limit, an evaluation error.
    Denied(Token),
}

/// The authorizer policies, most specific first.
pub fn get_policy_list() -> Vec<Policy> {
    [
        "allow if mcp:server($s), mcp:tool($t), right($s, $t)",
        "deny if true",
    ]
    .into_iter()
    .map(|source| Policy::try_from(source).expect("fixed policy"))
    .collect()
}

/// The authorizer checks of `authorize_call` and `authorize_listing`: the
/// compiler check, then the extra checks.
pub fn get_authorizer_check_list(
    min_compiler_version: Option<i64>,
    extra_check_list: &[Check],
) -> Vec<Check> {
    let mut check_list = vec![compiler::get_compiler_check(
        min_compiler_version.unwrap_or(MIN_COMPILER_VERSION),
    )];
    check_list.extend(extra_check_list.iter().cloned());
    check_list
}

/// An authorizer builder with the facts, checks and policies, its time
/// limit `max_time` (None: `AUTHORIZER_MAX_TIME`; at most
/// `AUTHORIZER_MAX_TIME_LIMIT`), its step limit
/// `AUTHORIZER_MAX_STEPS`, other limits Biscuit's.
pub fn build_authorizer_builder(
    fact_list: Vec<Fact>,
    policy_list: Vec<Policy>,
    check_list: Vec<Check>,
    max_time: Option<Duration>,
) -> AuthorizerBuilder {
    let mut builder = AuthorizerBuilder::new();
    let mut limits = builder.limits().clone();
    limits.max_time = max_time
        .unwrap_or(AUTHORIZER_MAX_TIME)
        .min(AUTHORIZER_MAX_TIME_LIMIT);
    limits.max_steps = AUTHORIZER_MAX_STEPS;
    builder = builder.set_limits(limits);
    for fact in fact_list {
        builder = builder.fact(fact).expect("fact of terms");
    }
    for check in check_list {
        builder = builder.check(check).expect("check of the core");
    }
    for policy in policy_list {
        builder = builder.policy(policy).expect("policy of the core");
    }
    builder
}

/// Facts and policies rendered as Datalog, for inspection only.
pub fn get_authorizer_source(fact_list: &[Fact], policy_list: &[Policy]) -> String {
    let mut source = String::new();
    for fact in fact_list {
        source.push_str(&format!("{fact};\n"));
    }
    for policy in policy_list {
        source.push_str(&format!("{policy};\n"));
    }
    source
}

/// Authorizes on facts already projected (`projection::get_fact_list`),
/// with the default policies; returns the authorizer after a successful
/// authorization.
pub fn authorize_fact_list(
    token: &Biscuit,
    fact_list: Vec<Fact>,
    options: &AuthorizeOptions,
) -> Result<Authorizer, AuthorizeError> {
    let mut fact_list = fact_list;
    fact_list.extend(options.extra_fact_list.iter().cloned());
    let check_list =
        get_authorizer_check_list(options.min_compiler_version, &options.extra_check_list);
    let builder =
        build_authorizer_builder(fact_list, get_policy_list(), check_list, options.max_time);
    let mut authorizer = builder.build(token).map_err(AuthorizeError::Denied)?;
    authorizer.authorize().map_err(AuthorizeError::Denied)?;
    Ok(authorizer)
}

/// Authorizes one `tools/call` against a verified token, with the default
/// policies; returns the authorizer after a successful authorization.
pub fn authorize_call(
    token: &Biscuit,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    options: &AuthorizeOptions,
) -> Result<Authorizer, AuthorizeError> {
    let fact_list = projection::get_fact_list(server, tool, arguments, schema, options.now)
        .map_err(AuthorizeError::Facts)?;
    authorize_fact_list(token, fact_list, options)
}

/// Authorizes a tool whatever its arguments, e.g. to list it:
/// `mcp:listing(true)` instead of argument facts.
pub fn authorize_listing(
    token: &Biscuit,
    server: &str,
    tool: &str,
    schema: &Value,
    options: &AuthorizeOptions,
) -> Result<Authorizer, AuthorizeError> {
    let schema_hash = schema::get_schema_hash(schema)
        .map_err(|error| AuthorizeError::Facts(FactError::Schema(error)))?;
    let mut fact_list = projection::get_context_fact_list(server, tool, &schema_hash, options.now);
    fact_list.push(projection::make_fact("mcp:listing", vec![Term::Bool(true)]));
    authorize_fact_list(token, fact_list, options)
}

/// The failed checks of a denial, in the order Biscuit reports them; empty
/// for a denial that lists none (a run limit, an evaluation error).
pub fn get_failed_check_list(error: &Token) -> Vec<FailedCheckSource> {
    let check_list = match error {
        Token::FailedLogic(Logic::Unauthorized { checks, .. })
        | Token::FailedLogic(Logic::NoMatchingPolicy { checks }) => checks,
        _ => return Vec::new(),
    };
    check_list
        .iter()
        .map(|failed| match failed {
            FailedCheck::Block(check) => FailedCheckSource {
                origin: Origin::Block(check.block_id),
                source: check.rule.clone(),
            },
            FailedCheck::Authorizer(check) => FailedCheckSource {
                origin: Origin::Authorizer,
                source: check.rule.clone(),
            },
        })
        .collect()
}

/// Whether an allow policy matched in a denial: with `get_policy_list`, the
/// authority block grants the called tool and only checks failed.
pub fn is_allow_policy_matched(error: &Token) -> bool {
    matches!(
        error,
        Token::FailedLogic(Logic::Unauthorized {
            policy: MatchedPolicy::Allow(_),
            ..
        })
    )
}

/// Whether a denial is the authorizer reaching one of its run limits.
pub fn is_limit_error(error: &Token) -> bool {
    matches!(error, Token::RunLimit(_))
}

/// Whether a denial is the authorizer reaching its time limit, the one run
/// limit that depends on the host's load.
pub fn is_timeout(error: &Token) -> bool {
    matches!(error, Token::RunLimit(RunLimit::Timeout))
}

/// Whether a denial is a check meeting a value it cannot compare (a `null`
/// against a bound or a pattern, another type than the check's): Biscuit
/// aborts, so no failed check is reported.
pub fn is_type_error(error: &Token) -> bool {
    matches!(error, Token::Execution(Expression::InvalidType))
}

#[cfg(test)]
mod tests {
    use biscuit_auth::PrivateKey;

    use super::*;

    #[test]
    fn longest_time_limit_authorizes() {
        let token = Biscuit::builder()
            .code(r#"lw:compiler(3); right("s", "t");"#)
            .unwrap()
            .build(&PrivateKey::new())
            .unwrap();
        let fact_list = ["mcp:server(\"s\")", "mcp:tool(\"t\")"]
            .into_iter()
            .map(|source| Fact::try_from(source).unwrap())
            .collect();
        let options = AuthorizeOptions {
            max_time: Some(Duration::MAX),
            ..AuthorizeOptions::at(0)
        };

        assert!(authorize_fact_list(&token, fact_list, &options).is_ok());
    }
}
