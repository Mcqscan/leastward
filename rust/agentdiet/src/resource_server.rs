//! The resource server's side (sections 7, 9 and 10), shared by gateways
//! and by MCP servers that authorize their own calls: verify the token of
//! a request, list the tools it allows, tell whether it may read a
//! server's catalog or a gateway's server list, and decide on tool calls,
//! with the reason a refused agent reads. No web framework: callers parse
//! HTTP and shape responses themselves.
//!
//! - Trusted issuers are selected by the token's root key id, whose public
//!   key verifies the signature. The token's text is either form of
//!   `compression`. A missing or malformed header, an unknown key id, a bad
//!   signature, an issuer not trusted for the called server, an expired
//!   token, a token bound to another endpoint, or a token whose authority
//!   block names only compiler versions older than
//!   `authorization::MIN_COMPILER_VERSION` is a `TokenError` (HTTP 401),
//!   with its `RejectionClass` for audit events; no header at all is a
//!   `TokenError` without a class (RFC 6750, section 3.1).
//! - Expiry: a token is expired when an authorization fails on a check
//!   `compiler::is_expiry_check` recognizes, in any block. Verification
//!   evaluates only the token's checks of the expiry and audience shapes,
//!   with `time(now)` (and `mcp:resource(uri)` when given) and `allow if
//!   true`, not the whole token; listings and calls check again. A failed
//!   audience check (`compiler::is_resource_check`) at a listing or a call
//!   is a token error too, expiry first.
//! - Granted tools are the `right(server, tool)` facts of the authority
//!   block, and catalog access its `catalog(server)` and
//!   `catalog_index(true)` facts (for issuers trusted with catalog
//!   access): queries see the authority block and the authorizer only.
//!   Listed tools are the granted ones that `authorization::authorize_listing`
//!   allows.
//! - A call: whether the token lists the tool (`get_listing_denial`: an
//!   unknown tool, or a schema changed since issuance when only binding
//!   checks naming the tool hide it), then `authorize_call`. A refusal
//!   says what each failed check needs, read back by the decompiler, and
//!   where it comes from (`issuer grant`, `attenuation block N`,
//!   `server`), deduplicated, at most `REASON_LENGTH` characters. Values
//!   are quoted (`messages`). A block whose binding check names the called
//!   tool and failed was compiled against another schema: its argument
//!   checks are left out of the reason (their values would be read in the
//!   wrong units).
//! - Run-time limits and evaluation errors are read from biscuit-auth's
//!   error kind, never from its text.
//! - Budgets: an authorizer keeping a budget ledger says so (`has_ledger`:
//!   `ad:ledger(true)` among its facts), and an allowed call then carries
//!   the entries it spends (`budget::get_entry_list`); the binding spends
//!   them and writes an exhausted budget's refusal with
//!   `get_budget_denial`. Without a ledger, a budgeted tool's presence
//!   check fails and the call is refused. An authority block stating
//!   `ad:ledger` would pass every presence check: such a token is
//!   rejected at verification (`ReservedPredicate`).

use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use biscuit_auth::builder::{Check, Fact, Policy, Rule, Term};
use biscuit_auth::error::{Format, Token};
use biscuit_auth::{Biscuit, PublicKey};

use crate::authorization::{self, AuthorizeError, AuthorizeOptions, CostDenial, Origin};
use crate::budget::{self, BudgetEntry, BudgetError};
use crate::canonical::CanonicalJsonError;
use crate::compiler::{self, ToolSchema};
use crate::compression;
use crate::cost::{TokenCost, MAX_AUTHORIZATION_COST};
use crate::decompiler::{self, CheckKind};
use crate::errors::{InvalidRequestError, ProjectionCode, ProjectionError};
use crate::json::{get_member, Value};
use crate::messages::{self, format_path, quote_text, quote_text_list};
use crate::projection::{self, FactError};
use crate::schema::PathStep;

/// The longest reason given to the agent, in characters.
pub const REASON_LENGTH: usize = 300;
/// Why a token compiled before the minimum compiler version is rejected.
pub const OUTDATED_COMPILER_TEXT: &str = "token compiled by an outdated issuer; get a new token";
/// Why a token whose expiry check fails is rejected.
pub const EXPIRED_TEXT: &str = "token expired";
/// Why a token whose audience check fails at this endpoint is rejected.
pub const OTHER_AUDIENCE_TEXT: &str = "token is for another server";
/// Why a token that does not decode or verify is rejected.
pub const MALFORMED_TEXT: &str = "token is malformed or not signed by a trusted issuer";
/// Why a token of an issuer not trusted for the server is rejected.
pub const UNTRUSTED_ISSUER_TEXT: &str = "token issuer is not trusted for this server";
/// The reason of a call stopped at the authorizer's time limit: a server
/// condition, not a decision on the token (the estimate let it through).
pub const LIMIT_REASON: &str = "the server is too busy to authorize this call; try again later";
/// The reason of a call whose arguments put the authorization past the
/// cost budget.
pub const CALL_COST_REASON: &str = "the call is too large for the token's checks; send fewer \
                                    items per call";
/// Why a token whose checks are past the processing-time budget is rejected.
pub const TOO_COSTLY_TEXT: &str = "the token's checks are too costly to evaluate; the token \
                                   cannot be used";
/// Why a token whose authority block states `ad:ledger` is rejected.
pub const RESERVED_PREDICATE_TEXT: &str = "token grant states ad:ledger, which only a server may; \
                                           get a new token";
/// The reason of a call whose argument a check cannot compare.
pub const TYPE_ERROR_REASON: &str = "an argument has a value the token's checks cannot compare \
                                     (a null, or another type than the check's); send a value \
                                     of the type the check expects";
/// The reason of a call holding a value of no JSON type (bindings only:
/// every value the core reads is JSON).
pub const NOT_JSON_REASON: &str = "argument rejected: an argument is not a JSON value";

const SCHEMA_CHANGED_MESSAGE: &str = "the schema of the tool {tool} changed since the token \
                                      was issued; get a new token";
const OTHER_TOOLS_MESSAGE: &str = "only the tools {tools} are allowed";
const COMPILER_MESSAGE: &str = "the token was compiled by an outdated issuer; get a new token";
const PROJECTION_MESSAGE: &str = "the token needs a newer version of this server's authorizer";
const LEDGER_MESSAGE: &str = "the token budgets the tool {tool}, and this server keeps no budget \
                              ledger to count it";

/// The type of a failed check that no compiled shape recognizes.
pub const OTHER_CHECK: &str = "other";
/// Failed check types that read no argument: kept under a drifted binding.
const NON_ARGUMENT_TYPE_LIST: [&str; 7] = [
    OTHER_CHECK,
    "expiry",
    "compiler",
    "projection",
    "resource",
    "schema_binding",
    "ledger",
];

/// Why a token is rejected, as audit events name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionClass {
    MalformedOrUntrusted,
    UntrustedIssuer,
    Expired,
    OtherAudience,
    OutdatedCompiler,
    TooCostly,
    ReservedPredicate,
}

impl RejectionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            RejectionClass::MalformedOrUntrusted => "malformed_or_untrusted",
            RejectionClass::UntrustedIssuer => "untrusted_issuer",
            RejectionClass::Expired => "expired",
            RejectionClass::OtherAudience => "other_audience",
            RejectionClass::OutdatedCompiler => "outdated_compiler",
            RejectionClass::TooCostly => "too_costly",
            RejectionClass::ReservedPredicate => "reserved_predicate",
        }
    }
}

/// Why a call is denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialCause {
    UnknownTool,
    SchemaChanged,
    Checks,
    NoRight,
    Limit,
    EvaluationError,
    Unprojectable,
    Validation,
    Cost,
    Budget,
    LedgerUnavailable,
}

impl DenialCause {
    pub fn as_str(&self) -> &'static str {
        match self {
            DenialCause::UnknownTool => "unknown_tool",
            DenialCause::SchemaChanged => "schema_changed",
            DenialCause::Checks => "checks",
            DenialCause::NoRight => "no_right",
            DenialCause::Limit => "limit",
            DenialCause::EvaluationError => "evaluation_error",
            DenialCause::Unprojectable => "unprojectable",
            DenialCause::Validation => "validation",
            DenialCause::Cost => "cost",
            DenialCause::Budget => "budget",
            DenialCause::LedgerUnavailable => "ledger_unavailable",
        }
    }
}

/// A token issuer the resource server trusts, and the servers it may grant.
#[derive(Clone, Debug)]
pub struct TrustedIssuer {
    /// For logs and errors.
    pub name: String,
    /// The `root_key_id` of the tokens it signs.
    pub root_key_id: Option<u32>,
    pub public_key: PublicKey,
    /// The servers it may grant tools of.
    pub server_list: Vec<String>,
    /// Whether its catalog facts count.
    pub catalog: bool,
}

/// A verified token, with its part of the cost estimate (section 7.7), read
/// once and used by every authorization of the request.
#[derive(Clone, Debug)]
pub struct VerifiedToken {
    pub token: Biscuit,
    pub cost: Arc<TokenCost>,
}

impl VerifiedToken {
    /// Reads the token's part of the estimate; a `TooCostly` token error
    /// when the estimate refuses the token (a rule, a pattern outside the
    /// compiler's grammars) or when, without any call fact, it is already
    /// past the processing-time budget.
    pub fn new(token: Biscuit) -> Result<VerifiedToken, TokenError> {
        let cost = read_cost(&token)?;
        Ok(VerifiedToken {
            token,
            cost: Arc::new(cost),
        })
    }
}

impl Deref for VerifiedToken {
    type Target = Biscuit;

    fn deref(&self) -> &Biscuit {
        &self.token
    }
}

fn read_cost(token: &Biscuit) -> Result<TokenCost, TokenError> {
    let too_costly = || TokenError::new(TOO_COSTLY_TEXT, RejectionClass::TooCostly);
    let cost = TokenCost::new(token).map_err(|_| too_costly())?;
    if cost.estimate(&[]) > MAX_AUTHORIZATION_COST {
        return Err(too_costly());
    }
    Ok(cost)
}

/// The request carries no token the resource server accepts.
#[derive(Clone, Debug)]
pub struct TokenError {
    pub message: String,
    /// None when the request has no `Authorization` header at all.
    pub rejection_class: Option<RejectionClass>,
    /// The token, once its signature is verified.
    pub token: Option<Box<Biscuit>>,
    /// The index of its issuer in the trusted issuers, likewise.
    pub issuer: Option<usize>,
}

impl TokenError {
    fn new(message: &str, rejection_class: RejectionClass) -> Self {
        TokenError {
            message: message.to_owned(),
            rejection_class: Some(rejection_class),
            token: None,
            issuer: None,
        }
    }

    /// Whether the request had no `Authorization` header.
    pub fn is_missing(&self) -> bool {
        self.rejection_class.is_none()
    }
}

/// One failed check of a denied call, read back.
#[derive(Clone, Debug, PartialEq)]
pub struct FailedCheck {
    pub origin: Origin,
    /// The constraint type of a constraint (JSON form), the kind of another
    /// recognized check (`schema_binding`, `required_array`, ...), or
    /// `OTHER_CHECK`.
    pub check_type: String,
    /// The argument path, for constraints and required arrays.
    pub path: Option<Vec<PathStep>>,
    /// Its message for the agent, without where it comes from; None for an
    /// argument check of a block whose binding check names the called tool
    /// and failed, and for a binding check not naming a tool the token
    /// does not grant.
    pub message: Option<String>,
}

/// The token does not allow a call; `reason` is what the agent reads.
#[derive(Clone, Debug, PartialEq)]
pub struct CallDenied {
    pub reason: String,
    pub cause: DenialCause,
    /// In the order Biscuit reports them.
    pub failed_check_list: Vec<FailedCheck>,
    /// The projection error code, for `Unprojectable`.
    pub code: Option<ProjectionCode>,
    /// The unprojectable argument's path.
    pub path: Option<Vec<PathStep>>,
    /// Biscuit's error, as text, for the operator's logs; None when the
    /// authorizer did not run.
    pub detail: Option<String>,
}

impl CallDenied {
    fn new(
        reason: impl Into<String>,
        cause: DenialCause,
        failed_check_list: Vec<FailedCheck>,
    ) -> Self {
        CallDenied {
            reason: reason.into(),
            cause,
            failed_check_list,
            code: None,
            path: None,
            detail: None,
        }
    }
}

/// The decision on one `tools/call`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CallDecision {
    /// None when allowed.
    pub cause: Option<DenialCause>,
    /// The reason for the agent; None when allowed and for `UnknownTool`
    /// (answered as an unknown tool).
    pub reason: Option<String>,
    /// For `UnknownTool`, those of the listing question.
    pub failed_check_list: Vec<FailedCheck>,
    pub code: Option<ProjectionCode>,
    pub path: Option<Vec<PathStep>>,
    /// The budgets an allowed call spends, in chain order (the authority
    /// block first); empty for a tool without budget, or without a ledger.
    pub budget_entry_list: Vec<BudgetEntry>,
}

impl CallDecision {
    pub fn is_allowed(&self) -> bool {
        self.cause.is_none()
    }

    /// The decision of a denial.
    pub fn from_denial(denied: CallDenied) -> Self {
        let reason = (denied.cause != DenialCause::UnknownTool).then_some(denied.reason);
        CallDecision {
            cause: Some(denied.cause),
            reason,
            failed_check_list: denied.failed_check_list,
            code: denied.code,
            path: denied.path,
            budget_entry_list: Vec::new(),
        }
    }
}

/// Why an operation of this module did not give its answer.
#[derive(Clone, Debug)]
pub enum ResourceError {
    /// The token is rejected (HTTP 401).
    Token(TokenError),
    /// The call is denied.
    Denied(CallDenied),
    /// The call is an invalid request, not a refusal.
    InvalidRequest(InvalidRequestError),
    /// The tool's schema cannot be hashed (a lone surrogate).
    Schema(CanonicalJsonError),
    /// A query of the token failed (a run limit of the authorizer).
    Biscuit(Token),
}

impl From<TokenError> for ResourceError {
    fn from(error: TokenError) -> Self {
        ResourceError::Token(error)
    }
}

impl From<CallDenied> for ResourceError {
    fn from(error: CallDenied) -> Self {
        ResourceError::Denied(error)
    }
}

/// Python's `str.isspace`: Unicode white space and U+001C to U+001F.
fn is_python_space(character: char) -> bool {
    character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
}

/// Verifies the token of a request's `Authorization` headers (exactly one,
/// `Bearer <token>`); see `verify_token`.
pub fn verify_authorization(
    authorization_list: &[&str],
    issuer_list: &[TrustedIssuer],
    server: Option<&str>,
    resource: Option<&str>,
    now: u64,
) -> Result<(VerifiedToken, usize), ResourceError> {
    let header = match authorization_list {
        [] => {
            return Err(TokenError {
                rejection_class: None,
                ..TokenError::new(
                    "no Authorization header",
                    RejectionClass::MalformedOrUntrusted,
                )
            }
            .into())
        }
        [header] => header.trim_matches(is_python_space),
        _ => {
            return Err(TokenError::new(
                "expected exactly one Authorization header",
                RejectionClass::MalformedOrUntrusted,
            )
            .into())
        }
    };
    let (scheme, text) = header.split_once(' ').unwrap_or((header, ""));
    if scheme.to_lowercase() != "bearer" || text.trim_matches(is_python_space).is_empty() {
        return Err(TokenError::new(
            "expected a Bearer token",
            RejectionClass::MalformedOrUntrusted,
        )
        .into());
    }
    verify_token(text, issuer_list, server, resource, now)
}

/// Verifies a token's text and checks that its issuer may grant the server.
///
/// `server` None skips the issuer trust check and `resource` None the
/// audience check, for requests not aimed at one server or endpoint; `now`
/// is the time of the expiry check, as a Datalog date. Returns the token
/// and the index of its issuer; a `ResourceError::Token`, or
/// `ResourceError::Biscuit` when the query of the compiler version fails.
pub fn verify_token(
    text: &str,
    issuer_list: &[TrustedIssuer],
    server: Option<&str>,
    resource: Option<&str>,
    now: u64,
) -> Result<(VerifiedToken, usize), ResourceError> {
    let malformed = || TokenError::new(MALFORMED_TEXT, RejectionClass::MalformedOrUntrusted);
    let find = |root_key_id: Option<u32>| {
        issuer_list
            .iter()
            .position(|issuer| issuer.root_key_id == root_key_id)
    };
    let data = compression::decompress_token(text.trim_matches(is_python_space))
        .map_err(|_| malformed())?;
    let token = Biscuit::from(&data, |root_key_id: Option<u32>| {
        find(root_key_id)
            .map(|index| issuer_list[index].public_key)
            .ok_or(Format::UnknownPublicKey)
    })
    .map_err(|_| malformed())?;
    let issuer = find(token.root_key_id()).ok_or_else(malformed)?;

    let attach = |mut error: TokenError, token: &Biscuit| {
        error.token = Some(Box::new(token.clone()));
        error.issuer = Some(issuer);
        error
    };
    if let Some(server) = server {
        if !issuer_list[issuer]
            .server_list
            .iter()
            .any(|name| name == server)
        {
            let error = TokenError::new(UNTRUSTED_ISSUER_TEXT, RejectionClass::UntrustedIssuer);
            return Err(attach(error, &token).into());
        }
    }
    let cost = read_cost(&token).map_err(|error| attach(error, &token))?;
    check_expiry(cost.fixed_check_list(), now, resource).map_err(|error| attach(error, &token))?;
    match check_compiler_version(&token).and_then(|()| check_reserved_predicates(&token)) {
        Err(ResourceError::Token(error)) => Err(attach(error, &token).into()),
        Err(error) => Err(error),
        Ok(()) => Ok((
            VerifiedToken {
                token,
                cost: Arc::new(cost),
            },
            issuer,
        )),
    }
}

/// A `TokenError` if the authority block states `ad:ledger`, as a fact or
/// a rule's head: it would pass the presence check of every budget.
fn check_reserved_predicates(token: &Biscuit) -> Result<(), ResourceError> {
    let block_list = budget::read_block_list(token).map_err(ResourceError::Biscuit)?;
    if block_list.first().is_some_and(budget::states_ledger) {
        return Err(
            TokenError::new(RESERVED_PREDICATE_TEXT, RejectionClass::ReservedPredicate).into(),
        );
    }
    Ok(())
}

/// Whether an expiry check of a verified token fails at `now`.
pub fn is_expired(token: &VerifiedToken, now: u64) -> bool {
    check_expiry(token.cost.fixed_check_list(), now, None).is_err()
}

/// A `TokenError` if an expiry or audience check of the token fails at
/// `now`; the audience only with `resource` (without `mcp:resource`, every
/// audience check fails). Only the checks of these shapes are evaluated, in
/// an authorizer that does not load the token: a failed check of another
/// shape would not count anyway.
fn check_expiry(
    fixed_check_list: &[String],
    now: u64,
    resource: Option<&str>,
) -> Result<(), TokenError> {
    let mut fact_list = vec![projection::make_fact("time", vec![Term::Date(now)])];
    if let Some(resource) = resource {
        fact_list.push(get_resource_fact(resource));
    }
    let check_list = fixed_check_list
        .iter()
        .map(|source| Check::try_from(source.as_str()).expect("a check of a fixed shape"))
        .collect();
    let policy = Policy::try_from("allow if true").expect("fixed policy");
    let builder =
        authorization::build_authorizer_builder(fact_list, vec![policy], check_list, None);
    let result = builder
        .build_unauthenticated()
        .and_then(|mut authorizer| authorizer.authorize());
    match result {
        Err(error) => raise_if_token_error(&error, resource.is_some()),
        Ok(_) => Ok(()),
    }
}

/// A `TokenError` if the authority block names only compilers older than
/// the minimum; tokens without `ad:compiler` pass (they are denied at
/// listings and calls, which check the version too).
fn check_compiler_version(token: &Biscuit) -> Result<(), ResourceError> {
    let term_list = query_terms(token, "version($v) <- ad:compiler($v)", None)
        .map_err(ResourceError::Biscuit)?;
    let is_recent = term_list.iter().any(|term| {
        matches!(term, Term::Integer(version) if *version >= authorization::MIN_COMPILER_VERSION)
    });
    if !term_list.is_empty() && !is_recent {
        return Err(
            TokenError::new(OUTDATED_COMPILER_TEXT, RejectionClass::OutdatedCompiler).into(),
        );
    }
    Ok(())
}

/// A `TokenError` if a denial lists a failed expiry check, or (with
/// `check_audience`) a failed audience check; expiry first.
fn raise_if_token_error(error: &Token, check_audience: bool) -> Result<(), TokenError> {
    let source_list = authorization::get_failed_check_list(error);
    if source_list
        .iter()
        .any(|failed| compiler::is_expiry_check(&failed.source))
    {
        return Err(TokenError::new(EXPIRED_TEXT, RejectionClass::Expired));
    }
    if check_audience
        && source_list
            .iter()
            .any(|failed| compiler::is_resource_check(&failed.source))
    {
        return Err(TokenError::new(
            OTHER_AUDIENCE_TEXT,
            RejectionClass::OtherAudience,
        ));
    }
    Ok(())
}

/// The first terms of the facts a rule finds in the authority block and
/// the authorizer, under the time limit of an authorization.
fn query_terms(token: &Biscuit, rule: &str, server: Option<&str>) -> Result<Vec<Term>, Token> {
    let mut rule = Rule::try_from(rule)?;
    if let Some(server) = server {
        rule.set("server", server)?;
    }
    // Biscuit's default time limit (1 ms) is reached by a thread paused on a
    // busy host: the queries take the authorization's
    let mut authorizer =
        authorization::build_authorizer_builder(Vec::new(), Vec::new(), Vec::new(), None)
            .build(token)?;
    let fact_list: Vec<Fact> = authorizer.query(rule)?;
    Ok(fact_list
        .into_iter()
        .filter_map(|fact| fact.predicate.terms.into_iter().next())
        .collect())
}

/// The tools of `server` granted by the token's authority block.
pub fn get_granted_tool_set(token: &Biscuit, server: &str) -> Result<Vec<String>, Token> {
    let term_list = query_terms(
        token,
        "granted($tool) <- right({server}, $tool)",
        Some(server),
    )?;
    let mut tool_list: Vec<String> = Vec::new();
    for term in term_list {
        if let Term::Str(tool) = term {
            if !tool_list.contains(&tool) {
                tool_list.push(tool);
            }
        }
    }
    Ok(tool_list)
}

/// Whether the token may list every tool of `server`: an issuer trusted
/// with catalog access, and `catalog(server)` in the authority block.
pub fn has_catalog_access(
    token: &Biscuit,
    issuer: &TrustedIssuer,
    server: &str,
) -> Result<bool, Token> {
    if !issuer.catalog {
        return Ok(false);
    }
    let term_list = query_terms(token, "catalog_granted($server) <- catalog($server)", None)?;
    Ok(term_list
        .iter()
        .any(|term| matches!(term, Term::Str(name) if name == server)))
}

/// Whether the token may list the servers of its issuer: an issuer trusted
/// with catalog access, and `catalog_index(true)` in the authority block.
pub fn has_catalog_index_access(token: &Biscuit, issuer: &TrustedIssuer) -> Result<bool, Token> {
    if !issuer.catalog {
        return Ok(false);
    }
    let term_list = query_terms(
        token,
        "index_granted($value) <- catalog_index($value)",
        None,
    )?;
    Ok(term_list.contains(&Term::Bool(true)))
}

/// The `user` of the authority block, when it is exactly one string.
pub fn get_user(token: &Biscuit) -> Result<Option<String>, Token> {
    let term_list = query_terms(token, "subject($user) <- user($user)", None)?;
    let mut distinct: Vec<Term> = Vec::new();
    for term in term_list {
        if !distinct.contains(&term) {
            distinct.push(term);
        }
    }
    Ok(match distinct.as_slice() {
        [Term::Str(user)] => Some(user.clone()),
        _ => None,
    })
}

fn get_resource_fact(resource: &str) -> Fact {
    projection::make_fact("mcp:resource", vec![Term::Str(resource.to_owned())])
}

fn options(
    token: &VerifiedToken,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> AuthorizeOptions {
    AuthorizeOptions {
        extra_fact_list: vec![get_resource_fact(resource)],
        max_time,
        token_cost: Some(Arc::clone(&token.cost)),
        ..AuthorizeOptions::at(now)
    }
}

/// The denial of a call or listing past the processing-time budget.
fn get_cost_denial(denial: &CostDenial) -> CallDenied {
    let reason = match denial {
        CostDenial::Call => CALL_COST_REASON,
        CostDenial::Token(_) => TOO_COSTLY_TEXT,
    };
    CallDenied::new(reason, DenialCause::Cost, Vec::new())
}

/// The options of a call: those of a listing, and `ad:ledger(true)` for an
/// authorizer that keeps a budget ledger.
fn call_options(
    token: &VerifiedToken,
    resource: &str,
    has_ledger: bool,
    max_time: Option<Duration>,
    now: u64,
) -> AuthorizeOptions {
    let mut options = options(token, resource, max_time, now);
    if has_ledger {
        options.extra_fact_list.push(projection::make_fact(
            compiler::LEDGER_FACT_PREDICATE,
            vec![Term::Bool(true)],
        ));
    }
    options
}

/// Why a token does not list a tool.
enum ListingRefusal {
    /// Biscuit's denial.
    Denied(Token),
    /// The estimate past the processing-time budget.
    TooCostly(CostDenial),
}

/// The tools of `tool_list` (name and `inputSchema`, e.g. the server's
/// tools) the token allows whatever their arguments, in their order.
pub fn get_listed_tool_set(
    token: &VerifiedToken,
    server: &str,
    tool_list: &[(String, Value)],
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Vec<String>, ResourceError> {
    let granted = get_granted_tool_set(token, server).map_err(ResourceError::Biscuit)?;
    let mut listed = Vec::new();
    for (tool, schema) in tool_list {
        if granted.contains(tool)
            && authorize_listing(token, server, tool, schema, resource, max_time, now)?.is_none()
        {
            listed.push(tool.clone());
        }
    }
    Ok(listed)
}

/// Whether the token may use the server's non-tool methods: it lists at
/// least one of its tools (its audience, rights and caveat blocks decide).
pub fn may_use_passthrough(
    token: &VerifiedToken,
    server: &str,
    tool_list: &[(String, Value)],
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<bool, ResourceError> {
    Ok(!get_listed_tool_set(token, server, tool_list, resource, max_time, now)?.is_empty())
}

/// None if the token lists the tool, else why not: a token error raised, a
/// query error, Biscuit's denial or the estimate past the processing-time
/// budget.
fn authorize_listing(
    token: &VerifiedToken,
    server: &str,
    tool: &str,
    schema: &Value,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Option<ListingRefusal>, ResourceError> {
    let options = options(token, resource, max_time, now);
    match authorization::authorize_listing(token, server, tool, schema, &options) {
        Ok(_) => Ok(None),
        Err(AuthorizeError::Denied(error)) => {
            raise_if_token_error(&error, true)?;
            Ok(Some(ListingRefusal::Denied(error)))
        }
        Err(AuthorizeError::TooCostly(denial)) => Ok(Some(ListingRefusal::TooCostly(denial))),
        Err(AuthorizeError::Facts(FactError::Schema(error))) => Err(ResourceError::Schema(error)),
        Err(AuthorizeError::Facts(_)) => unreachable!("a listing projects no argument"),
    }
}

/// Whether a check source is a binding check with an alternative for the
/// called tool.
fn is_binding_of(source: &str, server: &str, tool: &str) -> bool {
    decompiler::recognize_check(source, &[]).is_some_and(|recognized| {
        recognized.kind == CheckKind::SchemaBinding && names_tool(&recognized, server, tool)
    })
}

fn names_tool(recognized: &decompiler::RecognizedCheck, server: &str, tool: &str) -> bool {
    recognized
        .binding_list
        .as_ref()
        .is_some_and(|binding_list| {
            binding_list
                .iter()
                .any(|(binding_server, binding_tool, _)| {
                    binding_server == server && binding_tool == tool
                })
        })
}

/// None if the token lists the tool, else the denial of a call of it: an
/// unknown tool (no reason; with the failed checks of the listing
/// question), a changed schema when the only failed checks are binding
/// checks naming the tool (the holder learns it, to get a new token), the
/// time limit, or the estimate past the processing-time budget.
pub fn get_listing_denial(
    token: &VerifiedToken,
    server: &str,
    tool: &str,
    schema: &Value,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Option<CallDenied>, ResourceError> {
    let granted = get_granted_tool_set(token, server).map_err(ResourceError::Biscuit)?;
    if !granted.iter().any(|name| name == tool) {
        return Ok(Some(CallDenied::new(
            "",
            DenialCause::UnknownTool,
            Vec::new(),
        )));
    }
    let error = match authorize_listing(token, server, tool, schema, resource, max_time, now)? {
        None => return Ok(None),
        Some(ListingRefusal::TooCostly(denial)) => return Ok(Some(get_cost_denial(&denial))),
        Some(ListingRefusal::Denied(error)) => error,
    };
    if authorization::is_limit_error(&error) {
        return Ok(Some(CallDenied::new(
            LIMIT_REASON,
            DenialCause::Limit,
            Vec::new(),
        )));
    }

    let source_list = authorization::get_failed_check_list(&error);
    let is_drift = !source_list.is_empty()
        && source_list
            .iter()
            .all(|failed| is_binding_of(&failed.source, server, tool));
    let empty = Value::Object(Vec::new());
    let denied = get_call_denial(&error, server, tool, &empty, schema);
    Ok(Some(if is_drift {
        CallDenied::new(
            denied.reason,
            DenialCause::SchemaChanged,
            denied.failed_check_list,
        )
    } else {
        CallDenied::new("", DenialCause::UnknownTool, denied.failed_check_list)
    }))
}

/// Whether the token lists a tool, before a call of it is authorized; a
/// `ResourceError::Denied` (`SchemaChanged`) when only binding checks naming
/// the tool hide it.
pub fn is_tool_listed(
    token: &VerifiedToken,
    server: &str,
    tool: &str,
    schema: &Value,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<bool, ResourceError> {
    match get_listing_denial(token, server, tool, schema, resource, max_time, now)? {
        None => Ok(true),
        Some(denied) if denied.cause == DenialCause::SchemaChanged => {
            Err(ResourceError::Denied(denied))
        }
        Some(_) => Ok(false),
    }
}

/// The whole decision on one `tools/call`: whether the token lists the
/// tool (`schema` None: the server has no such tool), then
/// `authorize_call`. Bindings that run the deployment's own validation in
/// between call the two steps themselves. An allowed decision carries the
/// budget entries to spend before the call runs.
#[allow(clippy::too_many_arguments)]
pub fn decide_call(
    token: &VerifiedToken,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: Option<&Value>,
    resource: &str,
    has_ledger: bool,
    max_time: Option<Duration>,
    now: u64,
) -> Result<CallDecision, ResourceError> {
    let Some(schema) = schema else {
        return Ok(CallDecision {
            cause: Some(DenialCause::UnknownTool),
            ..CallDecision::default()
        });
    };
    if let Some(denied) = get_listing_denial(token, server, tool, schema, resource, max_time, now)?
    {
        return Ok(CallDecision::from_denial(denied));
    }

    match authorize_call(
        token, server, tool, arguments, schema, resource, has_ledger, max_time, now,
    ) {
        Ok(budget_entry_list) => Ok(CallDecision {
            budget_entry_list,
            ..CallDecision::default()
        }),
        Err(ResourceError::Denied(denied)) => Ok(CallDecision::from_denial(denied)),
        Err(error) => Err(error),
    }
}

/// Authorizes one `tools/call` against a verified token; a
/// `ResourceError::Denied` carries the reason for the agent. With a ledger
/// (`has_ledger`), returns the budget entries the allowed call spends; a
/// negative or null budgeted argument, or a declaration that cannot be
/// read, is a denial.
#[allow(clippy::too_many_arguments)]
pub fn authorize_call(
    token: &VerifiedToken,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    resource: &str,
    has_ledger: bool,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Vec<BudgetEntry>, ResourceError> {
    let options = call_options(token, resource, has_ledger, max_time, now);
    match authorization::authorize_call(token, server, tool, arguments, schema, &options) {
        Ok(_) if !has_ledger => Ok(Vec::new()),
        Ok(_) => match budget::get_entry_list(token, server, tool, arguments, schema, now) {
            Ok(Ok(entry_list)) => Ok(entry_list),
            Ok(Err(error)) => Err(get_budget_error_denial(&error, tool).into()),
            Err(error) => Err(ResourceError::Biscuit(error)),
        },
        Err(AuthorizeError::Denied(error)) => {
            raise_if_token_error(&error, true)?;
            Err(get_call_denial(&error, server, tool, arguments, schema).into())
        }
        Err(AuthorizeError::TooCostly(denial)) => Err(get_cost_denial(&denial).into()),
        Err(AuthorizeError::Facts(FactError::Projection(error))) => {
            Err(get_projection_denial(&error).into())
        }
        Err(AuthorizeError::Facts(FactError::InvalidRequest(error))) => {
            Err(ResourceError::InvalidRequest(error))
        }
        Err(AuthorizeError::Facts(FactError::Schema(error))) => Err(ResourceError::Schema(error)),
    }
}

/// The denial of a call the budget step refuses before the ledger: a
/// negative amount, an unreadable declaration (`Budget`), or a `null`
/// amount (`EvaluationError`, as a check meeting `null`).
pub fn get_budget_error_denial(error: &BudgetError, tool: &str) -> CallDenied {
    let cause = match error {
        BudgetError::Null(_) => DenialCause::EvaluationError,
        _ => DenialCause::Budget,
    };
    let path = match error {
        BudgetError::Negative(path) | BudgetError::Null(path) => Some(path.clone()),
        BudgetError::Unreadable(_) => None,
    };
    CallDenied {
        path,
        ..CallDenied::new(budget::get_error_reason(error, tool), cause, Vec::new())
    }
}

/// The denial of a call the ledger refused: `entry` would pass its limit,
/// `spent` its total before the call.
pub fn get_budget_denial(entry: &BudgetEntry, spent: i64) -> CallDenied {
    CallDenied {
        path: entry.path.clone(),
        ..CallDenied::new(
            budget::get_exhausted_reason(entry, spent),
            DenialCause::Budget,
            Vec::new(),
        )
    }
}

/// The denial of a call whose budgets could not be spent: the ledger is
/// unavailable.
pub fn get_ledger_unavailable_denial() -> CallDenied {
    CallDenied::new(
        budget::LEDGER_UNAVAILABLE_REASON,
        DenialCause::LedgerUnavailable,
        Vec::new(),
    )
}

/// The denial of a call with an unprojectable argument.
pub fn get_projection_denial(error: &ProjectionError) -> CallDenied {
    CallDenied {
        code: Some(error.code),
        path: error.path.clone(),
        ..CallDenied::new(
            get_projection_reason(error),
            DenialCause::Unprojectable,
            Vec::new(),
        )
    }
}

/// The reason for the agent of a call with an unprojectable argument: one
/// fixed text per code, naming its path.
pub fn get_projection_reason(error: &ProjectionError) -> String {
    let path = format_path(error.path.as_deref().unwrap_or_default());
    match error.code {
        ProjectionCode::WrongType => format!(
            "argument rejected: `{path}` must be of type {}, as the tool's schema says",
            error.type_list.join(" or ")
        ),
        ProjectionCode::TooPrecise => {
            format!("argument rejected: `{path}` has more than 6 decimals")
        }
        ProjectionCode::OutOfRange => format!(
            "argument rejected: `{path}` is out of the range the token's checks can compare"
        ),
        ProjectionCode::InvalidDateTime => format!(
            "argument rejected: `{path}` must be an RFC 3339 date-time with an offset, e.g. \
             2026-01-01T12:00:00Z"
        ),
    }
}

/// The reason for the agent of a denied call (`authorization::authorize_call`
/// with its default authorizer checks).
pub fn get_denial_reason(
    error: &Token,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
) -> String {
    get_call_denial(error, server, tool, arguments, schema).reason
}

/// The failed checks of a denial (by `authorization::authorize_call` or
/// `authorize_listing`), read back, in the order Biscuit reports them.
pub fn get_failed_check_list(
    error: &Token,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
) -> Vec<FailedCheck> {
    let detail_list = authorization::get_failed_check_list(error);
    let schema_list = [ToolSchema {
        server: server.to_owned(),
        tool: tool.to_owned(),
        schema: schema.clone(),
    }];
    let drifted_origin_list: Vec<Origin> = detail_list
        .iter()
        .filter(|failed| is_binding_of(&failed.source, server, tool))
        .map(|failed| failed.origin)
        .collect();
    let is_granted = authorization::is_allow_policy_matched(error);
    detail_list
        .iter()
        .map(|failed| {
            let is_drifted = drifted_origin_list.contains(&failed.origin);
            let (check_type, path, mut message) = describe_failed_check(
                &failed.source,
                &schema_list,
                arguments,
                server,
                tool,
                is_granted,
                is_drifted,
            );
            // compiled against another schema: read in the wrong units
            if is_drifted && !NON_ARGUMENT_TYPE_LIST.contains(&check_type.as_str()) {
                message = None;
            }
            FailedCheck {
                origin: failed.origin,
                check_type,
                path,
                message,
            }
        })
        .collect()
}

fn get_call_denial(
    error: &Token,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
) -> CallDenied {
    CallDenied {
        detail: Some(error.to_string()),
        ..read_call_denial(error, server, tool, arguments, schema)
    }
}

fn read_call_denial(
    error: &Token,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
) -> CallDenied {
    if authorization::is_limit_error(error) {
        return CallDenied::new(LIMIT_REASON, DenialCause::Limit, Vec::new());
    }
    if authorization::is_type_error(error) {
        return CallDenied::new(TYPE_ERROR_REASON, DenialCause::EvaluationError, Vec::new());
    }
    let failed_check_list = get_failed_check_list(error, server, tool, arguments, schema);
    let mut message_list: Vec<String> = Vec::new();
    for failed in &failed_check_list {
        let Some(message) = &failed.message else {
            continue;
        };
        let message = format!("{}: {message}", origin_text(failed.origin));
        if !message_list.contains(&message) {
            message_list.push(message);
        }
    }

    if message_list.is_empty() {
        return CallDenied::new(
            format!("the token does not grant the tool {}", quote_text(tool)),
            DenialCause::NoRight,
            failed_check_list,
        );
    }
    CallDenied::new(
        join_messages(&message_list),
        DenialCause::Checks,
        failed_check_list,
    )
}

/// Where a failed check comes from, as a reason names it.
pub(crate) fn origin_text(origin: Origin) -> String {
    match origin {
        Origin::Authorizer => "server".to_owned(),
        Origin::Block(0) => "issuer grant".to_owned(),
        Origin::Block(index) => format!("attenuation block {index}"),
    }
}

/// The argument at a path, None when absent.
fn get_argument_value<'a>(arguments: &'a Value, path: &[PathStep]) -> Option<&'a Value> {
    let mut value = arguments;
    for step in path {
        value = match (step, value) {
            (PathStep::Key(key), Value::Object(members)) => get_member(members, key)?,
            (PathStep::Index(index), Value::Array(item_list)) => {
                item_list.get(usize::try_from(*index).ok()?)?
            }
            _ => return None,
        };
    }
    Some(value)
}

/// The type, path and message (without its origin) of one failed check.
fn describe_failed_check(
    source: &str,
    schema_list: &[ToolSchema],
    arguments: &Value,
    server: &str,
    tool: &str,
    is_granted: bool,
    is_drifted: bool,
) -> (String, Option<Vec<PathStep>>, Option<String>) {
    let other = || format!("this check failed: {}", quote_text(source));
    // a block compiled against another schema cannot round-trip on this one
    let recognized = if is_drifted {
        decompiler::recognize_check_as_written(source, schema_list)
    } else {
        decompiler::recognize_check(source, schema_list)
    };
    let Some(recognized) = recognized else {
        return (OTHER_CHECK.to_owned(), None, Some(other()));
    };
    match recognized.kind {
        CheckKind::Constraint => {
            let constraint = recognized.constraint.as_ref().expect("constraint check");
            let path = recognized.path.clone().expect("constraint path");
            let value = get_argument_value(arguments, &path);
            let message = messages::explain_violation(constraint, value);
            (constraint.type_name().to_owned(), Some(path), Some(message))
        }
        CheckKind::RequiredArray | CheckKind::RequiredArgument => {
            let path = recognized.path.clone().expect("required argument path");
            let message = format!(
                "`{}` is missing; this token requires it",
                format_path(&path)
            );
            (
                recognized.kind.as_str().to_owned(),
                Some(path),
                Some(message),
            )
        }
        CheckKind::Ledger => {
            let tool = recognized.tool.as_deref().unwrap_or(tool);
            let message = LEDGER_MESSAGE.replace("{tool}", &quote_text(tool));
            (CheckKind::Ledger.as_str().to_owned(), None, Some(message))
        }
        CheckKind::SchemaBinding => {
            let kind = CheckKind::SchemaBinding.as_str().to_owned();
            if names_tool(&recognized, server, tool) {
                let message = SCHEMA_CHANGED_MESSAGE.replace("{tool}", &quote_text(tool));
                return (kind, None, Some(message));
            }
            // without a right, the reason is that the token does not grant it
            if !is_granted {
                return (kind, None, None);
            }
            let tool_list: Vec<&str> = recognized
                .binding_list
                .iter()
                .flatten()
                .map(|(_, binding_tool, _)| binding_tool.as_str())
                .collect();
            let message = OTHER_TOOLS_MESSAGE.replace("{tools}", &quote_text_list(&tool_list));
            (kind, None, Some(message))
        }
        // an expiry or audience check: authorize_call raises a token error
        // before any reason
        kind => {
            let message = match kind {
                CheckKind::Compiler => COMPILER_MESSAGE.to_owned(),
                CheckKind::Projection => PROJECTION_MESSAGE.to_owned(),
                _ => other(),
            };
            (kind.as_str().to_owned(), None, Some(message))
        }
    }
}

/// Joins messages by line feeds within `REASON_LENGTH` characters,
/// counting the ones left out.
fn join_messages(message_list: &[String]) -> String {
    let length = |text: &str| text.chars().count();
    // room for "(and N more)" after the first message, when others follow
    let mut first_length = REASON_LENGTH;
    if message_list.len() > 1 {
        first_length -= length(&format!("\n(and {} more)", message_list.len() - 1));
    }
    let mut text = message_list[0].clone();
    if length(&text) > first_length {
        text = text.chars().take(first_length - 3).collect::<String>() + "...";
    }
    for (index, message) in message_list.iter().enumerate().skip(1) {
        let remaining_count = message_list.len() - index;
        let more = if remaining_count > 1 {
            format!("\n(and {} more)", remaining_count - 1)
        } else {
            String::new()
        };
        if length(&text) + 1 + length(message) + length(&more) > REASON_LENGTH {
            return format!("{text}\n(and {remaining_count} more)");
        }
        text.push('\n');
        text.push_str(message);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class_of(header_list: &[&str]) -> Option<Option<RejectionClass>> {
        match verify_authorization(header_list, &[], None, None, 0) {
            Err(ResourceError::Token(error)) => Some(error.rejection_class),
            _ => None,
        }
    }

    #[test]
    fn headers_need_one_bearer_token() {
        assert_eq!(class_of(&[]), Some(None));
        let malformed = Some(Some(RejectionClass::MalformedOrUntrusted));
        assert_eq!(class_of(&["Bearer a", "Bearer b"]), malformed);
        assert_eq!(class_of(&["Basic abc"]), malformed);
        assert_eq!(class_of(&["Bearer \u{1f} "]), malformed);
        // a known scheme in any case, then a token that does not decode
        assert_eq!(class_of(&[" BEARER abc\u{1c}"]), malformed);
    }

    #[test]
    fn reasons_are_cut_and_count_what_is_left_out() {
        let long = "x".repeat(400);
        let text = join_messages(std::slice::from_ref(&long));
        assert_eq!(text.chars().count(), REASON_LENGTH);
        assert!(text.ends_with("..."));

        let message_list = vec![long, "second".to_owned(), "third".to_owned()];
        let text = join_messages(&message_list);
        assert!(text.ends_with("...\n(and 2 more)"));
        assert_eq!(text.chars().count(), REASON_LENGTH);

        let message_list: Vec<String> = (0..40).map(|index| format!("message {index}")).collect();
        let text = join_messages(&message_list);
        assert!(text.chars().count() <= REASON_LENGTH);
        assert!(text.starts_with("message 0\nmessage 1\n"));
        assert!(text.contains("more)"));
    }
}
