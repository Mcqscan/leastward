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
//! - Size and shape: Biscuit reads the token under
//!   `get_deserialization_limits`. A token past `compression::MAX_TOKEN_BYTES`
//!   in either form is malformed. A token of more blocks than the
//!   deployment's limit (`DEFAULT_MAX_TOKEN_BLOCKS` unless it sets another)
//!   is `TooCostly` before any signature is verified, without its token or
//!   issuer: the holder of any token can append blocks, each one more
//!   signature to verify. A token holding a rule in any block, or an
//!   expression longer than `MAX_EXPRESSION_OPS`, or more than
//!   `MAX_TOKEN_SYMBOLS` symbols summed over its blocks, is rejected as
//!   `TooCostly`, right after the issuer checks, before any authorizer is
//!   built on it.
//! - Expiry: a token is expired when an authorization fails on a check
//!   `compiler::is_expiry_check` recognizes, in any block. Verification
//!   evaluates only the token's checks of the expiry and audience shapes,
//!   with `time(now)` (and `mcp:resource(uri)` when given) and `allow if
//!   true`, not the whole token (the checks of every block, in block order,
//!   from `Authorizer::dump` of an authorizer built on the token and never
//!   run; only those no larger than these shapes are printed); listings and
//!   calls check again. The verified token carries the earliest date of
//!   these expiry checks and its decompressed size, for callers that keep
//!   verified tokens. A failed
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
//!   error kind, never from its text. The step limit and Biscuit's other
//!   deterministic limits refuse the token (`TooCostly`) when the listing
//!   question or a query of the token reaches them, and the call (`Cost`)
//!   when only its authorization does. The time limit depends on the
//!   host's load: a call stopped at it is a `Limit` decision answered as a
//!   transient server error, a listing or a query `ResourceError::Busy`.
//! - Budgets: an authorizer keeping a budget ledger says so (`has_ledger`:
//!   `lw:ledger(true)` among its facts), and an allowed call then carries
//!   the entries it spends (`budget::get_entry_list`, from the authorizer
//!   that allowed it); the binding spends
//!   them and writes an exhausted budget's refusal with
//!   `get_budget_denial`. Without a ledger, a budgeted tool's presence
//!   check fails and the call is refused.
//! - Recognized blocks: after the compiler version, verification rejects a
//!   token holding a block that is not compiler output
//!   (`decompiler::read_blocks`, `UnrecognizedLwBlock`). What such a block
//!   costs to evaluate has no bound the profile can state, and an authority
//!   block of recognized statements states no fact only the authorizer
//!   states. Authorization itself stays defined on any token.
//! - Cost: a verified token carries its pattern checks (`VerifiedToken`),
//!   and a call whose values make them cost more than
//!   `cost::MAX_AUTHORIZATION_COST` is denied (`DenialCause::Cost`) before
//!   the authorizer is built. A token not verified here has its pattern
//!   checks read at each call.

use std::time::Duration;

use biscuit_auth::builder::{self, AuthorizerBuilder, Check, Convert, Fact, Policy, Rule, Term};
use biscuit_auth::datalog::SymbolTable;
use biscuit_auth::error::{BlockLimit, Format, Token, TokenLimit};
use biscuit_auth::{Biscuit, DeserializationLimits, PublicKey};

use crate::authorization::{self, AuthorizeError, AuthorizeOptions, Origin};
use crate::budget::{self, BudgetEntry, BudgetError};
use crate::canonical::CanonicalJsonError;
use crate::compiler::{self, ToolSchema};
use crate::compression;
use crate::cost;
use crate::decompiler::{self, BlockReading, CheckKind, PatternCheck};
use crate::errors::{InvalidRequestError, ProjectionCode, ProjectionError};
use crate::json::{get_member, Value};
use crate::messages::{self, format_path, quote_text, quote_text_list};
use crate::projection::{self, FactError};
use crate::schema::PathStep;

/// The longest reason given to the agent, in characters.
pub const REASON_LENGTH: usize = 300;
/// The most operations an expression of a token may hold, closure bodies
/// included (section 7.5); the compiler writes at most 23.
pub const MAX_EXPRESSION_OPS: usize = 128;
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
/// Why a token holding a block that is not compiler output is rejected;
/// `{block}` is the block's index.
pub const UNRECOGNIZED_BLOCK_TEXT: &str = "token block {block} was not written by a Leastward \
                                           compiler; get a new token";
/// The most blocks a token may hold, the authority block included, unless
/// the deployment sets another limit (section 7.5): an issued token holds
/// two, and each attenuation adds one. Biscuit verifies one signature per
/// block, so the limit bounds the work of verification.
pub const DEFAULT_MAX_TOKEN_BLOCKS: usize = 32;
/// The most symbols a token may hold, summed over its blocks: building an
/// authorizer interns them in time quadratic in their number (section 7.5).
/// A grant of 2048 tools holds about 2,100.
pub const MAX_TOKEN_SYMBOLS: usize = 4096;
/// Why a token of too many blocks, or holding a rule, an expression longer
/// than `MAX_EXPRESSION_OPS` or more than `MAX_TOKEN_SYMBOLS` symbols, is
/// rejected.
pub const TOO_COSTLY_TEXT: &str = "the token's checks are too costly to evaluate; the token \
                                   cannot be used";
/// The reason of a call whose values make the token's pattern checks cost
/// more than `cost::MAX_AUTHORIZATION_COST`.
pub const COST_REASON: &str = "the call is too large for the token's checks; send fewer items \
                               per call";
/// The reason of a call stopped at the authorizer's time limit: the host
/// is busy, the call may pass later.
pub const LIMIT_REASON: &str = "the server is too busy to authorize this call; try again later";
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
    UnrecognizedLwBlock,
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
            RejectionClass::UnrecognizedLwBlock => "unrecognized_lw_block",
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
    Budget,
    LedgerUnavailable,
    Cost,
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
            DenialCause::Budget => "budget",
            DenialCause::LedgerUnavailable => "ledger_unavailable",
            DenialCause::Cost => "cost",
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

/// A token that passed `verify_token`.
#[derive(Clone, Debug)]
pub struct VerifiedToken {
    pub token: Biscuit,
    /// The index of its issuer in the trusted issuers.
    pub issuer: usize,
    /// Its pattern checks, in block order, for the cost of a call.
    pub pattern_check_list: Vec<PatternCheck>,
    /// The earliest date of its expiry checks, in any block, as a Datalog
    /// date: the token is expired once the time passes it. None when it has
    /// no expiry check; the time of verification when its checks could not
    /// be read (an authorization reports why).
    pub expires_at: Option<u64>,
    /// The length of its serialized form, decompressed, in bytes.
    pub size: usize,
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
    fn new(message: impl Into<String>, rejection_class: RejectionClass) -> Self {
        TokenError {
            message: message.into(),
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
    /// A query of the token failed.
    Biscuit(Token),
    /// A listing or a query of the token stopped at the authorizer's time
    /// limit: the host is busy (`LIMIT_REASON`).
    Busy,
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
    max_blocks: Option<usize>,
) -> Result<VerifiedToken, ResourceError> {
    let text = get_bearer_text(authorization_list)?;
    verify_token(text, issuer_list, server, resource, now, max_blocks)
}

/// The token's text of a request's `Authorization` headers, spaces around
/// it trimmed: there must be exactly one header, `Bearer <token>`. A
/// `TokenError` without a class when there is no header at all.
pub fn get_bearer_text<'a>(authorization_list: &[&'a str]) -> Result<&'a str, TokenError> {
    let header = match authorization_list {
        [] => {
            return Err(TokenError {
                rejection_class: None,
                ..TokenError::new(
                    "no Authorization header",
                    RejectionClass::MalformedOrUntrusted,
                )
            })
        }
        [header] => header.trim_matches(is_python_space),
        _ => {
            return Err(TokenError::new(
                "expected exactly one Authorization header",
                RejectionClass::MalformedOrUntrusted,
            ))
        }
    };
    let (scheme, text) = header.split_once(' ').unwrap_or((header, ""));
    let text = text.trim_matches(is_python_space);
    if scheme.to_lowercase() != "bearer" || text.is_empty() {
        return Err(TokenError::new(
            "expected a Bearer token",
            RejectionClass::MalformedOrUntrusted,
        ));
    }
    Ok(text)
}

/// Verifies a token's text and checks that its issuer may grant the server.
///
/// `server` None skips the issuer trust check and `resource` None the
/// audience check, for requests not aimed at one server or endpoint; `now`
/// is the time of the expiry check, as a Datalog date; `max_blocks` the
/// most blocks the token may hold, None for `DEFAULT_MAX_TOKEN_BLOCKS`
/// (a token past it is `TooCostly`, read before its signature, without
/// its token or issuer). Returns the token,
/// the index of its issuer and its pattern checks; a
/// `ResourceError::Token`, or `ResourceError::Biscuit` when the token's
/// blocks cannot be read or the query of the compiler version fails or the
/// authority block cannot be printed.
pub fn verify_token(
    text: &str,
    issuer_list: &[TrustedIssuer],
    server: Option<&str>,
    resource: Option<&str>,
    now: u64,
    max_blocks: Option<usize>,
) -> Result<VerifiedToken, ResourceError> {
    let malformed = || TokenError::new(MALFORMED_TEXT, RejectionClass::MalformedOrUntrusted);
    let max_blocks = max_blocks.unwrap_or(DEFAULT_MAX_TOKEN_BLOCKS);
    let find = |root_key_id: Option<u32>| {
        issuer_list
            .iter()
            .position(|issuer| issuer.root_key_id == root_key_id)
    };
    let data = compression::decompress_token(text.trim_matches(is_python_space))
        .map_err(|_| malformed())?;
    let read = |limits: &DeserializationLimits| {
        Biscuit::from_with_limits(
            &data,
            |root_key_id: Option<u32>| {
                find(root_key_id)
                    .map(|index| issuer_list[index].public_key)
                    .ok_or(Format::UnknownPublicKey)
            },
            limits,
        )
    };
    // the block count is read before any signature is verified; a token past
    // a block limit is read again without the block limits, for the issuer
    // checks that come first and for the audit event
    let (token, mut is_too_costly) = match read(&get_deserialization_limits(max_blocks)) {
        Ok(token) => (token, false),
        Err(Token::Format(Format::TokenLimit(TokenLimit::TooManyBlocks))) => {
            return Err(TokenError::new(TOO_COSTLY_TEXT, RejectionClass::TooCostly).into());
        }
        Err(Token::Format(Format::BlockLimit {
            limit: BlockLimit::TooManyOps | BlockLimit::TooManyRules,
            ..
        })) => {
            let mut limits = DeserializationLimits::allow_everything();
            limits.max_token_size = compression::MAX_TOKEN_BYTES;
            limits.max_blocks = max_blocks;
            (read(&limits).map_err(|_| malformed())?, true)
        }
        Err(_) => return Err(malformed().into()),
    };
    is_too_costly = is_too_costly || count_symbols(&token)? > MAX_TOKEN_SYMBOLS;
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

    if is_too_costly {
        let error = TokenError::new(TOO_COSTLY_TEXT, RejectionClass::TooCostly);
        return Err(attach(error, &token).into());
    }

    let expires_at = check_expiry(&token, now, resource).map_err(|error| attach(error, &token))?;
    match check_compiler_version(&token).and_then(|()| read_recognized_blocks(&token)) {
        Err(ResourceError::Token(error)) => Err(attach(error, &token).into()),
        Err(error) => Err(error),
        Ok(pattern_check_list) => Ok(VerifiedToken {
            token,
            issuer,
            pattern_check_list,
            expires_at,
            size: data.len(),
        }),
    }
}

/// Biscuit's limits for reading a token (section 7.5): at most
/// `compression::MAX_TOKEN_BYTES` serialized bytes, at most `max_blocks`
/// blocks (checked before any signature), no rule, and at most
/// `MAX_EXPRESSION_OPS` operations in an expression of any block (a closure
/// one, plus those of its body); nothing else limited.
pub fn get_deserialization_limits(max_blocks: usize) -> DeserializationLimits {
    let mut limits = DeserializationLimits::allow_everything();
    limits.max_token_size = compression::MAX_TOKEN_BYTES;
    limits.max_blocks = max_blocks;
    for block_limits in [&mut limits.authority, &mut limits.attenuations] {
        block_limits.max_ops_per_expression = MAX_EXPRESSION_OPS;
        block_limits.max_rules = 0;
    }
    limits
}

/// The number of symbols of `token`, summed over its blocks.
fn count_symbols(token: &Biscuit) -> Result<usize, ResourceError> {
    (0..token.block_count()).try_fold(0, |count, index| {
        let symbol_list = token.block_symbols(index).map_err(ResourceError::Biscuit)?;
        Ok(count + symbol_list.len())
    })
}

/// The pattern checks of `token`, or a `TokenError` if a block is not
/// compiler output (`decompiler::read_blocks`).
fn read_recognized_blocks(token: &Biscuit) -> Result<Vec<PatternCheck>, ResourceError> {
    match decompiler::read_blocks(token).map_err(ResourceError::Biscuit)? {
        BlockReading::Unrecognized(index) => {
            let message = UNRECOGNIZED_BLOCK_TEXT.replace("{block}", &index.to_string());
            Err(TokenError::new(message, RejectionClass::UnrecognizedLwBlock).into())
        }
        BlockReading::Recognized(pattern_check_list) => Ok(pattern_check_list),
    }
}

/// Whether an expiry check of a verified token fails at `now`.
pub fn is_expired(token: &Biscuit, now: u64) -> bool {
    check_expiry(token, now, None).is_err()
}

/// A `TokenError` if an expiry or audience check of the token fails at
/// `now`; the audience only with `resource` (without `mcp:resource`, every
/// audience check fails). Only the checks of these shapes are evaluated, in
/// an authorizer that does not load the token: a failed check of another
/// shape would not count anyway, and the token's other checks can be
/// costly. Returns the earliest date of the expiry checks, None without
/// one, `now` when the checks cannot be read (an authorization reports
/// why).
fn check_expiry(
    token: &Biscuit,
    now: u64,
    resource: Option<&str>,
) -> Result<Option<u64>, TokenError> {
    let mut fact_list = vec![projection::make_fact("time", vec![Term::Date(now)])];
    if let Some(resource) = resource {
        fact_list.push(get_resource_fact(resource));
    }
    let mut expires_at = Some(now);
    let result = get_fixed_check_list(token).and_then(|(check_list, earliest)| {
        expires_at = earliest;
        let policy = Policy::try_from("allow if true").expect("fixed policy");
        authorization::build_authorizer_builder(fact_list, vec![policy], check_list, None)
            .build_unauthenticated()
            .and_then(|mut authorizer| authorizer.authorize())
    });
    match result {
        Err(error) => raise_if_token_error(&error, resource.is_some()).map(|()| expires_at),
        Ok(_) => Ok(expires_at),
    }
}

/// The operations of an expression of a builder check, as section 7.5
/// counts them.
fn count_operations(op_list: &[builder::Op]) -> usize {
    op_list
        .iter()
        .map(|op| match op {
            builder::Op::Closure(_, body) => 1 + count_operations(body),
            _ => 1,
        })
        .sum()
}

/// Whether a check is no larger than the expiry and audience checks the
/// compiler writes: one query of one predicate and at most one expression
/// of three operations.
fn is_small_check(check: &Check) -> bool {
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

/// The token's checks of the expiry and audience shapes (section 6.4), in
/// block order, read without evaluating them: `Authorizer::dump` of an
/// authorizer built on the token, never run, returns the checks of every
/// block in block order (an authorizer without checks of its own).
///
/// Checks are printed with a symbol table's rendering, which writes an
/// expression it cannot render as text; the builder's `Display` panics.
/// Also returns the earliest date of the expiry checks, read from their
/// terms.
fn get_fixed_check_list(token: &Biscuit) -> Result<(Vec<Check>, Option<u64>), Token> {
    let (_, _, check_list, _) = AuthorizerBuilder::new().build(token)?.dump();
    let mut symbols = SymbolTable::new();
    let mut fixed_check_list = Vec::new();
    let mut expires_at: Option<u64> = None;
    for check in check_list {
        // a larger check cannot have the expiry or audience shape, so it is
        // skipped before printing
        if !is_small_check(&check) {
            continue;
        }

        let converted = check.convert(&mut symbols);
        let source = symbols.print_check(&converted);
        if compiler::is_expiry_check(&source) {
            if let Some(date) = get_check_date(&check) {
                expires_at = Some(expires_at.map_or(date, |earliest| earliest.min(date)));
            }
            fixed_check_list.push(check);
        } else if compiler::is_resource_check(&source) {
            fixed_check_list.push(check);
        }
    }
    Ok((fixed_check_list, expires_at))
}

/// The date of a check of the expiry shape, `check if time($t), $t <= <date>`.
fn get_check_date(check: &Check) -> Option<u64> {
    check
        .queries
        .iter()
        .flat_map(|query| &query.expressions)
        .flat_map(|expression| &expression.ops)
        .find_map(|op| match op {
            builder::Op::Value(Term::Date(date)) => Some(*date),
            _ => None,
        })
}

/// A `TokenError` if the authority block names only compilers older than
/// the minimum; tokens without `lw:compiler` pass (they are denied at
/// listings and calls, which check the version too).
fn check_compiler_version(token: &Biscuit) -> Result<(), ResourceError> {
    let term_list =
        query_terms(token, "version($v) <- lw:compiler($v)", None).map_err(get_limit_error)?;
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

/// The error of a listing or of a query of the token stopped at a run
/// limit: `Busy` at the time limit, a too costly token at another limit
/// (the step limit), else the error itself.
fn get_limit_error(error: Token) -> ResourceError {
    if authorization::is_timeout(&error) {
        ResourceError::Busy
    } else if authorization::is_limit_error(&error) {
        TokenError::new(TOO_COSTLY_TEXT, RejectionClass::TooCostly).into()
    } else {
        ResourceError::Biscuit(error)
    }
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

fn options(resource: &str, max_time: Option<Duration>, now: u64) -> AuthorizeOptions {
    AuthorizeOptions {
        extra_fact_list: vec![get_resource_fact(resource)],
        max_time,
        ..AuthorizeOptions::at(now)
    }
}

/// The options of a call: those of a listing, and `lw:ledger(true)` for an
/// authorizer that keeps a budget ledger.
fn call_options(
    resource: &str,
    has_ledger: bool,
    max_time: Option<Duration>,
    now: u64,
) -> AuthorizeOptions {
    let mut options = options(resource, max_time, now);
    if has_ledger {
        options.extra_fact_list.push(projection::make_fact(
            compiler::LEDGER_FACT_PREDICATE,
            vec![Term::Bool(true)],
        ));
    }
    options
}

/// The tools of `tool_list` (name and `inputSchema`, e.g. the server's
/// tools) the token allows whatever their arguments, in their order.
pub fn get_listed_tool_set(
    token: &Biscuit,
    server: &str,
    tool_list: &[(String, Value)],
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Vec<String>, ResourceError> {
    let granted = get_granted_tool_set(token, server).map_err(get_limit_error)?;
    let mut listed = Vec::new();
    for (tool, schema) in tool_list {
        if !granted.contains(tool) {
            continue;
        }

        match authorize_listing(token, server, tool, schema, resource, max_time, now)? {
            None => listed.push(tool.clone()),
            Some(error) if authorization::is_timeout(&error) => return Err(ResourceError::Busy),
            Some(_) => {}
        }
    }
    Ok(listed)
}

/// Whether the token may use the server's non-tool methods: it lists at
/// least one of its tools (its audience, rights and caveat blocks decide).
pub fn may_use_passthrough(
    token: &Biscuit,
    server: &str,
    tool_list: &[(String, Value)],
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<bool, ResourceError> {
    Ok(!get_listed_tool_set(token, server, tool_list, resource, max_time, now)?.is_empty())
}

/// None if the token lists the tool, else the denial: a token error raised
/// (a too costly token at the step limit), a query error, or Biscuit's
/// denial (the time limit included).
fn authorize_listing(
    token: &Biscuit,
    server: &str,
    tool: &str,
    schema: &Value,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Option<Token>, ResourceError> {
    let options = options(resource, max_time, now);
    match authorization::authorize_listing(token, server, tool, schema, &options) {
        Ok(_) => Ok(None),
        Err(AuthorizeError::Denied(error)) => {
            raise_if_token_error(&error, true)?;
            if authorization::is_limit_error(&error) && !authorization::is_timeout(&error) {
                return Err(get_limit_error(error));
            }
            Ok(Some(error))
        }
        Err(AuthorizeError::Facts(FactError::Schema(error))) => Err(ResourceError::Schema(error)),
        Err(AuthorizeError::Facts(_)) => unreachable!("a listing projects no argument"),
    }
}

/// Whether a check source is a binding check with an alternative for the
/// called tool.
fn is_binding_of(source: &str, server: &str, tool: &str) -> bool {
    // a check is never a declaration: the block index does not matter
    decompiler::recognize_check(source, &[], 0).is_some_and(|recognized| {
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
/// checks naming the tool (the holder learns it, to get a new token), or
/// the time limit (`Limit`, transient). A listing question stopped at the
/// step limit is a too costly token (`ResourceError::Token`).
pub fn get_listing_denial(
    token: &Biscuit,
    server: &str,
    tool: &str,
    schema: &Value,
    resource: &str,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Option<CallDenied>, ResourceError> {
    let granted = get_granted_tool_set(token, server).map_err(get_limit_error)?;
    if !granted.iter().any(|name| name == tool) {
        return Ok(Some(CallDenied::new(
            "",
            DenialCause::UnknownTool,
            Vec::new(),
        )));
    }
    let Some(error) = authorize_listing(token, server, tool, schema, resource, max_time, now)?
    else {
        return Ok(None);
    };
    if authorization::is_timeout(&error) {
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
    token: &Biscuit,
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
    token: &Biscuit,
    pattern_check_list: Option<&[PatternCheck]>,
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
        token,
        pattern_check_list,
        server,
        tool,
        arguments,
        schema,
        resource,
        has_ledger,
        max_time,
        now,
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
/// `ResourceError::Denied` carries the reason for the agent. The call is
/// first projected, then denied (`Cost`) when its values make the token's
/// pattern checks (`VerifiedToken::pattern_check_list`; None reads them
/// from the token) cost more than `cost::MAX_AUTHORIZATION_COST`. With a
/// ledger (`has_ledger`), returns the budget entries the allowed call
/// spends; a negative or null budgeted argument, or a declaration that
/// cannot be read, is a denial.
#[allow(clippy::too_many_arguments)]
pub fn authorize_call(
    token: &Biscuit,
    pattern_check_list: Option<&[PatternCheck]>,
    server: &str,
    tool: &str,
    arguments: &Value,
    schema: &Value,
    resource: &str,
    has_ledger: bool,
    max_time: Option<Duration>,
    now: u64,
) -> Result<Vec<BudgetEntry>, ResourceError> {
    let fact_list = match projection::get_fact_list(server, tool, arguments, schema, now) {
        Ok(fact_list) => fact_list,
        Err(FactError::Projection(error)) => return Err(get_projection_denial(&error).into()),
        Err(FactError::InvalidRequest(error)) => return Err(ResourceError::InvalidRequest(error)),
        Err(FactError::Schema(error)) => return Err(ResourceError::Schema(error)),
    };
    let read_list;
    let pattern_check_list = match pattern_check_list {
        Some(pattern_check_list) => pattern_check_list,
        None => {
            read_list =
                decompiler::get_pattern_check_list(token).map_err(ResourceError::Biscuit)?;
            &read_list
        }
    };
    if cost::get_call_cost(pattern_check_list, server, tool, &fact_list)
        > cost::MAX_AUTHORIZATION_COST
    {
        return Err(CallDenied::new(COST_REASON, DenialCause::Cost, Vec::new()).into());
    }

    let options = call_options(resource, has_ledger, max_time, now);
    match authorization::authorize_fact_list(token, fact_list, &options) {
        Ok(_) if !has_ledger => Ok(Vec::new()),
        Ok(authorizer) => {
            match budget::get_entry_list(&authorizer, token, server, tool, arguments, schema, now) {
                Ok(Ok(entry_list)) => Ok(entry_list),
                Ok(Err(error)) => Err(get_budget_error_denial(&error, tool).into()),
                Err(error) => Err(get_limit_error(error)),
            }
        }
        Err(AuthorizeError::Denied(error)) => {
            raise_if_token_error(&error, true)?;
            Err(get_call_denial(&error, server, tool, arguments, schema).into())
        }
        Err(AuthorizeError::Facts(_)) => unreachable!("the facts are already projected"),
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
    if authorization::is_timeout(error) {
        return CallDenied::new(LIMIT_REASON, DenialCause::Limit, Vec::new());
    }
    if authorization::is_limit_error(error) {
        return CallDenied::new(COST_REASON, DenialCause::Cost, Vec::new());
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
    // a block compiled against another schema cannot round-trip on this
    // one; a failed check is never a declaration, whatever the block index
    let recognized = if is_drifted {
        decompiler::recognize_check_as_written(source, schema_list, 0)
    } else {
        decompiler::recognize_check(source, schema_list, 0)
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
    use std::time::Instant;

    use biscuit_auth::builder::{
        Binary, BlockBuilder, CheckKind, Expression, Op, Predicate, Unary,
    };
    use biscuit_auth::PrivateKey;

    use super::*;
    use crate::json::{self, ReadOptions};
    use crate::listing::{self, ListingOptions};

    /// `$a == 0 || $a == 1 || ...` as Biscuit's parser writes it, each
    /// right side in a closure, in parentheses up to `op_count` operations.
    fn lazy_chain(op_count: usize) -> Vec<Op> {
        let compare = |value: usize| {
            vec![
                Op::Value(Term::Variable("a".to_owned())),
                Op::Value(Term::Integer(value as i64)),
                Op::Binary(Binary::HeterogeneousEqual),
            ]
        };
        let mut op_list = compare(0);
        let mut count = 3;
        while count + 5 <= op_count {
            op_list.push(Op::Closure(Vec::new(), compare(count)));
            op_list.push(Op::Binary(Binary::LazyOr));
            count += 5;
        }

        op_list.extend((count..op_count).map(|_| Op::Unary(Unary::Parens)));
        op_list
    }

    /// Past the expiry of `make_token`'s grant.
    const EXPIRED_AT: u64 = 2_000_000_000;

    /// A token granting the tool `t` of the server `s` until 2033, with an
    /// appended block checking `x($a)` and an expression of `op_list`, in
    /// plain form; and its issuer, trusted for `s`.
    fn make_token(op_list: Vec<Op>) -> (String, Vec<TrustedIssuer>) {
        let root = PrivateKey::new();
        let token = Biscuit::builder()
            .code(
                r#"lw:compiler(3); right("s", "t"); x(1);
                check if time($t), $t <= 2033-01-01T00:00:00Z;"#,
            )
            .unwrap()
            .build(&root)
            .unwrap();
        let query = Rule::new(
            Predicate::new("query".to_owned(), Vec::new()),
            vec![Predicate::new(
                "x".to_owned(),
                vec![Term::Variable("a".to_owned())],
            )],
            vec![Expression { ops: op_list }],
            Vec::new(),
        );
        let check = Check {
            queries: vec![query],
            kind: CheckKind::One,
        };
        let token = token
            .append(BlockBuilder::new().check(check).unwrap())
            .unwrap();

        let issuer = TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: false,
        };
        (token.to_base64().unwrap(), vec![issuer])
    }

    fn is_too_costly(result: &Result<VerifiedToken, ResourceError>) -> bool {
        match result {
            Err(ResourceError::Token(error)) => {
                error.rejection_class == Some(RejectionClass::TooCostly)
                    && error.message == TOO_COSTLY_TEXT
                    && error.token.is_some()
                    && error.issuer == Some(0)
            }
            _ => false,
        }
    }

    /// The class a verification of `text` rejects it with, None if verified.
    fn rejection_of(text: &str, issuer_list: &[TrustedIssuer], now: u64) -> Option<RejectionClass> {
        match verify_token(text, issuer_list, Some("s"), None, now, None) {
            Ok(_) => None,
            Err(ResourceError::Token(error)) => error.rejection_class,
            Err(error) => panic!("unexpected error: {error:?}"),
        }
    }

    /// The token of `text`, read without verification.
    fn read_token(text: &str, issuer_list: &[TrustedIssuer]) -> Biscuit {
        Biscuit::from_base64(text, issuer_list[0].public_key).unwrap()
    }

    #[test]
    fn issuer_facts_and_compiled_checks_are_recognized() {
        let (text, issuer_list) = make_token_with_block("");
        assert_eq!(rejection_of(&text, &issuer_list, 0), None);

        let root = PrivateKey::new();
        let issuer_list = vec![TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: true,
        }];
        for source in [
            r#"catalog("s"); user("alice");"#,
            "catalog_index(true);",
            "lw:compiler(2);",
        ] {
            let token = Biscuit::builder()
                .code(format!(
                    "{source} check if time($t), $t <= 2033-01-01T00:00:00Z;"
                ))
                .unwrap()
                .build(&root)
                .unwrap();
            let class = rejection_of(&token.to_base64().unwrap(), &issuer_list, 0);
            assert_ne!(class, Some(RejectionClass::UnrecognizedLwBlock), "{source}");
        }
    }

    /// A grant of `name_prefix` on the items of `a`, at most 200 of them,
    /// verified; the tool's schema; a call's arguments of `count` items.
    fn verify_prefix_grant() -> (VerifiedToken, Value) {
        let schema = json::read_str(
            r#"{"type": "object", "properties": {
                "a": {"type": "array", "items": {"type": "string"}}}}"#,
            &ReadOptions::lenient(),
        )
        .unwrap();
        let policy = crate::model::tool_policy_from_json(
            &json::read_str(
                r#"{"server": "s", "tool": "t", "constraints": [
                    {"type": "name_prefix", "path": ["a"], "prefix": "doc-"},
                    {"type": "max_items", "path": ["a"], "max": 200}]}"#,
                &ReadOptions::lenient(),
            )
            .unwrap(),
        )
        .unwrap();
        let schema_list = [ToolSchema {
            server: "s".to_owned(),
            tool: "t".to_owned(),
            schema: schema.clone(),
        }];
        let root = PrivateKey::new();
        let token = compiler::compile_grant_block(&[policy], &schema_list, None, None)
            .unwrap()
            .build(&root)
            .unwrap();
        let issuer_list = [TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: false,
        }];
        let text = token.to_base64().unwrap();
        (
            verify_token(&text, &issuer_list, Some("s"), None, 0, None).unwrap(),
            schema,
        )
    }

    fn item_arguments(count: usize) -> Value {
        let item_list = vec![Value::string("doc-1"); count];
        Value::Object(vec![("a".into(), Value::Array(item_list))])
    }

    #[test]
    fn call_past_the_bound_is_a_cost_denial() {
        let (verified, schema) = verify_prefix_grant();
        assert_eq!(verified.pattern_check_list.len(), 1);
        assert!(verified.pattern_check_list[0].is_item_check);

        let decide = |pattern_check_list: Option<&[PatternCheck]>, count: usize| {
            decide_call(
                &verified.token,
                pattern_check_list,
                "s",
                "t",
                &item_arguments(count),
                Some(&schema),
                "https://s/mcp",
                false,
                Some(Duration::from_secs(10)),
                0,
            )
            .unwrap()
        };
        // about 3,700 per item: 150 items within the bound, 1000 past it
        for pattern_check_list in [Some(verified.pattern_check_list.as_slice()), None] {
            let allowed = decide(pattern_check_list, 150);
            assert!(allowed.is_allowed(), "{allowed:?}");
            let decision = decide(pattern_check_list, 1000);
            assert_eq!(decision.cause, Some(DenialCause::Cost));
            assert_eq!(decision.reason.as_deref(), Some(COST_REASON));
        }
    }

    #[test]
    fn hand_written_statements_are_unrecognized() {
        for (code, block) in [
            ("check if true;", 1),
            (r#"right("s", "t");"#, 1),
            ("lw:compiler(3);", 1),
            (r#"check if mcp:arg(["a"], $v), $v.matches("\\w{500}");"#, 1),
        ] {
            let (text, issuer_list) = make_token_with_block(code);
            match verify_token(&text, &issuer_list, Some("s"), None, 0, None) {
                Err(ResourceError::Token(error)) => {
                    assert_eq!(
                        error.rejection_class,
                        Some(RejectionClass::UnrecognizedLwBlock),
                        "{code}"
                    );
                    assert_eq!(
                        error.message,
                        UNRECOGNIZED_BLOCK_TEXT.replace("{block}", &block.to_string())
                    );
                    assert!(error.token.is_some());
                }
                _ => panic!("expected an unrecognized block: {code}"),
            }
        }

        // an authority fact the issuer does not write
        let root = PrivateKey::new();
        let token = Biscuit::builder()
            .code(r#"lw:compiler(3); right("s", "t"); lw:ledger(true);"#)
            .unwrap()
            .build(&root)
            .unwrap();
        let issuer_list = make_token_with_block("").1;
        let issuer_list = vec![TrustedIssuer {
            public_key: root.public(),
            ..issuer_list[0].clone()
        }];
        assert_eq!(
            rejection_of(&token.to_base64().unwrap(), &issuer_list, 0),
            Some(RejectionClass::UnrecognizedLwBlock)
        );
    }

    /// Biscuit renders strings unescaped: `right` of one string holding
    /// quotes renders as a right of two. A symbol holding `"` leaves its
    /// block unrecognized whatever its text.
    #[test]
    fn string_holding_a_quote_is_unrecognized() {
        let root = PrivateKey::new();
        let fact = Fact::new("right".to_owned(), vec![Term::Str(r#"s", "t"#.to_owned())]);
        let mut builder = Biscuit::builder()
            .code(r#"lw:compiler(3); check if time($t), $t <= 2033-01-01T00:00:00Z;"#)
            .unwrap();
        builder = builder.fact(fact).unwrap();
        let token = builder.build(&root).unwrap();
        assert!(token
            .print_block_source(0)
            .unwrap()
            .contains(r#"right("s", "t");"#));

        let issuer_list = vec![TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: false,
        }];
        assert_eq!(
            rejection_of(&token.to_base64().unwrap(), &issuer_list, 0),
            Some(RejectionClass::UnrecognizedLwBlock)
        );
    }

    /// A hand-written block at the cap passes the expression length, then is
    /// refused as not compiler output; authorization still reads it.
    #[test]
    fn expression_at_the_cap_is_listed() {
        let (text, issuer_list) = make_token(lazy_chain(MAX_EXPRESSION_OPS));
        assert_eq!(
            rejection_of(&text, &issuer_list, 0),
            Some(RejectionClass::UnrecognizedLwBlock)
        );
        let token = read_token(&text, &issuer_list);

        let schema = json::read_str(r#"{"type": "object"}"#, &ReadOptions::lenient()).unwrap();
        let tool = json::read_str(
            r#"{"name": "t", "inputSchema": {"type": "object"}}"#,
            &ReadOptions::lenient(),
        )
        .unwrap();
        let tool_list = [("t".to_owned(), schema)];
        assert!(get_listed_tool_set(&token, "s", &tool_list, "https://s/mcp", None, 0).is_ok());
        let annotation_list =
            listing::annotate_tool_list(&token, "s", &[tool], &ListingOptions::default()).unwrap();
        assert!(annotation_list[0].is_some());
    }

    #[test]
    fn expression_past_the_cap_is_too_costly() {
        // closure bodies count: without them, the chain has 54 operations
        let (text, issuer_list) = make_token(lazy_chain(MAX_EXPRESSION_OPS + 1));
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, None);
        assert!(is_too_costly(&result));

        // before the expiry check: a token at the cap is expired then
        let result = verify_token(&text, &issuer_list, Some("s"), None, EXPIRED_AT, None);
        assert!(is_too_costly(&result));

        let (text, issuer_list) = make_token(lazy_chain(MAX_EXPRESSION_OPS));
        match verify_token(&text, &issuer_list, Some("s"), None, EXPIRED_AT, None) {
            Err(ResourceError::Token(error)) => {
                assert_eq!(error.rejection_class, Some(RejectionClass::Expired))
            }
            _ => panic!("expected an expired token"),
        }
    }

    /// A token granting the tool `t` of the server `s` until 2033, with an
    /// appended block of `code`, in plain form; and its issuer, trusted for
    /// `s`.
    fn make_token_with_block(code: &str) -> (String, Vec<TrustedIssuer>) {
        let root = PrivateKey::new();
        let token = Biscuit::builder()
            .code(
                r#"lw:compiler(3); right("s", "t");
                check if time($t), $t <= 2033-01-01T00:00:00Z;"#,
            )
            .unwrap()
            .build(&root)
            .unwrap()
            .append(BlockBuilder::new().code(code).unwrap())
            .unwrap();

        let issuer = TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: false,
        };
        (token.to_base64().unwrap(), vec![issuer])
    }

    /// A block of facts `s("…")` with `count` distinct strings.
    fn string_facts(count: usize) -> String {
        (0..count)
            .map(|index| format!("s(\"{index:x}\");"))
            .collect()
    }

    /// `make_token_with_block("")` with empty blocks appended up to
    /// `block_count` blocks.
    fn make_token_of_blocks(block_count: usize) -> (String, Vec<TrustedIssuer>) {
        let (text, issuer_list) = make_token_with_block("");
        let mut token = read_token(&text, &issuer_list);
        while token.block_count() < block_count {
            token = token.append(BlockBuilder::new()).unwrap();
        }
        (token.to_base64().unwrap(), issuer_list)
    }

    /// Whether `result` is the rejection of a token of too many blocks:
    /// `TooCostly`, without the token or its issuer (no signature verified).
    fn has_too_many_blocks(result: &Result<VerifiedToken, ResourceError>) -> bool {
        match result {
            Err(ResourceError::Token(error)) => {
                error.rejection_class == Some(RejectionClass::TooCostly)
                    && error.message == TOO_COSTLY_TEXT
                    && error.token.is_none()
                    && error.issuer.is_none()
            }
            _ => false,
        }
    }

    #[test]
    fn default_block_limit() {
        let (text, issuer_list) = make_token_of_blocks(DEFAULT_MAX_TOKEN_BLOCKS);
        assert!(verify_token(&text, &issuer_list, Some("s"), None, 0, None).is_ok());

        let (text, issuer_list) = make_token_of_blocks(DEFAULT_MAX_TOKEN_BLOCKS + 1);
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, None);
        assert!(has_too_many_blocks(&result));
    }

    #[test]
    fn deployment_block_limit() {
        let (text, issuer_list) = make_token_of_blocks(4);
        assert!(verify_token(&text, &issuer_list, Some("s"), None, 0, Some(4)).is_ok());
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, Some(3));
        assert!(has_too_many_blocks(&result));

        let header = format!("Bearer {text}");
        let result = verify_authorization(&[&header], &issuer_list, None, None, 0, Some(3));
        assert!(has_too_many_blocks(&result));
    }

    #[test]
    fn block_limit_comes_before_signature() {
        let (text, _) = make_token_of_blocks(4);
        let (_, other_issuer_list) = make_token_with_block("");
        let result = verify_token(&text, &other_issuer_list, Some("s"), None, 0, Some(3));
        assert!(has_too_many_blocks(&result));
        assert_eq!(
            rejection_of(&text, &other_issuer_list, 0),
            Some(RejectionClass::MalformedOrUntrusted)
        );
    }

    #[test]
    fn block_limit_comes_before_rules() {
        // a rule makes verification read the token again without block
        // limits, after the block count is read
        let (text, issuer_list) = make_token_with_block("a(1); b($x) <- a($x);");
        let token = read_token(&text, &issuer_list);
        let text = token
            .append(BlockBuilder::new())
            .unwrap()
            .to_base64()
            .unwrap();
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, Some(3));
        assert!(is_too_costly(&result));
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, Some(2));
        assert!(has_too_many_blocks(&result));
    }

    #[test]
    fn rule_is_too_costly() {
        let (text, issuer_list) = make_token_with_block("a(1); b($x) <- a($x);");
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, None);
        assert!(is_too_costly(&result));

        // before the expiry check
        let result = verify_token(&text, &issuer_list, Some("s"), None, EXPIRED_AT, None);
        assert!(is_too_costly(&result));
    }

    #[test]
    fn symbols_past_the_cap_are_too_costly() {
        let (text, issuer_list) = make_token_with_block("");
        let fixed = count_symbols(&read_token(&text, &issuer_list)).unwrap();

        // at the cap, the block of facts is refused next, as not compiler
        // output
        let (text, issuer_list) = make_token_with_block(&string_facts(MAX_TOKEN_SYMBOLS - fixed));
        assert_eq!(
            rejection_of(&text, &issuer_list, 0),
            Some(RejectionClass::UnrecognizedLwBlock)
        );

        let (text, issuer_list) =
            make_token_with_block(&string_facts(MAX_TOKEN_SYMBOLS - fixed + 1));
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, None);
        assert!(is_too_costly(&result));
    }

    #[test]
    fn token_past_the_size_cap_is_malformed() {
        // one long string: few symbols, many bytes
        let long = "x".repeat(compression::MAX_TOKEN_BYTES);
        let (text, issuer_list) = make_token_with_block(&format!("s(\"{long}\");"));
        let compressed =
            compression::compress_token(&compression::decompress_token(&text).unwrap());
        for text in [text, compressed] {
            match verify_token(&text, &issuer_list, Some("s"), None, 0, None) {
                Err(ResourceError::Token(error)) => {
                    assert_eq!(
                        error.rejection_class,
                        Some(RejectionClass::MalformedOrUntrusted)
                    );
                    assert!(error.token.is_none());
                }
                _ => panic!("expected a malformed token"),
            }
        }
    }

    /// The decision on a call of a token whose check joins two sets of
    /// `count` facts, each pair compared 26 times (about 128 steps), the
    /// time limit out of reach; with `is_listed`, the check passes the
    /// listing question, else the question runs the join too.
    fn decide_on_join(count: i64, is_listed: bool) -> Result<CallDecision, ResourceError> {
        let root = PrivateKey::new();
        let fact_text: String = (1..=count)
            .map(|value| format!("x(-{value}); y({value});"))
            .collect();
        let token = Biscuit::builder()
            .code(format!(
                r#"lw:compiler(3); right("s", "t"); {fact_text}
                check if time($t), $t <= 2033-01-01T00:00:00Z;"#
            ))
            .unwrap()
            .build(&root)
            .unwrap();
        let query = Rule::new(
            Predicate::new("query".to_owned(), Vec::new()),
            vec![
                Predicate::new("x".to_owned(), vec![Term::Variable("a".to_owned())]),
                Predicate::new("y".to_owned(), vec![Term::Variable("b".to_owned())]),
            ],
            vec![Expression {
                ops: lazy_chain(MAX_EXPRESSION_OPS),
            }],
            Vec::new(),
        );
        // listed: the join runs at the call only
        let listing = Rule::new(
            Predicate::new("query".to_owned(), Vec::new()),
            vec![Predicate::new(
                "mcp:listing".to_owned(),
                vec![Term::Bool(true)],
            )],
            Vec::new(),
            Vec::new(),
        );
        let queries = if is_listed {
            vec![listing, query]
        } else {
            vec![query]
        };
        let check = Check {
            queries,
            kind: CheckKind::One,
        };
        let token = token
            .append(BlockBuilder::new().check(check).unwrap())
            .unwrap();

        let schema = json::read_str(r#"{"type": "object"}"#, &ReadOptions::lenient()).unwrap();
        let arguments = Value::Object(Vec::new());
        decide_call(
            &token,
            None,
            "s",
            "t",
            &arguments,
            Some(&schema),
            "https://s/mcp",
            false,
            Some(Duration::from_secs(10)),
            0,
        )
    }

    /// 2,500 pairs, about 320,000 steps, are stopped at
    /// `AUTHORIZER_MAX_STEPS`; 25 pairs fail the check.
    #[test]
    fn call_past_the_step_limit_is_a_cost_denial() {
        let decision = decide_on_join(50, true).unwrap();
        assert_eq!(decision.cause, Some(DenialCause::Cost));
        assert_eq!(decision.reason.as_deref(), Some(COST_REASON));

        let decision = decide_on_join(5, true).unwrap();
        assert_eq!(decision.cause, Some(DenialCause::Checks));
    }

    /// The same join in the listing question: the token, not the call.
    #[test]
    fn listing_past_the_step_limit_is_a_too_costly_token() {
        match decide_on_join(50, false) {
            Err(ResourceError::Token(error)) => {
                assert_eq!(error.rejection_class, Some(RejectionClass::TooCostly));
                assert_eq!(error.message, TOO_COSTLY_TEXT);
            }
            other => panic!("expected a too costly token, got {other:?}"),
        }
    }

    /// Biscuit's builder panics on an expression it cannot render; the
    /// expiry and the recognition read the symbol table's rendering, which
    /// does not.
    #[test]
    fn unrenderable_expression_is_unrecognized() {
        let (text, issuer_list) = make_token(vec![Op::Binary(Binary::Or)]);
        assert_eq!(
            rejection_of(&text, &issuer_list, 0),
            Some(RejectionClass::UnrecognizedLwBlock)
        );
    }

    /// A left-nested chain of 3,000 comparisons with one string of 2 KB,
    /// which the token holds once (about 80 KB), is refused within a time
    /// bound: 40 ms in a debug build on the development laptop.
    #[test]
    fn long_expression_is_refused_quickly() {
        let compare = || {
            [
                Op::Value(Term::Variable("a".to_owned())),
                Op::Value(Term::Str("x".repeat(2000))),
                Op::Binary(Binary::Equal),
            ]
        };
        let mut op_list = compare().to_vec();
        for _ in 1..3000 {
            op_list.extend(compare());
            op_list.push(Op::Binary(Binary::Or));
        }
        let (text, issuer_list) = make_token(op_list);

        let start = Instant::now();
        let result = verify_token(&text, &issuer_list, Some("s"), None, 0, None);
        let elapsed = start.elapsed();
        assert!(is_too_costly(&result));
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    }

    fn class_of(header_list: &[&str]) -> Option<Option<RejectionClass>> {
        match verify_authorization(header_list, &[], None, None, 0, None) {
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
    fn bearer_text_is_trimmed() {
        assert_eq!(get_bearer_text(&[" bearer  abc "]).unwrap(), "abc");
        assert!(get_bearer_text(&[]).unwrap_err().is_missing());
    }

    /// The expiry instant is the earliest of every block's expiry check;
    /// the size is the decompressed length.
    #[test]
    fn verified_token_carries_its_expiry_and_size() {
        let (text, issuer_list) = make_token_with_block("");
        let verified = verify_token(&text, &issuer_list, Some("s"), None, 0, None).unwrap();
        // 2033-01-01T00:00:00Z
        assert_eq!(verified.expires_at, Some(1_988_150_400));
        assert_eq!(
            verified.size,
            compression::decompress_token(&text).unwrap().len()
        );

        let (text, issuer_list) =
            make_token_with_block("check if time($t), $t <= 2030-01-01T00:00:00Z;");
        let verified = verify_token(&text, &issuer_list, Some("s"), None, 0, None).unwrap();
        assert_eq!(verified.expires_at, Some(1_893_456_000));

        let data = compression::decompress_token(&text).unwrap();
        let compressed = compression::compress_token(&data);
        let verified = verify_token(&compressed, &issuer_list, Some("s"), None, 0, None).unwrap();
        assert_eq!(verified.size, data.len());
    }

    #[test]
    fn token_without_expiry_has_no_instant() {
        let root = PrivateKey::new();
        let token = Biscuit::builder()
            .code(r#"lw:compiler(3); right("s", "t");"#)
            .unwrap()
            .build(&root)
            .unwrap();
        let issuer = TrustedIssuer {
            name: "issuer".to_owned(),
            root_key_id: None,
            public_key: root.public(),
            server_list: vec!["s".to_owned()],
            catalog: false,
        };
        let text = token.to_base64().unwrap();
        let verified = verify_token(&text, &[issuer], Some("s"), None, 0, None).unwrap();
        assert_eq!(verified.expires_at, None);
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
