//! Audit events (section 10): one structured record per token issued,
//! caveat block appended, listing served, call decided, token rejected and
//! request rejected, the same shape from every emitter, built here as JSON
//! values; handing them to a sink is the binding's.
//!
//! - Every event has `event`, `at` (RFC 3339 UTC with `Z`, milliseconds,
//!   truncated), `emitter` (`kind`, `name`, `profile`) and, when a
//!   verified token is known, `token`: `revocation_ids` (one per block,
//!   lower-case hex; Biscuit's alternate ids of ECDSA signatures left out), `user` (`resource_server::get_user`), `issuer_key_id`
//!   (given by the emitter) and `mode` (`issuer`).
//! - `call_decided` holds `arguments_hash`: SHA-256, lower-case hex, of the
//!   arguments as RFC 8785 canonical JSON, null when a number is beyond
//!   binary64; the arguments themselves only when the operator opted in.
//! - The builders are pure (they take the time), so that the vectors pin
//!   them.

use biscuit_auth::Biscuit;
use sha2::{Digest, Sha256};

use crate::canonical;
use crate::date;
use crate::json::{Number, Value};
use crate::json_form;
use crate::model::ToolPolicy;
use crate::resource_server::{self, CallDecision, DenialCause, FailedCheck, RejectionClass};
use crate::schema::PathStep;

/// The version of the profile the events follow.
pub const PROFILE_VERSION: &str = "0.7.7";

/// The mode of tokens signed by an issuer.
pub const ISSUER_MODE: &str = "issuer";

/// A request refused before any decision because it cannot be read safely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestRejectionClass {
    DuplicateName,
    Surrogate,
    TooDeep,
    InvalidParams,
    /// A body that is not JSON.
    ParseError,
    /// JSON that is not an acceptable JSON-RPC request.
    InvalidRequest,
    /// Routing or `Mcp-Param-*` headers that disagree with the body.
    HeaderMismatch,
}

impl RequestRejectionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            RequestRejectionClass::DuplicateName => "duplicate_name",
            RequestRejectionClass::Surrogate => "surrogate",
            RequestRejectionClass::TooDeep => "too_deep",
            RequestRejectionClass::InvalidParams => "invalid_params",
            RequestRejectionClass::ParseError => "parse_error",
            RequestRejectionClass::InvalidRequest => "invalid_request",
            RequestRejectionClass::HeaderMismatch => "header_mismatch",
        }
    }
}

impl From<crate::errors::InvalidRequestCode> for RequestRejectionClass {
    fn from(code: crate::errors::InvalidRequestCode) -> Self {
        use crate::errors::InvalidRequestCode;
        match code {
            InvalidRequestCode::DuplicateName => RequestRejectionClass::DuplicateName,
            InvalidRequestCode::Surrogate => RequestRejectionClass::Surrogate,
            InvalidRequestCode::TooDeep => RequestRejectionClass::TooDeep,
            InvalidRequestCode::InvalidParams => RequestRejectionClass::InvalidParams,
        }
    }
}

/// Who emits an event: `kind` (`issuer`, `gateway`, `server` or
/// `harness`) and `name`.
#[derive(Clone, Debug)]
pub struct EmitterInfo {
    pub kind: String,
    pub name: String,
}

/// A verified token and the root key id it was verified or signed with.
#[derive(Clone, Copy, Debug)]
pub struct TokenInfo<'a> {
    pub token: &'a Biscuit,
    pub issuer_key_id: Option<u32>,
}

fn member(key: &str, value: Value) -> (crate::json::JsonString, Value) {
    (key.into(), value)
}

fn text_or_null(text: Option<&str>) -> Value {
    text.map_or(Value::Null, Value::string)
}

fn integer(value: impl ToString) -> Value {
    Value::Number(Number::from_json_text(value.to_string()))
}

fn path_json(path: &[PathStep]) -> Value {
    Value::Array(
        path.iter()
            .map(|step| match step {
                PathStep::Key(key) => Value::string(key.clone()),
                PathStep::Index(index) => integer(index),
            })
            .collect(),
    )
}

/// `at`: RFC 3339 UTC with `Z`, in milliseconds (from the epoch), truncated.
pub fn format_time(millisecond: u64) -> String {
    let seconds = date::format_utc(millisecond / 1000);
    format!(
        "{}.{:03}Z",
        seconds.trim_end_matches('Z'),
        millisecond % 1000
    )
}

/// The SHA-256 of the arguments' canonical JSON, lower-case hex; None when
/// a number is beyond binary64.
pub fn get_arguments_hash(arguments: &Value) -> Option<String> {
    let text = canonical::to_canonical_json(arguments).ok()?;
    let digest = Sha256::digest(text.as_bytes());
    Some(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The `emitter` member of an event.
pub fn get_emitter_json(emitter: &EmitterInfo) -> Value {
    Value::Object(vec![
        member("kind", Value::string(emitter.kind.clone())),
        member("name", Value::string(emitter.name.clone())),
        member("profile", Value::string(PROFILE_VERSION)),
    ])
}

/// The `token` member of an event, for a verified token.
pub fn get_token_json(token: TokenInfo) -> Result<Value, biscuit_auth::error::Token> {
    let revocation_ids = token
        .token
        .revocation_identifiers()
        .iter()
        .take(token.token.block_count())
        .map(|id| {
            Value::string(
                id.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            )
        })
        .collect();
    Ok(Value::Object(vec![
        member("revocation_ids", Value::Array(revocation_ids)),
        member(
            "user",
            text_or_null(resource_server::get_user(token.token)?.as_deref()),
        ),
        member(
            "issuer_key_id",
            token.issuer_key_id.map_or(Value::Null, integer),
        ),
        member("mode", Value::string(ISSUER_MODE)),
    ]))
}

/// The members every event has.
fn build_event(
    kind: &str,
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: Option<TokenInfo>,
) -> Result<Vec<(crate::json::JsonString, Value)>, biscuit_auth::error::Token> {
    let mut members = vec![
        member("event", Value::string(kind)),
        member("at", Value::string(format_time(now_millisecond))),
        member("emitter", get_emitter_json(emitter)),
    ];
    if let Some(token) = token {
        members.push(member("token", get_token_json(token)?));
    }
    Ok(members)
}

fn policies_json(policy_list: &[ToolPolicy]) -> Value {
    Value::Array(
        policy_list
            .iter()
            .map(json_form::tool_policy_to_json)
            .collect(),
    )
}

/// What a `token_issued` event says of the token, besides the token.
#[derive(Clone, Debug)]
pub struct Issuance<'a> {
    /// The OAuth client; None for a catalog token.
    pub client: Option<&'a str>,
    pub server: Option<&'a str>,
    pub resource: Option<&'a str>,
    /// The tools the grant block grants, in order.
    pub tool_list: &'a [String],
    /// The policies of the issuer's caveat block.
    pub policy_list: &'a [ToolPolicy],
    /// The expiry, as a Datalog date.
    pub expires_at: u64,
    pub catalog: bool,
    pub catalog_index: bool,
}

/// A `token_issued` event.
pub fn build_token_issued(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: TokenInfo,
    issuance: &Issuance,
) -> Result<Value, biscuit_auth::error::Token> {
    let mut members = build_event("token_issued", emitter, now_millisecond, Some(token))?;
    members.extend([
        member("client", text_or_null(issuance.client)),
        member("server", text_or_null(issuance.server)),
        member("resource", text_or_null(issuance.resource)),
        member(
            "tools",
            Value::Array(
                issuance
                    .tool_list
                    .iter()
                    .map(|tool| Value::string(tool.clone()))
                    .collect(),
            ),
        ),
        member("policies", policies_json(issuance.policy_list)),
        member(
            "expires_at",
            Value::string(date::format_utc(issuance.expires_at)),
        ),
    ]);
    if issuance.catalog {
        members.push(member("catalog", Value::Bool(true)));
    }
    if issuance.catalog_index {
        members.push(member("catalog_index", Value::Bool(true)));
    }
    Ok(Value::Object(members))
}

/// A `block_appended` event; the token is the child, its last block the
/// appended one.
pub fn build_block_appended(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: TokenInfo,
    policy_list: &[ToolPolicy],
    agent: Option<&str>,
    expires_at: Option<u64>,
) -> Result<Value, biscuit_auth::error::Token> {
    let mut members = build_event("block_appended", emitter, now_millisecond, Some(token))?;
    members.extend([
        member("block", integer(token.token.block_count() - 1)),
        member("policies", policies_json(policy_list)),
        member("agent", text_or_null(agent)),
    ]);
    if let Some(expires_at) = expires_at {
        members.push(member(
            "expires_at",
            Value::string(date::format_utc(expires_at)),
        ));
    }
    Ok(Value::Object(members))
}

/// A `listing_served` event: the listed tools in the server's order,
/// `catalog` when listed by catalog access.
pub fn build_listing_served(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: TokenInfo,
    server: &str,
    resource: &str,
    tool_list: &[String],
    catalog: bool,
) -> Result<Value, biscuit_auth::error::Token> {
    let mut members = build_event("listing_served", emitter, now_millisecond, Some(token))?;
    members.extend([
        member("server", Value::string(server)),
        member("resource", Value::string(resource)),
        member(
            "tools",
            Value::Array(
                tool_list
                    .iter()
                    .map(|tool| Value::string(tool.clone()))
                    .collect(),
            ),
        ),
        member("catalog", Value::Bool(catalog)),
    ]);
    Ok(Value::Object(members))
}

fn failed_check_json(failed: &FailedCheck) -> Value {
    let mut members = vec![
        member("origin", failed.origin.to_json()),
        member("type", Value::string(failed.check_type.clone())),
    ];
    if let Some(path) = &failed.path {
        members.push(member("path", path_json(path)));
    }
    if let Some(message) = &failed.message {
        members.push(member("reason", Value::string(message.clone())));
    }
    Value::Object(members)
}

/// A `call_decided` event; `copy_arguments` is the operator's opt-in to
/// copy the arguments into it.
#[allow(clippy::too_many_arguments)]
pub fn build_call_decided(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: TokenInfo,
    server: &str,
    tool: &str,
    resource: &str,
    arguments: &Value,
    decision: &CallDecision,
    copy_arguments: bool,
) -> Result<Value, biscuit_auth::error::Token> {
    let mut members = build_event("call_decided", emitter, now_millisecond, Some(token))?;
    let mut call = vec![
        member("server", Value::string(server)),
        member("tool", Value::string(tool)),
        member("resource", Value::string(resource)),
        member(
            "arguments_hash",
            text_or_null(get_arguments_hash(arguments).as_deref()),
        ),
    ];
    if copy_arguments {
        call.push(member("arguments", arguments.clone()));
    }
    members.push(member("call", Value::Object(call)));

    let Some(cause) = decision.cause else {
        members.push(member("decision", Value::string("allow")));
        return Ok(Value::Object(members));
    };
    members.push(member("decision", Value::string("deny")));
    members.push(member("cause", Value::string(cause.as_str())));
    if let Some(reason) = &decision.reason {
        members.push(member("reason", Value::string(reason.clone())));
    }
    members.push(member(
        "failed_checks",
        Value::Array(
            decision
                .failed_check_list
                .iter()
                .map(failed_check_json)
                .collect(),
        ),
    ));
    if cause == DenialCause::Unprojectable {
        members.push(member(
            "code",
            text_or_null(decision.code.map(|code| code.as_str())),
        ));
        if let Some(path) = &decision.path {
            members.push(member("path", path_json(path)));
        }
    }
    Ok(Value::Object(members))
}

/// A `token_rejected` event; the token (when its signature was verified)
/// is left out for `malformed_or_untrusted`.
pub fn build_token_rejected(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    rejection_class: RejectionClass,
    server: Option<&str>,
    resource: Option<&str>,
    token: Option<TokenInfo>,
) -> Result<Value, biscuit_auth::error::Token> {
    let token = token.filter(|_| rejection_class != RejectionClass::MalformedOrUntrusted);
    let mut members = build_event("token_rejected", emitter, now_millisecond, token)?;
    members.extend([
        member("class", Value::string(rejection_class.as_str())),
        member("server", text_or_null(server)),
        member("resource", text_or_null(resource)),
    ]);
    Ok(Value::Object(members))
}

/// A `request_rejected` event: nothing of the body is copied; `method` is
/// None when the body could not be read.
pub fn build_request_rejected(
    emitter: &EmitterInfo,
    now_millisecond: u64,
    token: TokenInfo,
    request_class: RequestRejectionClass,
    server: &str,
    resource: &str,
    method: Option<&str>,
) -> Result<Value, biscuit_auth::error::Token> {
    let mut members = build_event("request_rejected", emitter, now_millisecond, Some(token))?;
    members.extend([
        member("class", Value::string(request_class.as_str())),
        member("server", Value::string(server)),
        member("resource", Value::string(resource)),
        member("method", text_or_null(method)),
    ]);
    Ok(Value::Object(members))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_truncated_to_milliseconds() {
        assert_eq!(format_time(1_780_272_000_123), "2026-06-01T00:00:00.123Z");
        assert_eq!(format_time(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn the_profile_version_is_the_vectors_version() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/VERSION");
        let version = std::fs::read_to_string(path).unwrap();
        assert_eq!(version.trim(), PROFILE_VERSION);
    }
}
