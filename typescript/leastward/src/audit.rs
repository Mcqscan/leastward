//! The audit events of a resource server (profile chapter 10):
//! `listing_served`, `call_decided`, `token_rejected`, `request_rejected`,
//! and of a holder, `block_appended`, each returned as its JSON text,
//! written by the core. `at` is in milliseconds from the epoch;
//! `issuer_key_id` the root key id the token was verified with.

use leastward::audit::{self, EmitterInfo, RequestRejectionClass, TokenInfo};
use leastward::resource_server::RejectionClass;
use wasm_bindgen::prelude::*;

use crate::errors::{biscuit_error, type_error};
use crate::holder::read_policy_list;
use crate::json_text::{read_value, write_value};
use crate::resource_server::WasmCallDecision;
use crate::token::WasmBiscuit;

fn emitter(kind: String, name: String) -> EmitterInfo {
    EmitterInfo { kind, name }
}

fn read_at(at: f64) -> Result<u64, JsValue> {
    if !at.is_finite() || at < 0.0 {
        return Err(type_error("at must be a time from 1970 on"));
    }
    Ok(at.floor() as u64)
}

fn token_info(token: &WasmBiscuit, issuer_key_id: Option<u32>) -> TokenInfo<'_> {
    TokenInfo {
        token: &token.token,
        issuer_key_id,
    }
}

fn read_rejection_class(name: &str) -> Result<RejectionClass, JsValue> {
    [
        RejectionClass::MalformedOrUntrusted,
        RejectionClass::UntrustedIssuer,
        RejectionClass::Expired,
        RejectionClass::OtherAudience,
        RejectionClass::OutdatedCompiler,
        RejectionClass::TooCostly,
        RejectionClass::UnrecognizedLwBlock,
    ]
    .into_iter()
    .find(|class| class.as_str() == name)
    .ok_or_else(|| type_error(format!("unknown rejection class {name}")))
}

fn read_request_class(name: &str) -> Result<RequestRejectionClass, JsValue> {
    [
        RequestRejectionClass::DuplicateName,
        RequestRejectionClass::Surrogate,
        RequestRejectionClass::TooDeep,
        RequestRejectionClass::InvalidParams,
        RequestRejectionClass::ParseError,
        RequestRejectionClass::InvalidRequest,
        RequestRejectionClass::HeaderMismatch,
    ]
    .into_iter()
    .find(|class| class.as_str() == name)
    .ok_or_else(|| type_error(format!("unknown request rejection class {name}")))
}

/// `listing_served`: the tools listed, in the order the server lists them.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn build_listing_served(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    token: &WasmBiscuit,
    issuer_key_id: Option<u32>,
    server: &str,
    resource: &str,
    tool_list: Vec<String>,
    catalog: bool,
) -> Result<String, JsValue> {
    audit::build_listing_served(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        token_info(token, issuer_key_id),
        server,
        resource,
        &tool_list,
        catalog,
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}

/// `call_decided`: the decision, the arguments' hash, and the arguments
/// themselves when `copy_arguments`.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn build_call_decided(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    token: &WasmBiscuit,
    issuer_key_id: Option<u32>,
    server: &str,
    tool: &str,
    resource: &str,
    arguments_json: &str,
    decision: &WasmCallDecision,
    copy_arguments: bool,
) -> Result<String, JsValue> {
    audit::build_call_decided(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        token_info(token, issuer_key_id),
        server,
        tool,
        resource,
        &read_value(arguments_json)?,
        &decision.0,
        copy_arguments,
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}

/// `token_rejected` of a token whose signature was not verified (no
/// `token` member).
#[wasm_bindgen]
pub fn build_token_rejected(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    rejection_class: &str,
    server: Option<String>,
    resource: Option<String>,
) -> Result<String, JsValue> {
    audit::build_token_rejected(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        read_rejection_class(rejection_class)?,
        server.as_deref(),
        resource.as_deref(),
        None,
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}

/// `token_rejected` of a token whose signature was verified.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn build_token_rejected_with_token(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    rejection_class: &str,
    server: Option<String>,
    resource: Option<String>,
    token: &WasmBiscuit,
    issuer_key_id: Option<u32>,
) -> Result<String, JsValue> {
    audit::build_token_rejected(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        read_rejection_class(rejection_class)?,
        server.as_deref(),
        resource.as_deref(),
        Some(token_info(token, issuer_key_id)),
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}

/// `request_rejected`: a request refused before any decision, by the code
/// of its `InvalidRequestError` (or `parse_error`, `invalid_request`,
/// `header_mismatch`).
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn build_request_rejected(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    token: &WasmBiscuit,
    issuer_key_id: Option<u32>,
    request_class: &str,
    server: &str,
    resource: &str,
    method: Option<String>,
) -> Result<String, JsValue> {
    audit::build_request_rejected(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        token_info(token, issuer_key_id),
        read_request_class(request_class)?,
        server,
        resource,
        method.as_deref(),
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}

/// `block_appended`: the policies of the block a holder appended, the last
/// block of `token`, for `agent`; `expires_at` its expiry in Unix seconds.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn build_block_appended(
    emitter_kind: String,
    emitter_name: String,
    at: f64,
    token: &WasmBiscuit,
    issuer_key_id: Option<u32>,
    policies_json: &str,
    agent: Option<String>,
    expires_at: Option<f64>,
) -> Result<String, JsValue> {
    let expires_at = expires_at.map(read_at).transpose()?;
    audit::build_block_appended(
        &emitter(emitter_kind, emitter_name),
        read_at(at)?,
        token_info(token, issuer_key_id),
        &read_policy_list(policies_json)?,
        agent.as_deref(),
        expires_at,
    )
    .map(|event| write_value(&event))
    .map_err(biscuit_error)
}
