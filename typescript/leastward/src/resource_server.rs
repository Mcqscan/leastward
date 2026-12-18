//! What a resource server asks of a token (profile chapters 7 and 8): its
//! verification, the tools it grants and lists, the decision on a call with
//! the reason a refused agent reads, the budgets an allowed call spends,
//! the listing annotated with the token's constraints, and the reading of
//! a `tools/call` request body.
//!
//! Times are Unix seconds (`now`), time limits milliseconds (`maxTime`,
//! none for the core's default); a token's block limit (`maxBlocks`) none for
//! `DEFAULT_MAX_TOKEN_BLOCKS`. Schemas, arguments and tools are JSON text.

use std::time::Duration;

use js_sys::{Object, Reflect};
use leastward::authorization::Origin;
use leastward::budget::BudgetEntry;
use leastward::json::Value;
use leastward::listing::{self, ListingOptions};
use leastward::projection::{self, RequestError};
use leastward::resource_server::{
    self as rs, CallDecision, CallDenied, DenialCause, FailedCheck, TrustedIssuer,
};
use wasm_bindgen::prelude::*;

use crate::errors::{
    biscuit_error, invalid_request_error, resource_error, type_error, ErrorObject,
};
use crate::json_text::{integer, object, path_value, read_value, text_or_null, write_value};
use crate::keys::WasmPublicKey;
use crate::token::WasmBiscuit;

/// The issuers a resource server trusts, in the order they were added; a
/// token is looked up by its root key id.
#[wasm_bindgen(js_name = IssuerList)]
#[derive(Default)]
pub struct WasmIssuerList(Vec<TrustedIssuer>);

#[wasm_bindgen(js_class = IssuerList)]
impl WasmIssuerList {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmIssuerList {
        WasmIssuerList::default()
    }

    /// Adds an issuer: the root key id of its tokens (none for tokens
    /// without one), its key, the servers it may grant tools of, and
    /// whether its catalog facts count.
    pub fn add(
        &mut self,
        name: String,
        root_key_id: Option<u32>,
        public_key: &WasmPublicKey,
        server_list: Vec<String>,
        catalog: bool,
    ) {
        self.0.push(TrustedIssuer {
            name,
            root_key_id,
            public_key: public_key.0,
            server_list,
            catalog,
        });
    }
}

impl WasmIssuerList {
    fn get(&self, index: usize) -> Result<&TrustedIssuer, JsValue> {
        self.0
            .get(index)
            .ok_or_else(|| type_error("no issuer at this index"))
    }
}

/// A token `verify_token` accepted.
#[wasm_bindgen(js_name = VerifiedToken)]
pub struct WasmVerifiedToken {
    token: WasmBiscuit,
    issuer: usize,
    expires_at: Option<u64>,
    size: usize,
}

#[wasm_bindgen(js_class = VerifiedToken)]
impl WasmVerifiedToken {
    /// The token, carrying its pattern checks for the cost of each call.
    #[wasm_bindgen(getter)]
    pub fn token(&self) -> WasmBiscuit {
        self.token.clone()
    }

    /// The index of its issuer in the issuer list.
    #[wasm_bindgen(getter)]
    pub fn issuer(&self) -> u32 {
        self.issuer as u32
    }

    /// The earliest date of its expiry checks, in Unix seconds.
    #[wasm_bindgen(getter, js_name = expiresAt)]
    pub fn expires_at(&self) -> Option<f64> {
        self.expires_at.map(|seconds| seconds as f64)
    }

    /// The length of its serialized form, decompressed, in bytes.
    #[wasm_bindgen(getter)]
    pub fn size(&self) -> u32 {
        self.size as u32
    }
}

/// The decision on one `tools/call`.
#[wasm_bindgen(js_name = CallDecision)]
pub struct WasmCallDecision(pub(crate) CallDecision);

impl WasmCallDecision {
    pub fn new(decision: CallDecision) -> Self {
        WasmCallDecision(decision)
    }
}

fn failed_check_value(failed: &FailedCheck) -> Value {
    let origin = match failed.origin {
        Origin::Block(index) => integer(index),
        Origin::Authorizer => Value::string("authorizer"),
    };
    object(vec![
        ("origin", origin),
        ("check_type", Value::string(failed.check_type.clone())),
        (
            "path",
            failed.path.as_deref().map_or(Value::Null, path_value),
        ),
        ("message", text_or_null(failed.message.as_deref())),
    ])
}

#[wasm_bindgen(js_class = CallDecision)]
impl WasmCallDecision {
    #[wasm_bindgen(getter, js_name = isAllowed)]
    pub fn is_allowed(&self) -> bool {
        self.0.is_allowed()
    }

    /// The decision as JSON text: `cause` and `reason` (null when allowed),
    /// `code` and `path` of an unprojectable or budgeted argument, and
    /// `failed_checks` (`origin`, `check_type`, `path`, `message`).
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> String {
        let decision = &self.0;
        write_value(&object(vec![
            (
                "cause",
                text_or_null(decision.cause.map(|cause| cause.as_str())),
            ),
            ("reason", text_or_null(decision.reason.as_deref())),
            (
                "code",
                text_or_null(decision.code.map(|code| code.as_str())),
            ),
            (
                "path",
                decision.path.as_deref().map_or(Value::Null, path_value),
            ),
            (
                "failed_checks",
                Value::Array(
                    decision
                        .failed_check_list
                        .iter()
                        .map(failed_check_value)
                        .collect(),
                ),
            ),
        ]))
    }

    /// The budgets an allowed call spends, in chain order; empty without a
    /// ledger.
    #[wasm_bindgen(js_name = budgetEntries)]
    pub fn budget_entries(&self) -> Vec<WasmBudgetEntry> {
        self.0
            .budget_entry_list
            .iter()
            .cloned()
            .map(WasmBudgetEntry)
            .collect()
    }
}

/// One budget an allowed call spends against.
#[wasm_bindgen(js_name = BudgetEntry)]
pub struct WasmBudgetEntry(BudgetEntry);

#[wasm_bindgen(js_class = BudgetEntry)]
impl WasmBudgetEntry {
    /// The ledger key.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> String {
        self.0.key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn amount(&self) -> i64 {
        self.0.amount
    }

    #[wasm_bindgen(getter)]
    pub fn limit(&self) -> i64 {
        self.0.limit
    }

    /// When the ledger may delete the entry, in Unix seconds.
    #[wasm_bindgen(getter, js_name = expiresAt)]
    pub fn expires_at(&self) -> Option<f64> {
        self.0.expires_at.map(|seconds| seconds as f64)
    }

    #[wasm_bindgen(getter)]
    pub fn block(&self) -> u32 {
        self.0.block
    }

    #[wasm_bindgen(getter)]
    pub fn server(&self) -> String {
        self.0.server.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn tool(&self) -> String {
        self.0.tool.clone()
    }

    /// The budgeted argument's path as JSON text; none for `max_calls`.
    #[wasm_bindgen(getter, js_name = pathJson)]
    pub fn path_json(&self) -> Option<String> {
        self.0
            .path
            .as_deref()
            .map(|path| write_value(&path_value(path)))
    }

    #[wasm_bindgen(getter, js_name = isScaled)]
    pub fn is_scaled(&self) -> bool {
        self.0.is_scaled
    }
}

/// Unix seconds, from a JavaScript number.
pub fn read_now(now: f64) -> Result<u64, JsValue> {
    if !now.is_finite() || now < 0.0 {
        return Err(type_error("now must be a time from 1970 on"));
    }
    Ok(now.floor() as u64)
}

fn read_max_time(max_time: Option<f64>) -> Result<Option<Duration>, JsValue> {
    match max_time {
        None => Ok(None),
        Some(milliseconds) => Duration::try_from_secs_f64(milliseconds / 1000.0)
            .map(Some)
            .map_err(|_| type_error("maxTime must be a number of milliseconds")),
    }
}

fn read_max_blocks(max_blocks: Option<f64>) -> Result<Option<usize>, JsValue> {
    match max_blocks {
        None => Ok(None),
        Some(count) if count >= 1.0 && count.fract() == 0.0 && count <= u32::MAX as f64 => {
            Ok(Some(count as usize))
        }
        Some(_) => Err(type_error("maxBlocks must be a positive integer")),
    }
}

/// The token's text of a request's `Authorization` headers: exactly one,
/// `Bearer <token>`.
#[wasm_bindgen]
pub fn get_bearer_text(authorization_list: Vec<String>) -> Result<String, JsValue> {
    let authorization_list: Vec<&str> = authorization_list.iter().map(String::as_str).collect();
    rs::get_bearer_text(&authorization_list)
        .map(str::to_owned)
        .map_err(|error| resource_error(error.into()))
}

/// Verifies a token's text (plain or compressed) and checks that its issuer
/// may grant the server; `server` none skips the issuer trust check,
/// `resource` none the audience check, `max_blocks` none takes
/// `DEFAULT_MAX_TOKEN_BLOCKS`.
#[wasm_bindgen]
pub fn verify_token(
    text: &str,
    issuer_list: &WasmIssuerList,
    server: Option<String>,
    resource: Option<String>,
    now: f64,
    max_blocks: Option<f64>,
) -> Result<WasmVerifiedToken, JsValue> {
    let verified = rs::verify_token(
        text,
        &issuer_list.0,
        server.as_deref(),
        resource.as_deref(),
        read_now(now)?,
        read_max_blocks(max_blocks)?,
    )
    .map_err(resource_error)?;
    Ok(WasmVerifiedToken {
        token: WasmBiscuit::new(verified.token, Some(verified.pattern_check_list.into())),
        issuer: verified.issuer,
        expires_at: verified.expires_at,
        size: verified.size,
    })
}

#[wasm_bindgen]
pub fn is_expired(token: &WasmBiscuit, now: f64) -> Result<bool, JsValue> {
    Ok(rs::is_expired(&token.token, read_now(now)?))
}

#[wasm_bindgen]
pub fn get_granted_tool_set(token: &WasmBiscuit, server: &str) -> Result<Vec<String>, JsValue> {
    rs::get_granted_tool_set(&token.token, server).map_err(biscuit_error)
}

#[wasm_bindgen]
pub fn has_catalog_access(
    token: &WasmBiscuit,
    issuer_list: &WasmIssuerList,
    issuer: usize,
    server: &str,
) -> Result<bool, JsValue> {
    rs::has_catalog_access(&token.token, issuer_list.get(issuer)?, server).map_err(biscuit_error)
}

#[wasm_bindgen]
pub fn has_catalog_index_access(
    token: &WasmBiscuit,
    issuer_list: &WasmIssuerList,
    issuer: usize,
) -> Result<bool, JsValue> {
    rs::has_catalog_index_access(&token.token, issuer_list.get(issuer)?).map_err(biscuit_error)
}

#[wasm_bindgen]
pub fn get_user(token: &WasmBiscuit) -> Result<Option<String>, JsValue> {
    rs::get_user(&token.token).map_err(biscuit_error)
}

/// The tools of a JSON object, name to `inputSchema`, in order.
fn read_tool_list(schemas_json: &str) -> Result<Vec<(String, Value)>, JsValue> {
    match read_value(schemas_json)? {
        Value::Object(member_list) => Ok(member_list
            .into_iter()
            .map(|(name, schema)| (name.as_str().to_owned(), schema))
            .collect()),
        _ => Err(type_error(
            "the schemas must be an object, tool name to schema",
        )),
    }
}

/// The tools of `schemas_json` (name to `inputSchema`) the token lists.
#[wasm_bindgen]
pub fn get_listed_tool_set(
    token: &WasmBiscuit,
    server: &str,
    schemas_json: &str,
    resource: &str,
    max_time: Option<f64>,
    now: f64,
) -> Result<Vec<String>, JsValue> {
    let tool_list = read_tool_list(schemas_json)?;
    rs::get_listed_tool_set(
        &token.token,
        server,
        &tool_list,
        resource,
        read_max_time(max_time)?,
        read_now(now)?,
    )
    .map_err(resource_error)
}

#[wasm_bindgen]
pub fn is_tool_listed(
    token: &WasmBiscuit,
    server: &str,
    tool: &str,
    schema_json: &str,
    resource: &str,
    max_time: Option<f64>,
    now: f64,
) -> Result<bool, JsValue> {
    rs::is_tool_listed(
        &token.token,
        server,
        tool,
        &read_value(schema_json)?,
        resource,
        read_max_time(max_time)?,
        read_now(now)?,
    )
    .map_err(resource_error)
}

/// None if the token lists the tool, else the decision of a call of it
/// (`unknown_tool`, or `schema_changed`).
#[wasm_bindgen]
pub fn get_listing_denial(
    token: &WasmBiscuit,
    server: &str,
    tool: &str,
    schema_json: &str,
    resource: &str,
    max_time: Option<f64>,
    now: f64,
) -> Result<Option<WasmCallDecision>, JsValue> {
    let denied = rs::get_listing_denial(
        &token.token,
        server,
        tool,
        &read_value(schema_json)?,
        resource,
        read_max_time(max_time)?,
        read_now(now)?,
    )
    .map_err(resource_error)?;
    Ok(denied.map(|denied| WasmCallDecision(CallDecision::from_denial(denied))))
}

/// Authorizes one call of a listed tool; throws a `denied` error with the
/// reason for the agent. With a ledger, returns the budgets it spends.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn authorize_call(
    token: &WasmBiscuit,
    server: &str,
    tool: &str,
    arguments_json: &str,
    schema_json: &str,
    resource: &str,
    has_ledger: bool,
    max_time: Option<f64>,
    now: f64,
) -> Result<Vec<WasmBudgetEntry>, JsValue> {
    let entry_list = rs::authorize_call(
        &token.token,
        token.pattern_check_list.as_deref(),
        server,
        tool,
        &read_value(arguments_json)?,
        &read_value(schema_json)?,
        resource,
        has_ledger,
        read_max_time(max_time)?,
        read_now(now)?,
    )
    .map_err(resource_error)?;
    Ok(entry_list.into_iter().map(WasmBudgetEntry).collect())
}

/// `authorize_call` as a decision: allowed with its budgets, or the
/// denial; for the deployments that run their own validation between the
/// listing question and the authorization.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn authorize_call_decision(
    token: &WasmBiscuit,
    server: &str,
    tool: &str,
    arguments_json: &str,
    schema_json: &str,
    resource: &str,
    has_ledger: bool,
    max_time: Option<f64>,
    now: f64,
) -> Result<WasmCallDecision, JsValue> {
    let result = rs::authorize_call(
        &token.token,
        token.pattern_check_list.as_deref(),
        server,
        tool,
        &read_value(arguments_json)?,
        &read_value(schema_json)?,
        resource,
        has_ledger,
        read_max_time(max_time)?,
        read_now(now)?,
    );
    match result {
        Ok(budget_entry_list) => Ok(WasmCallDecision(CallDecision {
            budget_entry_list,
            ..CallDecision::default()
        })),
        Err(rs::ResourceError::Denied(denied)) => {
            Ok(WasmCallDecision(CallDecision::from_denial(denied)))
        }
        Err(error) => Err(resource_error(error)),
    }
}

/// The whole decision on one call: listed (`schema_json` none for a tool
/// the server does not have), then authorized.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn decide_call(
    token: &WasmBiscuit,
    server: &str,
    tool: &str,
    arguments_json: &str,
    schema_json: Option<String>,
    resource: &str,
    has_ledger: bool,
    max_time: Option<f64>,
    now: f64,
) -> Result<WasmCallDecision, JsValue> {
    let schema = schema_json.as_deref().map(read_value).transpose()?;
    rs::decide_call(
        &token.token,
        token.pattern_check_list.as_deref(),
        server,
        tool,
        &read_value(arguments_json)?,
        schema.as_ref(),
        resource,
        has_ledger,
        read_max_time(max_time)?,
        read_now(now)?,
    )
    .map(WasmCallDecision)
    .map_err(resource_error)
}

fn denial(reason: &str, cause: DenialCause) -> WasmCallDecision {
    WasmCallDecision(CallDecision::from_denial(CallDenied {
        reason: reason.to_owned(),
        cause,
        failed_check_list: Vec::new(),
        code: None,
        path: None,
        detail: None,
    }))
}

/// The decision of a call the deployment's own validation refused.
#[wasm_bindgen]
pub fn get_validation_denial(message: &str) -> WasmCallDecision {
    denial(message, DenialCause::Validation)
}

/// The decision of a call whose arguments are no JSON value.
#[wasm_bindgen]
pub fn get_not_json_denial() -> WasmCallDecision {
    denial(rs::NOT_JSON_REASON, DenialCause::Unprojectable)
}

/// The decision of a call the ledger refused: `entry` would pass its
/// limit, `spent` its total before the call.
#[wasm_bindgen]
pub fn get_budget_denial(entry: &WasmBudgetEntry, spent: i64) -> WasmCallDecision {
    WasmCallDecision(CallDecision::from_denial(rs::get_budget_denial(
        &entry.0, spent,
    )))
}

/// The decision of a call whose budgets could not be spent.
#[wasm_bindgen]
pub fn get_ledger_unavailable_denial() -> WasmCallDecision {
    WasmCallDecision(CallDecision::from_denial(
        rs::get_ledger_unavailable_denial(),
    ))
}

/// The listed tools with the token's constraints shown: a JSON array of
/// the annotated copies, null for a tool with nothing to show. The
/// description suffix takes `listing::DESCRIPTION_MAX_LENGTH` characters
/// when no length is given.
#[wasm_bindgen]
pub fn annotate_tool_list(
    token: &WasmBiscuit,
    server: &str,
    tools_json: &str,
    description: bool,
    keywords: bool,
    description_max_length: Option<usize>,
) -> Result<String, JsValue> {
    let Value::Array(tool_list) = read_value(tools_json)? else {
        return Err(type_error("the tools must be an array"));
    };
    let options = ListingOptions {
        description,
        keywords,
        description_max_length: description_max_length.unwrap_or(listing::DESCRIPTION_MAX_LENGTH),
    };
    let annotated_list = listing::annotate_tool_list(&token.token, server, &tool_list, &options)
        .map_err(biscuit_error)?;
    Ok(write_value(&Value::Array(
        annotated_list
            .into_iter()
            .map(|annotated| annotated.unwrap_or(Value::Null))
            .collect(),
    )))
}

fn set(target: &Object, key: &str, value: JsValue) {
    // setting a member of a fresh object cannot fail
    let _ = Reflect::set(target, &JsValue::from_str(key), &value);
}

/// Reads a JSON-RPC request body as a resource server must (section 4.6):
/// two members of one name, nesting past the limit and lone surrogates are
/// refused. Returns `method` (null when there is none), and for
/// `tools/call` the tool's `name` and its `arguments` as JSON text.
#[wasm_bindgen]
pub fn read_tool_call(body: &str) -> Result<JsValue, JsValue> {
    let request = projection::parse_request_body(body).map_err(|error| match error {
        RequestError::NotJson(message) => ErrorObject::new("invalid_request", &message)
            .set("code", "parse_error")
            .set("method", JsValue::NULL)
            .into(),
        RequestError::Invalid(error) => invalid_request_error(&error, None),
    })?;

    let result = Object::new();
    let method = request.get("method").and_then(Value::as_str);
    set(
        &result,
        "method",
        method.map_or(JsValue::NULL, JsValue::from_str),
    );
    if method != Some("tools/call") {
        return Ok(result.into());
    }

    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let (name, arguments) = projection::read_call_params(&params)
        .map_err(|error| invalid_request_error(&error, method))?;
    set(&result, "name", JsValue::from_str(&name));
    set(
        &result,
        "arguments",
        JsValue::from_str(&write_value(&arguments)),
    );
    Ok(result.into())
}
