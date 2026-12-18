//! The Rust core in the browser, for the site's playground.
//!
//! A `Playground` holds a root key made in the page and a budget ledger;
//! its methods take and return JSON text, so the page needs no bindings of
//! the core's types. Every answer is the core's own: `compile_grant_block`
//! and `compile_caveat_block` write the blocks, `verify_token` and
//! `decide_call` decide on a call, `get_listed_tool_set` and
//! `annotate_tool_list` list the tools, and the decompiler reads a token's
//! checks back. `inspect` reads any token, its signature checked only
//! against a public key it is given.
//!
//! A failure the page shows (a policy the compiler refuses, a token the
//! server rejects) is an answer of the form `{"error": {...}}`; a request
//! the page cannot have written is a thrown error.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use biscuit_auth::{Biscuit, PrivateKey, PublicKey, UnverifiedBiscuit};
use leastward::budget::BudgetEntry;
use leastward::canonical;
use leastward::compiler::{self, ToolSchema};
use leastward::compression;
use leastward::date;
use leastward::decompiler::{self, RecognizedCheck};
use leastward::errors::PolicyError;
use leastward::json::{self as core_json, ReadOptions};
use leastward::json_form;
use leastward::listing::{self, ListingOptions};
use leastward::messages;
use leastward::model;
use leastward::resource_server::{
    self, CallDecision, DenialCause, FailedCheck, ResourceError, TrustedIssuer, VerifiedToken,
};
use leastward::schema::PathStep;
use serde_json::{json, Value as Json};
use wasm_bindgen::prelude::*;

/// The authorizer's time limit in the page: above the servers' 20 ms, for
/// slower devices and a WebAssembly build.
const MAX_TIME: Duration = Duration::from_millis(200);

/// What a method answers: its JSON text, or an error for a request the
/// page cannot have written.
type Answer = Result<String, JsError>;

#[wasm_bindgen]
pub struct Playground {
    root_key: PrivateKey,
    /// Budget totals spent, by ledger key.
    ledger: HashMap<String, i64>,
}

#[wasm_bindgen]
impl Playground {
    /// A playground with a new Ed25519 root key and an empty ledger.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Playground {
        Playground {
            root_key: PrivateKey::new(),
            ledger: HashMap::new(),
        }
    }

    /// The root public key, as `ed25519/<hex>`.
    pub fn public_key(&self) -> String {
        self.root_key.public().to_string()
    }

    /// Signs a grant: `{policies, schemas, resource, user?, expires_at?}`,
    /// `schemas` a list of `{server, tool, schema}`, `expires_at` an RFC
    /// 3339 date-time. Answers the token (`describe_token`).
    pub fn grant(&self, request: &str) -> Answer {
        let request = read_request(request)?;
        let policy_list = match read_policy_list(&request) {
            Ok(policy_list) => policy_list,
            Err(error) => return Ok(policy_error(&error)),
        };
        let schema_list = read_schema_list(&request)?;
        let expires_at = match read_expiry(&request) {
            Ok(expires_at) => expires_at,
            Err(answer) => return Ok(answer),
        };
        let user = request.get("user").and_then(Json::as_str);
        let resource = get_text(&request, "resource")?;

        let builder = match compiler::compile_grant_block(
            &policy_list,
            &schema_list,
            expires_at.as_ref(),
            user,
        ) {
            Ok(builder) => builder,
            Err(error) => return Ok(policy_error(&error)),
        };
        let resource_check = match compiler::get_resource_check(resource) {
            Ok(check) => check,
            Err(error) => return Ok(policy_error(&error)),
        };
        let token = builder
            .check(resource_check)
            .and_then(|builder| builder.build(&self.root_key))
            .map_err(to_js_error)?;
        Ok(describe_token(&token)?.to_string())
    }

    /// Appends a caveat block to a token of this playground: `{token,
    /// policies, schemas, expires_at?, now}`. Answers the new token.
    pub fn attenuate(&self, request: &str) -> Answer {
        let request = read_request(request)?;
        let token = match self.verify(&request, None, None) {
            Ok(verified) => verified.token,
            Err(answer) => return Ok(answer),
        };
        let policy_list = match read_policy_list(&request) {
            Ok(policy_list) => policy_list,
            Err(error) => return Ok(policy_error(&error)),
        };
        let schema_list = read_schema_list(&request)?;
        let expires_at = match read_expiry(&request) {
            Ok(expires_at) => expires_at,
            Err(answer) => return Ok(answer),
        };

        let block_index = u32::try_from(token.block_count()).map_err(to_js_error)?;
        let block = match compiler::compile_caveat_block(
            &policy_list,
            &schema_list,
            expires_at.as_ref(),
            Some(block_index),
        ) {
            Ok(block) => block,
            Err(error) => return Ok(policy_error(&error)),
        };
        let token = token.append(block).map_err(to_js_error)?;
        Ok(describe_token(&token)?.to_string())
    }

    /// Decides on one call as a resource server would: `{token, server,
    /// tool, arguments, schema, resource, now, spend}`, `schema` null for a
    /// tool the server does not have. An allowed call is checked against
    /// the ledger, and spends its budgets when `spend` is true.
    pub fn decide(&mut self, request: &str) -> Answer {
        let request = read_request(request)?;
        let server = get_text(&request, "server")?;
        let resource = get_text(&request, "resource")?;
        let VerifiedToken {
            token,
            pattern_check_list,
            ..
        } = match self.verify(&request, Some(server), Some(resource)) {
            Ok(verified) => verified,
            Err(answer) => return Ok(answer),
        };
        let tool = get_text(&request, "tool")?;
        let arguments = to_core(request.get("arguments").unwrap_or(&Json::Null))?;
        let schema = match request.get("schema") {
            None | Some(Json::Null) => None,
            Some(schema) => Some(to_core(schema)?),
        };
        let now = read_now(&request)?;

        let decision = match resource_server::decide_call(
            &token,
            Some(&pattern_check_list),
            server,
            tool,
            &arguments,
            schema.as_ref(),
            resource,
            true,
            Some(MAX_TIME),
            now,
        ) {
            Ok(decision) => decision,
            Err(error) => return Ok(resource_error(&error)),
        };
        let exhausted = decision.budget_entry_list.iter().find_map(|entry| {
            let spent = self.ledger.get(&entry.key).copied().unwrap_or(0);
            (spent + entry.amount > entry.limit).then_some((entry, spent))
        });
        let budget_list: Vec<Json> = decision
            .budget_entry_list
            .iter()
            .map(|entry| self.describe_budget(entry))
            .collect();
        let decision = match exhausted {
            Some((entry, spent)) => {
                CallDecision::from_denial(resource_server::get_budget_denial(entry, spent))
            }
            None => decision,
        };

        let spend = request.get("spend").and_then(Json::as_bool) == Some(true);
        if decision.is_allowed() && spend {
            for entry in &decision.budget_entry_list {
                *self.ledger.entry(entry.key.clone()).or_insert(0) += entry.amount;
            }
        }
        let mut answer = describe_decision(&decision);
        answer["budgets"] = Json::Array(budget_list);
        Ok(answer.to_string())
    }

    /// The tools a server lists to the token's holder: `{token, server,
    /// tools, resource, now}`, `tools` as the server lists them. Answers
    /// each tool with whether it is listed and its listed form.
    pub fn list(&self, request: &str) -> Answer {
        let request = read_request(request)?;
        let server = get_text(&request, "server")?;
        let resource = get_text(&request, "resource")?;
        let token = match self.verify(&request, Some(server), Some(resource)) {
            Ok(verified) => verified.token,
            Err(answer) => return Ok(answer),
        };
        let now = read_now(&request)?;
        let Some(tool_list) = request.get("tools").and_then(Json::as_array) else {
            return Err(JsError::new("tools: expected a list"));
        };

        let mut named_list = Vec::new();
        for tool in tool_list {
            let name = get_text(tool, "name")?.to_owned();
            let schema = to_core(tool.get("inputSchema").unwrap_or(&Json::Null))?;
            named_list.push((name, schema));
        }
        let listed = match resource_server::get_listed_tool_set(
            &token,
            server,
            &named_list,
            resource,
            Some(MAX_TIME),
            now,
        ) {
            Ok(listed) => listed,
            Err(error) => return Ok(resource_error(&error)),
        };
        let listed_tool_list: Vec<core_json::Value> = tool_list
            .iter()
            .filter(|tool| {
                listed
                    .iter()
                    .any(|name| Some(name.as_str()) == tool["name"].as_str())
            })
            .map(to_core)
            .collect::<Result<_, _>>()?;
        let annotated_list = listing::annotate_tool_list(
            &token,
            server,
            &listed_tool_list,
            &ListingOptions::default(),
        )
        .map_err(to_js_error)?;

        let mut annotated_by_name = HashMap::new();
        for (tool, annotated) in listed_tool_list.iter().zip(annotated_list) {
            let name = tool
                .get("name")
                .and_then(core_json::Value::as_str)
                .unwrap_or_default();
            annotated_by_name.insert(
                name.to_owned(),
                from_core(annotated.as_ref().unwrap_or(tool)),
            );
        }
        let answer_list: Vec<Json> = tool_list
            .iter()
            .map(|tool| {
                let name = tool["name"].as_str().unwrap_or_default();
                json!({
                    "name": name,
                    "listed": annotated_by_name.contains_key(name),
                    "tool": annotated_by_name.get(name).cloned().unwrap_or(Json::Null),
                })
            })
            .collect();
        Ok(json!({"tools": answer_list}).to_string())
    }

    /// Empties the budget ledger.
    pub fn reset_ledger(&mut self) {
        self.ledger.clear();
    }

    /// A token of the request, verified against this playground's key, as
    /// a resource server does; the rejection as an answer.
    fn verify(
        &self,
        request: &Json,
        server: Option<&str>,
        resource: Option<&str>,
    ) -> Result<VerifiedToken, String> {
        let text = request
            .get("token")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let now = read_now(request).map_err(|_| error_answer("request", "now", "no time"))?;
        let issuer = TrustedIssuer {
            name: "playground".to_owned(),
            root_key_id: None,
            public_key: self.root_key.public(),
            server_list: server
                .map(|server| vec![server.to_owned()])
                .unwrap_or_default(),
            catalog: false,
        };
        resource_server::verify_token(text, &[issuer], server, resource, now, None)
            .map_err(|error| resource_error(&error))
    }

    fn describe_budget(&self, entry: &BudgetEntry) -> Json {
        let scale = |value: i64| {
            if entry.is_scaled {
                json!(value as f64 / 1_000_000.0)
            } else {
                json!(value)
            }
        };
        let spent = self.ledger.get(&entry.key).copied().unwrap_or(0);
        json!({
            "block": entry.block,
            "tool": entry.tool,
            "path": entry.path.as_deref().map(path_to_json),
            "amount": scale(entry.amount),
            "limit": scale(entry.limit),
            "spent": scale(spent),
        })
    }
}

impl Default for Playground {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads any token without verifying it: `{token, public_key?, schemas?}`.
/// Answers its form and sizes, whether its signature holds for
/// `public_key` (`"valid"`, `"invalid"`, `"not_checked"`), its revocation
/// ids, and each block's statements with what the decompiler recognizes
/// in them (constraints in their JSON form, read against `schemas`).
#[wasm_bindgen]
pub fn inspect(request: &str) -> Answer {
    let request = read_request(request)?;
    let text = request
        .get("token")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .trim();
    let data = match compression::decompress_token(text) {
        Ok(data) => data,
        Err(error) => return Ok(error_answer("token", "malformed", &format!("{error:?}"))),
    };
    let token = match UnverifiedBiscuit::from(&data) {
        Ok(token) => token,
        Err(error) => return Ok(error_answer("token", "malformed", &error.to_string())),
    };
    let schema_list = read_schema_list(&request)?;

    let signature = match request.get("public_key").and_then(Json::as_str) {
        None | Some("") => "not_checked",
        Some(key) => match PublicKey::from_str(key.trim()) {
            Err(_) => return Ok(error_answer("public_key", "malformed", "not a public key")),
            Ok(key) => {
                if token.clone().verify(key).is_ok() {
                    "valid"
                } else {
                    "invalid"
                }
            }
        },
    };

    let mut block_list = Vec::new();
    for index in 0..token.block_count() {
        let source = token.print_block_source(index).map_err(to_js_error)?;
        let block_index = u32::try_from(index).map_err(to_js_error)?;
        let statement_list: Vec<Json> = decompiler::get_statement_list(&source)
            .iter()
            .map(|statement| {
                let recognized = decompiler::recognize_check(statement, &schema_list, block_index);
                json!({
                    "source": statement,
                    "recognized": recognized.as_ref().map(recognized_to_json),
                })
            })
            .collect();
        block_list.push(json!({"index": index, "statements": statement_list}));
    }

    let is_compressed = text.starts_with(compression::PREFIX);
    let revocation_id_list: Vec<String> = token
        .revocation_identifiers()
        .iter()
        .map(|id| to_hex(id))
        .collect();
    Ok(json!({
        "form": if is_compressed { "compressed" } else { "base64" },
        "text_length": text.len(),
        "bytes": data.len(),
        "root_key_id": token.root_key_id(),
        "signature": signature,
        "revocation_ids": revocation_id_list,
        "blocks": block_list,
    })
    .to_string())
}

/// The arguments of a tool's `inputSchema` a policy can constrain, with the
/// constraint types each takes (`json_form::get_argument_list`).
#[wasm_bindgen]
pub fn argument_list(schema: &str) -> Answer {
    let schema = to_core(&read_request(schema)?)?;
    let argument_list = json_form::get_argument_list(&schema);
    Ok(from_core(&core_json::Value::Array(argument_list)).to_string())
}

fn read_request(text: &str) -> Result<Json, JsError> {
    serde_json::from_str(text).map_err(|error| JsError::new(&format!("request: {error}")))
}

fn get_text<'a>(request: &'a Json, key: &str) -> Result<&'a str, JsError> {
    request
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| JsError::new(&format!("{key}: expected text")))
}

fn to_js_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

/// The core's JSON value of a serde one, through its text.
fn to_core(value: &Json) -> Result<core_json::Value, JsError> {
    core_json::read_str(&value.to_string(), &ReadOptions::lenient())
        .map_err(|error| JsError::new(&format!("JSON: {error:?}")))
}

/// A serde JSON value of the core's, through its canonical text; null for
/// a value with a lone surrogate.
fn from_core(value: &core_json::Value) -> Json {
    canonical::to_canonical_json(value)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Json::Null)
}

fn read_policy_list(request: &Json) -> Result<Vec<model::ToolPolicy>, PolicyError> {
    let policies = request
        .get("policies")
        .cloned()
        .unwrap_or(Json::Array(Vec::new()));
    let policies = core_json::read_str(&policies.to_string(), &ReadOptions::lenient())
        .expect("serde_json writes JSON");
    model::tool_policy_list_from_json(&policies)
}

fn read_schema_list(request: &Json) -> Result<Vec<ToolSchema>, JsError> {
    let Some(entry_list) = request.get("schemas").and_then(Json::as_array) else {
        return Ok(Vec::new());
    };
    entry_list
        .iter()
        .map(|entry| {
            Ok(ToolSchema {
                server: get_text(entry, "server")?.to_owned(),
                tool: get_text(entry, "tool")?.to_owned(),
                schema: to_core(entry.get("schema").unwrap_or(&Json::Null))?,
            })
        })
        .collect()
}

/// The request's `expires_at`, None when absent or empty; a bad date-time
/// as an answer.
fn read_expiry(request: &Json) -> Result<Option<date::DateTime>, String> {
    match request.get("expires_at").and_then(Json::as_str) {
        None | Some("") => Ok(None),
        Some(text) => date::parse_rfc3339(text)
            .map(|parsed| Some(parsed.date_time))
            .map_err(|_| {
                error_answer(
                    "expires_at",
                    "invalid_date_time",
                    "not an RFC 3339 date-time",
                )
            }),
    }
}

/// The request's `now`, in seconds from the epoch (a Datalog date).
fn read_now(request: &Json) -> Result<u64, JsError> {
    request
        .get("now")
        .and_then(Json::as_u64)
        .ok_or_else(|| JsError::new("now: expected seconds from the epoch"))
}

fn error_answer(stage: &str, code: &str, message: &str) -> String {
    json!({"error": {"stage": stage, "code": code, "message": message}}).to_string()
}

fn policy_error(error: &PolicyError) -> String {
    error_answer("policy", error.code.as_str(), &error.message)
}

fn resource_error(error: &ResourceError) -> String {
    match error {
        ResourceError::Token(error) => error_answer(
            "token",
            error
                .rejection_class
                .map_or("missing", |class| class.as_str()),
            &error.message,
        ),
        ResourceError::Denied(denied) => {
            error_answer("call", denied.cause.as_str(), &denied.reason)
        }
        ResourceError::InvalidRequest(error) => {
            error_answer("request", error.code.as_str(), &error.message)
        }
        ResourceError::Schema(error) => error_answer("schema", "schema", &format!("{error:?}")),
        ResourceError::Biscuit(error) => error_answer("token", "biscuit", &error.to_string()),
        ResourceError::Busy => error_answer(
            "call",
            DenialCause::Limit.as_str(),
            resource_server::LIMIT_REASON,
        ),
    }
}

/// A token's forms, sizes and blocks.
fn describe_token(token: &Biscuit) -> Result<Json, JsError> {
    let data = token.to_vec().map_err(to_js_error)?;
    let base64 = token.to_base64().map_err(to_js_error)?;
    let compressed = compression::compress_token(&data);
    let block_list: Vec<String> = (0..token.block_count())
        .map(|index| token.print_block_source(index))
        .collect::<Result<_, _>>()
        .map_err(to_js_error)?;
    Ok(json!({
        "token": compressed,
        "base64": base64,
        "bytes": data.len(),
        "compressed_length": compressed.len(),
        "base64_length": base64.len(),
        "blocks": block_list,
    }))
}

fn describe_decision(decision: &CallDecision) -> Json {
    let failed_check_list: Vec<Json> = decision
        .failed_check_list
        .iter()
        .map(failed_check_to_json)
        .collect();
    json!({
        "allowed": decision.is_allowed(),
        "cause": decision.cause.map(|cause| cause.as_str()),
        "reason": decision.reason,
        "code": decision.code.map(|code| code.as_str()),
        "path": decision.path.as_deref().map(path_to_json),
        "failed_checks": failed_check_list,
    })
}

fn failed_check_to_json(failed: &FailedCheck) -> Json {
    json!({
        "origin": from_core(&failed.origin.to_json()),
        "check_type": failed.check_type,
        "path": failed.path.as_deref().map(path_to_json),
        "message": failed.message,
    })
}

fn recognized_to_json(recognized: &RecognizedCheck) -> Json {
    let binding_list = recognized.binding_list.as_ref().map(|binding_list| {
        binding_list
            .iter()
            .map(|(server, tool, hash)| {
                json!({"server": server, "tool": tool, "hash": to_hex(hash)})
            })
            .collect::<Vec<_>>()
    });
    json!({
        "kind": recognized.kind.as_str(),
        "server": recognized.server,
        "tool": recognized.tool,
        "path": recognized.path.as_deref().map(path_to_json),
        "constraint": recognized
            .constraint
            .as_ref()
            .map(|constraint| from_core(&json_form::constraint_to_json(constraint))),
        "bindings": binding_list,
    })
}

/// A path as the page shows it: its text (`a.b[0]`) and its steps.
fn path_to_json(path: &[PathStep]) -> Json {
    let step_list: Vec<Json> = path
        .iter()
        .map(|step| match step {
            PathStep::Key(key) => json!(key),
            PathStep::Index(index) => json!(index),
        })
        .collect();
    json!({"text": messages::format_path(path), "steps": step_list})
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}
