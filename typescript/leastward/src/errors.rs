//! The errors the exports throw: JavaScript `Error` objects with a `kind`
//! member and the data of the core's error, which the TypeScript package
//! turns into its error classes.
//!
//! Kinds: `token` (a token the resource server does not accept: `rejection
//! class`, the verified `token` and the index of its `issuer` once its
//! signature is verified), `missing_token` (no `Authorization` header),
//! `denied` (a call refused: the decision, `CallDecision`), `invalid_request`
//! (`code`, and `method` when known), `busy` (a query stopped at the time
//! limit), `schema` (a tool schema that cannot be hashed), `biscuit` (a query
//! of the token failed), `policy` (a policy refused by the JSON form or the
//! compiler: `code`), `compression` (a token's text that does not decode),
//! `type` (a value that is not what the export takes; a `TypeError`).

use biscuit_auth::error::Token;
use js_sys::{Error, Reflect, TypeError};
use leastward::compression::TokenCompressionError;
use leastward::errors::{InvalidRequestError, PolicyError};
use leastward::resource_server::{self as rs, CallDecision, ResourceError, TokenError};
use wasm_bindgen::JsValue;

use crate::resource_server::WasmCallDecision;
use crate::token::WasmBiscuit;

/// An `Error` with its `kind` and other members.
pub struct ErrorObject(Error);

impl ErrorObject {
    pub fn new(kind: &str, message: &str) -> Self {
        let error = Error::new(message);
        let object = ErrorObject(error);
        object.set("kind", kind)
    }

    /// A `TypeError`, which the methods of the key and token classes throw
    /// as it is.
    pub fn new_type_error(message: &str) -> Self {
        let error: Error = TypeError::new(message).into();
        ErrorObject(error).set("kind", "type")
    }

    pub fn set(self, key: &str, value: impl Into<JsValue>) -> Self {
        // setting a member of a fresh Error object cannot fail
        let _ = Reflect::set(&self.0, &JsValue::from_str(key), &value.into());
        self
    }
}

impl From<ErrorObject> for JsValue {
    fn from(error: ErrorObject) -> Self {
        error.0.into()
    }
}

/// A `type` error: a parameter the export cannot read.
pub fn type_error(message: impl AsRef<str>) -> JsValue {
    ErrorObject::new_type_error(message.as_ref()).into()
}

pub fn biscuit_error(error: Token) -> JsValue {
    ErrorObject::new("biscuit", &error.to_string()).into()
}

/// A `policy` error, with the code of the refusal (profile section 5.7).
pub fn policy_error(error: &PolicyError) -> JsValue {
    ErrorObject::new("policy", &error.message)
        .set("code", error.code.as_str())
        .into()
}

pub fn compression_error(error: &TokenCompressionError) -> JsValue {
    ErrorObject::new("compression", &error.to_string()).into()
}

pub fn invalid_request_error(error: &InvalidRequestError, method: Option<&str>) -> JsValue {
    ErrorObject::new("invalid_request", &error.to_string())
        .set("code", error.code.as_str())
        .set("method", method.map_or(JsValue::NULL, JsValue::from_str))
        .into()
}

fn token_error(error: TokenError) -> JsValue {
    if error.is_missing() {
        return ErrorObject::new("missing_token", &error.message).into();
    }

    let class = error.rejection_class.map(|class| class.as_str());
    let token = error
        .token
        .map_or(JsValue::NULL, |token| WasmBiscuit::new(*token, None).into());
    let issuer = error
        .issuer
        .map_or(JsValue::NULL, |index| JsValue::from(index as u32));
    ErrorObject::new("token", &error.message)
        .set(
            "rejectionClass",
            class.map_or(JsValue::NULL, JsValue::from_str),
        )
        .set("token", token)
        .set("issuer", issuer)
        .into()
}

/// The thrown object of a core `ResourceError`.
pub fn resource_error(error: ResourceError) -> JsValue {
    match error {
        ResourceError::Token(error) => token_error(error),
        ResourceError::Denied(denied) => {
            let reason = denied.reason.clone();
            let detail = denied.detail.clone();
            let decision = WasmCallDecision::new(CallDecision::from_denial(denied));
            ErrorObject::new("denied", &reason)
                .set("decision", decision)
                .set("detail", detail.map_or(JsValue::NULL, JsValue::from))
                .into()
        }
        ResourceError::InvalidRequest(error) => invalid_request_error(&error, None),
        ResourceError::Schema(error) => ErrorObject::new("schema", &error.to_string()).into(),
        ResourceError::Biscuit(error) => biscuit_error(error),
        ResourceError::Busy => ErrorObject::new("busy", rs::LIMIT_REASON).into(),
    }
}
