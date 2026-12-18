//! The issuer's side (profile sections 6.1 and 6.4): policies compiled into
//! the grant block, the authority block that grants their tools, the
//! audience check that binds it to an endpoint, and the token signed with
//! the root key.
//!
//! Policies and schemas cross as JSON text, as for the caveat blocks
//! (`holder`); expiry dates are milliseconds from the epoch.

use biscuit_auth::builder::{BiscuitBuilder, Check};
use leastward::compiler;
use wasm_bindgen::prelude::*;

use crate::errors::{biscuit_error, policy_error};
use crate::holder::{read_date_time, read_policy_list};
use crate::json_text::read_tool_schema_list;
use crate::keys::WasmPrivateKey;
use crate::token::WasmBiscuit;

/// A grant block, compiled and not yet signed.
#[wasm_bindgen(js_name = BiscuitBuilder)]
pub struct WasmBiscuitBuilder(BiscuitBuilder);

#[wasm_bindgen(js_class = BiscuitBuilder)]
impl WasmBiscuitBuilder {
    /// Appends a check to the block, as the audience check of
    /// `getResourceCheck`.
    #[wasm_bindgen(js_name = addCheck)]
    pub fn add_check(&mut self, check: &WasmCheck) -> Result<(), JsValue> {
        self.0 = self
            .0
            .clone()
            .check(check.0.clone())
            .map_err(biscuit_error)?;
        Ok(())
    }

    /// The token of this authority block, signed with the root key.
    pub fn build(&self, root: &WasmPrivateKey) -> Result<WasmBiscuit, JsValue> {
        self.0
            .clone()
            .build(&root.0)
            .map(|token| WasmBiscuit::new(token, None))
            .map_err(biscuit_error)
    }

    /// The block's Datalog, as Biscuit prints a builder.
    #[wasm_bindgen(js_name = toString)]
    pub fn to_text(&self) -> String {
        self.0.to_string()
    }
}

/// A check the compiler writes, to add to a block.
#[wasm_bindgen(js_name = Check)]
pub struct WasmCheck(Check);

#[wasm_bindgen(js_class = Check)]
impl WasmCheck {
    /// The check's Datalog, as Biscuit prints it.
    #[wasm_bindgen(js_name = toString)]
    pub fn to_text(&self) -> String {
        self.0.to_string()
    }
}

/// Compiles policies into a grant block (section 6.1) for the tools'
/// schemas (a JSON array of `{"server", "tool", "schema"}`), naming `user`
/// when given.
#[wasm_bindgen]
pub fn compile_grant_block(
    policies_json: &str,
    schemas_json: &str,
    expires_at: Option<f64>,
    user: Option<String>,
) -> Result<WasmBiscuitBuilder, JsValue> {
    let policy_list = read_policy_list(policies_json)?;
    let schema_list = read_tool_schema_list(schemas_json)?;
    let expires_at = expires_at.map(read_date_time).transpose()?;
    compiler::compile_grant_block(
        &policy_list,
        &schema_list,
        expires_at.as_ref(),
        user.as_deref(),
    )
    .map(WasmBiscuitBuilder)
    .map_err(|error| policy_error(&error))
}

/// The audience check (section 6.4): the token is accepted only by the
/// endpoint of canonical URI `resource` (`mcp:resource`).
#[wasm_bindgen]
pub fn get_resource_check(resource: &str) -> Result<WasmCheck, JsValue> {
    compiler::get_resource_check(resource)
        .map(WasmCheck)
        .map_err(|error| policy_error(&error))
}
