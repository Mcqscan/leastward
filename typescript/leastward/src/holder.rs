//! What a holder does with a token (profile chapters 5, 6, 8 and 11): read
//! policies in their JSON form, compile them into a caveat block for its
//! tools' schemas, append it, read a token's blocks back as statements and
//! recognized checks, write argument paths as refusals do, and list the
//! arguments a policy can constrain.
//!
//! Policies, schemas and tools cross as JSON text; what the core returns as
//! data crosses as JavaScript values (`json_text::to_js`). Expiry dates are
//! milliseconds from the epoch, truncated to the second by the compiler.

use biscuit_auth::builder::BlockBuilder;
use js_sys::{Array, JsString, Object, Uint8Array};
use leastward::date::DateTime;
use leastward::model::{self, ToolPolicy};
use leastward::schema::PathStep;
use leastward::{compiler, decompiler, json_form, messages};
use wasm_bindgen::prelude::*;

use crate::errors::{biscuit_error, policy_error, type_error};
use crate::json_text::{path_value, read_tool_schema_list, read_value, set_member, to_js};
use crate::token::WasmBiscuit;

/// The largest index a JavaScript number holds exactly, 2^53 - 1.
const MAX_INDEX: f64 = 9_007_199_254_740_991.0;

/// A caveat block, compiled and not yet appended.
#[wasm_bindgen(js_name = BlockBuilder)]
pub struct WasmBlockBuilder(pub(crate) BlockBuilder);

#[wasm_bindgen(js_class = BlockBuilder)]
impl WasmBlockBuilder {
    /// The block's Datalog, as Biscuit prints a block builder.
    #[wasm_bindgen(js_name = toString)]
    pub fn to_text(&self) -> String {
        self.0.to_string()
    }
}

pub(crate) fn read_policy_list(policies_json: &str) -> Result<Vec<ToolPolicy>, JsValue> {
    model::tool_policy_list_from_json(&read_value(policies_json)?)
        .map_err(|error| policy_error(&error))
}

/// An instant of milliseconds from the epoch, as the compiler takes it.
pub(crate) fn read_date_time(milliseconds: f64) -> Result<DateTime, JsValue> {
    if !milliseconds.is_finite() {
        return Err(type_error("expiresAt must be a valid date"));
    }

    let seconds = (milliseconds / 1000.0).floor();
    let microsecond = ((milliseconds - seconds * 1000.0) * 1000.0).floor();
    Ok(DateTime {
        local_seconds: seconds as i64,
        microsecond: microsecond.clamp(0.0, 999_999.0) as u32,
        offset_seconds: Some(0),
    })
}

/// Policies read from their JSON form (section 11.1) and written back
/// normalized (section 11.3): defaults filled in, values in order.
#[wasm_bindgen]
pub fn read_tool_policies(policies_json: &str) -> Result<JsValue, JsValue> {
    let policy_list = read_policy_list(policies_json)?;
    Ok(to_js(&json_form::tool_policy_list_to_json(&policy_list)))
}

/// Compiles policies into a caveat block (section 6.2) for the tools'
/// schemas (a JSON array of `{"server", "tool", "schema"}`); `block_index`,
/// the index the block will have in its token, is required when a policy
/// declares a budget.
#[wasm_bindgen]
pub fn compile_caveat_block(
    policies_json: &str,
    schemas_json: &str,
    expires_at: Option<f64>,
    block_index: Option<u32>,
) -> Result<WasmBlockBuilder, JsValue> {
    let policy_list = read_policy_list(policies_json)?;
    let schema_list = read_tool_schema_list(schemas_json)?;
    let expires_at = expires_at.map(read_date_time).transpose()?;
    compiler::compile_caveat_block(&policy_list, &schema_list, expires_at.as_ref(), block_index)
        .map(WasmBlockBuilder)
        .map_err(|error| policy_error(&error))
}

/// The statements of every block of a token, the authority block first
/// (section 8.1).
#[wasm_bindgen]
pub fn get_block_statement_list(token: &WasmBiscuit) -> Result<Array, JsValue> {
    let statement_list =
        decompiler::get_block_statement_list(&token.token).map_err(biscuit_error)?;
    Ok(statement_list
        .iter()
        .map(|statements| {
            statements
                .iter()
                .map(|statement| JsValue::from_str(statement))
                .collect::<Array>()
        })
        .collect())
}

/// The statements of one block's Datalog, as Biscuit prints it (section
/// 8.1).
#[wasm_bindgen]
pub fn get_statement_list(source: &str) -> Vec<String> {
    decompiler::get_statement_list(source)
}

/// What a statement the compiler writes means (section 8.3), null for a
/// statement of another shape: `kind`, `server` and `tool` of a guarded
/// check, `path`, `constraint` in its JSON form, and `bindings` of a
/// binding check (`server`, `tool`, `schemaHash`). `schemas_json`, as for
/// `compile_caveat_block`, reads values in real units.
#[wasm_bindgen]
pub fn recognize_check(
    source: &JsString,
    schemas_json: Option<String>,
    block_index: u32,
) -> Result<JsValue, JsValue> {
    // a source with a lone surrogate is no statement of the compiler
    let Some(source) = source.as_string().filter(|_| source.is_valid_utf16()) else {
        return Ok(JsValue::NULL);
    };
    let schema_list = match schemas_json {
        Some(schemas_json) => read_tool_schema_list(&schemas_json)?,
        None => Vec::new(),
    };
    let Some(recognized) = decompiler::recognize_check(&source, &schema_list, block_index) else {
        return Ok(JsValue::NULL);
    };

    let result = Object::new();
    let text = |text: Option<&str>| text.map_or(JsValue::NULL, JsValue::from_str);
    set_member(&result, "kind", JsValue::from_str(recognized.kind.as_str()));
    set_member(&result, "server", text(recognized.server.as_deref()));
    set_member(&result, "tool", text(recognized.tool.as_deref()));
    let path = recognized.path.as_deref().map(path_value);
    set_member(&result, "path", path.as_ref().map_or(JsValue::NULL, to_js));
    let constraint = recognized
        .constraint
        .as_ref()
        .map(json_form::constraint_to_json);
    set_member(
        &result,
        "constraint",
        constraint.as_ref().map_or(JsValue::NULL, to_js),
    );

    let bindings = recognized
        .binding_list
        .map_or(JsValue::NULL, |binding_list| {
            binding_list
                .iter()
                .map(|(server, tool, hash)| {
                    let binding = Object::new();
                    set_member(&binding, "server", JsValue::from_str(server));
                    set_member(&binding, "tool", JsValue::from_str(tool));
                    set_member(&binding, "schemaHash", Uint8Array::from(&hash[..]).into());
                    JsValue::from(binding)
                })
                .collect::<Array>()
                .into()
        });
    set_member(&result, "bindings", bindings);
    Ok(result.into())
}

/// The arguments of a tool's `inputSchema` a constraint can target, with
/// the constraint types offered and suggested (section 11.4).
#[wasm_bindgen]
pub fn get_argument_list(schema_json: &str) -> Result<Array, JsValue> {
    let schema = read_value(schema_json)?;
    Ok(json_form::get_argument_list(&schema)
        .iter()
        .map(to_js)
        .collect())
}

/// An argument path as refusals write it (`to`, `filters.max_price`,
/// `to[1]`): member names and array indices.
#[wasm_bindgen]
pub fn format_path(path: Vec<JsValue>) -> Result<String, JsValue> {
    let step_list = path
        .iter()
        .map(|step| {
            if let Some(key) = step.as_string() {
                return Ok(PathStep::Key(key));
            }

            match step.as_f64() {
                Some(index) if index >= 0.0 && index.fract() == 0.0 && index <= MAX_INDEX => {
                    Ok(PathStep::Index(index as u64))
                }
                _ => Err(type_error("a path step is a member name or an array index")),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(messages::format_path(&step_list))
}
