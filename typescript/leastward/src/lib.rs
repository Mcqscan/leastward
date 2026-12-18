//! WebAssembly binding of the Leastward core library, built for
//! wasm32-unknown-unknown and wrapped by the TypeScript package in this
//! directory (`src/*.ts`).
//!
//! The exports are the thin layer: plain parameters (strings, numbers, JSON
//! text), opaque handles for what the core keeps (`Biscuit`, `CallDecision`,
//! `BudgetEntry`, `BlockBuilder`, the trusted issuers) borrowed rather than
//! moved, and errors thrown as `Error` objects whose `kind` says which
//! TypeScript error class the package raises. Values that must stay exact
//! (arguments, policies, i64 amounts) cross as JSON text or `bigint`, never
//! as JavaScript numbers.
//!
//! Modules: `keys` the key types, `token` the token types, `json_text` JSON
//! text both ways, `errors` the thrown objects, `resource_server` token
//! verification, listing and call decisions, `holder` the compilation of
//! caveat blocks and their reading back, `issuer` the compilation of grant
//! blocks, `compression` the compressed text form of tokens, `audit` the
//! audit events of a resource server and a holder (profile chapter 10).

use wasm_bindgen::prelude::*;

pub mod audit;
pub mod compression;
pub mod errors;
pub mod holder;
pub mod issuer;
pub mod json_text;
pub mod keys;
pub mod resource_server;
pub mod token;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(message: &str);
}

/// Writes a panic's message to the console before the module traps: the
/// core does not panic on any input, so a panic is a bug to report.
#[wasm_bindgen(start)]
fn start() {
    std::panic::set_hook(Box::new(|info| console_error(&info.to_string())));
}
