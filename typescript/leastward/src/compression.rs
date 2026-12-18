//! The compressed text form of tokens (profile section 6.7):
//! `leastward-deflate-2.` and the base64 of a raw DEFLATE stream of the
//! serialized token, with the profile's dictionary.

use leastward::compression;
use wasm_bindgen::prelude::*;

use crate::errors::{biscuit_error, compression_error};
use crate::token::WasmBiscuit;

/// The compressed form of a token.
#[wasm_bindgen]
pub fn compress_token(token: &WasmBiscuit) -> Result<String, JsValue> {
    let data = token.token.to_vec().map_err(biscuit_error)?;
    Ok(compression::compress_token(&data))
}

/// The serialized token of a text of either form, unverified: decompressed
/// when it starts with `leastward-deflate-<version>.`, base64-decoded
/// otherwise.
#[wasm_bindgen]
pub fn decompress_token(text: &str) -> Result<Vec<u8>, JsValue> {
    compression::decompress_token(text).map_err(|error| compression_error(&error))
}
