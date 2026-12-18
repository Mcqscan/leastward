//! The token types: `Biscuit`, read from its bytes or base64 with its root
//! key, written back, attenuated with a block, and its blocks rendered as
//! Biscuit prints them; `UnverifiedBiscuit`, a token read without its root
//! key, to show it before it is verified.

use std::sync::Arc;

use biscuit_auth::{Biscuit, UnverifiedBiscuit};
use leastward::decompiler::PatternCheck;
use wasm_bindgen::prelude::*;

use crate::errors::{biscuit_error, type_error};
use crate::holder::WasmBlockBuilder;
use crate::keys::WasmPublicKey;

/// A token, with its pattern checks when `verifyToken` returned it (the
/// cost of a call reads them; a token without them has them read at each
/// call).
#[wasm_bindgen(js_name = Biscuit)]
#[derive(Clone)]
pub struct WasmBiscuit {
    pub(crate) token: Biscuit,
    pub(crate) pattern_check_list: Option<Arc<[PatternCheck]>>,
}

impl WasmBiscuit {
    pub fn new(token: Biscuit, pattern_check_list: Option<Arc<[PatternCheck]>>) -> Self {
        WasmBiscuit {
            token,
            pattern_check_list,
        }
    }
}

#[wasm_bindgen(js_class = Biscuit)]
impl WasmBiscuit {
    /// The token of its serialized bytes, its signatures verified with the
    /// root key. Not checked against the profile: `verifyToken` is.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(data: &[u8], root: &WasmPublicKey) -> Result<WasmBiscuit, JsValue> {
        Biscuit::from(data, root.0)
            .map(|token| WasmBiscuit::new(token, None))
            .map_err(|error| type_error(error.to_string()))
    }

    /// The token of its URL-safe base64, as `fromBytes`.
    #[wasm_bindgen(js_name = fromBase64)]
    pub fn from_base64(text: &str, root: &WasmPublicKey) -> Result<WasmBiscuit, JsValue> {
        Biscuit::from_base64(text, root.0)
            .map(|token| WasmBiscuit::new(token, None))
            .map_err(|error| type_error(error.to_string()))
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {
        self.token.to_vec().map_err(biscuit_error)
    }

    /// URL-safe base64, as tokens travel in `Authorization` headers.
    #[wasm_bindgen(js_name = toBase64)]
    pub fn to_base64(&self) -> Result<String, JsValue> {
        self.token.to_base64().map_err(biscuit_error)
    }

    /// A new token: this one with the block appended, signed with a fresh
    /// key (`crypto.getRandomValues`). The token itself is unchanged.
    pub fn append(&self, block: &WasmBlockBuilder) -> Result<WasmBiscuit, JsValue> {
        self.token
            .append(block.0.clone())
            .map(|token| WasmBiscuit::new(token, None))
            .map_err(biscuit_error)
    }

    #[wasm_bindgen(js_name = blockCount)]
    pub fn block_count(&self) -> usize {
        self.token.block_count()
    }

    /// The Datalog of a block, as Biscuit prints it; 0 is the authority
    /// block.
    #[wasm_bindgen(js_name = blockSource)]
    pub fn block_source(&self, index: usize) -> Result<String, JsValue> {
        self.token.print_block_source(index).map_err(biscuit_error)
    }

    /// The root key id the token names, if any.
    #[wasm_bindgen(getter, js_name = rootKeyId)]
    pub fn root_key_id(&self) -> Option<u32> {
        self.token.root_key_id()
    }

    /// One revocation id per block, in block order, lower-case hex
    /// (Biscuit's alternate ids of ECDSA signatures left out).
    #[wasm_bindgen(getter, js_name = revocationIds)]
    pub fn revocation_ids(&self) -> Vec<String> {
        hex_list(
            self.token.revocation_identifiers(),
            self.token.block_count(),
        )
    }
}

/// A token read without its root key: the signatures between its blocks
/// are checked, the root's only by `verify`.
#[wasm_bindgen(js_name = UnverifiedBiscuit)]
pub struct WasmUnverifiedBiscuit(UnverifiedBiscuit);

#[wasm_bindgen(js_class = UnverifiedBiscuit)]
impl WasmUnverifiedBiscuit {
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(data: &[u8]) -> Result<WasmUnverifiedBiscuit, JsValue> {
        UnverifiedBiscuit::from(data)
            .map(WasmUnverifiedBiscuit)
            .map_err(|error| type_error(error.to_string()))
    }

    /// The token of its URL-safe base64, as `fromBytes`.
    #[wasm_bindgen(js_name = fromBase64)]
    pub fn from_base64(text: &str) -> Result<WasmUnverifiedBiscuit, JsValue> {
        UnverifiedBiscuit::from_base64(text)
            .map(WasmUnverifiedBiscuit)
            .map_err(|error| type_error(error.to_string()))
    }

    #[wasm_bindgen(js_name = blockCount)]
    pub fn block_count(&self) -> usize {
        self.0.block_count()
    }

    /// The Datalog of a block, as Biscuit prints it; 0 is the authority
    /// block.
    #[wasm_bindgen(js_name = blockSource)]
    pub fn block_source(&self, index: usize) -> Result<String, JsValue> {
        self.0.print_block_source(index).map_err(biscuit_error)
    }

    #[wasm_bindgen(getter, js_name = rootKeyId)]
    pub fn root_key_id(&self) -> Option<u32> {
        self.0.root_key_id()
    }

    /// One revocation id per block, as `Biscuit.revocationIds`.
    #[wasm_bindgen(getter, js_name = revocationIds)]
    pub fn revocation_ids(&self) -> Vec<String> {
        hex_list(self.0.revocation_identifiers(), self.0.block_count())
    }

    /// The token, its root signature checked with `root`, as
    /// `Biscuit.fromBytes`. Not checked against the profile:
    /// `verifyToken` is.
    pub fn verify(&self, root: &WasmPublicKey) -> Result<WasmBiscuit, JsValue> {
        self.0
            .clone()
            .verify(root.0)
            .map(|token| WasmBiscuit::new(token, None))
            .map_err(|error| type_error(error.to_string()))
    }
}

/// The first `count` ids, lower-case hex (Biscuit's alternate ids of ECDSA
/// signatures left out).
fn hex_list(id_list: Vec<Vec<u8>>, count: usize) -> Vec<String> {
    id_list
        .iter()
        .take(count)
        .map(|id| id.iter().map(|byte| format!("{byte:02x}")).collect())
        .collect()
}
