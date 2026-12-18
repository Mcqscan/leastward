//! Key types of Biscuit tokens: `Algorithm`, `PublicKey`, `PrivateKey`,
//! `KeyPair`: Ed25519, P-256 and P-384.

use std::str::FromStr;

use wasm_bindgen::prelude::*;

use crate::errors::type_error;

/// The signature algorithm of a key.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Ed25519 = "ed25519",
    Secp256r1 = "secp256r1",
    Secp384r1 = "secp384r1",
}

impl From<Algorithm> for biscuit_auth::Algorithm {
    fn from(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Secp256r1 => biscuit_auth::Algorithm::Secp256r1,
            Algorithm::Secp384r1 => biscuit_auth::Algorithm::Secp384r1,
            // the string enum's hidden variant of an unknown string is
            // refused by `read_algorithm` before conversion
            _ => biscuit_auth::Algorithm::Ed25519,
        }
    }
}

impl From<biscuit_auth::Algorithm> for Algorithm {
    fn from(algorithm: biscuit_auth::Algorithm) -> Self {
        match algorithm {
            biscuit_auth::Algorithm::Ed25519 => Algorithm::Ed25519,
            biscuit_auth::Algorithm::Secp256r1 => Algorithm::Secp256r1,
            biscuit_auth::Algorithm::Secp384r1 => Algorithm::Secp384r1,
            // biscuit-auth is pinned at 7.0.0, which has these three
            _ => unreachable!("an algorithm biscuit-auth 7.0.0 does not have"),
        }
    }
}

/// The algorithm, refusing a string that names none.
fn read_algorithm(algorithm: Algorithm) -> Result<biscuit_auth::Algorithm, JsValue> {
    match algorithm {
        Algorithm::Ed25519 | Algorithm::Secp256r1 | Algorithm::Secp384r1 => Ok(algorithm.into()),
        _ => Err(type_error("unknown algorithm")),
    }
}

/// A public key: the root key of an issuer, or a block's next key.
#[wasm_bindgen(js_name = PublicKey)]
#[derive(Clone, Copy)]
pub struct WasmPublicKey(pub(crate) biscuit_auth::PublicKey);

#[wasm_bindgen(js_class = PublicKey)]
impl WasmPublicKey {
    /// The key of its bytes: 32 for Ed25519, 33 (compressed SEC1) for
    /// P-256, 49 for P-384.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(data: &[u8], algorithm: Algorithm) -> Result<WasmPublicKey, JsValue> {
        biscuit_auth::PublicKey::from_bytes(data, read_algorithm(algorithm)?)
            .map(WasmPublicKey)
            .map_err(|error| type_error(error.to_string()))
    }

    /// The key of its text form, `<algorithm>/<hex>` (`ed25519/...`).
    #[wasm_bindgen(js_name = fromString)]
    pub fn from_string(text: &str) -> Result<WasmPublicKey, JsValue> {
        biscuit_auth::PublicKey::from_str(text)
            .map(WasmPublicKey)
            .map_err(|error| type_error(error.to_string()))
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// The text form, `<algorithm>/<hex>`.
    #[wasm_bindgen(js_name = toString)]
    pub fn to_text(&self) -> String {
        self.0.to_string()
    }

    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm().into()
    }
}

/// A private key, which signs tokens and blocks.
#[wasm_bindgen(js_name = PrivateKey)]
#[derive(Clone)]
pub struct WasmPrivateKey(pub(crate) biscuit_auth::PrivateKey);

#[wasm_bindgen(js_class = PrivateKey)]
impl WasmPrivateKey {
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(data: &[u8], algorithm: Algorithm) -> Result<WasmPrivateKey, JsValue> {
        biscuit_auth::PrivateKey::from_bytes(data, read_algorithm(algorithm)?)
            .map(WasmPrivateKey)
            .map_err(|error| type_error(error.to_string()))
    }

    /// The key of its text form, `<algorithm>-private/<hex>`.
    #[wasm_bindgen(js_name = fromString)]
    pub fn from_string(text: &str) -> Result<WasmPrivateKey, JsValue> {
        biscuit_auth::PrivateKey::from_str(text)
            .map(WasmPrivateKey)
            .map_err(|error| type_error(error.to_string()))
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    #[wasm_bindgen(js_name = toString)]
    pub fn to_text(&self) -> String {
        self.0.to_prefixed_string()
    }

    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm().into()
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> WasmPublicKey {
        WasmPublicKey(self.0.public())
    }
}

/// A new key pair, from the platform's random numbers
/// (`crypto.getRandomValues`).
#[wasm_bindgen(js_name = KeyPair)]
pub struct WasmKeyPair(biscuit_auth::PrivateKey);

#[wasm_bindgen(js_class = KeyPair)]
impl WasmKeyPair {
    /// A new key pair; Ed25519 when no algorithm is given.
    #[wasm_bindgen(constructor)]
    pub fn new(algorithm: Option<Algorithm>) -> Result<WasmKeyPair, JsValue> {
        let algorithm = read_algorithm(algorithm.unwrap_or(Algorithm::Ed25519))?;
        Ok(WasmKeyPair(biscuit_auth::PrivateKey::new_with_algorithm(
            algorithm,
        )))
    }

    #[wasm_bindgen(js_name = fromPrivateKey)]
    pub fn from_private_key(private_key: &WasmPrivateKey) -> WasmKeyPair {
        WasmKeyPair(private_key.0.clone())
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> WasmPublicKey {
        WasmPublicKey(self.0.public())
    }

    #[wasm_bindgen(js_name = privateKey)]
    pub fn private_key(&self) -> WasmPrivateKey {
        WasmPrivateKey(self.0.clone())
    }
}
