//! Schema reading on arbitrary JSON: normalization, the argument summary and
//! the schema hash never panic; the normalized schema holds at most
//! `MAX_REF_EXPANSION_SIZE` JSON values more than the schema; no summary
//! path is longer than `MAX_DEPTH` steps; the streamed schema hash is the
//! SHA-256 of the summary written as canonical JSON values.
//!
//! Usage: `cargo +nightly fuzz run schema` in `rust/agentdiet`.

#![no_main]

use agentdiet::canonical::{to_canonical_json, CanonicalJsonError};
use agentdiet::json::{self, ReadOptions, Value, MAX_DEPTH};
use agentdiet::json_form;
use agentdiet::schema::{self, value_count, MAX_REF_EXPANSION_SIZE, SCHEMA_HASH_LENGTH};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fn hash_by_values(normalized: &Value) -> Result<[u8; SCHEMA_HASH_LENGTH], CanonicalJsonError> {
    let mut keyed = Vec::new();
    for entry in schema::summarize(normalized) {
        keyed.push((to_canonical_json(entry.get("path").expect("path"))?, entry));
    }
    keyed.sort_by(|(left, _), (right, _)| left.cmp(right));
    let summary = Value::Array(keyed.into_iter().map(|(_, entry)| entry).collect());
    let digest = Sha256::digest(to_canonical_json(&summary)?.as_bytes());
    let mut hash = [0; SCHEMA_HASH_LENGTH];
    hash.copy_from_slice(&digest[..SCHEMA_HASH_LENGTH]);
    Ok(hash)
}

fuzz_target!(|data: &[u8]| {
    let Ok(schema) = json::read_bytes(data, &ReadOptions::lenient()) else {
        return;
    };

    let normalized = schema::get_normalized(&schema);
    assert!(value_count(&normalized.value) <= value_count(&schema) + MAX_REF_EXPANSION_SIZE);
    for entry in schema::summarize(&normalized.value) {
        let path = entry.get("path").and_then(Value::as_array).expect("path");
        assert!(path.len() <= MAX_DEPTH);
    }
    assert_eq!(normalized.hash, hash_by_values(&normalized.value));

    let _ = json_form::get_argument_list(&schema);
});
