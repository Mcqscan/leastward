//! The projection on arbitrary text: a request body is read and its call
//! params checked, and a JSON object's `arguments` are projected on its
//! `schema` (each an empty object when missing), without panicking.
//!
//! Usage: `cargo +nightly fuzz run projection` in `rust/leastward`.

#![no_main]

use leastward::json::{self, get_member, ReadOptions, Value};
use leastward::projection;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(body) = projection::parse_request_bytes(data) {
        if let Some(params) = body.get("params") {
            let _ = projection::read_call_params(params);
        }
    }

    let Ok(Value::Object(members)) = json::read_bytes(data, &ReadOptions::lenient()) else {
        return;
    };
    let empty = Value::Object(Vec::new());
    let schema = get_member(&members, "schema").unwrap_or(&empty);
    let arguments = get_member(&members, "arguments").unwrap_or(&empty);
    let _ = projection::get_fact_list("server", "tool", arguments, schema, 0);
});
