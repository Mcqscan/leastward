//! Reading blocks back on arbitrary text, as a holder can write any check:
//! splitting statements and recognizing a check, with and without the
//! round trip, never panic; a recognized constraint is described,
//! explained, written as its JSON form and as a schema fragment.
//!
//! Usage: `cargo +nightly fuzz run decompiler` in `rust/leastward`.

#![no_main]

use std::sync::LazyLock;

use leastward::compiler::ToolSchema;
use leastward::json::{read_str, ReadOptions};
use leastward::{decompiler, json_form, messages};
use libfuzzer_sys::fuzz_target;

// the tool of the vectors, with an argument of each kind a constraint reads
static SCHEMA_LIST: LazyLock<Vec<ToolSchema>> = LazyLock::new(|| {
    let schema = read_str(
        r#"{"type": "object", "properties": {
            "amount": {"type": "number"}, "count": {"type": "integer"},
            "to": {"type": "string"}, "when": {"type": "string", "format": "date-time"},
            "flag": {"type": "boolean"},
            "tags": {"type": "array", "items": {"type": "string"}}}}"#,
        &ReadOptions::lenient(),
    )
    .expect("schema");
    vec![ToolSchema {
        server: "example".to_owned(),
        tool: "tool".to_owned(),
        schema,
    }]
});

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    for statement in decompiler::get_statement_list(text) {
        let _ = decompiler::recognize_check_as_written(&statement, &SCHEMA_LIST, 0);
        let Some(recognized) = decompiler::recognize_check(&statement, &SCHEMA_LIST, 0) else {
            continue;
        };
        if let Some(constraint) = recognized.constraint {
            let _ = messages::describe(&constraint, false);
            let _ = messages::explain_violation(&constraint, None);
            let _ = messages::to_schema_fragment(&constraint);
            let _ = json_form::constraint_to_json(&constraint);
        }
    }
});
