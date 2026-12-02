//! Decimals of Python callers (`Decimal` text, exponent included) on
//! arbitrary text: reading, scaling and comparing never panic nor allocate
//! from the exponent; a decimal within `MAX_DECIMAL_DIGITS` written
//! positionally takes as many digits as counted and reads back the same;
//! a bound or value of a constraint is refused past the limit or written
//! back, described and compiled.
//!
//! Usage: `cargo +nightly fuzz run decimal -- -malloc_limit_mb=256` in
//! `rust/leastward`.

#![no_main]

use leastward::compiler;
use leastward::decimal::{Decimal, MAX_DECIMAL_DIGITS};
use leastward::json::{read_str, JsonString, Number, ReadOptions, Value};
use leastward::{json_form, messages, model};
use libfuzzer_sys::fuzz_target;

fn member(key: &str, value: Value) -> (JsonString, Value) {
    (JsonString::new(key), value)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let number = Number::from_decimal_text(text);

    if let Some(decimal) = Decimal::from_number(&number) {
        let _ = decimal.scale();
        let _ = decimal.to_i128();
        let _ = decimal.cmp(&Decimal::from_i64(1));
        let _ = decimal.to_string();
        let count = decimal.positional_digit_count();
        if count <= MAX_DECIMAL_DIGITS {
            let positional = decimal.to_positional();
            let digit_count = positional.bytes().filter(u8::is_ascii_digit).count() as u64;
            assert_eq!(digit_count, count.max(1), "{text:?} as {positional:?}");
            assert_eq!(Decimal::parse(&positional), Some(decimal), "{text:?}");
        }
    }
    let _ = messages::render_number(&number);

    let schema = read_str(
        r#"{"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "integer"}}}"#,
        &ReadOptions::lenient(),
    )
    .expect("schema");
    let path = Value::Array(vec![Value::string("a")]);
    let at_most = Value::Object(vec![
        member("type", Value::string("at_most")),
        member("path", path.clone()),
        member("max", Value::Number(number.clone())),
    ]);
    let equals = Value::Object(vec![
        member("type", Value::string("equals")),
        member("path", path),
        member("value", Value::Number(number)),
    ]);
    for constraint in [at_most, equals] {
        let Ok(constraint) = model::constraint_from_json(&constraint) else {
            continue;
        };
        let _ = json_form::constraint_to_json(&constraint);
        let _ = messages::describe(&constraint, false);
        let _ = messages::to_schema_fragment(&constraint);
        let _ = compiler::compile_constraint(&constraint, &schema);
    }
});
