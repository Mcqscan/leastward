//! The core's JSON reader against serde_json on the texts both accept:
//! the same values, numbers compared by value (serde_json with
//! `float_roundtrip`, so floats are correctly rounded on both sides), the
//! same member order (serde_json with `preserve_order`; duplicates keep the
//! place of the first and the value of the last on both sides). A text
//! serde_json accepts and the core refuses is a divergence, except an
//! integer of more than 4,300 digits (CPython's limit, kept by the core).
//! Every entry point must return without panicking: text and bytes, with
//! the request options and the lenient ones.
//!
//! Usage: `cargo +nightly fuzz run json_reader` in `rust/leastward`.

#![no_main]

use leastward::json::{self, ReadOptions, Value, MAX_INTEGER_DIGITS};
use libfuzzer_sys::fuzz_target;

fn same_value(core: &Value, other: &serde_json::Value) -> bool {
    match (core, other) {
        (Value::Null, serde_json::Value::Null) => true,
        (Value::Bool(left), serde_json::Value::Bool(right)) => left == right,
        (Value::String(left), serde_json::Value::String(right)) => {
            !left.has_surrogate() && left.as_str() == right
        }
        (Value::Number(left), serde_json::Value::Number(right)) => {
            if left.is_integer_text() {
                if let Some(integer) = right.as_i64() {
                    return left.text().parse::<i64>() == Ok(integer);
                }
                if let Some(integer) = right.as_u64() {
                    return left.text().parse::<u64>() == Ok(integer);
                }
            }
            let (left, right) = (left.to_f64(), right.as_f64().unwrap_or(f64::NAN));
            left == right || (left.is_infinite() && right.is_infinite())
        }
        (Value::Array(left), serde_json::Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(a, b)| same_value(a, b))
        }
        (Value::Object(left), serde_json::Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().zip(right).all(|((key, value), (other_key, other))| {
                    key.as_str() == other_key && same_value(value, other)
                })
        }
        _ => false,
    }
}

fn has_long_integer(text: &str) -> bool {
    let mut run = 0;
    for byte in text.bytes() {
        if byte.is_ascii_digit() {
            run += 1;
            if run > MAX_INTEGER_DIGITS {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fuzz_target!(|data: &[u8]| {
    let _ = json::read_bytes(data, &ReadOptions::request());
    let _ = json::read_bytes(data, &ReadOptions::lenient());
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = json::read_str(text, &ReadOptions::request());

    let core = json::read_str(text, &ReadOptions::lenient());
    let other = serde_json::from_str::<serde_json::Value>(text);
    match (core, other) {
        (Ok(core), Ok(other)) => assert!(same_value(&core, &other), "values differ: {text:?}"),
        (Err(error), Ok(_)) => {
            assert!(has_long_integer(text), "refused by the core only ({error}): {text:?}")
        }
        _ => {}
    }
});
