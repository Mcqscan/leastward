//! RFC 8785 canonical JSON (JSON Canonicalization Scheme), the canonical
//! JSON of the profile: schema hashes and audit argument hashes.
//!
//! No white space; members sorted by the UTF-16 code units of their names;
//! strings with `"`, `\` and control characters escaped as ECMAScript's
//! `JSON.stringify` writes them, everything else as is; numbers as the
//! binary64 nearest to them, written as ECMAScript's `Number::toString`
//! writes it (`1` for `1.0`, `1e+21`, `1e-7`, `0` for `-0`). A number beyond
//! binary64 (`1e400`, an integer too large for a double) or a string with a
//! lone surrogate cannot be written.

use std::fmt;

use crate::json::{Number, Value};

/// A value RFC 8785 cannot write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalJsonError {
    NumberBeyondBinary64(String),
    Surrogate,
}

impl fmt::Display for CanonicalJsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalJsonError::NumberBeyondBinary64(text) => {
                write!(formatter, "number beyond binary64: {text}")
            }
            CanonicalJsonError::Surrogate => write!(formatter, "a string holds a lone surrogate"),
        }
    }
}

impl std::error::Error for CanonicalJsonError {}

/// The canonical text of a value; encode it in UTF-8 to hash it.
pub fn to_canonical_json(value: &Value) -> Result<String, CanonicalJsonError> {
    let mut output = String::new();
    write_value(value, &mut output)?;
    Ok(output)
}

fn write_value(value: &Value, output: &mut String) -> Result<(), CanonicalJsonError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => output.push_str(&number_to_canonical_text(number)?),
        Value::String(text) => {
            if text.has_surrogate() {
                return Err(CanonicalJsonError::Surrogate);
            }
            write_string(text.as_str(), output);
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_value(item, output)?;
            }
            output.push(']');
        }
        Value::Object(members) => {
            if members.iter().any(|(key, _)| key.has_surrogate()) {
                return Err(CanonicalJsonError::Surrogate);
            }
            let mut sorted: Vec<_> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| {
                left.as_str()
                    .encode_utf16()
                    .cmp(right.as_str().encode_utf16())
            });
            output.push('{');
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(key.as_str(), output);
                output.push(':');
                write_value(item, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// Writes a string as `JSON.stringify` (and `json.dumps(ensure_ascii=False)`).
pub fn write_string(text: &str, output: &mut String) {
    output.push('"');
    for character in text.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\u{8}' => output.push_str("\\b"),
            '\u{c}' => output.push_str("\\f"),
            '\u{0}'..='\u{1f}' => output.push_str(&format!("\\u{:04x}", character as u32)),
            _ => output.push(character),
        }
    }
    output.push('"');
}

/// A number as ECMAScript's `Number::toString` writes its binary64 value.
pub fn number_to_canonical_text(number: &Number) -> Result<String, CanonicalJsonError> {
    let value = number.to_f64();
    if !value.is_finite() {
        return Err(CanonicalJsonError::NumberBeyondBinary64(
            number.text().to_owned(),
        ));
    }
    Ok(f64_to_ecmascript(value))
}

/// A finite binary64 as ECMAScript's `Number::toString` writes it.
pub fn f64_to_ecmascript(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }

    // ryu gives the shortest digits; read them back as digits and exponent
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value.abs());
    let (mantissa, mut exponent) = match text.find('e') {
        Some(index) => (
            &text[..index],
            text[index + 1..].parse::<i32>().expect("exponent"),
        ),
        None => (text, 0),
    };
    let (integer_part, fraction_part) = match mantissa.find('.') {
        Some(index) => (&mantissa[..index], &mantissa[index + 1..]),
        None => (mantissa, ""),
    };
    exponent -= fraction_part.len() as i32;
    let mut digits: String = format!("{integer_part}{fraction_part}")
        .trim_start_matches('0')
        .to_owned();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
        exponent += 1;
    }

    // ECMAScript's k (digit count) and n (position of the decimal point)
    let digit_count = digits.len() as i32;
    let point = exponent + digit_count;
    let sign = if value < 0.0 { "-" } else { "" };
    if digit_count <= point && point <= 21 {
        return format!(
            "{sign}{digits}{}",
            "0".repeat((point - digit_count) as usize)
        );
    }
    if 0 < point && point <= 21 {
        let (integer, fraction) = digits.split_at(point as usize);
        return format!("{sign}{integer}.{fraction}");
    }
    if -6 < point && point <= 0 {
        return format!("{sign}0.{}{digits}", "0".repeat((-point) as usize));
    }
    let exponent_text = format!(
        "{}{}",
        if point - 1 >= 0 { '+' } else { '-' },
        (point - 1).abs()
    );
    if digit_count == 1 {
        return format!("{sign}{digits}e{exponent_text}");
    }
    format!("{sign}{}.{}e{exponent_text}", &digits[..1], &digits[1..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{read_str, ReadOptions};

    fn canonical(text: &str) -> String {
        to_canonical_json(&read_str(text, &ReadOptions::lenient()).unwrap()).unwrap()
    }

    #[test]
    fn numbers() {
        assert_eq!(
            canonical("[1.0, -0.0, 1e21, 1e-7, 123e-20, 0.000001, 1e20, 4.5, 9007199254740993]"),
            "[1,0,1e+21,1e-7,1.23e-18,0.000001,100000000000000000000,4.5,9007199254740992]"
        );
        assert!(to_canonical_json(&read_str("1e400", &ReadOptions::lenient()).unwrap()).is_err());
    }

    #[test]
    fn members_by_utf16_code_units() {
        assert_eq!(
            canonical("{\"\u{e000}\": 1, \"\u{10000}\": 2, \"b\": 3, \"a\\n\": 4}"),
            "{\"a\\n\":4,\"b\":3,\"\u{10000}\":2,\"\u{e000}\":1}"
        );
    }
}
