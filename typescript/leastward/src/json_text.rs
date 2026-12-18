//! JSON text both ways. Values cross the boundary as text, read by the
//! core's reader, so that numbers keep their digits: integer text stays an
//! exact integer and other number text the binary64 nearest to it, as the
//! profile's projection reads them (section 2.4). The TypeScript package
//! writes JavaScript values to this text (`json.ts`).

use leastward::canonical;
use leastward::errors::{InvalidRequestCode, InvalidRequestError};
use leastward::json::{self, ReadError, ReadOptions, Value, HARD_MAX_DEPTH};
use leastward::schema::PathStep;
use wasm_bindgen::JsValue;

use crate::errors::{invalid_request_error, type_error};

/// Reads a value given by the caller (arguments, a schema, tools):
/// duplicate member names and nesting past `HARD_MAX_DEPTH` are invalid
/// requests, as a parsed request body refuses them; lone surrogates are
/// kept, flagged, for the core to refuse where it does.
pub fn read_value(text: &str) -> Result<Value, JsValue> {
    let options = ReadOptions {
        refuse_duplicates: true,
        max_depth: Some(HARD_MAX_DEPTH),
        refuse_surrogates: false,
    };
    json::read_str(text, &options).map_err(|error| match error {
        ReadError::Syntax { .. } => type_error(error.to_string()),
        ReadError::DuplicateName(_) => invalid_request_error(
            &InvalidRequestError::new(InvalidRequestCode::DuplicateName, error.to_string()),
            None,
        ),
        ReadError::TooDeep => invalid_request_error(
            &InvalidRequestError::new(
                InvalidRequestCode::TooDeep,
                format!("nested deeper than {HARD_MAX_DEPTH} levels"),
            ),
            None,
        ),
        ReadError::Surrogate => type_error(error.to_string()),
    })
}

/// A value's JSON text: numbers as their text, strings and member names as
/// `JSON.stringify` writes them.
pub fn write_value(value: &Value) -> String {
    let mut output = String::new();
    write_into(value, &mut output);
    output
}

fn write_into(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => output.push_str(number.text()),
        Value::String(text) => canonical::write_string(text.as_str(), output),
        Value::Array(item_list) => {
            output.push('[');
            for (index, item) in item_list.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_into(item, output);
            }
            output.push(']');
        }
        Value::Object(member_list) => {
            output.push('{');
            for (index, (key, item)) in member_list.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                canonical::write_string(key.as_str(), output);
                output.push(':');
                write_into(item, output);
            }
            output.push('}');
        }
    }
}

/// An argument path as a JSON array: member names and array indices.
pub fn path_value(path: &[PathStep]) -> Value {
    Value::Array(
        path.iter()
            .map(|step| match step {
                PathStep::Key(key) => Value::string(key.clone()),
                PathStep::Index(index) => integer(*index),
            })
            .collect(),
    )
}

pub fn integer(value: impl ToString) -> Value {
    Value::Number(json::Number::from_json_text(value.to_string()))
}

pub fn text_or_null(text: Option<&str>) -> Value {
    text.map_or(Value::Null, Value::string)
}

/// An object of its members, in order.
pub fn object(member_list: Vec<(&str, Value)>) -> Value {
    Value::Object(
        member_list
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}
