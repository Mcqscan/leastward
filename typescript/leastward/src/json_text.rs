//! JSON text both ways. Values cross the boundary as text, read by the
//! core's reader, so that numbers keep their digits: integer text stays an
//! exact integer and other number text the binary64 nearest to it, as the
//! profile's projection reads them (section 2.4). The TypeScript package
//! writes JavaScript values to this text (`json.ts`). Values the core
//! returns as data (policies, recognized checks, arguments) cross as
//! JavaScript values, built by `to_js`, integers past 2^53 as `bigint`.

use js_sys::{Array, BigInt, Object, Reflect};
use leastward::canonical;
use leastward::compiler::ToolSchema;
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

/// The largest integer a JavaScript number holds exactly, 2^53 - 1.
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// A value as a JavaScript value: objects as plain objects (members in
/// order), integer text past 2^53 as `bigint`, other number text as the
/// nearest number. `toJsonText` writes the result back to the same digits.
pub fn to_js(value: &Value) -> JsValue {
    match value {
        Value::Null => JsValue::NULL,
        Value::Bool(flag) => JsValue::from_bool(*flag),
        Value::Number(number) => {
            let text = number.text();
            let is_unsafe_integer = number.is_integer_text()
                && !text
                    .parse::<i64>()
                    .is_ok_and(|integer| integer.unsigned_abs() <= MAX_SAFE_INTEGER.unsigned_abs());
            if is_unsafe_integer {
                if let Ok(integer) = BigInt::new(&JsValue::from_str(text)) {
                    return integer.into();
                }
            }
            JsValue::from_f64(number.to_f64())
        }
        Value::String(text) => JsValue::from_str(text.as_str()),
        Value::Array(item_list) => item_list.iter().map(to_js).collect::<Array>().into(),
        Value::Object(member_list) => {
            let object = Object::new();
            for (key, item) in member_list {
                set_member(&object, key.as_str(), to_js(item));
            }
            object.into()
        }
    }
}

/// Sets an own member of a fresh object, `__proto__` included (an
/// assignment would set the prototype instead).
pub fn set_member(object: &Object, key: &str, value: JsValue) {
    if key == "__proto__" {
        let descriptor = Object::new();
        let _ = Reflect::set(&descriptor, &JsValue::from_str("value"), &value);
        for flag in ["writable", "enumerable", "configurable"] {
            let _ = Reflect::set(&descriptor, &JsValue::from_str(flag), &JsValue::TRUE);
        }
        Object::define_property(object, &JsValue::from_str(key), &descriptor);
        return;
    }

    // setting a member of a fresh object cannot fail
    let _ = Reflect::set(object, &JsValue::from_str(key), &value);
}

/// The tools' schemas of a JSON array of `{"server", "tool", "schema"}`,
/// as the compiler and the decompiler take them.
pub fn read_tool_schema_list(schemas_json: &str) -> Result<Vec<ToolSchema>, JsValue> {
    let Value::Array(item_list) = read_value(schemas_json)? else {
        return Err(type_error("the schemas must be an array"));
    };
    item_list
        .into_iter()
        .map(|item| {
            let server = item.get("server").and_then(Value::as_str);
            let tool = item.get("tool").and_then(Value::as_str);
            let (Some(server), Some(tool), Some(schema)) = (server, tool, item.get("schema"))
            else {
                return Err(type_error(
                    "each schema needs a server, a tool and a schema",
                ));
            };
            Ok(ToolSchema {
                server: server.to_owned(),
                tool: tool.to_owned(),
                schema: schema.clone(),
            })
        })
        .collect()
}
