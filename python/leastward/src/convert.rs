//! Python objects to the core's JSON values and back, and the exceptions
//! of the Python modules raised from the core's errors.
//!
//! Python to `Value` (arguments, schemas, policies): dicts in insertion
//! order, ints exact whatever their size, `Decimal`s as their text, floats
//! as their shortest text; infinite and NaN floats and non-finite
//! `Decimal`s become the out-of-range number. A str that does not encode
//! to UTF-8 (a lone surrogate) is flagged as holding one. Anything else is
//! no JSON value.
//!
//! `Value` to Python: what `json.loads` returns, an exact int for integer
//! text, a float otherwise (infinite past binary64); exact decimals as
//! `Decimal`.

use leastward::errors::{InvalidRequestCode, InvalidRequestError, PolicyError, ProjectionError};
use leastward::json::{JsonString, Number, NumberKind, Value, HARD_MAX_DEPTH};
use leastward::schema::PathStep;
use num_bigint::BigInt;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple, PyType};

/// Why a Python object is not a JSON value.
#[derive(Debug)]
pub enum ConvertError {
    /// A value of no JSON type (the type's name), or a dict key that is
    /// not a str.
    NotJson(String),
    /// Nested past the converter's own limit: refused `too_deep`, as the
    /// core's reader refuses such a text.
    TooDeep,
    Python(PyErr),
}

impl From<PyErr> for ConvertError {
    fn from(error: PyErr) -> Self {
        ConvertError::Python(error)
    }
}

impl From<ConvertError> for PyErr {
    fn from(error: ConvertError) -> Self {
        match error {
            ConvertError::NotJson(name) => {
                PyTypeError::new_err(format!("unsupported JSON value type: {name}"))
            }
            ConvertError::TooDeep => Python::attach(|py| {
                invalid_request_error(
                    py,
                    &InvalidRequestError::new(
                        InvalidRequestCode::TooDeep,
                        format!("nested deeper than {HARD_MAX_DEPTH} levels"),
                    ),
                )
            }),
            ConvertError::Python(error) => error,
        }
    }
}

fn decimal_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    static DECIMAL: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    DECIMAL.import(py, "decimal", "Decimal")
}

/// A str as the core's string, with its code units when it held a lone
/// surrogate.
pub fn string_from_py(text: &Bound<'_, PyString>) -> JsonString {
    match text.to_str() {
        Ok(text) => JsonString::new(text),
        Err(_) => {
            let lossy = text.to_string_lossy().into_owned();
            // surrogatepass encodes every str
            let wtf8 = text
                .call_method1("encode", ("utf-8", "surrogatepass"))
                .and_then(|encoded| encoded.extract::<Vec<u8>>())
                .unwrap_or_else(|_| lossy.clone().into_bytes());
            JsonString::with_surrogate(lossy, wtf8)
        }
    }
}

/// A Python object as a JSON value (see the module documentation).
pub fn value_from_py(value: &Bound<'_, PyAny>) -> Result<Value, ConvertError> {
    read_value(value, 0)
}

// containers here, scalars in `read_scalar`: the frame that recurses stays
// small, as 1,000 levels of it must fit in a thread's stack
fn read_value(value: &Bound<'_, PyAny>, depth: usize) -> Result<Value, ConvertError> {
    if depth > HARD_MAX_DEPTH {
        return Err(ConvertError::TooDeep);
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut members = Vec::with_capacity(dict.len());
        for (key, item) in dict.copy()?.iter() {
            let Ok(key) = key.cast::<PyString>() else {
                return Err(ConvertError::NotJson(type_name(&key)));
            };
            members.push((string_from_py(key), read_value(&item, depth + 1)?));
        }
        return Ok(Value::Object(members));
    }
    if let Ok(list) = value.cast::<PyList>() {
        let mut item_list = Vec::with_capacity(list.len());
        for item in list.iter() {
            item_list.push(read_value(&item, depth + 1)?);
        }
        return Ok(Value::Array(item_list));
    }
    if let Ok(tuple) = value.cast::<PyTuple>() {
        let mut item_list = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            item_list.push(read_value(&item, depth + 1)?);
        }
        return Ok(Value::Array(item_list));
    }
    read_scalar(value)
}

#[inline(never)]
fn read_scalar(value: &Bound<'_, PyAny>) -> Result<Value, ConvertError> {
    if value.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Value::Bool(flag.is_true()));
    }
    if value.is_instance_of::<PyInt>() {
        let integer: BigInt = value.extract()?;
        return Ok(Value::Number(Number::from_json_text(integer.to_string())));
    }
    if let Ok(float) = value.cast::<PyFloat>() {
        return Ok(Value::Number(number_from_f64(float.value())));
    }
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(Value::String(string_from_py(text)));
    }
    if value.is_instance(decimal_type(value.py())?)? {
        let is_finite: bool = value.call_method0("is_finite")?.extract()?;
        if !is_finite {
            return Ok(Value::Number(Number::non_finite()));
        }
        let text: String = value.str()?.extract()?;
        return Ok(Value::Number(Number::from_decimal_text(text)));
    }
    Err(ConvertError::NotJson(type_name(value)))
}

fn type_name(value: &Bound<'_, PyAny>) -> String {
    value
        .get_type()
        .name()
        .map(|name| name.to_string())
        .unwrap_or_default()
}

/// A float as a number: its shortest text, out of range when not finite.
pub fn number_from_f64(value: f64) -> Number {
    if !value.is_finite() {
        return Number::non_finite();
    }
    let mut buffer = ryu::Buffer::new();
    Number::from_json_text(buffer.format_finite(value))
}

/// A JSON value as `json.loads` returns it (see the module documentation).
pub fn value_to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(flag) => PyBool::new(py, *flag).to_owned().into_any(),
        Value::Number(number) => number_to_py(py, number)?,
        Value::String(text) => PyString::new(py, text.as_str()).into_any(),
        Value::Array(item_list) => {
            let item_list = item_list
                .iter()
                .map(|item| value_to_py(py, item))
                .collect::<PyResult<Vec<_>>>()?;
            PyList::new(py, item_list)?.into_any()
        }
        Value::Object(members) => {
            let dict = PyDict::new(py);
            for (key, item) in members {
                dict.set_item(key.as_str(), value_to_py(py, item)?)?;
            }
            dict.into_any()
        }
    })
}

/// A number as `json.loads` reads its text; an exact decimal as `Decimal`.
pub fn number_to_py<'py>(py: Python<'py>, number: &Number) -> PyResult<Bound<'py, PyAny>> {
    match number.kind() {
        NumberKind::Json if number.is_integer_text() => {
            let integer: BigInt = number
                .text()
                .parse()
                .map_err(|_| PyTypeError::new_err("integer text"))?;
            Ok(integer.into_pyobject(py)?.into_any())
        }
        NumberKind::Json => Ok(PyFloat::new(py, number.to_f64()).into_any()),
        NumberKind::Decimal => decimal_type(py)?.call1((number.text(),)),
        NumberKind::NonFinite => Ok(PyFloat::new(py, f64::INFINITY).into_any()),
    }
}

/// A path as a Python list of str and int steps.
pub fn path_to_py<'py>(py: Python<'py>, path: &[PathStep]) -> PyResult<Bound<'py, PyList>> {
    let step_list: Vec<Bound<'py, PyAny>> = path
        .iter()
        .map(|step| match step {
            PathStep::Key(key) => Ok(PyString::new(py, key).into_any()),
            PathStep::Index(index) => Ok(index.into_pyobject(py)?.into_any()),
        })
        .collect::<PyResult<_>>()?;
    PyList::new(py, step_list)
}

// ---------------------------------------------------------------- exceptions

fn raise(py: Python<'_>, module: &str, class: &str, args: Bound<'_, PyTuple>) -> PyErr {
    let error = py
        .import(module)
        .and_then(|module| module.getattr(class))
        .and_then(|class| class.call1(args));
    match error {
        Ok(error) => PyErr::from_value(error),
        Err(error) => error,
    }
}

const TOOL_SCHEMA: &str = "leastward.tool_schema.tool_schema";

/// `tool_schema.ProjectionError(code, message, path_list, type_list)`.
pub fn projection_error(py: Python<'_>, error: &ProjectionError) -> PyErr {
    let args = (|| {
        let path = match &error.path {
            Some(path) => path_to_py(py, path)?.into_any(),
            None => py.None().into_bound(py),
        };
        PyTuple::new(
            py,
            [
                PyString::new(py, error.code.as_str()).into_any(),
                PyString::new(py, &error.message).into_any(),
                path,
                PyList::new(py, &error.type_list)?.into_any(),
            ],
        )
    })();
    match args {
        Ok(args) => raise(py, TOOL_SCHEMA, "ProjectionError", args),
        Err(error) => error,
    }
}

/// `tool_schema.InvalidRequestError(message, code)`.
pub fn invalid_request_error(py: Python<'_>, error: &InvalidRequestError) -> PyErr {
    match PyTuple::new(py, [error.message.as_str(), error.code.as_str()]) {
        Ok(args) => raise(py, TOOL_SCHEMA, "InvalidRequestError", args),
        Err(error) => error,
    }
}

/// `caveats.errors.PolicyError(code, message)`.
pub fn policy_error(py: Python<'_>, error: &PolicyError) -> PyErr {
    match PyTuple::new(py, [error.code.as_str(), error.message.as_str()]) {
        Ok(args) => raise(py, "leastward.caveats.errors", "PolicyError", args),
        Err(error) => error,
    }
}

/// An exception of a Python module of `leastward`, from its message.
pub fn module_error(py: Python<'_>, module: &str, class: &str, message: &str) -> PyErr {
    match PyTuple::new(py, [message]) {
        Ok(args) => raise(py, module, class, args),
        Err(error) => error,
    }
}
