//! `agentdiet.tool_schema`: requests, schemas, the projection of calls into
//! facts and the authorizer of calls and listings, on the core's
//! `projection`, `schema`, `canonical` and `authorization` modules.
//! Authorizations release the GIL.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentdiet::authorization::{self, AuthorizeError, AuthorizeOptions, CostDenial, Origin};
use agentdiet::canonical::{self, CanonicalJsonError};
use agentdiet::compiler;
use agentdiet::date::DateTime;
use agentdiet::decimal::Decimal;
use agentdiet::decompiler;
use agentdiet::json::Value;
use agentdiet::projection::{self, FactError, Leaf, RequestError};
use agentdiet::resource_server::{CALL_COST_REASON, TOO_COSTLY_TEXT};
use agentdiet::schema::{self, PathStep};
use agentdiet_python_macros::catch_panics;
use biscuit_auth::builder::Term;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyBytes, PyDateTime, PyDelta, PySet, PyString};

use crate::biscuit::{
    authorization_error, get_token_error, term_to_py, AuthorizationError, PyAuthorizer,
    PyAuthorizerBuilder, PyBiscuit, PyCheck, PyFact, PyPolicy,
};
use crate::convert::{
    invalid_request_error, module_error, projection_error, value_from_py, value_to_py, ConvertError,
};

const TOOL_SCHEMA: &str = "agentdiet.tool_schema.tool_schema";

fn canonical_error(py: Python<'_>, error: &CanonicalJsonError) -> PyErr {
    module_error(py, TOOL_SCHEMA, "CanonicalJsonError", &error.to_string())
}

/// A Python datetime as the core's date-time (naive when it has no offset).
pub fn date_time_from_py(value: &Bound<'_, PyAny>) -> PyResult<DateTime> {
    let py = value.py();
    let offset = value.call_method0("utcoffset")?;
    let offset_seconds = if offset.is_none() {
        None
    } else {
        let delta = offset.cast::<PyDelta>()?;
        let days: i64 = delta.getattr("days")?.extract()?;
        let seconds: i64 = delta.getattr("seconds")?.extract()?;
        Some((days * 86_400 + seconds) as i32)
    };
    let naive = value.call_method(
        "replace",
        (),
        Some(&[("tzinfo", py.None())].into_py_dict(py)?),
    )?;
    let epoch = py
        .import("datetime")?
        .getattr("datetime")?
        .call1((1970, 1, 1))?;
    let elapsed = naive.call_method1("__sub__", (epoch,))?;
    let days: i64 = elapsed.getattr("days")?.extract()?;
    let seconds: i64 = elapsed.getattr("seconds")?.extract()?;
    Ok(DateTime {
        local_seconds: days * 86_400 + seconds,
        microsecond: value.getattr("microsecond")?.extract()?,
        offset_seconds,
    })
}

/// The Datalog date of an aware datetime, or of the current time for None.
pub fn now_from_py(now: Option<&Bound<'_, PyAny>>) -> PyResult<u64> {
    let Some(now) = now else {
        return Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0));
    };
    let date_time = date_time_from_py(now)?;
    let seconds = date_time
        .unix_seconds()
        .ok_or_else(|| PyValueError::new_err("now must be an aware datetime"))?;
    u64::try_from(seconds).map_err(|_| PyValueError::new_err("now is before 1970"))
}

fn fact_list(list: Option<Vec<PyRef<'_, PyFact>>>) -> Vec<biscuit_auth::builder::Fact> {
    list.unwrap_or_default()
        .iter()
        .map(|fact| fact.0.clone())
        .collect()
}

fn check_list(list: Option<Vec<PyRef<'_, PyCheck>>>) -> Vec<biscuit_auth::builder::Check> {
    list.unwrap_or_default()
        .iter()
        .map(|check| check.0.clone())
        .collect()
}

fn policy_list(list: Vec<PyRef<'_, PyPolicy>>) -> Vec<biscuit_auth::builder::Policy> {
    list.iter().map(|policy| policy.0.clone()).collect()
}

/// A JSON value of a Python caller; the error of `TypeError` otherwise.
pub fn json_from_py(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    value_from_py(value).map_err(PyErr::from)
}

/// A failure of the projection as the Python exception the module raises.
pub fn fact_error(py: Python<'_>, error: &FactError) -> PyErr {
    match error {
        FactError::InvalidRequest(error) => invalid_request_error(py, error),
        FactError::Projection(error) => projection_error(py, error),
        FactError::Schema(error) => canonical_error(py, error),
    }
}

fn authorize_error(py: Python<'_>, error: AuthorizeError) -> PyErr {
    match error {
        AuthorizeError::Facts(error) => fact_error(py, &error),
        AuthorizeError::Denied(error) => authorization_error(py, error),
        AuthorizeError::TooCostly(denial) => {
            let (reason, cost) = match denial {
                CostDenial::Call => (CALL_COST_REASON, "call"),
                CostDenial::Token(_) => (TOO_COSTLY_TEXT, "token"),
            };
            let error = AuthorizationError::new_err(reason);
            let _ = error.value(py).setattr("cost", cost);
            error
        }
    }
}

#[catch_panics]
#[pyfunction]
fn parse_request_body(py: Python<'_>, body: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let parsed = if let Ok(text) = body.cast::<PyString>() {
        match text.to_str() {
            Ok(text) => projection::parse_request_body(text),
            // a str holding a lone surrogate: read it as its UTF-8 bytes
            // with the surrogates encoded, as `json.loads` would decode them
            Err(_) => {
                let data = text.call_method1("encode", ("utf-8", "surrogatepass"))?;
                projection::parse_request_bytes(data.cast::<PyBytes>()?.as_bytes())
            }
        }
    } else if let Ok(data) = body.cast::<PyBytes>() {
        projection::parse_request_bytes(data.as_bytes())
    } else {
        return Err(PyTypeError::new_err("body must be str or bytes"));
    };
    match parsed {
        Ok(value) => Ok(value_to_py(py, &value)?.unbind()),
        Err(RequestError::NotJson(message)) => Err(PyValueError::new_err(message)),
        Err(RequestError::Invalid(error)) => Err(invalid_request_error(py, &error)),
    }
}

#[catch_panics]
#[pyfunction]
fn read_call_params<'py>(
    py: Python<'py>,
    params: &Bound<'py, PyAny>,
) -> PyResult<(String, Bound<'py, PyAny>)> {
    let params = match value_from_py(params) {
        Ok(params) => params,
        Err(ConvertError::Python(error)) => return Err(error),
        Err(error) => return Err(error.into()),
    };
    let (tool, arguments) =
        projection::read_call_params(&params).map_err(|error| invalid_request_error(py, &error))?;
    Ok((tool, value_to_py(py, &arguments)?))
}

#[catch_panics]
#[pyfunction]
fn get_depth(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    Ok(json_from_py(value)?.depth())
}

#[catch_panics]
#[pyfunction]
fn holds_surrogate(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(json_from_py(value)?.holds_surrogate())
}

/// The options of an authorization from the keyword arguments of a call.
pub fn read_options(
    extra_fact_list: Option<Vec<PyRef<'_, PyFact>>>,
    extra_check_list: Option<Vec<PyRef<'_, PyCheck>>>,
    max_time: Option<Duration>,
    min_compiler_version: Option<i64>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<AuthorizeOptions> {
    Ok(AuthorizeOptions {
        extra_fact_list: fact_list(extra_fact_list),
        extra_check_list: check_list(extra_check_list),
        max_time,
        min_compiler_version,
        now: now_from_py(now)?,
        token_cost: None,
    })
}

/// The options with the token's part of the cost estimate, when the token
/// has one (a token the estimate refuses gets its refusal at authorization).
fn with_token_cost(options: AuthorizeOptions, token: &PyBiscuit) -> AuthorizeOptions {
    AuthorizeOptions {
        token_cost: token
            .verified()
            .ok()
            .map(|verified| Arc::clone(&verified.cost)),
        ..options
    }
}

/// A tool name of a Python caller, refused when it holds a surrogate.
pub fn tool_name_from_py(py: Python<'_>, tool: &Bound<'_, PyString>) -> PyResult<String> {
    tool.to_str().map(str::to_owned).map_err(|_| {
        invalid_request_error(
            py,
            &agentdiet::errors::InvalidRequestError::new(
                agentdiet::errors::InvalidRequestCode::Surrogate,
                "a string of the call holds a UTF-16 surrogate",
            ),
        )
    })
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, arguments_dict, schema_dict,
                    extra_fact_list=None, extra_check_list=None, max_time=None,
                    min_compiler_version=None, now=None))]
#[allow(clippy::too_many_arguments)]
fn authorize_call(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &Bound<'_, PyString>,
    arguments_dict: &Bound<'_, PyAny>,
    schema_dict: &Bound<'_, PyAny>,
    extra_fact_list: Option<Vec<PyRef<'_, PyFact>>>,
    extra_check_list: Option<Vec<PyRef<'_, PyCheck>>>,
    max_time: Option<Duration>,
    min_compiler_version: Option<i64>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<PyAuthorizer> {
    let tool = tool_name_from_py(py, tool_name)?;
    let arguments = json_from_py(arguments_dict)?;
    let schema = json_from_py(schema_dict)?;
    let options = read_options(
        extra_fact_list,
        extra_check_list,
        max_time,
        min_compiler_version,
        now,
    )?;
    let options = with_token_cost(options, token);
    let token = &token.0;
    let result = py.detach(|| {
        authorization::authorize_call(token, server_name, &tool, &arguments, &schema, &options)
            .map(AuthorizerBox)
    });
    result
        .map(|authorizer| PyAuthorizer(authorizer.0))
        .map_err(|error| authorize_error(py, error))
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, schema_dict, extra_fact_list=None,
                    extra_check_list=None, max_time=None, min_compiler_version=None, now=None))]
#[allow(clippy::too_many_arguments)]
fn authorize_listing(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &str,
    schema_dict: &Bound<'_, PyAny>,
    extra_fact_list: Option<Vec<PyRef<'_, PyFact>>>,
    extra_check_list: Option<Vec<PyRef<'_, PyCheck>>>,
    max_time: Option<Duration>,
    min_compiler_version: Option<i64>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<PyAuthorizer> {
    let schema = json_from_py(schema_dict)?;
    let options = read_options(
        extra_fact_list,
        extra_check_list,
        max_time,
        min_compiler_version,
        now,
    )?;
    let options = with_token_cost(options, token);
    let token = &token.0;
    let result = py.detach(|| {
        authorization::authorize_listing(token, server_name, tool_name, &schema, &options)
            .map(AuthorizerBox)
    });
    result
        .map(|authorizer| PyAuthorizer(authorizer.0))
        .map_err(|error| authorize_error(py, error))
}

/// The cost estimate (section 7.7) of `authorize_call` with these
/// arguments, as an integer in hundredths of a microsecond.
#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, arguments_dict, schema_dict,
                    extra_fact_list=None, now=None))]
#[allow(clippy::too_many_arguments)]
fn estimate_call(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &Bound<'_, PyString>,
    arguments_dict: &Bound<'_, PyAny>,
    schema_dict: &Bound<'_, PyAny>,
    extra_fact_list: Option<Vec<PyRef<'_, PyFact>>>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<u64> {
    let tool = tool_name_from_py(py, tool_name)?;
    let arguments = json_from_py(arguments_dict)?;
    let schema = json_from_py(schema_dict)?;
    let options = read_options(extra_fact_list, None, None, None, now)?;
    let options = with_token_cost(options, token);
    let token = &token.0;
    py.detach(|| {
        authorization::estimate_call(token, server_name, &tool, &arguments, &schema, &options)
    })
    .map_err(|error| authorize_error(py, error))
}

/// The cost estimate (section 7.7) of `authorize_listing`.
#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, schema_dict, extra_fact_list=None,
                    now=None))]
fn estimate_listing(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &str,
    schema_dict: &Bound<'_, PyAny>,
    extra_fact_list: Option<Vec<PyRef<'_, PyFact>>>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<u64> {
    let schema = json_from_py(schema_dict)?;
    let options = read_options(extra_fact_list, None, None, None, now)?;
    let options = with_token_cost(options, token);
    let token = &token.0;
    py.detach(|| authorization::estimate_listing(token, server_name, tool_name, &schema, &options))
        .map_err(|error| authorize_error(py, error))
}

/// An authorizer carried out of a section without the GIL.
struct AuthorizerBox(biscuit_auth::Authorizer);

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (min_version=None))]
fn get_compiler_check(min_version: Option<i64>) -> PyCheck {
    PyCheck(compiler::get_compiler_check(
        min_version.unwrap_or(authorization::MIN_COMPILER_VERSION),
    ))
}

#[catch_panics]
#[pyfunction]
fn is_compiler_check(check_source: &str) -> bool {
    compiler::is_compiler_check(check_source)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (min_compiler_version=None, extra_check_list=None))]
fn get_authorizer_check_list(
    min_compiler_version: Option<i64>,
    extra_check_list: Option<Vec<PyRef<'_, PyCheck>>>,
) -> Vec<PyCheck> {
    authorization::get_authorizer_check_list(min_compiler_version, &check_list(extra_check_list))
        .into_iter()
        .map(PyCheck)
        .collect()
}

/// `(origin, source)` per failed check of an `AuthorizationError`, in
/// Biscuit's order: the index of the check's block, or `"authorizer"`.
#[catch_panics]
#[pyfunction]
#[pyo3(signature = (error, token=None, authorizer_check_list=None))]
fn get_failed_check_detail_list<'py>(
    py: Python<'py>,
    error: &Bound<'py, PyAny>,
    token: Option<&Bound<'py, PyAny>>,
    authorizer_check_list: Option<&Bound<'py, PyAny>>,
) -> PyResult<Vec<(Bound<'py, PyAny>, String)>> {
    let _ = (token, authorizer_check_list);
    let error = get_token_error(error)?;
    authorization::get_failed_check_list(&error)
        .into_iter()
        .map(|failed| {
            let origin = match failed.origin {
                Origin::Block(index) => index.into_pyobject(py)?.into_any(),
                Origin::Authorizer => PyString::new(py, "authorizer").into_any(),
            };
            Ok((origin, failed.source))
        })
        .collect()
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (error, token=None, authorizer_check_list=None))]
fn get_failed_check_list(
    error: &Bound<'_, PyAny>,
    token: Option<&Bound<'_, PyAny>>,
    authorizer_check_list: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<String>> {
    let _ = (token, authorizer_check_list);
    let error = get_token_error(error)?;
    Ok(authorization::get_failed_check_list(&error)
        .into_iter()
        .map(|failed| failed.source)
        .collect())
}

#[catch_panics]
#[pyfunction]
fn is_limit_error(error: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(authorization::is_limit_error(&get_token_error(error)?))
}

#[catch_panics]
#[pyfunction]
fn is_type_error(error: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(authorization::is_type_error(&get_token_error(error)?))
}

#[catch_panics]
#[pyfunction]
fn is_allow_policy_matched(error: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(authorization::is_allow_policy_matched(&get_token_error(
        error,
    )?))
}

#[catch_panics]
#[pyfunction]
fn get_block_statement_list(py: Python<'_>, token: &PyBiscuit) -> PyResult<Vec<Vec<String>>> {
    decompiler::get_block_statement_list(&token.0).map_err(|error| authorization_error(py, error))
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (server_name, tool_name, arguments_dict, schema_dict, now=None))]
fn get_fact_list(
    py: Python<'_>,
    server_name: &str,
    tool_name: &Bound<'_, PyString>,
    arguments_dict: &Bound<'_, PyAny>,
    schema_dict: &Bound<'_, PyAny>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PyFact>> {
    let tool = tool_name_from_py(py, tool_name)?;
    let arguments = json_from_py(arguments_dict)?;
    let schema = json_from_py(schema_dict)?;
    let now = now_from_py(now)?;
    projection::get_fact_list(server_name, &tool, &arguments, &schema, now)
        .map(|fact_list| fact_list.into_iter().map(PyFact).collect())
        .map_err(|error| fact_error(py, &error))
}

#[catch_panics]
#[pyfunction]
fn get_policy_list() -> Vec<PyPolicy> {
    authorization::get_policy_list()
        .into_iter()
        .map(PyPolicy)
        .collect()
}

#[catch_panics]
#[pyfunction]
fn get_authorizer_source(
    fact_list: Vec<PyRef<'_, PyFact>>,
    policy_list: Vec<PyRef<'_, PyPolicy>>,
) -> String {
    let fact_list: Vec<_> = fact_list.iter().map(|fact| fact.0.clone()).collect();
    authorization::get_authorizer_source(&fact_list, &self::policy_list(policy_list))
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (fact_list, policy_list, check_list=None, max_time=None))]
fn build_authorizer_builder(
    fact_list: Vec<PyRef<'_, PyFact>>,
    policy_list: Vec<PyRef<'_, PyPolicy>>,
    check_list: Option<Vec<PyRef<'_, PyCheck>>>,
    max_time: Option<Duration>,
) -> PyAuthorizerBuilder {
    PyAuthorizerBuilder(authorization::build_authorizer_builder(
        self::fact_list(Some(fact_list)),
        self::policy_list(policy_list),
        self::check_list(check_list),
        max_time,
    ))
}

#[catch_panics]
#[pyfunction]
fn normalize_schema<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let schema = json_from_py(schema_dict)?;
    if !matches!(schema, Value::Object(_)) {
        return Ok(schema_dict.clone());
    }
    value_to_py(py, &schema::normalize_schema(&schema))
}

#[catch_panics]
#[pyfunction]
fn get_argument_summary<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let schema = json_from_py(schema_dict)?;
    schema::get_argument_summary(&schema)
        .iter()
        .map(|entry| value_to_py(py, entry))
        .collect()
}

#[catch_panics]
#[pyfunction]
fn get_schema_hash<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let schema = json_from_py(schema_dict)?;
    let hash = schema::get_schema_hash(&schema).map_err(|error| canonical_error(py, &error))?;
    Ok(PyBytes::new(py, &hash))
}

#[catch_panics]
#[pyfunction]
fn convert_leaf_value<'py>(
    py: Python<'py>,
    value: &Bound<'py, PyAny>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let schema = json_from_py(schema_dict)?;
    let term = if value.is_instance_of::<PyDateTime>() {
        projection::convert_leaf_value(&Leaf::DateTime(date_time_from_py(value)?), &schema)
    } else {
        let leaf_value = json_from_py(value)?;
        let decimal;
        let leaf = match &leaf_value {
            Value::Bool(flag) => Leaf::Bool(*flag),
            Value::String(text) => Leaf::String(text.as_str()),
            Value::Number(number) if *number.kind() == agentdiet::json::NumberKind::Decimal => {
                decimal = Decimal::from_number(number);
                match &decimal {
                    Some(decimal) => Leaf::Decimal(decimal),
                    None => Leaf::Number(number),
                }
            }
            Value::Number(number) => Leaf::Number(number),
            _ => {
                return Err(PyTypeError::new_err(format!(
                    "unsupported leaf value type: {}",
                    value.get_type().name()?
                )))
            }
        };
        projection::convert_leaf_value(&leaf, &schema)
    };
    let term = term.map_err(|error| projection_error(py, &error))?;
    match term {
        Term::Integer(_) | Term::Str(_) | Term::Bool(_) | Term::Date(_) => term_to_py(py, &term),
        _ => Err(PyTypeError::new_err("unexpected term")),
    }
}

/// A Python path (str and int steps) as the core's path.
pub fn path_from_py(path: &Bound<'_, PyAny>) -> PyResult<Vec<PathStep>> {
    path.try_iter()?
        .map(|step| {
            let step = step?;
            if let Ok(key) = step.cast::<PyString>() {
                return Ok(PathStep::Key(key.to_str()?.to_owned()));
            }
            Ok(PathStep::Index(step.extract()?))
        })
        .collect()
}

#[catch_panics]
#[pyfunction]
fn get_sub_schema<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
    path_list: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let schema = json_from_py(schema_dict)?;
    match schema::get_sub_schema(&schema, &path_from_py(path_list)?) {
        Some(sub_schema) => value_to_py(py, sub_schema),
        None => Ok(py.None().into_bound(py)),
    }
}

#[catch_panics]
#[pyfunction]
fn get_type_set<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PySet>> {
    let schema = json_from_py(schema_dict)?;
    PySet::new(py, schema::get_type_set(&schema))
}

#[catch_panics]
#[pyfunction]
fn to_canonical_json(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<String> {
    let value = json_from_py(value)?;
    canonical::to_canonical_json(&value).map_err(|error| canonical_error(py, &error))
}

/// Registers the functions on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(parse_request_body, module)?)?;
    module.add_function(wrap_pyfunction!(read_call_params, module)?)?;
    module.add_function(wrap_pyfunction!(get_depth, module)?)?;
    module.add_function(wrap_pyfunction!(holds_surrogate, module)?)?;
    module.add_function(wrap_pyfunction!(authorize_call, module)?)?;
    module.add_function(wrap_pyfunction!(authorize_listing, module)?)?;
    module.add_function(wrap_pyfunction!(estimate_call, module)?)?;
    module.add_function(wrap_pyfunction!(estimate_listing, module)?)?;
    module.add(
        "MAX_AUTHORIZATION_COST",
        agentdiet::cost::MAX_AUTHORIZATION_COST,
    )?;
    module.add("QUERY_COST", agentdiet::cost::QUERY_COST)?;
    module.add("SCAN_COST", agentdiet::cost::SCAN_COST)?;
    module.add("BINDING_COST", agentdiet::cost::BINDING_COST)?;
    module.add("OP_COST", agentdiet::cost::OP_COST)?;
    module.add(
        "INPUT_CHARACTER_COST",
        agentdiet::cost::INPUT_CHARACTER_COST,
    )?;
    module.add("ELEMENT_COST", agentdiet::cost::ELEMENT_COST)?;
    module.add_function(wrap_pyfunction!(get_compiler_check, module)?)?;
    module.add_function(wrap_pyfunction!(is_compiler_check, module)?)?;
    module.add_function(wrap_pyfunction!(get_authorizer_check_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_failed_check_detail_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_failed_check_list, module)?)?;
    module.add_function(wrap_pyfunction!(is_limit_error, module)?)?;
    module.add_function(wrap_pyfunction!(is_type_error, module)?)?;
    module.add_function(wrap_pyfunction!(is_allow_policy_matched, module)?)?;
    module.add_function(wrap_pyfunction!(get_block_statement_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_fact_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_policy_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_authorizer_source, module)?)?;
    module.add_function(wrap_pyfunction!(build_authorizer_builder, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_schema, module)?)?;
    module.add_function(wrap_pyfunction!(get_argument_summary, module)?)?;
    module.add_function(wrap_pyfunction!(get_schema_hash, module)?)?;
    module.add_function(wrap_pyfunction!(convert_leaf_value, module)?)?;
    module.add_function(wrap_pyfunction!(get_sub_schema, module)?)?;
    module.add_function(wrap_pyfunction!(get_type_set, module)?)?;
    module.add_function(wrap_pyfunction!(to_canonical_json, module)?)?;
    Ok(())
}
