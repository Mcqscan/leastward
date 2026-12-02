//! `agentdiet.resource_server`: token verification, the listing questions
//! and the decision on calls, on the core's `resource_server` and
//! `listing` modules. The classes of the Python module (`TrustedIssuer`,
//! `TokenError`, `CallDeniedError`, `FailedCheck`) stay Python's: the
//! functions here take and raise them.

use std::time::Duration;

use agentdiet::authorization::Origin;
use agentdiet::budget::BudgetEntry;
use agentdiet::errors::{ProjectionCode, ProjectionError};
use agentdiet::json::Value;
use agentdiet::listing::{self, ListingOptions};
use agentdiet::resource_server::{
    self as rs, CallDenied, FailedCheck, ResourceError, TrustedIssuer, VerifiedToken,
    NOT_JSON_REASON,
};
use agentdiet_python_macros::catch_panics;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PySet, PyString};

use crate::biscuit::{authorization_error, get_token_error, term_to_py, PyBiscuit, PyPublicKey};
use crate::convert::{invalid_request_error, path_to_py, value_from_py, value_to_py, ConvertError};
use crate::tool_schema::{json_from_py, now_from_py, path_from_py};

const RESOURCE_SERVER: &str = "agentdiet.resource_server.resource_server";

fn issuer_from_py(root_key_id: Option<u32>, issuer: &Bound<'_, PyAny>) -> PyResult<TrustedIssuer> {
    let server_list = issuer
        .getattr("server_set")?
        .try_iter()?
        .map(|server| server?.extract::<String>())
        .collect::<PyResult<Vec<_>>>()?;
    Ok(TrustedIssuer {
        name: issuer.getattr("name")?.extract()?,
        root_key_id,
        public_key: issuer.getattr("public_key")?.cast::<PyPublicKey>()?.get().0,
        server_list,
        catalog: issuer.getattr("catalog")?.extract()?,
    })
}

/// The trusted issuers of `{root_key_id: TrustedIssuer}`, with their
/// Python objects in the same order; a token is looked up by the key of
/// the mapping (None for tokens without a root key id).
fn issuer_list_from_py<'py>(
    issuer_by_key_id: &Bound<'py, PyAny>,
) -> PyResult<(Vec<TrustedIssuer>, Vec<Bound<'py, PyAny>>)> {
    let dict = issuer_by_key_id.cast::<PyDict>()?;
    let mut issuer_list = Vec::new();
    let mut object_list = Vec::new();
    for (root_key_id, issuer) in dict.copy()?.iter() {
        issuer_list.push(issuer_from_py(root_key_id.extract()?, &issuer)?);
        object_list.push(issuer);
    }
    Ok((issuer_list, object_list))
}

fn new_error<'py, A>(py: Python<'py>, class: &str, args: A) -> PyErr
where
    A: pyo3::call::PyCallArgs<'py>,
{
    let error = py
        .import(RESOURCE_SERVER)
        .and_then(|module| module.getattr(class))
        .and_then(|class| class.call1(args));
    match error {
        Ok(error) => PyErr::from_value(error),
        Err(error) => error,
    }
}

fn failed_check_to_py<'py>(py: Python<'py>, failed: &FailedCheck) -> PyResult<Bound<'py, PyAny>> {
    let origin = match failed.origin {
        Origin::Block(index) => index.into_pyobject(py)?.into_any(),
        Origin::Authorizer => PyString::new(py, "authorizer").into_any(),
    };
    let path = match &failed.path {
        Some(path) => path_to_py(py, path)?.into_any(),
        None => py.None().into_bound(py),
    };
    py.import(RESOURCE_SERVER)?.getattr("FailedCheck")?.call1((
        origin,
        failed.check_type.as_str(),
        path,
        failed.message.as_deref(),
    ))
}

/// A denial as `CallDeniedError(reason, cause, failed_check_list, code, path)`.
fn call_denied_error(py: Python<'_>, denied: &CallDenied) -> PyErr {
    let result = (|| {
        let failed_check_list = denied
            .failed_check_list
            .iter()
            .map(|failed| failed_check_to_py(py, failed))
            .collect::<PyResult<Vec<_>>>()?;
        let path = match &denied.path {
            Some(path) => path_to_py(py, path)?.into_any(),
            None => py.None().into_bound(py),
        };
        py.import(RESOURCE_SERVER)?
            .getattr("CallDeniedError")?
            .call1((
                denied.reason.as_str(),
                denied.cause.as_str(),
                PyList::new(py, failed_check_list)?,
                denied.code.map(|code| code.as_str()),
                path,
            ))
    })();
    match result {
        Ok(error) => {
            if let Some(detail) = &denied.detail {
                let _ = error.setattr("detail", detail.as_str());
            }
            PyErr::from_value(error)
        }
        Err(error) => error,
    }
}

fn resource_error(
    py: Python<'_>,
    error: ResourceError,
    issuer_object_list: &[Bound<'_, PyAny>],
) -> PyErr {
    match error {
        ResourceError::Token(error) => {
            if error.is_missing() {
                return new_error(py, "MissingTokenError", (error.message.as_str(),));
            }
            let token = error.token.map(|token| PyBiscuit::new(*token));
            let issuer = error
                .issuer
                .and_then(|index| issuer_object_list.get(index).cloned());
            new_error(
                py,
                "TokenError",
                (
                    error.message.as_str(),
                    error.rejection_class.map(|class| class.as_str()),
                    token,
                    issuer,
                ),
            )
        }
        ResourceError::Denied(denied) => call_denied_error(py, &denied),
        ResourceError::InvalidRequest(error) => invalid_request_error(py, &error),
        ResourceError::Schema(error) => crate::convert::module_error(
            py,
            "agentdiet.tool_schema.tool_schema",
            "CanonicalJsonError",
            &error.to_string(),
        ),
        ResourceError::Biscuit(error) => authorization_error(py, error),
    }
}

/// The token with its part of the cost estimate; a Python `TokenError`
/// (`too_costly`) for a token the estimate refuses.
fn verified_token<'a>(py: Python<'_>, token: &'a PyBiscuit) -> PyResult<&'a VerifiedToken> {
    token
        .verified()
        .map_err(|error| resource_error(py, ResourceError::Token(error.clone()), &[]))
}

fn verified<'py>(
    result: Result<(VerifiedToken, usize), ResourceError>,
    py: Python<'py>,
    issuer_object_list: &[Bound<'py, PyAny>],
) -> PyResult<(PyBiscuit, Bound<'py, PyAny>)> {
    match result {
        Ok((token, index)) => Ok((
            PyBiscuit::from_verified(token),
            issuer_object_list[index].clone(),
        )),
        Err(error) => Err(resource_error(py, error, issuer_object_list)),
    }
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (authorization_list, issuer_by_key_id_dict, server_name=None,
                    resource_uri=None, now=None))]
fn rs_verify_authorization<'py>(
    py: Python<'py>,
    authorization_list: Vec<String>,
    issuer_by_key_id_dict: &Bound<'py, PyAny>,
    server_name: Option<&str>,
    resource_uri: Option<&str>,
    now: Option<&Bound<'py, PyAny>>,
) -> PyResult<(PyBiscuit, Bound<'py, PyAny>)> {
    let (issuer_list, object_list) = issuer_list_from_py(issuer_by_key_id_dict)?;
    let now = now_from_py(now)?;
    let authorization_list: Vec<&str> = authorization_list.iter().map(String::as_str).collect();
    let result = py.detach(|| {
        rs::verify_authorization(
            &authorization_list,
            &issuer_list,
            server_name,
            resource_uri,
            now,
        )
    });
    verified(result, py, &object_list)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token_b64, issuer_by_key_id_dict, server_name=None, resource_uri=None,
                    now=None))]
fn rs_verify_token<'py>(
    py: Python<'py>,
    token_b64: &str,
    issuer_by_key_id_dict: &Bound<'py, PyAny>,
    server_name: Option<&str>,
    resource_uri: Option<&str>,
    now: Option<&Bound<'py, PyAny>>,
) -> PyResult<(PyBiscuit, Bound<'py, PyAny>)> {
    let (issuer_list, object_list) = issuer_list_from_py(issuer_by_key_id_dict)?;
    let now = now_from_py(now)?;
    let result =
        py.detach(|| rs::verify_token(token_b64, &issuer_list, server_name, resource_uri, now));
    verified(result, py, &object_list)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, now=None))]
fn rs_is_expired(token: &PyBiscuit, now: Option<&Bound<'_, PyAny>>) -> PyResult<bool> {
    match token.verified() {
        Ok(token) => Ok(rs::is_expired(token, now_from_py(now)?)),
        // a token the estimate refuses cannot be used, expired or not
        Err(_) => Ok(false),
    }
}

fn query<T>(py: Python<'_>, result: Result<T, biscuit_auth::error::Token>) -> PyResult<T> {
    result.map_err(|error| authorization_error(py, error))
}

#[catch_panics]
#[pyfunction]
fn rs_get_granted_tool_set<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    server_name: &str,
) -> PyResult<Bound<'py, PySet>> {
    PySet::new(
        py,
        query(py, rs::get_granted_tool_set(&token.0, server_name))?,
    )
}

#[catch_panics]
#[pyfunction]
fn rs_has_catalog_access(
    py: Python<'_>,
    token: &PyBiscuit,
    issuer: &Bound<'_, PyAny>,
    server_name: &str,
) -> PyResult<bool> {
    let issuer = issuer_from_py(issuer.getattr("root_key_id")?.extract()?, issuer)?;
    query(py, rs::has_catalog_access(&token.0, &issuer, server_name))
}

#[catch_panics]
#[pyfunction]
fn rs_has_catalog_index_access(
    py: Python<'_>,
    token: &PyBiscuit,
    issuer: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let issuer = issuer_from_py(issuer.getattr("root_key_id")?.extract()?, issuer)?;
    query(py, rs::has_catalog_index_access(&token.0, &issuer))
}

#[catch_panics]
#[pyfunction]
fn rs_get_user(py: Python<'_>, token: &PyBiscuit) -> PyResult<Option<String>> {
    query(py, rs::get_user(&token.0))
}

fn tool_list_from_py(schema_by_tool_name: &Bound<'_, PyAny>) -> PyResult<Vec<(String, Value)>> {
    schema_by_tool_name
        .call_method0("items")?
        .try_iter()?
        .map(|item| {
            let (name, schema): (String, Bound<'_, PyAny>) = item?.extract()?;
            Ok((name, json_from_py(&schema)?))
        })
        .collect()
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, schema_by_tool_name_dict, resource_uri, max_time=None,
                    now=None))]
fn rs_get_listed_tool_set<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    server_name: &str,
    schema_by_tool_name_dict: &Bound<'py, PyAny>,
    resource_uri: &str,
    max_time: Option<Duration>,
    now: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PySet>> {
    let tool_list = tool_list_from_py(schema_by_tool_name_dict)?;
    let now = now_from_py(now)?;
    let token = verified_token(py, token)?;
    let result = py.detach(|| {
        rs::get_listed_tool_set(token, server_name, &tool_list, resource_uri, max_time, now)
    });
    match result {
        Ok(tool_set) => PySet::new(py, tool_set),
        Err(error) => Err(resource_error(py, error, &[])),
    }
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, schema_by_tool_name_dict, resource_uri, max_time=None,
                    now=None))]
fn rs_may_use_passthrough(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    schema_by_tool_name_dict: &Bound<'_, PyAny>,
    resource_uri: &str,
    max_time: Option<Duration>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let tool_list = tool_list_from_py(schema_by_tool_name_dict)?;
    let now = now_from_py(now)?;
    let token = verified_token(py, token)?;
    py.detach(|| {
        rs::may_use_passthrough(token, server_name, &tool_list, resource_uri, max_time, now)
    })
    .map_err(|error| resource_error(py, error, &[]))
}

/// None if the token lists the tool, else the `CallDeniedError` (not
/// raised) of a call of it.
#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, schema_dict, resource_uri, max_time=None,
                    now=None))]
#[allow(clippy::too_many_arguments)]
fn rs_get_listing_denial<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &str,
    schema_dict: &Bound<'py, PyAny>,
    resource_uri: &str,
    max_time: Option<Duration>,
    now: Option<&Bound<'py, PyAny>>,
) -> PyResult<Option<Py<PyAny>>> {
    let schema = json_from_py(schema_dict)?;
    let now = now_from_py(now)?;
    let token = verified_token(py, token)?;
    let result = py.detach(|| {
        rs::get_listing_denial(
            token,
            server_name,
            tool_name,
            &schema,
            resource_uri,
            max_time,
            now,
        )
    });
    match result {
        Ok(None) => Ok(None),
        Ok(Some(denied)) => Ok(Some(
            call_denied_error(py, &denied).into_value(py).into_any(),
        )),
        Err(error) => Err(resource_error(py, error, &[])),
    }
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, schema_dict, resource_uri, max_time=None,
                    now=None))]
#[allow(clippy::too_many_arguments)]
fn rs_is_tool_listed(
    py: Python<'_>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &str,
    schema_dict: &Bound<'_, PyAny>,
    resource_uri: &str,
    max_time: Option<Duration>,
    now: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let schema = json_from_py(schema_dict)?;
    let now = now_from_py(now)?;
    let token = verified_token(py, token)?;
    py.detach(|| {
        rs::is_tool_listed(
            token,
            server_name,
            tool_name,
            &schema,
            resource_uri,
            max_time,
            now,
        )
    })
    .map_err(|error| resource_error(py, error, &[]))
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_name, arguments_dict, schema_dict, resource_uri,
                    max_time=None, now=None, has_ledger=false))]
#[allow(clippy::too_many_arguments)]
fn rs_authorize_call<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    server_name: &str,
    tool_name: &str,
    arguments_dict: &Bound<'py, PyAny>,
    schema_dict: &Bound<'py, PyAny>,
    resource_uri: &str,
    max_time: Option<Duration>,
    now: Option<&Bound<'py, PyAny>>,
    has_ledger: bool,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let arguments = match value_from_py(arguments_dict) {
        Ok(arguments) => arguments,
        Err(ConvertError::NotJson(_)) => {
            return Err(new_error(
                py,
                "CallDeniedError",
                (NOT_JSON_REASON, "unprojectable"),
            ))
        }
        Err(error) => return Err(error.into()),
    };
    let schema = json_from_py(schema_dict)?;
    let now = now_from_py(now)?;
    let token = verified_token(py, token)?;
    py.detach(|| {
        rs::authorize_call(
            token,
            server_name,
            tool_name,
            &arguments,
            &schema,
            resource_uri,
            has_ledger,
            max_time,
            now,
        )
    })
    .map_err(|error| resource_error(py, error, &[]))?
    .iter()
    .map(|entry| budget_entry_to_py(py, entry))
    .collect()
}

/// A budget entry as `BudgetEntry(key, amount, limit, expires_at, block,
/// server, tool, path, is_scaled)`, its expiry an aware UTC datetime.
fn budget_entry_to_py<'py>(py: Python<'py>, entry: &BudgetEntry) -> PyResult<Bound<'py, PyAny>> {
    let expires_at = match entry.expires_at {
        Some(seconds) => term_to_py(py, &biscuit_auth::builder::Term::Date(seconds))?,
        None => py.None().into_bound(py),
    };
    let path = match &entry.path {
        Some(path) => path_to_py(py, path)?.into_any(),
        None => py.None().into_bound(py),
    };
    py.import(RESOURCE_SERVER)?.getattr("BudgetEntry")?.call1((
        entry.key.as_str(),
        entry.amount,
        entry.limit,
        expires_at,
        entry.block,
        entry.server.as_str(),
        entry.tool.as_str(),
        path,
        entry.is_scaled,
    ))
}

/// A `BudgetEntry` as the core's.
fn budget_entry_from_py(entry: &Bound<'_, PyAny>) -> PyResult<BudgetEntry> {
    let expires_at = entry.getattr("expires_at")?;
    let path = entry.getattr("path")?;
    Ok(BudgetEntry {
        key: entry.getattr("key")?.extract()?,
        block: entry.getattr("block")?.extract()?,
        server: entry.getattr("server")?.extract()?,
        tool: entry.getattr("tool")?.extract()?,
        path: if path.is_none() {
            None
        } else {
            Some(path_from_py(&path)?)
        },
        is_scaled: entry.getattr("is_scaled")?.extract()?,
        amount: entry.getattr("amount")?.extract()?,
        limit: entry.getattr("limit")?.extract()?,
        expires_at: if expires_at.is_none() {
            None
        } else {
            Some(now_from_py(Some(&expires_at))?)
        },
    })
}

/// The `CallDeniedError` of a call the ledger refused: `entry` would pass
/// its limit, `spent` its total before the call.
#[catch_panics]
#[pyfunction]
fn rs_get_budget_denial(
    py: Python<'_>,
    entry: &Bound<'_, PyAny>,
    spent: i64,
) -> PyResult<Py<PyAny>> {
    let denied = rs::get_budget_denial(&budget_entry_from_py(entry)?, spent);
    Ok(call_denied_error(py, &denied).into_value(py).into_any())
}

/// The `CallDeniedError` of a call whose budgets could not be spent.
#[catch_panics]
#[pyfunction]
fn rs_get_ledger_unavailable_denial(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let denied = rs::get_ledger_unavailable_denial();
    Ok(call_denied_error(py, &denied).into_value(py).into_any())
}

#[catch_panics]
#[pyfunction]
fn rs_get_denial_reason(
    error: &Bound<'_, PyAny>,
    server_name: &str,
    tool_name: &str,
    arguments_dict: &Bound<'_, PyAny>,
    schema_dict: &Bound<'_, PyAny>,
) -> PyResult<String> {
    Ok(rs::get_denial_reason(
        &get_token_error(error)?,
        server_name,
        tool_name,
        &json_from_py(arguments_dict)?,
        &json_from_py(schema_dict)?,
    ))
}

#[catch_panics]
#[pyfunction]
fn rs_get_failed_check_list<'py>(
    py: Python<'py>,
    error: &Bound<'py, PyAny>,
    server_name: &str,
    tool_name: &str,
    arguments_dict: &Bound<'py, PyAny>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    rs::get_failed_check_list(
        &get_token_error(error)?,
        server_name,
        tool_name,
        &json_from_py(arguments_dict)?,
        &json_from_py(schema_dict)?,
    )
    .iter()
    .map(|failed| failed_check_to_py(py, failed))
    .collect()
}

fn projection_code(code: &str) -> Option<ProjectionCode> {
    [
        ProjectionCode::WrongType,
        ProjectionCode::TooPrecise,
        ProjectionCode::OutOfRange,
        ProjectionCode::InvalidDateTime,
    ]
    .into_iter()
    .find(|known| known.as_str() == code)
}

/// The reason for the agent of a `tool_schema.ProjectionError`.
#[catch_panics]
#[pyfunction]
fn rs_get_projection_reason(error: &Bound<'_, PyAny>) -> PyResult<String> {
    let code: String = error.getattr("code")?.extract()?;
    let path = error.getattr("path")?;
    let path = if path.is_none() {
        None
    } else {
        Some(path_from_py(&path)?)
    };
    let type_list: Vec<String> = error.getattr("type_list")?.extract()?;
    let type_list: Vec<&'static str> = type_list
        .iter()
        .filter_map(|name| {
            agentdiet::schema::JSON_TYPE_LIST
                .iter()
                .find(|known| **known == name.as_str())
                .copied()
        })
        .collect();
    let code = projection_code(&code)
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("unknown projection code"))?;
    Ok(rs::get_projection_reason(&ProjectionError {
        code,
        message: error.str()?.extract()?,
        path,
        type_list,
    }))
}

/// The annotated copies of listed tools, None for a tool with nothing to
/// show (`listing.annotate_tool_list`).
#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, server_name, tool_list, description=true, keywords=true,
                    description_max_length=listing::DESCRIPTION_MAX_LENGTH))]
fn annotate_tool_list_core<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    server_name: &str,
    tool_list: Vec<Bound<'py, PyAny>>,
    description: bool,
    keywords: bool,
    description_max_length: usize,
) -> PyResult<Vec<Option<Bound<'py, PyAny>>>> {
    let tool_list = tool_list
        .iter()
        .map(json_from_py)
        .collect::<PyResult<Vec<_>>>()?;
    let options = ListingOptions {
        description,
        keywords,
        description_max_length,
    };
    let token = &token.0;
    let annotated_list = py
        .detach(|| listing::annotate_tool_list(token, server_name, &tool_list, &options))
        .map_err(|error| authorization_error(py, error))?;
    annotated_list
        .iter()
        .map(|annotated| {
            annotated
                .as_ref()
                .map(|tool| value_to_py(py, tool))
                .transpose()
        })
        .collect()
}

/// Registers the functions and constants on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(rs_verify_authorization, module)?)?;
    module.add_function(wrap_pyfunction!(rs_verify_token, module)?)?;
    module.add_function(wrap_pyfunction!(rs_is_expired, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_granted_tool_set, module)?)?;
    module.add_function(wrap_pyfunction!(rs_has_catalog_access, module)?)?;
    module.add_function(wrap_pyfunction!(rs_has_catalog_index_access, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_user, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_listed_tool_set, module)?)?;
    module.add_function(wrap_pyfunction!(rs_may_use_passthrough, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_listing_denial, module)?)?;
    module.add_function(wrap_pyfunction!(rs_is_tool_listed, module)?)?;
    module.add_function(wrap_pyfunction!(rs_authorize_call, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_budget_denial, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_ledger_unavailable_denial, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_denial_reason, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_failed_check_list, module)?)?;
    module.add_function(wrap_pyfunction!(rs_get_projection_reason, module)?)?;
    module.add_function(wrap_pyfunction!(annotate_tool_list_core, module)?)?;
    module.add("REASON_LENGTH", rs::REASON_LENGTH)?;
    module.add("OUTDATED_COMPILER_TEXT", rs::OUTDATED_COMPILER_TEXT)?;
    module.add("EXPIRED_TEXT", rs::EXPIRED_TEXT)?;
    module.add("OTHER_AUDIENCE_TEXT", rs::OTHER_AUDIENCE_TEXT)?;
    module.add("LIMIT_REASON", rs::LIMIT_REASON)?;
    module.add("CALL_COST_REASON", rs::CALL_COST_REASON)?;
    module.add("TOO_COSTLY_TEXT", rs::TOO_COSTLY_TEXT)?;
    module.add("TYPE_ERROR_REASON", rs::TYPE_ERROR_REASON)?;
    module.add("NOT_JSON_REASON", rs::NOT_JSON_REASON)?;
    module.add("RESERVED_PREDICATE_TEXT", rs::RESERVED_PREDICATE_TEXT)?;
    module.add(
        "LEDGER_UNAVAILABLE_REASON",
        agentdiet::budget::LEDGER_UNAVAILABLE_REASON,
    )?;
    module.add("DESCRIPTION_HEADER", listing::DESCRIPTION_HEADER)?;
    module.add("OTHER_CHECKS_LINE", listing::OTHER_CHECKS_LINE)?;
    module.add("DESCRIPTION_MAX_LENGTH", listing::DESCRIPTION_MAX_LENGTH)?;
    Ok(())
}
