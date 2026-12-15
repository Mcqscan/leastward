//! `leastward.audit`: the event builders, on the core's `audit` module. The
//! Python module keeps the sinks and the `Emitter`; the events come back as
//! Python dicts.

use leastward::audit::{self, EmitterInfo, Issuance, RequestRejectionClass, TokenInfo};
use leastward::authorization::Origin;
use leastward::date;
use leastward::errors::ProjectionCode;
use leastward::json::Value;
use leastward::projection::python_str_repr;
use leastward::resource_server::{CallDecision, DenialCause, FailedCheck, RejectionClass};
use leastward_python_macros::catch_panics;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::biscuit::{authorization_error, PyBiscuit};
use crate::caveats::policy_list_from_py;
use crate::convert::value_to_py;
use crate::tool_schema::{date_time_from_py, json_from_py, path_from_py};

fn unknown(kind: &str, value: &str) -> PyErr {
    PyValueError::new_err(format!("unknown {kind}: {}", python_str_repr(value)))
}

fn denial_cause(text: &str) -> PyResult<DenialCause> {
    [
        DenialCause::UnknownTool,
        DenialCause::SchemaChanged,
        DenialCause::Checks,
        DenialCause::NoRight,
        DenialCause::Limit,
        DenialCause::EvaluationError,
        DenialCause::Unprojectable,
        DenialCause::Validation,
        DenialCause::Budget,
        DenialCause::LedgerUnavailable,
        DenialCause::Cost,
    ]
    .into_iter()
    .find(|cause| cause.as_str() == text)
    .ok_or_else(|| unknown("denial cause", text))
}

fn projection_code(text: &str) -> PyResult<ProjectionCode> {
    [
        ProjectionCode::WrongType,
        ProjectionCode::TooPrecise,
        ProjectionCode::OutOfRange,
        ProjectionCode::InvalidDateTime,
    ]
    .into_iter()
    .find(|code| code.as_str() == text)
    .ok_or_else(|| unknown("projection code", text))
}

fn rejection_class(text: &str) -> PyResult<RejectionClass> {
    [
        RejectionClass::MalformedOrUntrusted,
        RejectionClass::UntrustedIssuer,
        RejectionClass::Expired,
        RejectionClass::OtherAudience,
        RejectionClass::OutdatedCompiler,
        RejectionClass::TooCostly,
        RejectionClass::UnrecognizedLwBlock,
    ]
    .into_iter()
    .find(|class| class.as_str() == text)
    .ok_or_else(|| unknown("rejection class", text))
}

fn request_rejection_class(text: &str) -> PyResult<RequestRejectionClass> {
    [
        RequestRejectionClass::DuplicateName,
        RequestRejectionClass::Surrogate,
        RequestRejectionClass::TooDeep,
        RequestRejectionClass::InvalidParams,
        RequestRejectionClass::ParseError,
        RequestRejectionClass::InvalidRequest,
        RequestRejectionClass::HeaderMismatch,
    ]
    .into_iter()
    .find(|class| class.as_str() == text)
    .ok_or_else(|| unknown("request rejection class", text))
}

/// An aware datetime as milliseconds from the epoch, truncated.
fn millisecond_from_py(now: &Bound<'_, PyAny>) -> PyResult<u64> {
    let date_time = date_time_from_py(now)?;
    let seconds = date_time
        .unix_seconds()
        .and_then(|seconds| u64::try_from(seconds).ok())
        .ok_or_else(|| PyValueError::new_err("now must be an aware datetime after 1970"))?;
    Ok(seconds * 1000 + u64::from(date_time.microsecond / 1000))
}

/// An aware datetime as a Datalog date, the fraction truncated.
fn date_from_py(moment: &Bound<'_, PyAny>) -> PyResult<u64> {
    date::to_datalog_date(&date_time_from_py(moment)?)
        .map_err(|_| PyValueError::new_err("expires_at must be an aware datetime after 1970"))
}

fn optional_path(value: &Bound<'_, PyAny>) -> PyResult<Option<Vec<leastward::schema::PathStep>>> {
    if value.is_none() {
        return Ok(None);
    }
    path_from_py(value).map(Some)
}

fn failed_check_from_py(failed: &Bound<'_, PyAny>) -> PyResult<FailedCheck> {
    let origin = failed.getattr("origin")?;
    let origin = if origin.is_instance_of::<PyString>() {
        Origin::Authorizer
    } else {
        Origin::Block(origin.extract()?)
    };
    Ok(FailedCheck {
        origin,
        check_type: failed.getattr("check_type")?.extract()?,
        path: optional_path(&failed.getattr("path")?)?,
        message: failed.getattr("message")?.extract()?,
    })
}

/// A `resource_server.CallDecision` as the core's.
fn decision_from_py(decision: &Bound<'_, PyAny>) -> PyResult<CallDecision> {
    let cause: Option<String> = decision.getattr("cause")?.extract()?;
    let code: Option<String> = decision.getattr("code")?.extract()?;
    Ok(CallDecision {
        cause: cause.as_deref().map(denial_cause).transpose()?,
        reason: decision.getattr("reason")?.extract()?,
        failed_check_list: decision
            .getattr("failed_check_list")?
            .try_iter()?
            .map(|failed| failed_check_from_py(&failed?))
            .collect::<PyResult<_>>()?,
        code: code.as_deref().map(projection_code).transpose()?,
        path: optional_path(&decision.getattr("path")?)?,
        // an event names no budget entry
        budget_entry_list: Vec::new(),
    })
}

fn event_to_py<'py>(
    py: Python<'py>,
    event: Result<Value, biscuit_auth::error::Token>,
) -> PyResult<Bound<'py, PyAny>> {
    let event = event.map_err(|error| authorization_error(py, error))?;
    value_to_py(py, &event)
}

fn emitter(kind: String, name: String) -> EmitterInfo {
    EmitterInfo { kind, name }
}

#[catch_panics]
#[pyfunction]
fn audit_format_time(now: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(audit::format_time(millisecond_from_py(now)?))
}

#[catch_panics]
#[pyfunction]
fn audit_get_arguments_hash(arguments_dict: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    Ok(audit::get_arguments_hash(&json_from_py(arguments_dict)?))
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (token, issuer_key_id))]
fn audit_get_token_dict<'py>(
    py: Python<'py>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
) -> PyResult<Bound<'py, PyAny>> {
    event_to_py(
        py,
        audit::get_token_json(TokenInfo {
            token: &token.0,
            issuer_key_id,
        }),
    )
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, token, issuer_key_id, client_id, server_name,
                    resource_uri, tool_name_list, policy_list, expires_at, catalog=false,
                    catalog_index=false))]
#[allow(clippy::too_many_arguments)]
fn audit_build_token_issued<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
    client_id: Option<String>,
    server_name: Option<String>,
    resource_uri: Option<String>,
    tool_name_list: Vec<String>,
    policy_list: &Bound<'py, PyAny>,
    expires_at: &Bound<'py, PyAny>,
    catalog: bool,
    catalog_index: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let policy_list = policy_list_from_py(policy_list)?;
    let issuance = Issuance {
        client: client_id.as_deref(),
        server: server_name.as_deref(),
        resource: resource_uri.as_deref(),
        tool_list: &tool_name_list,
        policy_list: &policy_list,
        expires_at: date_from_py(expires_at)?,
        catalog,
        catalog_index,
    };
    let token = TokenInfo {
        token: &token.0,
        issuer_key_id,
    };
    let event = audit::build_token_issued(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        token,
        &issuance,
    );
    event_to_py(py, event)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, token, issuer_key_id, policy_list, agent=None,
                    expires_at=None))]
#[allow(clippy::too_many_arguments)]
fn audit_build_block_appended<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
    policy_list: &Bound<'py, PyAny>,
    agent: Option<String>,
    expires_at: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let token = TokenInfo {
        token: &token.0,
        issuer_key_id,
    };
    let event = audit::build_block_appended(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        token,
        &policy_list_from_py(policy_list)?,
        agent.as_deref(),
        expires_at.map(date_from_py).transpose()?,
    );
    event_to_py(py, event)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, token, issuer_key_id, server_name, resource_uri,
                    tool_name_list, catalog=false))]
#[allow(clippy::too_many_arguments)]
fn audit_build_listing_served<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
    server_name: &str,
    resource_uri: &str,
    tool_name_list: Vec<String>,
    catalog: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let token = TokenInfo {
        token: &token.0,
        issuer_key_id,
    };
    let event = audit::build_listing_served(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        token,
        server_name,
        resource_uri,
        &tool_name_list,
        catalog,
    );
    event_to_py(py, event)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, token, issuer_key_id, server_name, tool_name,
                    resource_uri, arguments_dict, decision, copy_arguments=false))]
#[allow(clippy::too_many_arguments)]
fn audit_build_call_decided<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
    server_name: &str,
    tool_name: &str,
    resource_uri: &str,
    arguments_dict: &Bound<'py, PyAny>,
    decision: &Bound<'py, PyAny>,
    copy_arguments: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let token = TokenInfo {
        token: &token.0,
        issuer_key_id,
    };
    let event = audit::build_call_decided(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        token,
        server_name,
        tool_name,
        resource_uri,
        &json_from_py(arguments_dict)?,
        &decision_from_py(decision)?,
        copy_arguments,
    );
    event_to_py(py, event)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, rejection_class, server_name, resource_uri, token=None,
                    issuer_key_id=None))]
#[allow(clippy::too_many_arguments)]
fn audit_build_token_rejected<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    rejection_class: &str,
    server_name: Option<String>,
    resource_uri: Option<String>,
    token: Option<PyRef<'py, PyBiscuit>>,
    issuer_key_id: Option<u32>,
) -> PyResult<Bound<'py, PyAny>> {
    let token = token.as_ref().map(|token| TokenInfo {
        token: &token.0,
        issuer_key_id,
    });
    let event = audit::build_token_rejected(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        self::rejection_class(rejection_class)?,
        server_name.as_deref(),
        resource_uri.as_deref(),
        token,
    );
    event_to_py(py, event)
}

#[catch_panics]
#[pyfunction]
#[pyo3(signature = (kind, name, now, token, issuer_key_id, request_class, server_name,
                    resource_uri, method=None))]
#[allow(clippy::too_many_arguments)]
fn audit_build_request_rejected<'py>(
    py: Python<'py>,
    kind: String,
    name: String,
    now: &Bound<'py, PyAny>,
    token: &PyBiscuit,
    issuer_key_id: Option<u32>,
    request_class: &str,
    server_name: &str,
    resource_uri: &str,
    method: Option<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let token = TokenInfo {
        token: &token.0,
        issuer_key_id,
    };
    let event = audit::build_request_rejected(
        &emitter(kind, name),
        millisecond_from_py(now)?,
        token,
        request_rejection_class(request_class)?,
        server_name,
        resource_uri,
        method.as_deref(),
    );
    event_to_py(py, event)
}

/// Registers the functions and constants on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(audit_format_time, module)?)?;
    module.add_function(wrap_pyfunction!(audit_get_arguments_hash, module)?)?;
    module.add_function(wrap_pyfunction!(audit_get_token_dict, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_token_issued, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_block_appended, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_listing_served, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_call_decided, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_token_rejected, module)?)?;
    module.add_function(wrap_pyfunction!(audit_build_request_rejected, module)?)?;
    module.add("PROFILE_VERSION", audit::PROFILE_VERSION)?;
    module.add("ISSUER_MODE", audit::ISSUER_MODE)?;
    Ok(())
}
