//! `agentdiet.caveats`: the constraint model, the compiler, the JSON form,
//! the grammars and the decompiler, on the core's `model`, `compiler`,
//! `json_form`, `grammars`, `messages` and `decompiler` modules.
//!
//! Constraints and policies cross as their JSON form (Python dicts); the
//! Python modules build the generated classes from what comes back.

use agentdiet::compiler::{self, Quantifier, ToolSchema};
use agentdiet::decompiler;
use agentdiet::errors::{PolicyCode, PolicyError};
use agentdiet::json::{JsonString, Value};
use agentdiet::model::{self, Constraint, ToolPolicy};
use agentdiet::schema::SCHEMA_HASH_LENGTH;
use agentdiet::{grammars, json_form, messages};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};

use crate::biscuit::{PyBiscuitBuilder, PyBlockBuilder, PyCheck};
use crate::convert::{path_to_py, policy_error, value_to_py};
use crate::tool_schema::{date_time_from_py, json_from_py, path_from_py};

const JSON_FORM: &str = "agentdiet.caveats.json_form";

/// A refusal of the JSON form, or of a parameter read from it, as
/// `json_form.PolicyFormatError` with its code.
fn json_form_error(py: Python<'_>, error: &PolicyError) -> PyErr {
    let class = py
        .import(JSON_FORM)
        .and_then(|module| module.getattr("PolicyFormatError"))
        .and_then(|class| class.call1((error.message.as_str(), error.code.as_str())));
    match class {
        Ok(error) => PyErr::from_value(error),
        Err(error) => error,
    }
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| (JsonString::new(key), value))
            .collect(),
    )
}

/// The type tag of a generated constraint class (`AtMost` -> `at_most`).
fn type_of_class(class: &str) -> String {
    let mut tag = String::new();
    for (index, character) in class.chars().enumerate() {
        if character.is_ascii_uppercase() && index > 0 {
            tag.push('_');
        }
        tag.push(character.to_ascii_lowercase());
    }
    tag
}

fn with_member(value: Value, key: &str, item: Value) -> Value {
    let Value::Object(mut members) = value else {
        return value;
    };
    if !members.iter().any(|(name, _)| name.as_str() == key) {
        members.insert(0, (JsonString::new(key), item));
    }
    Value::Object(members)
}

/// A refusal of a constraint built in Python: a malformed field is
/// `invalid_parameter` (the JSON form's own refusal), any other keeps its
/// code; raised as `errors.PolicyError`.
fn constructor_error(py: Python<'_>, error: &PolicyError) -> PyErr {
    if error.code != PolicyCode::JsonForm {
        return policy_error(py, error);
    }
    policy_error(
        py,
        &PolicyError {
            code: PolicyCode::InvalidParameter,
            message: error.message.clone(),
        },
    )
}

/// The normalised JSON form of a class's input: a constraint, a
/// `ToolPolicy` or a `ToolConstraints`, refused as the compiler would.
#[pyfunction]
fn normalize_json_form<'py>(
    py: Python<'py>,
    kind: &str,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let data = json_from_py(data)?;
    let normalized = match kind {
        "ToolPolicy" => {
            let policy = model::tool_policy_from_json(&data)
                .map_err(|error| constructor_error(py, &error))?;
            json_form::tool_policy_to_json(&policy)
        }
        "ToolConstraints" => {
            if let Value::Object(members) = &data {
                if agentdiet::json::get_member(members, "server").is_some() {
                    return Err(policy_error(
                        py,
                        &PolicyError {
                            code: PolicyCode::InvalidParameter,
                            message: "tool constraints: unknown keys: ['server']".to_owned(),
                        },
                    ));
                }
            }
            // read as a policy of a placeholder server, written without it
            let data = with_member(data, "server", Value::string("server"));
            let policy = model::tool_policy_from_json(&data)
                .map_err(|error| constructor_error(py, &error))?;
            let Value::Object(members) = json_form::tool_policy_to_json(&policy) else {
                unreachable!("a policy is an object")
            };
            Value::Object(
                members
                    .into_iter()
                    .filter(|(key, _)| key.as_str() != "server")
                    .collect(),
            )
        }
        class => {
            let data = with_member(data, "type", Value::string(type_of_class(class)));
            let constraint = model::constraint_from_json(&data)
                .map_err(|error| constructor_error(py, &error))?;
            json_form::constraint_to_json(&constraint)
        }
    };
    value_to_py(py, &normalized)
}

fn constraint_from_json(py: Python<'_>, value: &Value) -> PyResult<Constraint> {
    model::constraint_from_json(value).map_err(|error| json_form_error(py, &error))
}

/// A constraint of a Python caller, given as its JSON form.
fn constraint_from_py(constraint: &Bound<'_, PyAny>) -> PyResult<Constraint> {
    constraint_from_json(constraint.py(), &json_from_py(constraint)?)
}

/// Policies of a Python caller, given as their JSON form.
fn policy_list_from_py(policy_list: &Bound<'_, PyAny>) -> PyResult<Vec<ToolPolicy>> {
    let py = policy_list.py();
    policy_list
        .try_iter()?
        .map(|policy| {
            model::tool_policy_from_json(&json_from_py(&policy?)?)
                .map_err(|error| json_form_error(py, &error))
        })
        .collect()
}

/// `{(server, tool): schema}` as the compiler's schema list.
fn schema_list_from_py(schema_by_tool: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<ToolSchema>> {
    let Some(schema_by_tool) = schema_by_tool else {
        return Ok(Vec::new());
    };
    if schema_by_tool.is_none() {
        return Ok(Vec::new());
    }
    let dict = schema_by_tool.cast::<PyDict>()?;
    dict.iter()
        .map(|(key, schema)| {
            let (server, tool): (String, String) = key.extract()?;
            Ok(ToolSchema {
                server,
                tool,
                schema: json_from_py(&schema)?,
            })
        })
        .collect()
}

#[pyfunction]
#[pyo3(signature = (tool_policy_list, schema_by_tool_dict, expires_at=None))]
fn compile_caveat_block(
    py: Python<'_>,
    tool_policy_list: &Bound<'_, PyAny>,
    schema_by_tool_dict: &Bound<'_, PyAny>,
    expires_at: Option<&Bound<'_, PyAny>>,
) -> PyResult<PyBlockBuilder> {
    let policy_list = policy_list_from_py(tool_policy_list)?;
    let schema_list = schema_list_from_py(Some(schema_by_tool_dict))?;
    let expires_at = expires_at.map(date_time_from_py).transpose()?;
    py.detach(|| compiler::compile_caveat_block(&policy_list, &schema_list, expires_at.as_ref()))
        .map(PyBlockBuilder)
        .map_err(|error| policy_error(py, &error))
}

#[pyfunction]
#[pyo3(signature = (tool_policy_list, schema_by_tool_dict, expires_at=None, user=None))]
fn compile_grant_block(
    py: Python<'_>,
    tool_policy_list: &Bound<'_, PyAny>,
    schema_by_tool_dict: &Bound<'_, PyAny>,
    expires_at: Option<&Bound<'_, PyAny>>,
    user: Option<&str>,
) -> PyResult<PyBiscuitBuilder> {
    let policy_list = policy_list_from_py(tool_policy_list)?;
    let schema_list = schema_list_from_py(Some(schema_by_tool_dict))?;
    let expires_at = expires_at.map(date_time_from_py).transpose()?;
    py.detach(|| {
        compiler::compile_grant_block(&policy_list, &schema_list, expires_at.as_ref(), user)
    })
    .map(PyBiscuitBuilder)
    .map_err(|error| policy_error(py, &error))
}

/// The checks one constraint compiles to on a tool's schema, without
/// their tool guard: `(code, parameters)` per condition.
#[pyfunction]
fn compile_constraint<'py>(
    py: Python<'py>,
    constraint: &Bound<'py, PyAny>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Vec<String>> {
    let constraint = constraint_from_py(constraint)?;
    let schema = agentdiet::schema::normalize_schema(&json_from_py(schema_dict)?);
    let condition_list = compiler::compile_constraint(&constraint, &schema)
        .map_err(|error| policy_error(py, &error))?;
    Ok(condition_list
        .iter()
        .map(|condition| {
            compiler::get_guarded_code(
                condition.quantifier,
                condition.predicate,
                &condition.expression,
            )
        })
        .collect())
}

#[pyfunction]
#[pyo3(signature = (min_version=compiler::REQUIRED_PROJECTION_VERSION))]
fn get_projection_check(min_version: i64) -> PyCheck {
    PyCheck(compiler::get_projection_check(min_version))
}

#[pyfunction]
fn is_projection_check(check_source: &str) -> bool {
    compiler::is_projection_check(check_source)
}

#[pyfunction]
fn get_resource_check(py: Python<'_>, resource_uri: &str) -> PyResult<PyCheck> {
    compiler::get_resource_check(resource_uri)
        .map(PyCheck)
        .map_err(|error| policy_error(py, &error))
}

#[pyfunction]
fn is_resource_check(check_source: &str) -> bool {
    compiler::is_resource_check(check_source)
}

#[pyfunction]
fn is_expiry_check(check_source: &str) -> bool {
    compiler::is_expiry_check(check_source)
}

fn hash_from_py(hash: &Bound<'_, PyAny>) -> PyResult<[u8; SCHEMA_HASH_LENGTH]> {
    let data = hash.cast::<PyBytes>()?.as_bytes();
    data.try_into()
        .map_err(|_| PyValueError::new_err("a schema hash has 16 bytes"))
}

#[pyfunction]
fn get_binding_check(binding_list: Vec<(String, String, Bound<'_, PyAny>)>) -> PyResult<PyCheck> {
    let binding_list = binding_list
        .into_iter()
        .map(|(server, tool, hash)| Ok((server, tool, hash_from_py(&hash)?)))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(PyCheck(compiler::get_binding_check(&binding_list)))
}

fn quantifier(name: &str) -> PyResult<Quantifier> {
    match name {
        "exists" => Ok(Quantifier::Exists),
        "reject" => Ok(Quantifier::Reject),
        _ => Err(PyValueError::new_err(format!(
            "unknown quantifier {name:?}"
        ))),
    }
}

#[pyfunction]
fn get_guarded_code(quantifier_name: &str, predicate: &str, expression: &str) -> PyResult<String> {
    Ok(compiler::get_guarded_code(
        quantifier(quantifier_name)?,
        predicate,
        expression,
    ))
}

#[pyfunction]
fn format_path(path_list: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(messages::format_path(&path_from_py(path_list)?))
}

/// A value quoted as refusals quote it; None for an absent value.
#[pyfunction]
#[pyo3(signature = (value, is_missing=false))]
fn quote_value(value: &Bound<'_, PyAny>, is_missing: bool) -> PyResult<String> {
    if is_missing {
        return Ok(messages::quote_value(None));
    }
    Ok(messages::quote_value(Some(&json_from_py(value)?)))
}

#[pyfunction]
#[pyo3(signature = (constraint, is_array=false))]
fn describe(constraint: &Bound<'_, PyAny>, is_array: bool) -> PyResult<String> {
    Ok(messages::describe(
        &constraint_from_py(constraint)?,
        is_array,
    ))
}

#[pyfunction]
#[pyo3(signature = (constraint, value, is_missing=false))]
fn explain_violation(
    constraint: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
    is_missing: bool,
) -> PyResult<String> {
    let constraint = constraint_from_py(constraint)?;
    if is_missing {
        return Ok(messages::explain_violation(&constraint, None));
    }
    Ok(messages::explain_violation(
        &constraint,
        Some(&json_from_py(value)?),
    ))
}

#[pyfunction]
fn to_schema_fragment<'py>(
    py: Python<'py>,
    constraint: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    match messages::to_schema_fragment(&constraint_from_py(constraint)?) {
        Some(fragment) => value_to_py(py, &fragment),
        None => Ok(py.None().into_bound(py)),
    }
}

/// Whether a value passes the grammar of a string constraint, or is one of
/// the values of `all_items_in` (one item of an array, for the types that
/// check items).
#[pyfunction]
fn accepts(constraint: &Bound<'_, PyAny>, value: &Bound<'_, PyAny>) -> PyResult<bool> {
    let constraint = constraint_from_py(constraint)?;
    let value = json_from_py(value)?;
    if let Constraint::AllItemsIn(all_items_in) = &constraint {
        return Ok(all_items_in
            .values
            .iter()
            .any(|allowed| messages::is_same_value(&value, allowed)));
    }
    Ok(messages::accepts(&constraint, &value))
}

/// The pattern a typed string constraint compiles to, None for the others.
#[pyfunction]
fn get_pattern(constraint: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    let pattern = match constraint_from_py(constraint)? {
        Constraint::EmailInDomain(email) => email.pattern,
        Constraint::EmailListInDomain(email) => email.pattern,
        Constraint::UrlHostIn(url) => url.pattern,
        Constraint::PathBeneath(path_beneath) => path_beneath.pattern,
        Constraint::NamePrefix(name_prefix) => name_prefix.pattern,
        _ => return Ok(None),
    };
    Ok(Some(pattern))
}

// ---------------------------------------------------------------- JSON form

#[pyfunction]
fn read_tool_policy_list<'py>(
    py: Python<'py>,
    json_list: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let policy_list = model::tool_policy_list_from_json(&json_from_py(json_list)?)
        .map_err(|error| json_form_error(py, &error))?;
    value_to_py(py, &json_form::tool_policy_list_to_json(&policy_list))
}

#[pyfunction]
fn read_tool_policy<'py>(
    py: Python<'py>,
    json_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let policy = model::tool_policy_from_json(&json_from_py(json_dict)?)
        .map_err(|error| json_form_error(py, &error))?;
    value_to_py(py, &json_form::tool_policy_to_json(&policy))
}

#[pyfunction]
fn read_constraint<'py>(
    py: Python<'py>,
    json_dict: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let constraint = constraint_from_json(py, &json_from_py(json_dict)?)?;
    value_to_py(py, &json_form::constraint_to_json(&constraint))
}

#[pyfunction]
fn get_argument_list<'py>(
    py: Python<'py>,
    schema_dict: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    json_form::get_argument_list(&json_from_py(schema_dict)?)
        .iter()
        .map(|argument| value_to_py(py, argument))
        .collect()
}

#[pyfunction]
fn get_unconstrained_argument_list<'py>(
    py: Python<'py>,
    tool_policy_list: &Bound<'py, PyAny>,
    schema_by_tool_dict: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let policy_list = policy_list_from_py(tool_policy_list)?;
    let schema_list = schema_list_from_py(Some(schema_by_tool_dict))?;
    json_form::get_unconstrained_argument_list(&policy_list, &schema_list)
        .iter()
        .map(|argument| value_to_py(py, argument))
        .collect()
}

#[pyfunction]
fn sort_values<'py>(
    py: Python<'py>,
    value_list: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    // read as the values of a one_of, written back in the JSON form's order
    let values = json_from_py(value_list)?;
    let json = object(vec![
        ("type", Value::string("one_of")),
        ("path", Value::Array(vec![Value::string("v")])),
        ("values", values),
    ]);
    let Constraint::OneOf(one_of) = constraint_from_json(py, &json)? else {
        unreachable!("a one_of")
    };
    let sorted = json_form::sort_values(&one_of.values);
    let json = json_form::constraint_to_json(&Constraint::OneOf(model::OneOf {
        values: sorted,
        ..one_of
    }));
    value_to_py(py, json.get("values").expect("values"))
}

// ---------------------------------------------------------------- grammars

fn grammar<T>(py: Python<'_>, result: Result<T, PolicyError>) -> PyResult<T> {
    result.map_err(|error| policy_error(py, &error))
}

#[pyfunction]
fn normalize_domain(py: Python<'_>, domain: &str) -> PyResult<String> {
    grammar(py, grammars::normalize_domain(domain))
}

#[pyfunction]
fn normalize_domain_list(py: Python<'_>, domain_list: Vec<String>) -> PyResult<Vec<String>> {
    grammar(py, grammars::normalize_domain_list(&domain_list))
}

#[pyfunction]
fn normalize_root(py: Python<'_>, root: &str) -> PyResult<String> {
    grammar(py, grammars::normalize_root(root))
}

#[pyfunction]
fn normalize_prefix(py: Python<'_>, prefix: &str) -> PyResult<String> {
    grammar(py, grammars::normalize_prefix(prefix))
}

#[pyfunction]
fn build_email_pattern(domain_list: Vec<String>, include_subdomains: bool) -> String {
    grammars::build_email_pattern(&domain_list, include_subdomains)
}

#[pyfunction]
fn build_email_list_pattern(domain_list: Vec<String>, include_subdomains: bool) -> String {
    grammars::build_email_list_pattern(&domain_list, include_subdomains)
}

#[pyfunction]
fn normalize_scheme_list(py: Python<'_>, scheme_list: Vec<String>) -> PyResult<Vec<String>> {
    grammar(py, grammars::normalize_scheme_list(&scheme_list))
}

#[pyfunction]
fn normalize_default_scheme(
    py: Python<'_>,
    default_scheme: Option<&str>,
    scheme_list: Vec<String>,
) -> PyResult<Option<String>> {
    grammar(
        py,
        grammars::normalize_default_scheme(default_scheme, &scheme_list),
    )
}

#[pyfunction]
fn normalize_port_list(py: Python<'_>, port_list: Option<Vec<i128>>) -> PyResult<Option<Vec<u16>>> {
    grammar(py, grammars::normalize_port_list(port_list.as_deref()))
}

#[pyfunction]
#[pyo3(signature = (host_list, include_subdomains, scheme_list, port_list, optional_scheme=false))]
fn build_url_pattern(
    host_list: Vec<String>,
    include_subdomains: bool,
    scheme_list: Vec<String>,
    port_list: Option<Vec<u16>>,
    optional_scheme: bool,
) -> String {
    grammars::build_url_pattern(
        &host_list,
        include_subdomains,
        &scheme_list,
        port_list.as_deref(),
        optional_scheme,
    )
}

#[pyfunction]
#[allow(clippy::type_complexity)]
fn parse_url_pattern(
    pattern: &str,
) -> Option<(
    Vec<String>,
    bool,
    Vec<String>,
    Option<Vec<u16>>,
    Option<String>,
)> {
    grammars::parse_url_pattern(pattern).map(|parameters| {
        (
            parameters.host_list,
            parameters.include_subdomains,
            parameters.scheme_list,
            parameters.port_list,
            parameters.default_scheme,
        )
    })
}

#[pyfunction]
fn build_path_pattern(root: &str) -> String {
    grammars::build_path_pattern(root)
}

#[pyfunction]
fn build_prefix_pattern(prefix: &str) -> String {
    grammars::build_prefix_pattern(prefix)
}

#[pyfunction]
fn parse_email_pattern(pattern: &str) -> Option<(Vec<String>, bool)> {
    grammars::parse_email_pattern(pattern)
}

#[pyfunction]
fn parse_email_list_pattern(pattern: &str) -> Option<(Vec<String>, bool)> {
    grammars::parse_email_list_pattern(pattern)
}

#[pyfunction]
fn parse_path_pattern(pattern: &str) -> Option<String> {
    grammars::parse_path_pattern(pattern)
}

#[pyfunction]
fn parse_prefix_pattern(pattern: &str) -> Option<String> {
    grammars::parse_prefix_pattern(pattern)
}

#[pyfunction]
fn matches(pattern: &str, value: &str) -> bool {
    grammars::matches(pattern, value)
}

#[pyfunction]
fn check_pattern(py: Python<'_>, pattern: &str, sample: &str) -> PyResult<()> {
    grammar(py, grammars::check_pattern(pattern, sample))
}

// ---------------------------------------------------------------- decompiler

/// What a compiled check means, as a dict (`kind`, `server`, `tool`,
/// `path`, `constraint` as its JSON form, `binding_list`), or None.
#[pyfunction]
#[pyo3(signature = (check_source, schema_by_tool_dict=None))]
fn recognize_check<'py>(
    py: Python<'py>,
    check_source: &Bound<'py, PyString>,
    schema_by_tool_dict: Option<&Bound<'py, PyAny>>,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    // a source that does not encode to UTF-8 is no check of the compiler
    let Ok(source) = check_source.to_str() else {
        return Ok(None);
    };
    let schema_list = schema_list_from_py(schema_by_tool_dict)?;
    let Some(recognized) = decompiler::recognize_check(source, &schema_list) else {
        return Ok(None);
    };

    let dict = PyDict::new(py);
    dict.set_item("kind", recognized.kind.as_str())?;
    dict.set_item("server", recognized.server)?;
    dict.set_item("tool", recognized.tool)?;
    match &recognized.path {
        Some(path) => dict.set_item("path", path_to_py(py, path)?)?,
        None => dict.set_item("path", py.None())?,
    }
    match &recognized.constraint {
        Some(constraint) => dict.set_item(
            "constraint",
            value_to_py(py, &json_form::constraint_to_json(constraint))?,
        )?,
        None => dict.set_item("constraint", py.None())?,
    }
    match &recognized.binding_list {
        Some(binding_list) => {
            let item_list = binding_list
                .iter()
                .map(|(server, tool, hash)| {
                    PyTuple::new(
                        py,
                        [
                            PyString::new(py, server).into_any(),
                            PyString::new(py, tool).into_any(),
                            PyBytes::new(py, hash).into_any(),
                        ],
                    )
                })
                .collect::<PyResult<Vec<_>>>()?;
            dict.set_item("binding_list", PyList::new(py, item_list)?)?
        }
        None => dict.set_item("binding_list", py.None())?,
    }
    Ok(Some(dict))
}

/// Registers the functions on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(normalize_json_form, module)?)?;
    module.add_function(wrap_pyfunction!(compile_caveat_block, module)?)?;
    module.add_function(wrap_pyfunction!(compile_grant_block, module)?)?;
    module.add_function(wrap_pyfunction!(compile_constraint, module)?)?;
    module.add_function(wrap_pyfunction!(get_projection_check, module)?)?;
    module.add_function(wrap_pyfunction!(is_projection_check, module)?)?;
    module.add_function(wrap_pyfunction!(get_resource_check, module)?)?;
    module.add_function(wrap_pyfunction!(is_resource_check, module)?)?;
    module.add_function(wrap_pyfunction!(is_expiry_check, module)?)?;
    module.add_function(wrap_pyfunction!(get_binding_check, module)?)?;
    module.add_function(wrap_pyfunction!(get_guarded_code, module)?)?;
    module.add_function(wrap_pyfunction!(format_path, module)?)?;
    module.add_function(wrap_pyfunction!(quote_value, module)?)?;
    module.add_function(wrap_pyfunction!(describe, module)?)?;
    module.add_function(wrap_pyfunction!(explain_violation, module)?)?;
    module.add_function(wrap_pyfunction!(to_schema_fragment, module)?)?;
    module.add_function(wrap_pyfunction!(accepts, module)?)?;
    module.add_function(wrap_pyfunction!(get_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(read_tool_policy_list, module)?)?;
    module.add_function(wrap_pyfunction!(read_tool_policy, module)?)?;
    module.add_function(wrap_pyfunction!(read_constraint, module)?)?;
    module.add_function(wrap_pyfunction!(get_argument_list, module)?)?;
    module.add_function(wrap_pyfunction!(get_unconstrained_argument_list, module)?)?;
    module.add_function(wrap_pyfunction!(sort_values, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_domain, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_domain_list, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_root, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_prefix, module)?)?;
    module.add_function(wrap_pyfunction!(build_email_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(build_email_list_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_scheme_list, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_default_scheme, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_port_list, module)?)?;
    module.add_function(wrap_pyfunction!(build_url_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(parse_url_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(build_path_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(build_prefix_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(parse_email_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(parse_email_list_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(parse_path_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(parse_prefix_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(matches, module)?)?;
    module.add_function(wrap_pyfunction!(check_pattern, module)?)?;
    module.add_function(wrap_pyfunction!(recognize_check, module)?)?;
    module.add("QUOTE_LENGTH", messages::QUOTE_LENGTH)?;
    module.add("UNSAFE_CHARACTERS", model::UNSAFE_CHARACTERS)?;
    Ok(())
}
