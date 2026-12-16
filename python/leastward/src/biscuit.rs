//! biscuit-auth's types under biscuit-python's names (`leastward.biscuit`):
//! one class per biscuit-rust type, with biscuit-python's method names and
//! signatures, only the methods the repository calls, each a forwarding
//! call.
//!
//! `AuthorizationError` keeps the error biscuit-auth returned (`_error`),
//! so the profile's operations read its failed checks as data, never from
//! its text.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use biscuit_auth::builder::{self, MapKey, Term};
use biscuit_auth::error;
use biscuit_auth::public_keys::PublicKeyData;
use biscuit_auth::{
    Authorizer, AuthorizerBuilder, Biscuit, BiscuitBuilder, BlockBuilder, PrivateKey, PublicKey,
    UnverifiedBiscuit,
};
use leastward::decompiler::PatternCheck;
use leastward_python_macros::catch_panics;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyBool, PyBytes, PyDateTime, PyDict, PyFrozenSet, PyInt, PyList, PySet, PyString, PyTuple,
};

create_exception!(leastward.biscuit, AuthorizationError, PyException);
create_exception!(leastward.biscuit, BiscuitValidationError, PyException);
create_exception!(leastward.biscuit, DataLogError, PyException);
create_exception!(leastward.biscuit, BiscuitBuildError, PyException);
create_exception!(leastward.biscuit, BiscuitBlockError, PyException);
create_exception!(leastward.biscuit, BiscuitSerializationError, PyException);

/// The error biscuit-auth returned for an `AuthorizationError`.
#[pyclass(module = "leastward._core", frozen)]
pub struct TokenErrorData(pub error::Token);

/// An `AuthorizationError` holding biscuit-auth's error as `_error`.
pub fn authorization_error(py: Python<'_>, token_error: error::Token) -> PyErr {
    let error = AuthorizationError::new_err(token_error.to_string());
    let data = Py::new(py, TokenErrorData(token_error));
    if let Ok(data) = data {
        let _ = error.value(py).setattr("_error", data);
    }
    error
}

/// biscuit-auth's error of an `AuthorizationError` raised by this module.
pub fn get_token_error(error: &Bound<'_, PyAny>) -> PyResult<error::Token> {
    let data = error.getattr("_error").map_err(|_| {
        PyTypeError::new_err("not an AuthorizationError raised by leastward.biscuit")
    })?;
    let data = data.cast::<TokenErrorData>()?;
    Ok(data.get().0.clone())
}

fn datalog_error(error: impl std::fmt::Display) -> PyErr {
    DataLogError::new_err(error.to_string())
}

fn validation_error(_error: impl std::fmt::Display) -> PyErr {
    BiscuitValidationError::new_err("error deserializing or verifying the token")
}

fn serialization_error(error: impl std::fmt::Display) -> PyErr {
    BiscuitSerializationError::new_err(error.to_string())
}

// ---------------------------------------------------------------- terms

/// The deepest nesting of a term read from Python, deeper than a token can
/// hold (biscuit-auth decodes tokens with prost, limited to 100 nested
/// messages).
pub const MAX_TERM_DEPTH: usize = 100;

/// A Biscuit term from a Python value: bool, int, str, aware datetime,
/// bytes, None, list or tuple (array), set (set), dict (map). Nested past
/// `MAX_TERM_DEPTH` (a cyclic list included) is no term: a recursion
/// without a limit would overflow the stack and abort the process.
pub fn term_from_py(value: &Bound<'_, PyAny>) -> PyResult<Term> {
    read_term(value, 0)
}

fn read_term(value: &Bound<'_, PyAny>, depth: usize) -> PyResult<Term> {
    if depth > MAX_TERM_DEPTH {
        return Err(DataLogError::new_err(format!(
            "Invalid term value: nested deeper than {MAX_TERM_DEPTH} levels"
        )));
    }
    if value.is_none() {
        return Ok(Term::Null);
    }
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Term::Bool(flag.is_true()));
    }
    if value.is_instance_of::<PyInt>() {
        let integer: i64 = value
            .extract()
            .map_err(|_| DataLogError::new_err("Invalid term value"))?;
        return Ok(Term::Integer(integer));
    }
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(Term::Str(text.to_str()?.to_owned()));
    }
    if value.is_instance_of::<PyDateTime>() {
        let timestamp: f64 = value.call_method0("timestamp")?.extract()?;
        if timestamp < 0.0 {
            return Err(DataLogError::new_err("Invalid term value"));
        }
        return Ok(Term::Date(timestamp.floor() as u64));
    }
    if let Ok(data) = value.cast::<PyBytes>() {
        return Ok(Term::Bytes(data.as_bytes().to_vec()));
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        let item_list = value
            .try_iter()?
            .map(|item| read_term(&item?, depth + 1))
            .collect::<PyResult<Vec<Term>>>()?;
        return Ok(Term::Array(item_list));
    }
    if value.is_instance_of::<PySet>() || value.is_instance_of::<PyFrozenSet>() {
        let item_set = value
            .try_iter()?
            .map(|item| read_term(&item?, depth + 1))
            .collect::<PyResult<BTreeSet<Term>>>()?;
        return Ok(Term::Set(item_set));
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut map = BTreeMap::new();
        for (key, item) in dict.copy()?.iter() {
            let key = if let Ok(text) = key.cast::<PyString>() {
                MapKey::Str(text.to_str()?.to_owned())
            } else {
                MapKey::Integer(
                    key.extract()
                        .map_err(|_| DataLogError::new_err("Invalid term value"))?,
                )
            };
            map.insert(key, read_term(&item, depth + 1)?);
        }
        return Ok(Term::Map(map));
    }
    Err(DataLogError::new_err("Invalid term value"))
}

/// A Python value from a Biscuit term (the inverse of `term_from_py`;
/// dates as aware UTC datetimes).
pub fn term_to_py<'py>(py: Python<'py>, term: &Term) -> PyResult<Bound<'py, PyAny>> {
    Ok(match term {
        Term::Integer(integer) => integer.into_pyobject(py)?.into_any(),
        Term::Str(text) => PyString::new(py, text).into_any(),
        Term::Date(seconds) => {
            let datetime = py.import("datetime")?;
            let utc = datetime.getattr("timezone")?.getattr("utc")?;
            datetime
                .getattr("datetime")?
                .call_method1("fromtimestamp", (*seconds, utc))?
        }
        Term::Bytes(data) => PyBytes::new(py, data).into_any(),
        Term::Bool(flag) => PyBool::new(py, *flag).to_owned().into_any(),
        Term::Null => py.None().into_bound(py),
        Term::Array(item_list) => {
            let item_list = item_list
                .iter()
                .map(|item| term_to_py(py, item))
                .collect::<PyResult<Vec<_>>>()?;
            PyList::new(py, item_list)?.into_any()
        }
        Term::Set(item_set) => {
            let item_list = item_set
                .iter()
                .map(|item| term_to_py(py, item))
                .collect::<PyResult<Vec<_>>>()?;
            PySet::new(py, item_list)?.into_any()
        }
        Term::Map(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                match key {
                    MapKey::Str(text) => dict.set_item(text, term_to_py(py, item)?)?,
                    MapKey::Integer(integer) => dict.set_item(integer, term_to_py(py, item)?)?,
                    MapKey::Parameter(_) => {
                        return Err(DataLogError::new_err("Invalid term value"))
                    }
                }
            }
            dict.into_any()
        }
        Term::Variable(_) | Term::Parameter(_) => {
            return Err(DataLogError::new_err("Invalid term value"))
        }
    })
}

type Parameters = HashMap<String, Term>;
type ScopeParameters = HashMap<String, PublicKeyData>;

fn read_parameters(parameters: Option<&Bound<'_, PyDict>>) -> PyResult<Parameters> {
    let mut map = HashMap::new();
    if let Some(parameters) = parameters {
        for (name, value) in parameters.copy()?.iter() {
            map.insert(name.extract::<String>()?, term_from_py(&value)?);
        }
    }
    Ok(map)
}

fn read_scope_parameters(parameters: Option<&Bound<'_, PyDict>>) -> PyResult<ScopeParameters> {
    let mut map = HashMap::new();
    if let Some(parameters) = parameters {
        for (name, value) in parameters.iter() {
            let key = value.cast::<PyPublicKey>()?.get().0;
            map.insert(name.extract::<String>()?, key.into());
        }
    }
    Ok(map)
}

// ---------------------------------------------------------------- keys

#[pyclass(name = "Algorithm", module = "leastward.biscuit", eq, eq_int, frozen)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PyAlgorithm {
    Ed25519,
    Secp256r1,
    Secp384r1,
}

impl From<PyAlgorithm> for biscuit_auth::Algorithm {
    fn from(algorithm: PyAlgorithm) -> Self {
        match algorithm {
            PyAlgorithm::Ed25519 => biscuit_auth::Algorithm::Ed25519,
            PyAlgorithm::Secp256r1 => biscuit_auth::Algorithm::Secp256r1,
            PyAlgorithm::Secp384r1 => biscuit_auth::Algorithm::Secp384r1,
        }
    }
}

#[pyclass(name = "PublicKey", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyPublicKey(pub PublicKey);

#[catch_panics]
#[pymethods]
impl PyPublicKey {
    /// A public key from its text form, `ed25519/<hex>`, `secp256r1/<hex>`
    /// or `secp384r1/<hex>`.
    #[new]
    fn new(text: &str) -> PyResult<Self> {
        PublicKey::from_str(text)
            .map(PyPublicKey)
            .map_err(|_| PyValueError::new_err("invalid key"))
    }

    #[staticmethod]
    fn from_bytes(data: &[u8], algorithm: Bound<'_, PyAlgorithm>) -> PyResult<Self> {
        PublicKey::from_bytes(data, (*algorithm.get()).into())
            .map(PyPublicKey)
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    fn __repr__(&self) -> String {
        self.0.to_string()
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "PrivateKey", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyPrivateKey(pub PrivateKey);

#[catch_panics]
#[pymethods]
impl PyPrivateKey {
    /// A private key from its text form, `ed25519-private/<hex>`,
    /// `secp256r1-private/<hex>` or `secp384r1-private/<hex>`.
    #[new]
    fn new(text: &str) -> PyResult<Self> {
        PrivateKey::from_str(text)
            .map(PyPrivateKey)
            .map_err(|_| PyValueError::new_err("invalid key"))
    }

    #[staticmethod]
    fn from_bytes(data: &[u8], algorithm: Bound<'_, PyAlgorithm>) -> PyResult<Self> {
        PrivateKey::from_bytes(data, (*algorithm.get()).into())
            .map(PyPrivateKey)
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    fn __repr__(&self) -> String {
        self.0.to_prefixed_string()
    }

    fn __str__(&self) -> String {
        self.0.to_prefixed_string()
    }
}

#[pyclass(name = "KeyPair", module = "leastward.biscuit", frozen)]
pub struct PyKeyPair(pub PrivateKey);

#[catch_panics]
#[pymethods]
impl PyKeyPair {
    /// A new random Ed25519 key pair.
    #[new]
    fn new() -> Self {
        PyKeyPair(PrivateKey::new())
    }

    #[staticmethod]
    fn from_private_key(private_key: &PyPrivateKey) -> Self {
        PyKeyPair(private_key.0.clone())
    }

    #[getter]
    fn public_key(&self) -> PyPublicKey {
        PyPublicKey(self.0.public())
    }

    #[getter]
    fn private_key(&self) -> PyPrivateKey {
        PyPrivateKey(self.0.clone())
    }
}

// ---------------------------------------------------------------- tokens

/// Root keys: a `PublicKey`, or a callable from the root key id (int or
/// None) to a `PublicKey`.
fn with_root<T>(
    root: &Bound<'_, PyAny>,
    read: impl FnOnce(&dyn Fn(Option<u32>) -> Result<PublicKey, error::Format>) -> T,
) -> PyResult<T> {
    if let Ok(key) = root.cast::<PyPublicKey>() {
        let key = key.get().0;
        return Ok(read(&move |_| Ok(key)));
    }
    if !root.is_callable() {
        return Err(PyTypeError::new_err(
            "root must be a PublicKey or a callable returning one",
        ));
    }
    let provider = |root_key_id: Option<u32>| {
        root.call1((root_key_id,))
            .ok()
            .and_then(|key| key.cast::<PyPublicKey>().ok().map(|key| key.get().0))
            .ok_or(error::Format::UnknownPublicKey)
    };
    Ok(read(&provider))
}

/// A token, with its pattern checks when `resource_server.verify_token`
/// returned it (the cost of a call reads them; a token without them has
/// them read at each call).
#[pyclass(name = "Biscuit", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyBiscuit(pub Biscuit, pub Option<Arc<[PatternCheck]>>);

impl PyBiscuit {
    /// A token not verified by `resource_server.verify_token`.
    pub fn new(token: Biscuit) -> Self {
        PyBiscuit(token, None)
    }
}

#[catch_panics]
#[pymethods]
impl PyBiscuit {
    #[staticmethod]
    fn from_bytes(data: &[u8], root: &Bound<'_, PyAny>) -> PyResult<Self> {
        with_root(root, |provider| Biscuit::from(data, provider))?
            .map(PyBiscuit::new)
            .map_err(validation_error)
    }

    #[staticmethod]
    fn from_base64(text: &str, root: &Bound<'_, PyAny>) -> PyResult<Self> {
        with_root(root, |provider| Biscuit::from_base64(text, provider))?
            .map(PyBiscuit::new)
            .map_err(validation_error)
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.0.to_vec().map_err(serialization_error)?;
        Ok(PyBytes::new(py, &data))
    }

    fn to_base64(&self) -> PyResult<String> {
        self.0.to_base64().map_err(serialization_error)
    }

    fn append(&self, block: &PyBlockBuilder) -> PyResult<Self> {
        self.0
            .append(block.0.clone())
            .map(PyBiscuit::new)
            .map_err(|error| BiscuitBlockError::new_err(error.to_string()))
    }

    /// The token with `block` appended; the next block appended is signed
    /// with `next_key` (`append` takes a new Ed25519 key).
    fn append_with_key(&self, block: &PyBlockBuilder, next_key: &PyPrivateKey) -> PyResult<Self> {
        self.0
            .append_with_key(&next_key.0, block.0.clone())
            .map(PyBiscuit::new)
            .map_err(|error| BiscuitBlockError::new_err(error.to_string()))
    }

    fn block_count(&self) -> usize {
        self.0.block_count()
    }

    fn block_source(&self, index: usize) -> PyResult<String> {
        self.0
            .print_block_source(index)
            .map_err(|error| BiscuitBlockError::new_err(error.to_string()))
    }

    /// One id per block, in block order (Biscuit's alternate ids of ECDSA
    /// signatures left out).
    #[getter]
    fn revocation_ids(&self) -> Vec<String> {
        hex_list(self.0.revocation_identifiers(), self.0.block_count())
    }
}

/// The first `count` ids, lower-case hex.
fn hex_list(id_list: Vec<Vec<u8>>, count: usize) -> Vec<String> {
    id_list
        .iter()
        .take(count)
        .map(|id| id.iter().map(|byte| format!("{byte:02x}")).collect())
        .collect()
}

#[pyclass(name = "UnverifiedBiscuit", module = "leastward.biscuit", frozen)]
pub struct PyUnverifiedBiscuit(pub UnverifiedBiscuit);

#[catch_panics]
#[pymethods]
impl PyUnverifiedBiscuit {
    /// A token parsed without its root key: its signatures between blocks
    /// are checked, the root's is not until `verify`.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        UnverifiedBiscuit::from(data)
            .map(PyUnverifiedBiscuit)
            .map_err(validation_error)
    }

    #[staticmethod]
    fn from_base64(text: &str) -> PyResult<Self> {
        UnverifiedBiscuit::from_base64(text)
            .map(PyUnverifiedBiscuit)
            .map_err(validation_error)
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.0.to_vec().map_err(serialization_error)?;
        Ok(PyBytes::new(py, &data))
    }

    fn to_base64(&self) -> PyResult<String> {
        self.0.to_base64().map_err(serialization_error)
    }

    fn append(&self, block: &PyBlockBuilder) -> PyResult<Self> {
        self.0
            .append(block.0.clone())
            .map(PyUnverifiedBiscuit)
            .map_err(|error| BiscuitBlockError::new_err(error.to_string()))
    }

    fn block_count(&self) -> usize {
        self.0.block_count()
    }

    fn block_source(&self, index: usize) -> PyResult<String> {
        self.0
            .print_block_source(index)
            .map_err(|error| BiscuitBlockError::new_err(error.to_string()))
    }

    fn root_key_id(&self) -> Option<u32> {
        self.0.root_key_id()
    }

    /// One id per block, in block order (Biscuit's alternate ids of ECDSA
    /// signatures left out).
    #[getter]
    fn revocation_ids(&self) -> Vec<String> {
        hex_list(self.0.revocation_identifiers(), self.0.block_count())
    }

    /// The token, its root signature checked with `root` (as `Biscuit.from_bytes`).
    fn verify(&self, root: &Bound<'_, PyAny>) -> PyResult<PyBiscuit> {
        with_root(root, |provider| self.0.clone().verify(provider))?
            .map(PyBiscuit::new)
            .map_err(validation_error)
    }
}

// ---------------------------------------------------------------- builders

#[pyclass(name = "BiscuitBuilder", module = "leastward.biscuit")]
#[derive(Clone)]
pub struct PyBiscuitBuilder(pub BiscuitBuilder);

#[catch_panics]
#[pymethods]
impl PyBiscuitBuilder {
    #[new]
    #[pyo3(signature = (source=None, parameters=None, scope_parameters=None))]
    fn new(
        source: Option<&str>,
        parameters: Option<&Bound<'_, PyDict>>,
        scope_parameters: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let builder = BiscuitBuilder::new();
        let Some(source) = source else {
            return Ok(PyBiscuitBuilder(builder));
        };
        builder
            .code_with_params(
                source,
                read_parameters(parameters)?,
                read_scope_parameters(scope_parameters)?,
            )
            .map(PyBiscuitBuilder)
            .map_err(datalog_error)
    }

    fn add_fact(&mut self, fact: &PyFact) -> PyResult<()> {
        self.0 = self.0.clone().fact(fact.0.clone()).map_err(datalog_error)?;
        Ok(())
    }

    fn add_check(&mut self, check: &PyCheck) -> PyResult<()> {
        self.0 = self
            .0
            .clone()
            .check(check.0.clone())
            .map_err(datalog_error)?;
        Ok(())
    }

    fn set_root_key_id(&mut self, root_key_id: u32) {
        self.0 = self.0.clone().root_key_id(root_key_id);
    }

    fn build(&self, private_key: &PyPrivateKey) -> PyResult<PyBiscuit> {
        self.0
            .clone()
            .build(&private_key.0)
            .map(PyBiscuit::new)
            .map_err(|error| BiscuitBuildError::new_err(error.to_string()))
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "BlockBuilder", module = "leastward.biscuit")]
#[derive(Clone)]
pub struct PyBlockBuilder(pub BlockBuilder);

#[catch_panics]
#[pymethods]
impl PyBlockBuilder {
    #[new]
    #[pyo3(signature = (source=None, parameters=None, scope_parameters=None))]
    fn new(
        source: Option<&str>,
        parameters: Option<&Bound<'_, PyDict>>,
        scope_parameters: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let builder = BlockBuilder::new();
        let Some(source) = source else {
            return Ok(PyBlockBuilder(builder));
        };
        builder
            .code_with_params(
                source,
                read_parameters(parameters)?,
                read_scope_parameters(scope_parameters)?,
            )
            .map(PyBlockBuilder)
            .map_err(datalog_error)
    }

    fn add_fact(&mut self, fact: &PyFact) -> PyResult<()> {
        self.0 = self.0.clone().fact(fact.0.clone()).map_err(datalog_error)?;
        Ok(())
    }

    fn add_check(&mut self, check: &PyCheck) -> PyResult<()> {
        self.0 = self
            .0
            .clone()
            .check(check.0.clone())
            .map_err(datalog_error)?;
        Ok(())
    }

    #[pyo3(signature = (source, parameters=None, scope_parameters=None))]
    fn add_code(
        &mut self,
        source: &str,
        parameters: Option<&Bound<'_, PyDict>>,
        scope_parameters: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<()> {
        self.0 = self
            .0
            .clone()
            .code_with_params(
                source,
                read_parameters(parameters)?,
                read_scope_parameters(scope_parameters)?,
            )
            .map_err(datalog_error)?;
        Ok(())
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "AuthorizerLimits", module = "leastward.biscuit", frozen)]
pub struct PyAuthorizerLimits {
    #[pyo3(get)]
    max_facts: u64,
    #[pyo3(get)]
    max_iterations: u64,
    #[pyo3(get)]
    max_time: Duration,
}

#[pyclass(name = "AuthorizerBuilder", module = "leastward.biscuit")]
#[derive(Clone)]
pub struct PyAuthorizerBuilder(pub AuthorizerBuilder);

#[catch_panics]
#[pymethods]
impl PyAuthorizerBuilder {
    #[new]
    #[pyo3(signature = (source=None, parameters=None, scope_parameters=None))]
    fn new(
        source: Option<&str>,
        parameters: Option<&Bound<'_, PyDict>>,
        scope_parameters: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let builder = AuthorizerBuilder::new();
        let Some(source) = source else {
            return Ok(PyAuthorizerBuilder(builder));
        };
        builder
            .code_with_params(
                source,
                read_parameters(parameters)?,
                read_scope_parameters(scope_parameters)?,
            )
            .map(PyAuthorizerBuilder)
            .map_err(datalog_error)
    }

    fn limits(&self) -> PyAuthorizerLimits {
        let limits = self.0.limits();
        PyAuthorizerLimits {
            max_facts: limits.max_facts,
            max_iterations: limits.max_iterations,
            max_time: limits.max_time,
        }
    }

    fn build(&self, py: Python<'_>, token: &PyBiscuit) -> PyResult<PyAuthorizer> {
        self.0
            .clone()
            .build(&token.0)
            .map(PyAuthorizer)
            .map_err(|error| authorization_error(py, error))
    }

    fn build_unauthenticated(&self, py: Python<'_>) -> PyResult<PyAuthorizer> {
        self.0
            .clone()
            .build_unauthenticated()
            .map(PyAuthorizer)
            .map_err(|error| authorization_error(py, error))
    }

    fn __str__(&self) -> String {
        self.0.dump_code()
    }
}

#[pyclass(name = "Authorizer", module = "leastward.biscuit")]
pub struct PyAuthorizer(pub Authorizer);

#[catch_panics]
#[pymethods]
impl PyAuthorizer {
    /// Runs the checks and policies; the index of the allow policy that
    /// matched, or `AuthorizationError`.
    fn authorize(&mut self, py: Python<'_>) -> PyResult<usize> {
        self.0
            .authorize()
            .map_err(|error| authorization_error(py, error))
    }

    fn query(&mut self, py: Python<'_>, rule: &PyRule) -> PyResult<Vec<PyFact>> {
        let fact_list: Vec<builder::Fact> = self
            .0
            .query(rule.0.clone())
            .map_err(|error| authorization_error(py, error))?;
        Ok(fact_list.into_iter().map(PyFact).collect())
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

// ---------------------------------------------------------------- statements

fn set_parameters<T>(
    statement: &mut T,
    parameters: Option<&Bound<'_, PyDict>>,
    set: impl Fn(&mut T, &str, Term) -> Result<(), error::Token>,
) -> PyResult<()> {
    for (name, term) in read_parameters(parameters)? {
        set(statement, &name, term).map_err(datalog_error)?;
    }
    Ok(())
}

#[pyclass(name = "Fact", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyFact(pub builder::Fact);

#[catch_panics]
#[pymethods]
impl PyFact {
    #[new]
    #[pyo3(signature = (source, parameters=None))]
    fn new(source: &str, parameters: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut fact = builder::Fact::from_str(source).map_err(datalog_error)?;
        set_parameters(&mut fact, parameters, |fact, name, term| {
            fact.set(name, term)
        })?;
        Ok(PyFact(fact))
    }

    #[getter]
    fn name(&self) -> String {
        self.0.predicate.name.clone()
    }

    #[getter]
    fn terms<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyAny>>> {
        self.0
            .predicate
            .terms
            .iter()
            .map(|term| term_to_py(py, term))
            .collect()
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "Rule", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyRule(pub builder::Rule);

#[catch_panics]
#[pymethods]
impl PyRule {
    #[new]
    #[pyo3(signature = (source, parameters=None))]
    fn new(source: &str, parameters: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut rule = builder::Rule::from_str(source).map_err(datalog_error)?;
        set_parameters(&mut rule, parameters, |rule, name, term| {
            rule.set(name, term)
        })?;
        Ok(PyRule(rule))
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "Check", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyCheck(pub builder::Check);

#[catch_panics]
#[pymethods]
impl PyCheck {
    #[new]
    #[pyo3(signature = (source, parameters=None))]
    fn new(source: &str, parameters: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut check = builder::Check::from_str(source).map_err(datalog_error)?;
        set_parameters(&mut check, parameters, |check, name, term| {
            check.set(name, term)
        })?;
        Ok(PyCheck(check))
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(name = "Policy", module = "leastward.biscuit", frozen)]
#[derive(Clone)]
pub struct PyPolicy(pub builder::Policy);

#[catch_panics]
#[pymethods]
impl PyPolicy {
    #[new]
    #[pyo3(signature = (source, parameters=None))]
    fn new(source: &str, parameters: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut policy = builder::Policy::from_str(source).map_err(datalog_error)?;
        set_parameters(&mut policy, parameters, |policy, name, term| {
            policy.set(name, term)
        })?;
        Ok(PyPolicy(policy))
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

/// Registers the classes and errors on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add_class::<PyAlgorithm>()?;
    module.add_class::<PyPublicKey>()?;
    module.add_class::<PyPrivateKey>()?;
    module.add_class::<PyKeyPair>()?;
    module.add_class::<PyBiscuit>()?;
    module.add_class::<PyUnverifiedBiscuit>()?;
    module.add_class::<PyBiscuitBuilder>()?;
    module.add_class::<PyBlockBuilder>()?;
    module.add_class::<PyAuthorizerBuilder>()?;
    module.add_class::<PyAuthorizerLimits>()?;
    module.add_class::<PyAuthorizer>()?;
    module.add_class::<PyFact>()?;
    module.add_class::<PyRule>()?;
    module.add_class::<PyCheck>()?;
    module.add_class::<PyPolicy>()?;
    module.add_class::<TokenErrorData>()?;
    module.add("AuthorizationError", py.get_type::<AuthorizationError>())?;
    module.add(
        "BiscuitValidationError",
        py.get_type::<BiscuitValidationError>(),
    )?;
    module.add("DataLogError", py.get_type::<DataLogError>())?;
    module.add("BiscuitBuildError", py.get_type::<BiscuitBuildError>())?;
    module.add("BiscuitBlockError", py.get_type::<BiscuitBlockError>())?;
    module.add(
        "BiscuitSerializationError",
        py.get_type::<BiscuitSerializationError>(),
    )?;
    Ok(())
}
