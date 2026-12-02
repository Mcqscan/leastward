//! `leastward.compression`: the compressed text form of tokens, on the
//! core's `compression` module.

use leastward::compression;
use leastward_python_macros::catch_panics;
use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::convert::module_error;

#[catch_panics]
#[pyfunction]
fn compress_token_bytes(py: Python<'_>, data: &[u8]) -> String {
    py.detach(|| compression::compress_token(data))
}

#[catch_panics]
#[pyfunction]
fn decompress_token<'py>(py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyBytes>> {
    match py.detach(|| compression::decompress_token(text)) {
        Ok(data) => Ok(PyBytes::new(py, &data)),
        Err(error) => Err(module_error(
            py,
            "leastward.compression.compression",
            "TokenCompressionError",
            &error.to_string(),
        )),
    }
}

#[catch_panics]
#[pyfunction]
fn get_dictionary(py: Python<'_>, version: u32) -> PyResult<Bound<'_, PyBytes>> {
    compression::get_dictionary(version)
        .map(|dictionary| PyBytes::new(py, dictionary))
        .ok_or_else(|| PyKeyError::new_err(version))
}

/// Registers the functions and constants on a module.
pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(compress_token_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(decompress_token, module)?)?;
    module.add_function(wrap_pyfunction!(get_dictionary, module)?)?;
    module.add("COMPRESSION_VERSION", compression::VERSION)?;
    module.add("MAX_TOKEN_BYTES", compression::MAX_TOKEN_BYTES)?;
    module.add("MAX_DICTIONARY_BYTES", compression::MAX_DICTIONARY_BYTES)?;
    module.add("DICTIONARY_2_SHA256", compression::DICTIONARY_2_SHA256)?;
    Ok(())
}
