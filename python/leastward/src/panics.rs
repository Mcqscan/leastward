//! Panics of the binding's entry points as `leastward.InternalError`.
//!
//! pyo3 turns a panic into `pyo3_runtime.PanicException`, a
//! `BaseException`: the callers' `except Exception` handlers, which deny on
//! any error, would let it through. Entry points marked `#[catch_panics]`
//! (`leastward-python-macros`) run their bodies here instead, and a panic
//! raises `InternalError`, an `Exception`.

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

create_exception!(
    leastward,
    InternalError,
    PyException,
    "A defect of the core library: a Rust panic, raised as an `Exception` so \
     that callers which deny on any error deny."
);

/// Runs the body of an entry point returning a value.
pub fn guard<T>(body: impl FnOnce() -> T) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(body)).map_err(panic_error)
}

/// Runs the body of an entry point returning a `PyResult`.
pub fn guard_result<T>(body: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|payload| Err(panic_error(payload)))
}

fn panic_error(payload: Box<dyn Any + Send>) -> PyErr {
    let message = if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic payload".to_owned()
    };
    InternalError::new_err(format!("internal error of the core library: {message}"))
}

/// Raises `InternalError` from a panic, for the tests of the callers.
#[pyo3::pyfunction]
#[pyo3(name = "_panic_for_tests")]
fn panic_for_tests(message: &str) -> PyResult<()> {
    guard(|| panic!("{message}"))
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("InternalError", module.py().get_type::<InternalError>())?;
    module.add_function(pyo3::wrap_pyfunction!(panic_for_tests, module)?)?;
    Ok(())
}
