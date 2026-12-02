//! Python binding of the Leastward core library: the native module
//! `leastward._core`, which the Python modules of `leastward` wrap.

#![forbid(unsafe_code)]

mod audit;
mod biscuit;
mod caveats;
mod compression;
mod convert;
mod panics;
mod resource_server;
mod tool_schema;

use pyo3::prelude::*;

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    biscuit::register(module)?;
    tool_schema::register(module)?;
    compression::register(module)?;
    caveats::register(module)?;
    resource_server::register(module)?;
    audit::register(module)?;
    panics::register(module)?;
    add_constants(module)?;
    Ok(())
}

/// The profile's constants, one source for every binding.
fn add_constants(module: &Bound<'_, PyModule>) -> PyResult<()> {
    use leastward::{authorization, compiler, json, projection, schema};

    module.add("MIN_COMPILER_VERSION", authorization::MIN_COMPILER_VERSION)?;
    module.add(
        "AUTHORIZER_MAX_TIME_MS",
        authorization::AUTHORIZER_MAX_TIME.as_millis() as u64,
    )?;
    module.add("PROJECTION_VERSION", projection::PROJECTION_VERSION)?;
    module.add("NUMBER_SCALE", projection::NUMBER_SCALE)?;
    module.add("MAX_DEPTH", json::MAX_DEPTH)?;
    module.add("MAX_ARGUMENTS_DEPTH", projection::MAX_ARGUMENTS_DEPTH)?;
    module.add("SCHEMA_HASH_LENGTH", schema::SCHEMA_HASH_LENGTH)?;
    module.add("COMPILER_VERSION", compiler::COMPILER_VERSION)?;
    module.add(
        "REQUIRED_PROJECTION_VERSION",
        compiler::REQUIRED_PROJECTION_VERSION,
    )?;
    module.add("PATTERN_BASE_COST", compiler::PATTERN_BASE_COST)?;
    module.add("PATTERN_CHARACTER_COST", compiler::PATTERN_CHARACTER_COST)?;
    module.add("MAX_PATTERN_COST", compiler::MAX_PATTERN_COST)?;
    module.add("DEFAULT_MAX_ITEMS", compiler::DEFAULT_MAX_ITEMS)?;
    Ok(())
}
