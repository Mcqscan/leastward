//! Core library of the AgentDiet profile: the one implementation of its
//! operations, on the biscuit-auth crate, behind every language binding.
//!
//! Modules in the order of a call: `json` reads what arrives as JSON text,
//! `schema` normalizes tool schemas and hashes their argument summary,
//! `projection` turns a call into authorizer facts (with `decimal` and
//! `date` for numbers and dates), `canonical` writes RFC 8785 JSON. On the
//! policy side, `model` is the constraint model and its JSON form,
//! `grammars` the strict grammars of the typed string constraints,
//! `compiler` the checks of a policy against its tool's schema and the
//! blocks it compiles into, `json_form` the JSON form written back and the
//! argument list planners choose from, and `decompiler` the reading of
//! compiled checks back from their rendered text.
//! `compression` reads and writes the compressed text form of tokens.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod compiler;
pub mod compression;
pub mod date;
pub mod decimal;
pub mod decompiler;
pub mod errors;
pub mod grammars;
pub mod json;
pub mod json_form;
pub mod model;
pub mod projection;
pub mod schema;
