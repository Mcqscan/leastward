//! Conformance runner of the AgentDiet profile vectors, in Rust: load every
//! case of `spec/vectors/<family>/<case>.json` and check that the core
//! gives its `expected` result, as the Python runner
//! (`python/agentdiet/tests/test_vectors.py`) does for the same family.
//!
//! The vector files are read with the core's own JSON reader (numbers kept
//! as their text, members in order, lone surrogates kept and flagged), as
//! `json.loads` reads them for the Python runner. Each family is one test
//! that runs every case and reports all failures together.
//!
//! Families run so far: `normalization`, `projection`, `rejection`, and the
//! compressed cases of `verification` (decompression only: verification
//! itself comes with the verification of tokens).
//!
//! Usage: `cargo test -p agentdiet --test vectors`; `VECTOR_FILTER=<text>`
//! runs only the cases whose name contains the text.

use std::fs;
use std::path::{Path, PathBuf};

use agentdiet::compression;
use agentdiet::date;
use agentdiet::errors::PolicyError;
use agentdiet::json::{self, json_equal, read_str, ReadOptions, Value};
use agentdiet::model;
use agentdiet::projection::{self, FactError, RequestError};
use agentdiet::schema::{self, PathStep};

fn vector_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn load_cases(family: &str) -> Vec<(String, Value)> {
    let mut path_list: Vec<PathBuf> = fs::read_dir(vector_dir().join(family))
        .expect("family directory")
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    path_list.sort();
    let filter = std::env::var("VECTOR_FILTER").unwrap_or_default();
    path_list
        .into_iter()
        .map(|path| {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let text = fs::read_to_string(&path).unwrap();
            (
                name,
                read_str(&text, &ReadOptions::lenient()).expect("vector file is JSON"),
            )
        })
        .filter(|(name, _)| name.contains(&filter))
        .collect()
}

/// Runs every case of a family; panics with the list of failures.
fn run_family(family: &str, check: impl Fn(&Value, &Value) -> Result<(), String>) {
    let cases = load_cases(family);
    assert!(!cases.is_empty() || std::env::var("VECTOR_FILTER").is_ok());
    let mut failure_list = Vec::new();
    for (name, case) in &cases {
        assert_eq!(
            case.get("name").and_then(Value::as_str),
            Some(name.as_str())
        );
        let input = case.get("input").expect("input");
        let expected = case.get("expected").expect("expected");
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(input, expected)));
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(message)) => failure_list.push(format!("{family}/{name}: {message}")),
            Err(_) => failure_list.push(format!("{family}/{name}: panicked")),
        }
    }
    assert!(
        failure_list.is_empty(),
        "{} of {} cases failed:\n{}",
        failure_list.len(),
        cases.len(),
        failure_list.join("\n")
    );
}

fn path_value(path: &[PathStep]) -> Value {
    Value::Array(
        path.iter()
            .map(|step| match step {
                PathStep::Key(key) => Value::string(key.clone()),
                PathStep::Index(index) => {
                    Value::Number(json::Number::from_json_text(index.to_string()))
                }
            })
            .collect(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn expect_equal(actual: &Value, expected: &Value, label: &str) -> Result<(), String> {
    if json_equal(actual, expected) {
        Ok(())
    } else {
        Err(format!("{label}: got {actual:?}, expected {expected:?}"))
    }
}

fn hash_text(schema: &Value) -> String {
    hex(&schema::get_schema_hash(schema).expect("schema hash"))
}

#[test]
fn normalization() {
    run_family("normalization", |input, expected| {
        let schema = input.get("schema").unwrap();
        let expected_hash = expected.get("schema_hash").and_then(Value::as_str).unwrap();
        if let Some(edited) = input.get("edited_schema") {
            let (schema_hash, edited_hash) = (hash_text(schema), hash_text(edited));
            let expected_edited = expected.get("edited_schema_hash").and_then(Value::as_str);
            let same = expected.get("same_hash") == Some(&Value::Bool(true));
            if schema_hash != expected_hash
                || Some(edited_hash.as_str()) != expected_edited
                || (schema_hash == edited_hash) != same
            {
                return Err(format!("hashes {schema_hash} and {edited_hash}"));
            }
            return Ok(());
        }

        let schema_hash = hash_text(schema);
        if schema_hash != expected_hash {
            return Err(format!("hash {schema_hash}, expected {expected_hash}"));
        }
        if let Some(normalized) = expected.get("normalized") {
            expect_equal(&schema::normalize_schema(schema), normalized, "normalized")?;
        }
        if let Some(summary) = expected.get("summary") {
            expect_equal(
                &Value::Array(schema::get_argument_summary(schema)),
                summary,
                "summary",
            )?;
        }
        Ok(())
    });
}

fn parse_time(text: &str) -> u64 {
    date::parse_datalog_date(text).expect("vector time")
}

#[test]
fn projection() {
    run_family("projection", |input, expected| {
        let server = input.get("server").and_then(Value::as_str).unwrap();
        let schema = input.get("schema").unwrap();
        let now = parse_time(input.get("time").and_then(Value::as_str).unwrap());
        let invalid_request =
            read_str(r#"{"error": "invalid_request"}"#, &ReadOptions::lenient()).unwrap();

        let (tool, arguments) = match input.get("request").and_then(Value::as_str) {
            Some(request) => {
                let body = match projection::parse_request_body(request) {
                    Ok(body) => body,
                    Err(RequestError::Invalid(_)) => {
                        return expect_equal(&invalid_request, expected, "error");
                    }
                    Err(error) => return Err(format!("request not read: {error}")),
                };
                match projection::read_call_params(body.get("params").expect("params")) {
                    Ok(pair) => pair,
                    Err(_) => return expect_equal(&invalid_request, expected, "error"),
                }
            }
            None => (
                input
                    .get("tool")
                    .and_then(Value::as_str)
                    .unwrap()
                    .to_owned(),
                input.get("arguments").unwrap().clone(),
            ),
        };

        match projection::get_fact_list(server, &tool, &arguments, schema, now) {
            Ok(fact_list) => {
                let mut text_list: Vec<String> =
                    fact_list.iter().map(ToString::to_string).collect();
                text_list.sort();
                let actual = Value::Array(text_list.into_iter().map(Value::string).collect());
                let facts = expected
                    .get("facts")
                    .ok_or_else(|| format!("projected, expected {expected:?}"))?;
                expect_equal(&actual, facts, "facts")
            }
            Err(FactError::InvalidRequest(_)) => expect_equal(&invalid_request, expected, "error"),
            Err(FactError::Projection(error)) => {
                let actual = Value::Object(vec![
                    ("error".into(), Value::string("unprojectable")),
                    ("code".into(), Value::string(error.code.as_str())),
                    (
                        "path".into(),
                        error.path.as_deref().map_or(Value::Null, path_value),
                    ),
                ]);
                expect_equal(&actual, expected, "error")
            }
            Err(FactError::Schema(error)) => Err(format!("schema hash: {error}")),
        }
    });
}

fn policy_error_value(stage: &str, error: &PolicyError) -> Value {
    Value::Object(vec![
        ("stage".into(), Value::string(stage)),
        ("class".into(), Value::string(error.code.as_str())),
    ])
}

#[test]
fn rejection() {
    run_family("rejection", |input, expected| {
        let policy_list = match model::tool_policy_list_from_json(input.get("policies").unwrap()) {
            Ok(policy_list) => policy_list,
            Err(error) => {
                return expect_equal(&policy_error_value("policy", &error), expected, "refusal")
            }
        };
        if let Some(resource) = input.get("resource").and_then(Value::as_str) {
            if let Err(error) = agentdiet::compiler::check_resource(resource) {
                return expect_equal(&policy_error_value("resource", &error), expected, "refusal");
            }
        }

        let mut schema_list = Vec::new();
        for entry in input.get("schemas").and_then(Value::as_array).unwrap() {
            schema_list.push(agentdiet::compiler::ToolSchema {
                server: entry
                    .get("server")
                    .and_then(Value::as_str)
                    .unwrap()
                    .to_owned(),
                tool: entry
                    .get("tool")
                    .and_then(Value::as_str)
                    .unwrap()
                    .to_owned(),
                schema: entry.get("schema").unwrap().clone(),
            });
        }
        let expires_at = input
            .get("expires_at")
            .and_then(Value::as_str)
            .map(parse_date_time);
        let user = input.get("user").and_then(Value::as_str);
        let block = match input.get("block").and_then(Value::as_str) {
            Some("grant") => agentdiet::compiler::BlockKind::Grant { user },
            _ => agentdiet::compiler::BlockKind::Caveat,
        };
        match agentdiet::compiler::check_block(
            &policy_list,
            &schema_list,
            expires_at.as_ref(),
            &block,
        ) {
            Ok(_) => Err(format!("not refused, expected {expected:?}")),
            Err(error) => expect_equal(&policy_error_value("compile", &error), expected, "refusal"),
        }
    });
}

/// A date-time as Python's `datetime.fromisoformat` reads it: naive without
/// an offset.
fn parse_date_time(text: &str) -> date::DateTime {
    match date::parse_rfc3339(text) {
        Ok(parsed) => parsed.date_time,
        Err(_) => {
            let with_offset = format!("{text}Z");
            let parsed = date::parse_rfc3339(&with_offset).expect("vector date-time");
            date::DateTime {
                offset_seconds: None,
                ..parsed.date_time
            }
        }
    }
}

fn public_key() -> biscuit_auth::PublicKey {
    let text = fs::read_to_string(vector_dir().join("keys.json")).unwrap();
    let keys = read_str(&text, &ReadOptions::lenient()).unwrap();
    let hex = keys.get("public_key").and_then(Value::as_str).unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect();
    biscuit_auth::PublicKey::from_bytes(&bytes, biscuit_auth::builder::Algorithm::Ed25519).unwrap()
}

/// The compressed cases of `verification`, as far as the text form goes:
/// a verified case decompresses to the bytes of its token, which verify
/// with the test key; a case refused as `malformed_or_untrusted` does not
/// decompress, or decompresses to bytes that do not verify.
#[test]
fn compressed_tokens() {
    let root = public_key();
    run_family("verification", |input, expected| {
        let Some(text) = input.get("compressed_token").and_then(Value::as_str) else {
            return Ok(());
        };
        let verified = compression::decompress_token(text)
            .map_err(|error| error.to_string())
            .and_then(|data| {
                biscuit_auth::Biscuit::from(&data, root)
                    .map_err(|error| error.to_string())
                    .map(|_| data)
            });
        match (expected.get("outcome").and_then(Value::as_str), verified) {
            (Some("verified"), Ok(data)) => {
                let token = input.get("token").and_then(Value::as_str).unwrap();
                let plain = compression::decompress_token(token).expect("plain token");
                if data == plain {
                    Ok(())
                } else {
                    Err("decompressed to other bytes than the token".to_owned())
                }
            }
            (Some("token_error"), Err(_))
                if expected.get("class").and_then(Value::as_str)
                    == Some("malformed_or_untrusted") =>
            {
                Ok(())
            }
            (_, outcome) => Err(format!("got {outcome:?}, expected {expected:?}")),
        }
    });
}
