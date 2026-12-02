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
//! Authorizations get a time limit of 200 ms (`RUNNER_MAX_TIME`), above the
//! default of 20 ms that the slowest case passes in a debug build on a CI
//! runner: no vector depends on it, and the limit is a deployment setting.
//!
//! Every family runs. `verification` also checks that a compressed token
//! decompresses to the bytes of its plain token; `audit` compares events
//! as JSON values, member order free; `budget` and `audit` stand for the
//! ledger with the totals of `spent` (`decide_with_ledger`).
//!
//! Usage: `cargo test -p agentdiet --test vectors`; `VECTOR_FILTER=<text>`
//! runs only the cases whose name contains the text.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentdiet::audit::{self, EmitterInfo, Issuance, TokenInfo};
use agentdiet::authorization::{self, AuthorizeError, AuthorizeOptions, CostDenial, Origin};
use agentdiet::budget::BudgetEntry;
use agentdiet::compiler::{self, ToolSchema};
use agentdiet::compression;
use agentdiet::cost::MAX_AUTHORIZATION_COST;
use agentdiet::date;
use agentdiet::decompiler::{self, RecognizedCheck};
use agentdiet::errors::PolicyError;
use agentdiet::json::{self, json_equal, read_str, ReadOptions, Value};
use agentdiet::json_form;
use agentdiet::listing::{self, ListingOptions};
use agentdiet::model;
use agentdiet::projection::{self, FactError, RequestError};
use agentdiet::resource_server::{self, CallDecision, ResourceError, TrustedIssuer, VerifiedToken};
use agentdiet::schema::{self, PathStep};

/// The authorizer's time limit in the runner: time limits are a deployment
/// setting, not conformance (profile section 7.5), and `cargo test` builds
/// the regex engine unoptimized. The slowest case
/// (`authorization/email_in_domain_items_too_many`) takes about 12 ms there
/// on a development laptop, 1.5 ms in release, and about 2.7 times longer on
/// a CI runner than on the laptop: past the default of 20 ms. 200 ms keeps
/// a margin and still catches a case grown ten times slower.
const RUNNER_MAX_TIME: Option<Duration> = Some(Duration::from_millis(200));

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

/// `(server, tool) -> schema` from the `schemas` list of an input, the
/// last entry of a tool winning, as a Python dict built from the list.
fn schema_list(input: &Value) -> Vec<ToolSchema> {
    let mut schema_list: Vec<ToolSchema> = Vec::new();
    for entry in input.get("schemas").and_then(Value::as_array).unwrap() {
        let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap().to_owned();
        let tool_schema = ToolSchema {
            server: text("server"),
            tool: text("tool"),
            schema: entry.get("schema").unwrap().clone(),
        };
        schema_list
            .retain(|kept| (&kept.server, &kept.tool) != (&tool_schema.server, &tool_schema.tool));
        schema_list.push(tool_schema);
    }
    schema_list
}

fn key_pair() -> biscuit_auth::KeyPair {
    let private = biscuit_auth::PrivateKey::from_bytes(
        &key_bytes("private_key"),
        biscuit_auth::builder::Algorithm::Ed25519,
    )
    .unwrap();
    biscuit_auth::KeyPair::from(&private)
}

/// The token holding the compiled block of a compilation input, and the
/// block's index: a grant block signed with the test key (with the
/// audience check when `resource` is set), or a caveat block appended to a
/// token with an empty authority block.
fn compile_block(
    input: &Value,
) -> Result<(biscuit_auth::Biscuit, usize), (&'static str, PolicyError)> {
    let policy_list = model::tool_policy_list_from_json(input.get("policies").unwrap())
        .map_err(|error| ("policy", error))?;
    let resource_check = match input.get("resource").and_then(Value::as_str) {
        Some(resource) => {
            Some(compiler::get_resource_check(resource).map_err(|error| ("resource", error))?)
        }
        None => None,
    };
    let schema_list = schema_list(input);
    let expires_at = input
        .get("expires_at")
        .and_then(Value::as_str)
        .map(parse_date_time);
    let key_pair = key_pair();
    if input.get("block").and_then(Value::as_str) == Some("grant") {
        let user = input.get("user").and_then(Value::as_str);
        let mut builder =
            compiler::compile_grant_block(&policy_list, &schema_list, expires_at.as_ref(), user)
                .map_err(|error| ("compile", error))?;
        if let Some(check) = resource_check {
            builder = builder.check(check).unwrap();
        }
        return Ok((builder.build(&key_pair).unwrap(), 0));
    }

    let block = compiler::compile_caveat_block(&policy_list, &schema_list, expires_at.as_ref())
        .map_err(|error| ("compile", error))?;
    let token = biscuit_auth::Biscuit::builder().build(&key_pair).unwrap();
    Ok((token.append(block).unwrap(), 1))
}

#[test]
fn rejection() {
    run_family("rejection", |input, expected| match compile_block(input) {
        Ok(_) => Err(format!("not refused, expected {expected:?}")),
        Err((stage, error)) => {
            expect_equal(&policy_error_value(stage, &error), expected, "refusal")
        }
    });
}

/// What `recognize_check` read, as JSON: the fields that are set.
fn recognized_json(recognized: Option<RecognizedCheck>) -> Value {
    let Some(recognized) = recognized else {
        return Value::Null;
    };
    let mut members = vec![("kind".into(), Value::string(recognized.kind.as_str()))];
    if let (Some(server), Some(tool)) = (recognized.server, recognized.tool) {
        members.push(("server".into(), Value::string(server)));
        members.push(("tool".into(), Value::string(tool)));
    }
    if let Some(path) = &recognized.path {
        members.push(("path".into(), path_value(path)));
    }
    if let Some(constraint) = &recognized.constraint {
        members.push((
            "constraint".into(),
            json_form::constraint_to_json(constraint),
        ));
    }
    if let Some(binding_list) = recognized.binding_list {
        let bindings = binding_list
            .iter()
            .map(|(server, tool, hash)| {
                Value::Array(vec![
                    Value::string(server.clone()),
                    Value::string(tool.clone()),
                    Value::string(hex(hash)),
                ])
            })
            .collect();
        members.push(("bindings".into(), Value::Array(bindings)));
    }
    Value::Object(members)
}

#[test]
fn compilation() {
    run_family("compilation", |input, expected| {
        let (token, index) = compile_block(input)
            .map_err(|(stage, error)| format!("refused at {stage}: {error}"))?;
        let source = token.print_block_source(index).unwrap();
        let expected_source = expected
            .get("block_source")
            .and_then(Value::as_str)
            .unwrap();
        if source != expected_source {
            return Err(format!(
                "block_source:\n{source}\nexpected:\n{expected_source}"
            ));
        }

        let schema_list = schema_list(input);
        let recognized_list = decompiler::get_statement_list(&source)
            .iter()
            .map(|statement| recognized_json(decompiler::recognize_check(statement, &schema_list)))
            .collect();
        expect_equal(
            &Value::Array(recognized_list),
            expected.get("recognized").unwrap(),
            "recognized",
        )
    });
}

/// The verified token of an input, after checking its blocks' rendering.
/// A token with its part of the cost estimate, as verification gives it.
fn verified(token: &biscuit_auth::Biscuit) -> Result<VerifiedToken, String> {
    VerifiedToken::new(token.clone()).map_err(|error| error.message)
}

fn load_token(input: &Value) -> Result<biscuit_auth::Biscuit, String> {
    let text = input.get("token").and_then(Value::as_str).unwrap();
    let token = biscuit_auth::Biscuit::from_base64(text, public_key())
        .map_err(|error| error.to_string())?;
    let source_list: Vec<Value> = (0..token.block_count())
        .map(|index| Value::string(token.print_block_source(index).unwrap()))
        .collect();
    expect_equal(
        &Value::Array(source_list),
        input.get("blocks").unwrap(),
        "blocks",
    )?;
    Ok(token)
}

#[test]
fn decompilation() {
    run_family("decompilation", |input, expected| {
        if input.get("token").is_some() {
            let token = load_token(input)?;
            let statement_list = decompiler::get_block_statement_list(&token).unwrap();
            let actual = Value::Array(
                statement_list
                    .into_iter()
                    .map(|statements| {
                        Value::Array(statements.into_iter().map(Value::string).collect())
                    })
                    .collect(),
            );
            return expect_equal(&actual, expected.get("statements").unwrap(), "statements");
        }

        let check = input.get("check").and_then(Value::as_str).unwrap();
        let recognized = decompiler::recognize_check(check, &schema_list(input));
        expect_equal(
            &recognized_json(recognized),
            expected.get("recognized").unwrap(),
            "recognized",
        )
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

fn key_bytes(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(vector_dir().join("keys.json")).unwrap();
    let keys = read_str(&text, &ReadOptions::lenient()).unwrap();
    let hex = keys.get(name).and_then(Value::as_str).unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn public_key() -> biscuit_auth::PublicKey {
    biscuit_auth::PublicKey::from_bytes(
        &key_bytes("public_key"),
        biscuit_auth::builder::Algorithm::Ed25519,
    )
    .unwrap()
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

fn text<'a>(input: &'a Value, key: &str) -> &'a str {
    input
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("input {key}"))
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

/// The trusted issuer of the runner: the test key under the root key id
/// the tokens carry (none), for the given servers, with catalog facts.
fn vector_issuer(server_list: Vec<String>, catalog: bool) -> TrustedIssuer {
    TrustedIssuer {
        name: "vectors".to_owned(),
        root_key_id: None,
        public_key: public_key(),
        server_list,
        catalog,
    }
}

/// Whether an input says the authorizer keeps a budget ledger.
fn has_ledger(input: &Value) -> bool {
    input.get("ledger") == Some(&Value::Bool(true))
}

/// The first entry the vectors' ledger refuses, with its total before the
/// call: `spent` holds the totals in chain order, 0 past its end.
fn get_exhausted<'a>(
    entry_list: &'a [BudgetEntry],
    input: &Value,
) -> Option<(&'a BudgetEntry, i64)> {
    let spent_list: Vec<i64> = input
        .get("spent")
        .and_then(Value::as_array)
        .map(|item_list| {
            item_list
                .iter()
                .map(|item| match item {
                    Value::Number(number) => number.text().parse().unwrap(),
                    _ => panic!("spent"),
                })
                .collect()
        })
        .unwrap_or_default();
    entry_list.iter().enumerate().find_map(|(index, entry)| {
        let spent = spent_list.get(index).copied().unwrap_or(0);
        (spent + entry.amount > entry.limit).then_some((entry, spent))
    })
}

/// The core's decision on a call and the final one, after the vectors'
/// ledger.
fn decide_with_ledger(
    token: &biscuit_auth::Biscuit,
    input: &Value,
    arguments: &Value,
    now: u64,
) -> Result<(CallDecision, CallDecision), String> {
    let decision = resource_server::decide_call(
        &verified(token)?,
        text(input, "server"),
        text(input, "tool"),
        arguments,
        input.get("schema"),
        text(input, "resource"),
        has_ledger(input),
        RUNNER_MAX_TIME,
        now,
    )
    .map_err(|error| format!("{error:?}"))?;
    let final_decision = match get_exhausted(&decision.budget_entry_list, input) {
        Some((entry, spent)) if decision.is_allowed() => {
            CallDecision::from_denial(resource_server::get_budget_denial(entry, spent))
        }
        _ => decision.clone(),
    };
    Ok((decision, final_decision))
}

fn integer(value: i64) -> Value {
    Value::Number(json::Number::from_json_text(value.to_string()))
}

#[test]
fn budget() {
    run_family("budget", |input, expected| {
        let token = load_token(input)?;
        let now = parse_time(text(input, "time"));
        let (decision, final_decision) =
            decide_with_ledger(&token, input, input.get("arguments").unwrap(), now)?;
        let mut members = vec![(
            "outcome",
            Value::string(if final_decision.is_allowed() {
                "allowed"
            } else {
                "denied"
            }),
        )];
        if let Some(cause) = final_decision.cause {
            members.push(("cause", Value::string(cause.as_str())));
            members.push((
                "reason",
                final_decision.reason.map_or(Value::Null, Value::string),
            ));
        }
        if decision.is_allowed() {
            let entry_list = decision
                .budget_entry_list
                .iter()
                .map(|entry| {
                    object(vec![
                        ("block", integer(i64::from(entry.block))),
                        ("key", Value::string(entry.key.clone())),
                        ("amount", integer(entry.amount)),
                        ("limit", integer(entry.limit)),
                        (
                            "expires_at",
                            entry.expires_at.map_or(Value::Null, |seconds| {
                                Value::string(date::format_utc(seconds))
                            }),
                        ),
                    ])
                })
                .collect();
            members.push(("entries", Value::Array(entry_list)));
        }
        expect_equal(&object(members), expected, "budget")
    });
}

/// What `resource_server::authorize_call` says of a denied call.
fn call_refusal(token: &biscuit_auth::Biscuit, input: &Value) -> Result<Value, String> {
    let outcome = resource_server::authorize_call(
        &verified(token)?,
        text(input, "server"),
        text(input, "tool"),
        input.get("arguments").unwrap(),
        input.get("schema").unwrap(),
        text(input, "resource"),
        has_ledger(input),
        RUNNER_MAX_TIME,
        parse_time(text(input, "time")),
    );
    match outcome {
        Err(ResourceError::Denied(denied)) => {
            Ok(object(vec![("reason", Value::string(denied.reason))]))
        }
        Err(ResourceError::Token(error)) => {
            Ok(object(vec![("token_error", Value::string(error.message))]))
        }
        other => Err(format!("denied by authorization, then {other:?}")),
    }
}

#[test]
fn authorization() {
    run_family("authorization", |input, expected| {
        let token = load_token(input)?;
        let mut extra_fact_list = vec![projection::make_fact(
            "mcp:resource",
            vec![biscuit_auth::builder::Term::Str(
                text(input, "resource").to_owned(),
            )],
        )];
        if has_ledger(input) {
            extra_fact_list.push(projection::make_fact(
                compiler::LEDGER_FACT_PREDICATE,
                vec![biscuit_auth::builder::Term::Bool(true)],
            ));
        }
        let options = AuthorizeOptions {
            extra_fact_list,
            max_time: RUNNER_MAX_TIME,
            ..AuthorizeOptions::at(parse_time(text(input, "time")))
        };
        let is_listing = input.get("listing") == Some(&Value::Bool(true));
        let (server, tool, schema) = (
            text(input, "server"),
            text(input, "tool"),
            input.get("schema").unwrap(),
        );
        let outcome = if is_listing {
            authorization::authorize_listing(&token, server, tool, schema, &options)
        } else {
            authorization::authorize_call(
                &token,
                server,
                tool,
                input.get("arguments").unwrap(),
                schema,
                &options,
            )
        };
        let actual = match outcome {
            Ok(_) => object(vec![
                ("decision", Value::string("allow")),
                ("failed_checks", Value::Array(vec![])),
            ]),
            Err(AuthorizeError::Denied(error)) => {
                let mut failed_list = authorization::get_failed_check_list(&error);
                let origin_text = |origin: &Origin| match origin {
                    Origin::Block(index) => index.to_string(),
                    Origin::Authorizer => "authorizer".to_owned(),
                };
                failed_list.sort_by(|left, right| {
                    (origin_text(&left.origin), &left.source)
                        .cmp(&(origin_text(&right.origin), &right.source))
                });
                let failed = failed_list
                    .iter()
                    .map(|failed| {
                        object(vec![
                            ("origin", failed.origin.to_json()),
                            ("check", Value::string(failed.source.clone())),
                        ])
                    })
                    .collect();
                let mut members = vec![
                    ("decision", Value::string("deny")),
                    ("failed_checks", Value::Array(failed)),
                ];
                if !is_listing {
                    let Value::Object(refusal) = call_refusal(&token, input)? else {
                        unreachable!()
                    };
                    let (key, value) = refusal.into_iter().next().unwrap();
                    members.push((
                        if key.as_str() == "reason" {
                            "reason"
                        } else {
                            "token_error"
                        },
                        value,
                    ));
                }
                object(members)
            }
            Err(AuthorizeError::TooCostly(denial)) => object(vec![
                ("decision", Value::string("deny")),
                ("failed_checks", Value::Array(vec![])),
                (
                    "cost",
                    Value::string(match denial {
                        CostDenial::Call => "call",
                        CostDenial::Token(_) => "token",
                    }),
                ),
            ]),
            Err(AuthorizeError::Facts(error)) => return Err(format!("not projected: {error:?}")),
        };
        expect_equal(&actual, expected, "authorization")
    });
}

#[test]
fn refusal() {
    run_family("refusal", |input, expected| {
        let token = load_token(input)?;
        let (server, tool, schema) = (
            text(input, "server"),
            text(input, "tool"),
            input.get("schema").unwrap(),
        );
        let (resource, now) = (text(input, "resource"), parse_time(text(input, "time")));
        let outcome = if text(input, "operation") == "is_tool_listed" {
            resource_server::is_tool_listed(
                &verified(&token)?,
                server,
                tool,
                schema,
                resource,
                RUNNER_MAX_TIME,
                now,
            )
            .map(|listed| {
                object(vec![(
                    "outcome",
                    Value::string(if listed { "listed" } else { "unknown_tool" }),
                )])
            })
        } else {
            resource_server::authorize_call(
                &verified(&token)?,
                server,
                tool,
                input.get("arguments").unwrap(),
                schema,
                resource,
                false,
                RUNNER_MAX_TIME,
                now,
            )
            .map(|_| object(vec![("outcome", Value::string("allowed"))]))
        };
        let actual = match outcome {
            Ok(actual) => actual,
            Err(ResourceError::Denied(denied)) => object(vec![
                ("outcome", Value::string("denied")),
                ("reason", Value::string(denied.reason)),
            ]),
            Err(ResourceError::Token(error)) => object(vec![
                ("outcome", Value::string("token_error")),
                ("reason", Value::string(error.message)),
            ]),
            Err(error) => return Err(format!("{error:?}")),
        };
        expect_equal(&actual, expected, "refusal")
    });
}

#[test]
fn verification() {
    run_family("verification", |input, expected| {
        let issuer = vector_issuer(Vec::new(), true);
        let operation = text(input, "operation");
        if operation == "verify_token" {
            let token_text = input
                .get("compressed_token")
                .or_else(|| input.get("token"))
                .and_then(Value::as_str)
                .unwrap();
            let outcome = resource_server::verify_token(
                token_text,
                std::slice::from_ref(&issuer),
                None,
                Some(text(input, "resource")),
                parse_time(text(input, "time")),
            );
            let actual = match outcome {
                Ok(_) => object(vec![("outcome", Value::string("verified"))]),
                Err(ResourceError::Token(error)) => {
                    let mut members = vec![
                        ("outcome", Value::string("token_error")),
                        (
                            "class",
                            Value::string(error.rejection_class.unwrap().as_str()),
                        ),
                    ];
                    if expected.get("reason").is_some() {
                        members.push(("reason", Value::string(error.message)));
                    }
                    object(members)
                }
                Err(error) => return Err(format!("{error:?}")),
            };
            return expect_equal(&actual, expected, "verification");
        }

        let token = load_token(input)?;
        let actual = match operation {
            "has_catalog_access" => object(vec![(
                "allowed",
                Value::Bool(
                    resource_server::has_catalog_access(&token, &issuer, text(input, "server"))
                        .unwrap(),
                ),
            )]),
            "has_catalog_index_access" => object(vec![(
                "allowed",
                Value::Bool(resource_server::has_catalog_index_access(&token, &issuer).unwrap()),
            )]),
            _ => object(vec![(
                "user",
                resource_server::get_user(&token)
                    .unwrap()
                    .map_or(Value::Null, Value::string),
            )]),
        };
        expect_equal(&actual, expected, "verification")
    });
}

#[test]
fn listing() {
    run_family("listing", |input, expected| {
        let token = load_token(input)?;
        let server = text(input, "server");
        let tool_list = input.get("tools").and_then(Value::as_array).unwrap();
        let schema_list: Vec<(String, Value)> = tool_list
            .iter()
            .map(|tool| {
                (
                    text(tool, "name").to_owned(),
                    tool.get("inputSchema").unwrap().clone(),
                )
            })
            .collect();
        let listed = resource_server::get_listed_tool_set(
            &verified(&token)?,
            server,
            &schema_list,
            text(input, "resource"),
            RUNNER_MAX_TIME,
            parse_time(text(input, "time")),
        )
        .map_err(|error| format!("{error:?}"))?;
        let listed_tool_list: Vec<Value> = tool_list
            .iter()
            .filter(|tool| listed.iter().any(|name| name == text(tool, "name")))
            .cloned()
            .collect();

        let mut options = ListingOptions::default();
        if let Some(Value::Bool(flag)) = input.get("description") {
            options.description = *flag;
        }
        if let Some(Value::Bool(flag)) = input.get("keywords") {
            options.keywords = *flag;
        }
        if let Some(Value::Number(number)) = input.get("description_max_length") {
            options.description_max_length = number.text().parse().unwrap();
        }
        let annotated = listing::annotate_tool_list(&token, server, &listed_tool_list, &options)
            .map_err(|error| error.to_string())?;
        let actual = annotated
            .into_iter()
            .zip(listed_tool_list)
            .map(|(annotated, tool)| annotated.unwrap_or(tool))
            .collect();
        expect_equal(
            &Value::Array(actual),
            expected.get("tools").unwrap(),
            "tools",
        )
    });
}

/// A time of an input in milliseconds from the epoch, truncated.
fn parse_millisecond(text: &str) -> u64 {
    let parsed = date::parse_rfc3339(text).expect("vector time");
    let seconds = parsed.date_time.unix_seconds().expect("aware time");
    seconds as u64 * 1000 + u64::from(parsed.date_time.microsecond / 1000)
}

#[test]
fn audit() {
    run_family("audit", |input, expected| {
        let emitter_input = input.get("emitter").unwrap();
        let emitter = EmitterInfo {
            kind: text(emitter_input, "kind").to_owned(),
            name: text(emitter_input, "name").to_owned(),
        };
        let time = text(input, "time");
        let (now, now_millisecond) = (parse_time(time), parse_millisecond(time));
        let key_id = match input.get("issuer_key_id") {
            Some(Value::Number(number)) => Some(number.text().parse::<u32>().unwrap()),
            _ => None,
        };
        let optional_text = |key: &str| input.get(key).and_then(Value::as_str);
        let token_list = |key: &str| -> Vec<String> {
            input
                .get(key)
                .and_then(Value::as_array)
                .map(|item_list| {
                    item_list
                        .iter()
                        .map(|item| item.as_str().unwrap().to_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        let policies = || {
            model::tool_policy_list_from_json(input.get("policies").unwrap())
                .map_err(|error| error.to_string())
        };
        let biscuit_error = |error: biscuit_auth::error::Token| error.to_string();

        let event = match text(input, "operation") {
            "verify" => {
                let issuer = vector_issuer(token_list("trusted_servers"), false);
                if input.get("token").is_some() {
                    load_token(input)?;
                }
                let token_text = optional_text("raw_token")
                    .or_else(|| optional_text("token"))
                    .unwrap();
                match resource_server::verify_token(
                    token_text,
                    std::slice::from_ref(&issuer),
                    optional_text("server"),
                    optional_text("resource"),
                    now,
                ) {
                    Ok(_) => Value::Null,
                    Err(ResourceError::Token(error)) => {
                        let token = error.token.as_deref().map(|token| TokenInfo {
                            token,
                            issuer_key_id: error.issuer.and(key_id),
                        });
                        audit::build_token_rejected(
                            &emitter,
                            now_millisecond,
                            error.rejection_class.unwrap(),
                            optional_text("server"),
                            optional_text("resource"),
                            token,
                        )
                        .map_err(biscuit_error)?
                    }
                    Err(error) => return Err(format!("{error:?}")),
                }
            }
            "call" => {
                let token = load_token(input)?;
                let arguments = match optional_text("arguments_text") {
                    Some(arguments_text) => projection::parse_request_body(arguments_text)
                        .map_err(|error| error.to_string())?,
                    None => input.get("arguments").unwrap().clone(),
                };
                let (server, tool, resource) = (
                    text(input, "server"),
                    text(input, "tool"),
                    text(input, "resource"),
                );
                let (_, decision) = decide_with_ledger(&token, input, &arguments, now)?;
                audit::build_call_decided(
                    &emitter,
                    now_millisecond,
                    TokenInfo {
                        token: &token,
                        issuer_key_id: key_id,
                    },
                    server,
                    tool,
                    resource,
                    &arguments,
                    &decision,
                    input.get("audit_arguments") == Some(&Value::Bool(true)),
                )
                .map_err(biscuit_error)?
            }
            "request" => {
                let token = load_token(input)?;
                let mut method = None;
                let outcome = match projection::parse_request_body(text(input, "request")) {
                    Err(RequestError::Invalid(error)) => Err(error),
                    Err(error) => return Err(format!("request not read: {error}")),
                    Ok(body) => {
                        method = body
                            .get("method")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        match method.as_deref() {
                            Some("tools/call") => {
                                projection::read_call_params(body.get("params").unwrap())
                                    .map(|_| ())
                            }
                            _ => Ok(()),
                        }
                    }
                };
                match outcome {
                    Ok(()) => Value::Null,
                    Err(error) => audit::build_request_rejected(
                        &emitter,
                        now_millisecond,
                        TokenInfo {
                            token: &token,
                            issuer_key_id: key_id,
                        },
                        error.code.into(),
                        text(input, "server"),
                        text(input, "resource"),
                        method.as_deref(),
                    )
                    .map_err(biscuit_error)?,
                }
            }
            "listing" => {
                let token = load_token(input)?;
                let server = text(input, "server");
                let tool_list: Vec<(String, Value)> = input
                    .get("tools")
                    .and_then(Value::as_array)
                    .unwrap()
                    .iter()
                    .map(|tool| {
                        (
                            text(tool, "name").to_owned(),
                            tool.get("schema").unwrap().clone(),
                        )
                    })
                    .collect();
                let issuer = vector_issuer(Vec::new(), true);
                let is_catalog = resource_server::has_catalog_access(&token, &issuer, server)
                    .map_err(biscuit_error)?;
                let listed = if is_catalog {
                    tool_list.iter().map(|(name, _)| name.clone()).collect()
                } else {
                    resource_server::get_listed_tool_set(
                        &verified(&token)?,
                        server,
                        &tool_list,
                        text(input, "resource"),
                        RUNNER_MAX_TIME,
                        now,
                    )
                    .map_err(|error| format!("{error:?}"))?
                };
                audit::build_listing_served(
                    &emitter,
                    now_millisecond,
                    TokenInfo {
                        token: &token,
                        issuer_key_id: key_id,
                    },
                    server,
                    text(input, "resource"),
                    &listed,
                    is_catalog,
                )
                .map_err(biscuit_error)?
            }
            "issue" => {
                let token = load_token(input)?;
                let tool_list = token_list("tools");
                let policy_list = policies()?;
                let issuance = Issuance {
                    client: optional_text("client"),
                    server: optional_text("server"),
                    resource: optional_text("resource"),
                    tool_list: &tool_list,
                    policy_list: &policy_list,
                    expires_at: parse_time(text(input, "expires_at")),
                    catalog: input.get("catalog") == Some(&Value::Bool(true)),
                    catalog_index: input.get("catalog_index") == Some(&Value::Bool(true)),
                };
                audit::build_token_issued(
                    &emitter,
                    now_millisecond,
                    TokenInfo {
                        token: &token,
                        issuer_key_id: key_id,
                    },
                    &issuance,
                )
                .map_err(biscuit_error)?
            }
            _ => {
                let token = load_token(input)?;
                audit::build_block_appended(
                    &emitter,
                    now_millisecond,
                    TokenInfo {
                        token: &token,
                        issuer_key_id: key_id,
                    },
                    &policies()?,
                    optional_text("agent"),
                    optional_text("expires_at").map(parse_time),
                )
                .map_err(biscuit_error)?
            }
        };
        expect_equal(&event, expected.get("event").unwrap(), "event")
    });
}

#[test]
fn cost() {
    run_family("cost", |input, expected| {
        let token = load_token(input)?;
        let options = AuthorizeOptions {
            extra_fact_list: vec![projection::make_fact(
                "mcp:resource",
                vec![biscuit_auth::builder::Term::Str(
                    text(input, "resource").to_owned(),
                )],
            )],
            ..AuthorizeOptions::at(parse_time(text(input, "time")))
        };
        let is_listing = input.get("listing") == Some(&Value::Bool(true));
        let (server, tool, schema) = (
            text(input, "server"),
            text(input, "tool"),
            input.get("schema").unwrap(),
        );
        let cost_text = |denial: &CostDenial| match denial {
            CostDenial::Call => Value::string("call"),
            CostDenial::Token(_) => Value::string("token"),
        };
        let estimate = if is_listing {
            authorization::estimate_listing(&token, server, tool, schema, &options)
        } else {
            let arguments = input.get("arguments").unwrap();
            authorization::estimate_call(&token, server, tool, arguments, schema, &options)
        };
        let estimate = match estimate {
            Ok(estimate) => estimate,
            Err(AuthorizeError::TooCostly(denial)) => {
                let actual = object(vec![
                    ("estimate", Value::Null),
                    ("cost", cost_text(&denial)),
                ]);
                return expect_equal(&actual, expected, "cost");
            }
            Err(error) => return Err(format!("not estimated: {error:?}")),
        };
        let estimate_value = Value::Number(agentdiet::json::Number::from_json_text(
            estimate.to_string(),
        ));
        if estimate <= MAX_AUTHORIZATION_COST {
            return expect_equal(
                &object(vec![("estimate", estimate_value)]),
                expected,
                "cost",
            );
        }

        let outcome = if is_listing {
            authorization::authorize_listing(&token, server, tool, schema, &options)
        } else {
            let arguments = input.get("arguments").unwrap();
            authorization::authorize_call(&token, server, tool, arguments, schema, &options)
        };
        match outcome {
            Err(AuthorizeError::TooCostly(denial)) => expect_equal(
                &object(vec![
                    ("estimate", estimate_value),
                    ("cost", cost_text(&denial)),
                ]),
                expected,
                "cost",
            ),
            other => Err(format!(
                "past the processing-time budget, not refused for cost: {other:?}"
            )),
        }
    });
}
