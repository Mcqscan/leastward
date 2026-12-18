//! What the core reads of a token's blocks, on tokens of arbitrary Datalog:
//! verification (the operation count, the fixed checks from
//! `Authorizer::dump` of an authorizer never run, the authority block's
//! text), the budget declarations from `Authorizer::dump` after a run (its
//! conversions unwrap: a panic there is a finding), the authority block's
//! expiry, and the declarations read back block by block. None panics.
//!
//! The input is UTF-8 text: blocks' Datalog separated by `\0` (the next
//! block appended by the holder) or `\x01` (the next block a third-party
//! block), the authority block first, at most `MAX_BLOCKS` blocks; a block
//! that does not parse ends the input. The tokens are signed with a fixed
//! key.
//!
//! Usage: `cargo +nightly fuzz run blocks` in `rust/leastward`.

#![no_main]

use std::sync::LazyLock;

use biscuit_auth::builder::{BlockBuilder, Fact, Policy, Term};
use biscuit_auth::{Biscuit, PrivateKey};
use leastward::compiler::ToolSchema;
use leastward::json::{read_str, ReadOptions, Value};
use leastward::resource_server::{self, TrustedIssuer};
use leastward::{authorization, budget, decompiler, projection};
use libfuzzer_sys::fuzz_target;

const MAX_BLOCKS: usize = 5;
const SERVER: &str = "example";
const TOOL: &str = "tool";
// 2026-06-01T00:00:00Z
const NOW: u64 = 1_780_272_000;

static ROOT: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::from_bytes(&[1; 32], Default::default()).expect("key"));
static THIRD_PARTY: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::from_bytes(&[2; 32], Default::default()).expect("key"));
static SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    read_str(
        r#"{"type": "object", "properties": {"amount": {"type": "number"},
            "count": {"type": "integer"}}}"#,
        &ReadOptions::lenient(),
    )
    .expect("schema")
});
static ARGUMENTS: LazyLock<Value> = LazyLock::new(|| {
    read_str(r#"{"amount": 12.5, "count": 3}"#, &ReadOptions::lenient()).expect("arguments")
});

/// The token of an input, None when a block does not parse or sign.
fn build_token(text: &str) -> Option<Biscuit> {
    let mut part_list = Vec::new();
    let mut start = 0;
    let mut is_third_party = false;
    for (position, character) in text.char_indices() {
        if character == '\0' || character == '\x01' {
            part_list.push((&text[start..position], is_third_party));
            is_third_party = character == '\x01';
            start = position + 1;
        }
    }
    part_list.push((&text[start..], is_third_party));

    let mut part_iter = part_list.into_iter().take(MAX_BLOCKS);
    let (authority, _) = part_iter.next()?;
    let mut token = Biscuit::builder()
        .code(authority)
        .ok()?
        .build(&*ROOT)
        .ok()?;
    for (source, is_third_party) in part_iter {
        let block = BlockBuilder::new().code(source).ok()?;
        token = if is_third_party {
            let response = token
                .third_party_request()
                .ok()?
                .create_block(&*THIRD_PARTY, block)
                .ok()?;
            token
                .append_third_party(THIRD_PARTY.public(), response)
                .ok()?
        } else {
            token.append(block).ok()?
        };
    }
    Some(token)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some(token) = build_token(text) else {
        return;
    };

    // verification: size and shape, fixed checks, recognized blocks
    let issuer = TrustedIssuer {
        name: "issuer".to_owned(),
        root_key_id: None,
        public_key: ROOT.public(),
        server_list: vec![SERVER.to_owned()],
        catalog: false,
    };
    if let Ok(encoded) = token.to_base64() {
        let _ = resource_server::verify_token(
            &encoded,
            &[issuer],
            Some(SERVER),
            Some("https://mcp.example.com/mcp"),
            NOW,
            None,
        );
    }

    // the budget step on an authorizer that ran, whatever its decision
    let mut fact_list =
        projection::get_fact_list(SERVER, TOOL, &ARGUMENTS, &SCHEMA, NOW).unwrap_or_default();
    fact_list.push(projection::make_fact("lw:ledger", vec![Term::Bool(true)]));
    fact_list.push(Fact::new(
        "mcp:resource".to_owned(),
        vec![Term::Str("https://mcp.example.com/mcp".to_owned())],
    ));
    let policy = Policy::try_from("allow if true").expect("fixed policy");
    if let Ok(mut authorizer) =
        authorization::build_authorizer_builder(fact_list, vec![policy], Vec::new(), None)
            .build(&token)
    {
        let _ = authorizer.authorize();
        let _ = budget::get_entry_list(&authorizer, &token, SERVER, TOOL, &ARGUMENTS, &SCHEMA, NOW);
    }
    let _ = budget::get_root_expiry(&token);

    // the declarations read back, in each block
    let schema_list = vec![ToolSchema {
        server: SERVER.to_owned(),
        tool: TOOL.to_owned(),
        schema: SCHEMA.clone(),
    }];
    if let Ok(block_list) = decompiler::get_block_statement_list(&token) {
        for (index, statement_list) in block_list.iter().enumerate() {
            for statement in statement_list {
                let _ = decompiler::recognize_check(statement, &schema_list, index as u32);
            }
        }
    }
});
