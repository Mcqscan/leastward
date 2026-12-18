# <img src="https://raw.githubusercontent.com/Mcqscan/leastward/main/assets/logo/leastward_light.svg" alt="" height="26"> Leastward

**Fine-grained authorization for MCP tool calls, with capability tokens that delegation can only narrow.**

This crate is the core library of Leastward, the reference implementation of the [Leastward profile](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md) on [`biscuit-auth`](https://crates.io/crates/biscuit-auth) (7.0.0): schema reading, projection of calls, the caveat compiler, authorization, budgets, reading blocks back, refusal and listing texts, compressed tokens and audit events.
The Python package [`leastward`](https://pypi.org/project/leastward/) is its binding.

Leastward allows:
1. the **issuer** to express fine-grained rights and constraints, typed by the tools' input schemas, and sign them;
2. the **agent** to inspect them before attempting a call and, optionally, add more constraints without calling the issuer;
3. the **MCP server**, or its gateway, to authorize a tool call: check that it is within the granted rights and satisfies the constraints.

## Install

```bash
cargo add leastward
cargo add biscuit-auth@=7.0.0
```

Rust 1.88 or later.

## Example

The issuer grants a tool with constraints, an agent narrows the token for its sub-agent without calling the issuer, and the MCP server authorizes each call:

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use biscuit_auth::PrivateKey;
use leastward::compiler::{compile_caveat_block, compile_grant_block, ToolSchema};
use leastward::json::{read_str, ReadOptions};
use leastward::model::tool_policy_list_from_json;
use leastward::resource_server::{authorize_call, verify_token, ResourceError, TrustedIssuer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let read = |text: &str| read_str(text, &ReadOptions::request());

    // the tool's inputSchema, from the server's tools/list
    let schema = read(r#"{"type": "object", "properties": {
        "status": {"type": "string"}, "amount": {"type": "number"}}}"#)?;
    let schema_list = [ToolSchema {
        server: "orders".into(),
        tool: "query_orders".into(),
        schema: schema.clone(),
    }];

    // issuer: grant the tool, with constraints on its arguments
    let private_key = PrivateKey::new();
    let grant = tool_policy_list_from_json(&read(r#"[{"server": "orders", "tool": "query_orders",
        "constraints": [
            {"type": "one_of", "path": ["status"], "values": ["open", "shipped"]},
            {"type": "at_most", "path": ["amount"], "max": 100}]}]"#)?)?;
    let token = compile_grant_block(&grant, &schema_list, None, None)?.build(&private_key)?;

    // agent: narrow it for a sub-agent, offline
    let caveat = tool_policy_list_from_json(&read(r#"[{"server": "orders", "tool": "query_orders",
        "constraints": [{"type": "at_most", "path": ["amount"], "max": 20}]}]"#)?)?;
    let block = compile_caveat_block(&caveat, &schema_list, None, None)?;
    let text = token.append(block)?.to_base64()?;

    // server or gateway: verify the token, then authorize each tools/call
    let issuer = TrustedIssuer {
        name: "issuer".into(),
        root_key_id: None,
        public_key: private_key.public(),
        server_list: vec!["orders".into()],
        catalog: false,
    };
    let uri = "https://orders.example.com/mcp";
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // None: at most DEFAULT_MAX_TOKEN_BLOCKS blocks, counted before any signature
    let Ok(verified) = verify_token(&text, &[issuer], Some("orders"), Some(uri), now, None) else {
        return Err("token rejected".into());
    };
    let checks = Some(verified.pattern_check_list.as_slice());
    for call in [r#"{"status": "open", "amount": 15}"#, r#"{"status": "open", "amount": 50}"#] {
        let arguments = read(call)?;
        match authorize_call(&verified.token, checks, "orders", "query_orders", &arguments, &schema,
                             uri, false, None, now) {
            Ok(_) => println!("allowed"),
            Err(ResourceError::Denied(denied)) => println!("{}", denied.reason),
            Err(error) => return Err(format!("{error:?}").into()),
        }
    }
    Ok(())
}
```

It prints `allowed`, then ``attenuation block 1: `amount` = 50 is not at most 20``.

## Versions

The crate follows Semantic Versioning, apart from the profile's version; each release names the profile version it implements. Until 1.0, a new minor version can change the profile and the API without keeping compatibility. `biscuit-auth` is pinned to one exact version: the core reads Biscuit's rendered Datalog, which another version may print differently.

## Learn more

- [Repository](https://github.com/Mcqscan/leastward): the Python binding, the reference issuer and gateway, and a Docker Compose demo of the whole flow.
- [The Leastward profile](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md): the specification this crate implements, with its conformance vectors.
- [Changelog](https://github.com/Mcqscan/leastward/blob/main/CHANGELOG.md) and [security policy](https://github.com/Mcqscan/leastward/blob/main/SECURITY.md).

Licensed under the Apache License 2.0; the compression dictionary built in (`src/compression/dictionary_2.bin`) is part of the profile, under CC BY 4.0 (`spec/LICENSE`). "Leastward" is a trademark of MCQ SAS.
