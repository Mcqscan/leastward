# <img src="https://raw.githubusercontent.com/Mcqscan/leastward/main/assets/logo/leastward_light.svg" alt="" height="26"> Leastward

**Fine-grained authorization for MCP tool calls, with capability tokens that delegation can only narrow.**

Leastward introduces a token that states which tools can be called and under what argument constraints.
It is built on [Biscuit](https://www.biscuitsec.org/), an open token format with Datalog policies, providing offline attenuation and public-key verification.

<img src="https://raw.githubusercontent.com/Mcqscan/leastward/main/assets/readme/hero_light.svg" alt="An issuer signs a Biscuit token granting tool query_orders on the orders server, with status in {open, shipped} and amount at most 100; the agent narrows it offline to amount at most 20; the sub-agent calls query_orders with amount 50; the MCP server refuses it and the LLM gets the reason: attenuation block 1: `amount` = 50 is not at most 20.">

Leastward allows:
1. the **issuer** to express fine-grained rights and constraints, typed by the tools' input schemas, and sign them;
2. the **agent** to inspect them before attempting a call and, optionally, add more constraints without calling the issuer;
3. the **MCP server**, or its gateway, to authorize a tool call: check that it is within the granted rights and satisfies the constraints.

## Install

```bash
pip install leastward
```

Python 3.11 or later; wheels for Linux, macOS and Windows. Extras: `leastward[server]` (authorization inside an MCP SDK server) and `leastward[client]` (an agent getting its tokens from an issuer).

## Example

The issuer grants a tool with constraints, an agent narrows the token for its sub-agent without calling the issuer, and the MCP server authorizes each call:

```python
from leastward.biscuit import KeyPair
from leastward.caveats import caveats
from leastward.resource_server import resource_server

# the tool's inputSchema, from the server's tools/list
schema = {"type": "object", "properties": {"status": {"type": "string"}, "amount": {"type": "number"}}}
schema_by_tool_dict = {("orders", "query_orders"): schema}

# issuer: grant the tool, with constraints on its arguments
key_pair = KeyPair()
token = caveats.compile_grant_block(
    [caveats.ToolPolicy(server="orders", tool="query_orders", constraints=[
        caveats.OneOf(path=["status"], values=["open", "shipped"]),
        caveats.AtMost(path=["amount"], max=100),
    ])],
    schema_by_tool_dict,
).build(key_pair.private_key)

# agent: narrow it for a sub-agent, offline
token = token.append(caveats.compile_caveat_block(
    [caveats.ToolPolicy(server="orders", tool="query_orders", constraints=[
        caveats.AtMost(path=["amount"], max=20),
    ])],
    schema_by_tool_dict,
))

# server or gateway: authorize each tools/call
uri = "https://orders.example.com/mcp"
resource_server.authorize_call(token, "orders", "query_orders", {"status": "open", "amount": 15}, schema, uri)
resource_server.authorize_call(token, "orders", "query_orders", {"status": "open", "amount": 50}, schema, uri)
# CallDeniedError: attenuation block 1: `amount` = 50 is not at most 20
```

The same tokens work for plain Python functions, without MCP:

```python
from leastward.biscuit import KeyPair
from leastward.functions import ward, grant, narrow_by, using

@ward()
def transfer(amount: int): ...

key_pair = KeyPair()
token = grant(transfer.arg("amount").at_most(10), private_key=key_pair.private_key)
token = narrow_by(token, transfer.arg("amount").at_most(5))

with using(token):
    transfer(amount=3)  # runs
    transfer(amount=7)  # CallDeniedError: attenuation block 1: `amount` = 7 is not at most 5
```

## Learn more

- [Documentation](https://github.com/Mcqscan/leastward/tree/main/python/leastward#readme): constraints, embedded mode, functions mode, budgets, audit events.
- [Repository](https://github.com/Mcqscan/leastward): the Rust core, the reference issuer and gateway, and a Docker Compose demo of the whole flow.
- [The Leastward profile](https://github.com/Mcqscan/leastward/blob/main/spec/profile.md): the specification this package implements, with its conformance vectors.
- [Changelog](https://github.com/Mcqscan/leastward/blob/main/CHANGELOG.md) and [security policy](https://github.com/Mcqscan/leastward/blob/main/SECURITY.md).

Licensed under the Apache License 2.0. "Leastward" is a trademark of MCQ SAS.
