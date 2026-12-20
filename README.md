# <picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo/leastward_dark.svg"><img src="assets/logo/leastward_light.svg" alt="" height="26"></picture> Leastward

[![crates.io](https://img.shields.io/crates/v/leastward.svg)](https://crates.io/crates/leastward)
[![docs.rs](https://img.shields.io/docsrs/leastward)](https://docs.rs/leastward)
[![PyPI](https://img.shields.io/pypi/v/leastward.svg)](https://pypi.org/project/leastward/)
[![Python versions](https://img.shields.io/pypi/pyversions/leastward.svg)](https://pypi.org/project/leastward/)
[![Rust checks](https://github.com/Mcqscan/leastward/actions/workflows/rust_checks.yaml/badge.svg)](https://github.com/Mcqscan/leastward/actions/workflows/rust_checks.yaml)
[![Python checks](https://github.com/Mcqscan/leastward/actions/workflows/python_checks.yaml/badge.svg)](https://github.com/Mcqscan/leastward/actions/workflows/python_checks.yaml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Argument-level authorization for MCP tool calls, with capability tokens that delegation can only narrow.**

*Leastward* introduces a token that states which tools can be called and under what argument constraints.
It is built on [Biscuit](https://www.biscuitsec.org/), an open token format with Datalog policies, providing offline attenuation and public-key verification.

Here is a quick workflow:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero_dark.svg">
  <img src="assets/readme/hero_light.svg" alt="An issuer signs a Biscuit token granting tool query_orders on the orders server, with status in {open, shipped} and amount at most 100; the agent narrows it offline to amount at most 20; the sub-agent calls query_orders with amount 50; the MCP server refuses it and the LLM gets the reason: attenuation block 1: `amount` = 50 is not at most 20.">
</picture>

*Leastward* allows:
1. the **issuer** to express fine-grained rights and constraints, typed by the tools' input schemas, and sign them;
2. the **agent** to inspect them before attempting a call and, optionally, add more constraints without calling the issuer;
3. the **MCP server**, or its gateway, to authorize a tool call: check that it is within the granted rights and satisfies the constraints.

Compiling the constraints and tool calls into Datalog lets *Leastward* leverage Biscuit's signatures to seal the constraints in the token and guarantee that the initial grant can never be extended.

## Quickstart

The core library is on PyPI (Python 3.11 or later; wheels for Linux, macOS and Windows):

```bash
pip install leastward      # or: uv add leastward
```

For Rust, the core is the crate [`leastward`](https://crates.io/crates/leastward) (`cargo add leastward`).

The examples below need only the installed Python package. To build from source (needs uv and a Rust toolchain, rustup), or to run the examples from the repository:

```bash
git clone https://github.com/Mcqscan/leastward && cd leastward
uv sync --package leastward      # builds the Rust core into the Python package
```

### Example: plain Python functions
Although *Leastward* is developed primarily for MCP tool calls, we find guarding plain Python functions a cleaner introduction:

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

You can run this example with `uv run python python/leastward/examples/python_functions.py`:
More in the [core library's README](python/leastward/README.md).

### Example: MCP tool calls

In this example, the issuer grants a tool with some initial constraints. Then, an agent narrows the token for its sub-agent without calling the issuer, and the MCP server authorises each call. Run it with `uv run python python/leastward/examples/mcp_tool_call.py`:

```python
from leastward.biscuit import KeyPair
from leastward.caveats import caveats
from leastward.resource_server import resource_server

# the tool's inputSchema, from the server's tools/list
schema = {
    "type": "object",
    "properties": {
        "status": {"type": "string"},
        "amount": {"type": "number"},
    },
}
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
uri = "https://orders.example.com/mcp"   # the server's MCP endpoint

# call within the constraints: allowed
resource_server.authorize_call(
    token, "orders", "query_orders", {"status": "open", "amount": 15}, schema, uri,
)

# call beyond the constraints: denied
resource_server.authorize_call(
    token, "orders", "query_orders", {"status": "open", "amount": 50}, schema, uri,
)  # CallDeniedError: attenuation block 1: `amount` = 50 is not at most 20
```

In a deployment, the [issuer](deployments/issuer) and the [gateway](deployments/gateway) do the first and last steps (`pip install leastward-issuer leastward-gateway`), or the MCP server does the last one itself in [embedded mode](python/leastward/README.md#embedded-mode-an-mcp-sdk-server-without-a-gateway).

## Demo

The quickest way to see the whole flow is the demo (Docker Compose: IdP, issuer, gateway, sample MCP servers):

```bash
docker compose -f demo/compose.yaml up --build -d
```

See [demo/README.md](demo/README.md).

## What's in the repository

| Component | What it does | Where |
| --------- | ------------ | ----- |
| Profile | the specification: how tool calls are authorized with Biscuit tokens (see below), with its conformance vectors | [spec](spec) |
| Core library | reference implementation of the profile, in Rust, with Python bindings; TypeScript is planned, suggestions for other languages are welcome | [rust/leastward](rust/leastward), [python/leastward](python/leastward) |
| Issuer | OAuth 2.1 authorization server that signs and issues the tokens, with its consent page (Studio), where the user narrows a token before it is issued | [deployments/issuer](deployments/issuer) |
| Gateway | drop-in proxy in front of existing MCP servers: verifies the tokens and authorizes each call | [deployments/gateway](deployments/gateway) |
| Embedded mode | MCP SDK servers authorize calls themselves, without the gateway | [python/leastward](python/leastward/README.md#embedded-mode-an-mcp-sdk-server-without-a-gateway) |
| Integrations | agent frameworks: Google Agent Development Kit (ADK), with a delegation recipe; Pydantic AI in code mode; an MCP server in embedded mode | [integrations](integrations) |
| Benchmarks | overhead of the core library (time and token size); expressiveness of the constraints on real tool schemas; offline replay of published prompt-injection traces, with results | [benchmarks](benchmarks/README.md) |
| Demo | Docker Compose demo of the whole flow | [demo](demo) |

The profile and the core library cover:

- constraints on the arguments of MCP tools, typed by their input schemas;
- compilation of those constraints into Biscuit Datalog;
- authorization of a tool call based on the call's arguments and the constraints in the token;
- reading the constraints back, to give the agent context before a call and a clear reason when a call is refused;
- emitting audit events of issuance, attenuation, listings and decisions.

## Reference architecture

The [reference architecture](https://github.com/Mcqscan/leastward-publications/releases/download/architecture/leastward_reference_architecture.pdf) (PDF) describes the profile, the core library and the components built on it, the flow through which standard MCP clients obtain tokens, first results on delegation by language models and on published prompt-injection benchmarks, and the limits that remain. The link always gives its latest revision.

## Related work

[`docs/related_work.md`](docs/related_work.md) compares *Leastward* with projects and proposals that solve neighbouring problems: Tenuo, TokenCrumb, the Attenuating Authorization Tokens draft, Biscuit, Macaroons, UCAN, CaMeL, FIDES, OAuth for MCP, MCP gateways (agentgateway, ContextForge), and prompt-injection defences in the model (instruction hierarchy, Spotlighting, StruQ, SecAlign, Prompt Guard, MELON), with results on AgentDojo.

## Status

*Leastward* is at version 0.10.0 and implements version 0.7.10 of its profile. The packages follow Semantic Versioning, apart from the profile's version; each release names the profile version it implements. Until 1.0, any version can change the profile and the APIs without keeping compatibility. [`CHANGELOG.md`](CHANGELOG.md) records the changes of each release, [`spec/CHANGELOG.md`](spec/CHANGELOG.md) every change to the profile.

The Rust core ([rust/leastward](rust/leastward)) comes compiled inside the Python package.

The conformance vectors and the tests check that an implementation follows the profile; they do not certify a deployment. A deployment's security also rests on how it keeps its keys, which issuers and upstream servers it trusts, and the grants it issues. To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Funding

<p>
  <img src="assets/funding/nextgenerationeu.png" alt="Funded by the European Union – NextGenerationEU" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/france2030.png" alt="France 2030" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/capdigital.png" alt="Cap Digital" height="50">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/hyperopenx.png" alt="Hyper Open X" height="50">
</p>

*Leastward* is part of the *AgentDiet* project, a laureate of the second open call of [Hyper Open X](https://hyperopenx.fr/). This project was funded as part of the France 2030 plan operated by Cap Digital and as part of NextGenerationEU program.

*Leastward* fait partie du projet *AgentDiet*, lauréat du deuxième appel à projets de [Hyper Open X](https://hyperopenx.fr/). Ce projet a été financé dans le cadre du plan France 2030 opéré par Cap Digital et de programme NextGenerationEU.

## Trademark

"Leastward" is a trademark of MCQ SAS (SIREN 828 346 924). The licences below cover the code and the profile, not the name. Saying that a product implements, uses or works with *Leastward* is welcome; naming a fork or a derivative "Leastward", or presenting a product as endorsed by MCQ SAS or as conforming to the profile under the Leastward name, needs written permission.

## Licence

The code is licensed under the [Apache License 2.0](LICENSE) (see [`NOTICE`](NOTICE)); the profile (`spec/`) under [CC BY 4.0](spec/LICENSE) (see [`spec/NOTICE`](spec/NOTICE)).
