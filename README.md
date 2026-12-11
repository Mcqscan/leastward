# <picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo/leastward_dark.svg"><img src="assets/logo/leastward_light.svg" alt="" height="26"></picture> Leastward

**Fine-grained authorization for AI agent tool calls over MCP, with capability tokens that can only be narrowed.**

Leastward defines a token that states: 1) which tools its holder may call, and 2) with what arguments.
It is is built on [Biscuit](https://www.biscuitsec.org/), an open token format with Datalog policies.
Here is a quick workflow:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero_dark.svg">
  <img src="assets/readme/hero_light.svg" alt="An issuer signs a Biscuit token granting tool query_orders on the orders server, with status in {open, shipped} and amount at most 100; the agent narrows it offline to amount at most 20; the sub-agent calls query_orders with amount 50; the MCP server refuses it and the LLM gets the reason: attenuation block 1: `amount` = 50 is not at most 20.">
</picture>

Leastward allows:
1. the **issuer** to express fine-grained rights and constraints, typed by the tools' input schemas, and sign them;
2. the **agent** to inspect them and add more constraints (but never relax existing ones) without calling the issuer;
3. the **MCP server**, or its gateway, to authorize a tool call: check that it is within the granted rights and satisfies the constraints.

Leastward turns each tool call into Datalog facts typed by the tool's schema, and checks them against constraints that Biscuit's signatures make impossible to remove.

## Quickstart

To try the core library from source (needs [uv](https://docs.astral.sh/uv/) and a Rust toolchain, [rustup](https://rustup.rs/)):

```bash
git clone https://github.com/Mcqscan/leastward && cd leastward
uv sync --package leastward      # builds the Rust core into the Python package
```

Published packages are planned in near future.

### MCP tool calls

The issuer grants a tool with constraints, an agent narrows the token for a sub-agent without calling the issuer, and the server (or the gateway) authorizes each call. Run it with `uv run python python/leastward/examples/mcp_tool_call.py`:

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

In a deployment, the [issuer](deployments/issuer) and the [gateway](deployments/gateway) do the first and last steps, or the MCP server does the last one itself in [embedded mode](python/leastward/README.md#embedded-mode-an-mcp-sdk-server-without-a-gateway).

### Plain Python functions

The same tokens work for Python functions, without MCP. Run it with `uv run python python/leastward/examples/python_functions.py`:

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

More in the [core library's README](python/leastward/README.md).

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

## Related work

[`docs/related_work.md`](docs/related_work.md) compares Leastward with projects and proposals that solve neighbouring problems: Tenuo, TokenCrumb, the Attenuating Authorization Tokens draft, Biscuit, Macaroons, UCAN, CaMeL, FIDES, OAuth for MCP, MCP gateways (agentgateway, ContextForge), and prompt-injection defences in the model (instruction hierarchy, Spotlighting, StruQ, SecAlign, Prompt Guard, MELON), with results on AgentDojo.

## Status

Leastward is at version 0.7.8. The packages and the profile share this version number. Until 1.0, any version can change the profile and the APIs without keeping compatibility. [`spec/CHANGELOG.md`](spec/CHANGELOG.md) records every change to the profile.

The Rust core ([rust/leastward](rust/leastward)) comes compiled inside the Python package. It will also be published as the `leastward` crate; until then, its Rust API can change with any commit.

Once the packages are on PyPI, they will install with pip:

```bash
pip install leastward              # core library
pip install "leastward[server]"    # with the embedded mode for MCP SDK servers
pip install leastward-gateway      # gateway
pip install leastward-issuer       # issuer
```

The conformance vectors and the tests check that an implementation follows the profile; they do not certify a deployment. A deployment's security also rests on how it keeps its keys, which issuers and upstream servers it trusts, and the grants it issues. To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Funding

<p>
  <img src="assets/funding/nextgenerationeu.png" alt="Funded by the European Union – NextGenerationEU" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/france2030.png" alt="France 2030" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/capdigital.png" alt="Cap Digital" height="50">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<img src="assets/funding/separator.svg" alt="" height="56">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/funding/hyperopenx.png" alt="Hyper Open X" height="50">
</p>

Leastward is part of the *AgentDiet* project, a laureate of the second open call of [Hyper Open X](https://hyperopenx.fr/). This project was funded by the French Government as part of the France 2030 plan operated by Cap Digital, and by the European Union – NextGenerationEU.

Leastward fait partie du projet *AgentDiet*, lauréat du deuxième appel à projets de [Hyper Open X](https://hyperopenx.fr/). Ce projet a été financé par le Gouvernement dans le cadre du plan France 2030 opéré par Cap Digital, et par l'Union européenne – NextGenerationEU.

## Trademark

"Leastward" is a trademark of MCQ SAS (SIREN 828 346 924). The licences below cover the code and the profile, not the name. Saying that a product implements, uses or works with Leastward is welcome; naming a fork or a derivative "Leastward", or presenting a product as endorsed by MCQ SAS or as conforming to the profile under the Leastward name, needs written permission.

## Licence

The code is licensed under the [Apache License 2.0](LICENSE) (see [`NOTICE`](NOTICE)); the profile (`spec/`) under [CC BY 4.0](spec/LICENSE) (see [`spec/NOTICE`](spec/NOTICE)).
