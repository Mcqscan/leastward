# Leastward

(formerly AgentDiet)

Fine-grained authorization for AI agent tool calls over MCP, with capability tokens that can only be narrowed.

Leastward is an open specification, with software packages and recipes, for tokens that define what a holder (e.g. an agent) may do with its tools: "call `query_orders` on `orders.b.com`, only for `status` in {open, shipped} and `amount` at most 100". The token is a [Biscuit](https://www.biscuitsec.org/) token, an open format with Datalog policies: it is signed, so its holder can read the constraints and add stricter ones before handing it to a sub-agent, but cannot remove any.

Leastward lets:
1. you express complex rights and constraints for tool calling;
2. you sign and issue them to an agent;
3. the agent to inspect them and add more constraints (but never remove existing ones) without calling the issuer;
4. the MCP server, or its gateway, authorize a tool call: check that it is within the granted rights and satisfies the constraints.

At its core, Leastward is a specification of:
1. constraints on the arguments of MCP tools, typed by their input schemas;
2. compilation of those constraints into Biscuit Datalog;
3. authorization of a tool call as a function of the call's arguments and the constraints in the token;
4. reading the constraints back, to give the caller clear refusal reasons;
5. listings: `tools/list` shows only the tools the token allows, with their constraints;
6. audit events of issuance, attenuation, listings and decisions;

Leastward's core library is implemented in Rust, with Python bindings. TypeScript is planned; suggestions for other languages are welcome.

Leastward also provides reference implementations:

- the issuer of Biscuit tokens: an OAuth 2.1 authorization server (Leastward Issuer), with its consent page (Leastward Studio);
- a drop-in proxy gateway in front of existing MCP servers that verifies Biscuit tokens and authorizes the calls (Leastward Gateway);
- embedded mode: MCP servers authorize calls themselves, without the gateway;
- integrations with agentic frameworks, including a delegation recipe, with an example for Google Agent Development Kit.

It also includes benchmarks: the overhead of the core library (time and token size), the expressiveness of the constraints on real tool schemas, and offline replay of published prompt-injection attacks.

## Structure

The repository holds several subprojects:

| Directory | Contents |
| --------- | -------- |
| [spec](spec) | the Leastward profile: how tool calls are authorized with Biscuit tokens, with its conformance vectors |
| [rust/leastward](rust/leastward) | Rust core, reference implementation of the profile on biscuit-rust: caveat compiler, tool schemas, token verification and call authorization, listings, refusals, compressed form |
| [python/leastward](python/leastward) | core library `leastward`, the Python binding of the Rust core, with the embedded mode for MCP SDK servers |
| [deployments/issuer](deployments/issuer) | OAuth 2.1 authorization server that issues the tokens, with its consent page (React, [studio](deployments/issuer/studio)) |
| [deployments/gateway](deployments/gateway) | MCP gateway: verifies and authorizes tokens, proxies to MCP servers |
| [integrations](integrations) | integrations with agent frameworks (Google ADK) and an MCP server in embedded mode |
| [demo](demo) | Docker Compose demo of the whole flow |
| [benchmarks](benchmarks/README.md) | overhead of the core library ([overhead](benchmarks/overhead/README.md)); per-task grants checked against published prompt-injection traces ([agentdojo](benchmarks/agentdojo/README.md), [agentdyn](benchmarks/agentdyn/README.md)), with results |

## Getting started

The quickest way to see the whole flow is the demo (Docker Compose: IdP, issuer, gateway, sample MCP servers):

```bash
docker compose -f demo/compose.yaml up --build -d
```

See [demo/README.md](demo/README.md).

The packages are not published yet; to build them from source, see [CONTRIBUTING.md](CONTRIBUTING.md). Once they are on PyPI, they will install with pip:

```bash
pip install leastward              # core library
pip install "leastward[server]"    # with the embedded mode for MCP SDK servers
pip install leastward-gateway      # gateway
pip install leastward-issuer       # issuer
```

## Status

Leastward is at version 0.7.1, the version of its profile: the packages and the profile share one version number. Before 1.0, the profile and the APIs can change from one version to the next; every change of the profile is recorded in [`spec/CHANGELOG.md`](spec/CHANGELOG.md).

The conformance vectors and the tests check that an implementation follows the profile; they do not certify a deployment. A deployment's security also rests on how it keeps its keys, which issuers and upstream servers it trusts, and the grants it issues. To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Funding

<p>
  <img src="assets/funding/france2030.png" alt="France 2030" height="56">
  <img src="assets/funding/nextgenerationeu.png" alt="Funded by the European Union – NextGenerationEU" height="56">
  <img src="assets/funding/capdigital.png" alt="Cap Digital" height="56">
  <img src="assets/funding/hyperopenx.png" alt="Hyper Open X" height="56">
</p>

Leastward is a laureate of the second open call of [Hyper Open X](https://hyperopenx.fr/). This project was funded by the French Government as part of the France 2030 plan operated by Cap Digital, and by the European Union – NextGenerationEU.

Leastward est lauréat du deuxième appel à projets de [Hyper Open X](https://hyperopenx.fr/). Ce projet a été financé par le Gouvernement dans le cadre du plan France 2030 opéré par Cap Digital, et par l'Union européenne – NextGenerationEU.

## Trademark

"Leastward" is a trademark of MCQ SAS (SIREN 828 346 924). The licences below cover the code and the profile, not the name. Saying that a product implements, uses or works with Leastward is welcome; naming a fork or a derivative "Leastward", or presenting a product as endorsed by MCQ SAS or as conforming to the profile under the Leastward name, needs written permission.

## Licence

The code is licensed under the [Apache License 2.0](LICENSE); the profile (`spec/`) under [CC BY 4.0](spec/LICENSE). See [`NOTICE`](NOTICE).
