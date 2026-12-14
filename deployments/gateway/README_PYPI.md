# <img src="https://raw.githubusercontent.com/Mcqscan/leastward/main/assets/logo/leastward_light.svg" alt="" height="26"> Leastward gateway

**An MCP gateway that authorizes every tool call against a Leastward token: which tools, with which arguments, until when.**

The gateway stands in front of one or several MCP (Model Context Protocol) servers, as their only entry point.
For each request it verifies the agent's [Biscuit](https://www.biscuitsec.org/) token against its issuer's public key, lists only the tools the token allows, with its constraints in their descriptions, checks each `tools/call` against the token, and forwards the allowed calls with its own credentials for the server.
The token never reaches the servers, and they need no change.

## Install

```bash
pip install leastward-gateway
```

Python 3.11 or later. MCP servers speaking revision 2026-07-28 over Streamable HTTP, or, when allowed per server, revisions 2025-03-26 to 2025-11-25.

## Run

```bash
LW_GATEWAY_CONFIG=gateway_config.json lw-gateway
```

The configuration names the trusted issuers' public keys and the servers, with the credentials the gateway sends them; start from the [example configuration](https://github.com/Mcqscan/leastward/blob/main/deployments/gateway/gateway_config_example.json).
The gateway listens on `127.0.0.1:8100` (`LW_GATEWAY_HOST`, `LW_GATEWAY_PORT`) and publishes OAuth protected resource metadata naming the authorization server, so standard MCP clients find where to get a token, such as the [Leastward issuer](https://pypi.org/project/leastward-issuer/).

## Learn more

- [Documentation](https://github.com/Mcqscan/leastward/tree/main/deployments/gateway#readme): configuration, older servers, deployment, OAuth discovery, catalog tokens.
- [Repository](https://github.com/Mcqscan/leastward): the core library `leastward`, the issuer, and a Docker Compose demo of the whole flow.
- [Changelog](https://github.com/Mcqscan/leastward/blob/main/CHANGELOG.md) and [security policy](https://github.com/Mcqscan/leastward/blob/main/SECURITY.md).

Licensed under the Apache License 2.0. "Leastward" is a trademark of MCQ SAS.
