# <img src="https://raw.githubusercontent.com/Mcqscan/leastward/main/assets/logo/leastward_light.svg" alt="" height="26"> Leastward issuer

**The OAuth 2.1 authorization server that issues Leastward tokens to MCP clients, narrowed by the user on a consent page.**

When an MCP (Model Context Protocol) client asks for a token for a server, the user signs in at the operator's identity provider (OpenID Connect), the issuer computes what the operator grants this user, and on the consent page the user chooses which tools the client may call, with which argument constraints and for how long.
The client receives a [Biscuit](https://www.biscuitsec.org/) token holding both: the operator's rights and the user's choices, which it can narrow further offline and nothing can widen.

Standard MCP clients need no adaptation: they find the issuer through the protected resource metadata of the [Leastward gateway](https://pypi.org/project/leastward-gateway/), or of an MCP server that verifies tokens itself, and run the usual authorization code flow with PKCE.

## Install

```bash
pip install leastward-issuer
```

Python 3.11 or later. The consent page comes built into the package.

## Run

```bash
LW_ISSUER_CONFIG=issuer_config.json \
LW_ISSUER_SESSION_SECRET=<32+ random characters> \
LW_ISSUER_IDP_CLIENT_SECRET=<secret> \
    lw-issuer
```

The configuration names the signing keys, the gateway, the identity provider and the rights granted per identity provider group; start from the [example configuration](https://github.com/Mcqscan/leastward/blob/main/deployments/issuer/issuer_config_example.json).
The secrets are read from the variables it names.
The issuer listens on `127.0.0.1:8200` (`LW_ISSUER_HOST`, `LW_ISSUER_PORT`).

## Learn more

- [Documentation](https://github.com/Mcqscan/leastward/tree/main/deployments/issuer#readme): configuration, endpoints, tokens, client ID metadata documents, limitations.
- [Repository](https://github.com/Mcqscan/leastward): the core library `leastward`, the gateway, and a Docker Compose demo of the whole flow, with Keycloak.
- [Changelog](https://github.com/Mcqscan/leastward/blob/main/CHANGELOG.md) and [security policy](https://github.com/Mcqscan/leastward/blob/main/SECURITY.md).

Licensed under the Apache License 2.0; the consent page bundles React (MIT), whose licences ship in the package. "Leastward" is a trademark of MCQ SAS.
