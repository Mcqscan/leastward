# Security policy

Leastward decides which tool calls an agent may make, so a flaw in it can widen what an agent is allowed to do. Please report suspected vulnerabilities privately, not in public issues or pull requests.

## Reporting

- On GitHub: the repository's **Security** tab, **Report a vulnerability** (private vulnerability reporting).
- By email: k.akhmadeev@mcq-scan.com.

A useful report says which component is affected (core library, Python binding, gateway, issuer, consent page, profile), the version or commit, and the steps or token that reproduce the problem. A token that should have been refused, with the call it authorized, is the best evidence.

## What to expect

- An acknowledgement within a week, on a best-effort basis.
- An assessment, then a fix on `main` and in the next release. Before 1.0, only the latest release and `main` receive fixes.
- Coordinated disclosure: an advisory once a fix is available, crediting the reporter unless they prefer otherwise.

## Scope

In scope: everything in this repository, including the profile (`spec/`). A rule of the profile that lets a token authorize more than its blocks say is a vulnerability of every implementation, and is reported the same way.

Out of scope: the secrets of `demo/`, which are made-up public values, and vulnerabilities of dependencies (Biscuit, the MCP SDKs, the identity provider) that Leastward does not make worse; report those to their projects.
