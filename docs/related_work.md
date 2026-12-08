# Related work

Leastward limits what an AI agent can do with its tools. A token states which MCP tools an agent may call and which argument values it may pass; any holder can narrow it offline before handing it to a sub-agent, and the server, a gateway or the agent's own runtime checks every call against it. The token is a [Biscuit](https://www.biscuitsec.org/); constraints are compiled into its Datalog checks by rules that the Leastward profile fixes, with conformance vectors.

This page places Leastward among projects and proposals that solve neighbouring problems. It states what each does and how it differs from Leastward, without ranking them. Compared as of December 2026, at the versions named in each section; projects move fast, so corrections are welcome as issues.

## At a glance

| | Leastward | Tenuo | Biscuit alone | UCAN 1.0 | OAuth scopes | Gateway policy (e.g. agentgateway) |
| --- | --- | --- | --- | --- | --- | --- |
| Limits tool arguments | yes | yes | if you write the Datalog | yes, policy predicates | no | yes, CEL rules |
| Narrowed offline by any holder | yes | yes | yes | yes | no | no |
| Why narrowing cannot widen | every block's checks must pass | the verifier checks each child is contained in its parent | every block's checks must pass | every delegation's policy must pass | n/a | n/a |
| Holder must prove a key per call | no, bearer tokens | yes, mandatory | optional, by convention | yes, the invoker signs | DPoP, if deployed | no |
| Works with unmodified MCP clients | yes, standard MCP authorization | no, the agent signs each call with an SDK | no MCP integration | no MCP integration | yes | yes |
| The model sees its limits before calling | yes, in the tool listing | no | no | no | no | lists filtered by tool |
| Refusal reasons for the model | yes, defined by the profile | yes, with the value sent and the value needed | no | no | no | rule-dependent |
| Bound to the tool's schema | yes, a schema hash per block | no | no | no | no | no |
| Specification | profile with conformance vectors per role | protocol spec, IETF draft, interop vectors | Biscuit specification | UCAN specs | RFCs | product docs |

## Tenuo

[Tenuo](https://github.com/tenuo-ai/tenuo) (Apache-2.0, compared at `51c27b5`, 2026-12-01) is the closest project. Its signed warrants list the tools an agent may call, constraints on their arguments, an expiry and the key of the holder; a holder delegates by issuing a narrower child warrant, verified offline back to a trusted root.

Both use task-scoped tokens rather than identity-wide permissions, constrain tool arguments, let a holder narrow a token offline for a sub-agent, and check calls at the tool boundary. Both enforce in-process (Tenuo's `@guard`, Leastward's `@ward`), in an MCP server or in a gateway, and both have a Rust core with Python on top.

They narrow differently. A Tenuo child warrant must be contained in its parent: the delegator and the verifier check it with rules for each pair of constraint types, which are formally verified. A Leastward holder appends a Biscuit block, and a call must pass the checks of every block. What follows from each:

- Tenuo rejects a widening attempt when it is made; Leastward accepts a widening block, which has no effect.
- A Tenuo warrant states its whole authority; Leastward's limits are spread across blocks, and its reader combines them for listings and refusals.
- Tenuo narrows each constraint type within its containment rules: a regex cannot be narrowed to another regex, a CEL expression only to `(parent) && (new)`. Leastward narrows any check by conjunction.

| | Tenuo | Leastward |
| --- | --- | --- |
| Holder's key | a proof per call: a signature over the warrant, the tool, the arguments and a time window | bearer tokens |
| Delegation between agents | issuer and execution warrants, depth limit, handoffs over A2A, Temporal and MCP | narrowing by any holder; no handoff protocol |
| Constraint types | ranges, sets, patterns, paths, URLs (SSRF checks), shell command lines, IP networks, regexes, `All`/`AnyOf`/`Not`, CEL | ranges, sets, dates, paths, URL hosts, email domains, name prefixes, list items, absence; budgets across calls (number of calls, total of an argument) |
| Budgets | model tokens | calls and argument totals |
| Revocation | signed revocation lists | expiry only |
| Approval of single calls | M of N approvers | none; consent once, before issuance |
| Receipts | signed | audit events, unsigned |
| How agents get tokens | the agent's SDK signs each call | standard MCP authorization: an OAuth 2.1 issuer signs users in at the operator's identity provider and lets them narrow the token on a consent page |
| Unmodified MCP clients | no | yes |
| Tool listings | passed through unchanged | carry the token's constraints, as a description and as JSON Schema keywords |
| Refusals | the value sent and the value needed | messages fixed by the profile |
| Tool schema changes | no binding | each block bound to a hash of the tool's schema |
| Languages | Rust, Python, TypeScript, WASM | Rust, Python |
| Integrations | about a dozen agent frameworks, sidecar, Kubernetes | MCP gateway, embedded MCP server, plain functions, examples for a few frameworks |
| Specification | protocol spec, IETF draft, interoperability vectors | profile with conformance vectors for issuers, authorizers and readers |

## Attenuating Authorization Tokens (IETF draft)

[draft-niyikiza-oauth-attenuating-agent-tokens](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/) is an individual Internet-Draft by Tenuo's author, at version -02. It profiles OAuth for agents: JWT tokens that carry tools and argument constraints (as Rich Authorization Requests details), narrowed by their holder, verified offline, bound to the holder's key with a proof at each invocation. It is Tenuo's model as a JWT format, with test vectors for interoperability.

Leastward keeps Biscuit as its token format and builds on OAuth around it: tokens are issued by an OAuth authorization server and presented as bearer tokens under MCP authorization.

## Biscuit and Macaroons

[Macaroons](https://research.google/pubs/pub41892/) introduced tokens that any holder narrows by appending caveats, chained with HMAC, so only the issuer can verify them. [Biscuit](https://www.biscuitsec.org/) (Eclipse Foundation) replaces the HMAC chain with public-key signatures, so anyone with the root public key verifies offline, and writes caveats and policies in Datalog.

Leastward is built on Biscuit (`biscuit-auth`). What it adds is the part that is specific to tools: how a tool call becomes Datalog facts, a catalogue of constraints typed against the tool's JSON Schema and the checks they compile to, the binding of each block to the tool's schema, reading checks back into constraints for listings and refusal reasons, budgets, and a compressed text form for tokens. Hand-written Datalog stays possible; the reader then reports it as a check it does not recognise.

## UCAN

[UCAN](https://github.com/ucan-wg/spec) (User Controlled Authorization Networks, 1.0 release candidate) chains signed delegations between keys (DIDs), each able to constrain the arguments of an invocation with a policy of predicates over selectors; the invoker signs the invocation. It is general-purpose, designed for decentralised systems without a central issuer. Leastward targets MCP specifically and assumes an issuer, the operator's or its own.

## CaMeL and information-flow control

[CaMeL](https://arxiv.org/abs/2503.18813) (Debenedetti et al., 2025) defends against prompt injection by design: a privileged model writes a plan, untrusted data cannot change the control flow, and capabilities decide which data may flow to which tool. It is an architecture for the agent's runtime. Leastward provides the enforcement point such an architecture needs at the tool boundary: a planner can issue a token for the task before any untrusted data is read, and a worker can only use it.

Information-flow control, such as [FIDES](https://arxiv.org/abs/2505.23643) (Costa et al., 2025), tracks where data goes: whether confidential content reaches an email. Leastward controls which calls are made with which arguments. The two are complementary.

## OAuth for MCP

The MCP specification's authorization uses OAuth 2.1: an access token per server, with scopes. Scopes grant tools at best, never argument values, and only the authorization server can narrow a token, so a sub-agent gets the same token or a new round trip. [Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396) (RFC 9396) carry structured details, but they are fixed at issuance too. Leastward's issuer is an OAuth authorization server, and its tokens are what MCP clients receive; the narrowing happens inside the token.

## MCP gateways

Gateways such as [agentgateway](https://github.com/agentgateway/agentgateway) (Linux Foundation) and [ContextForge](https://github.com/IBM/mcp-context-forge) (IBM) route, secure and observe MCP traffic. agentgateway's CEL rules can check tool names and arguments against the claims of a JWT and filter tool lists; ContextForge authorizes by roles and plugins. The policy is the gateway's configuration: an agent cannot narrow it for a sub-agent, and it does not travel with the request to another service. Leastward's reference gateway is one place to check tokens among others; the same check runs in an MCP server (embedded mode) or around plain functions.

## Other proposals

- [TokenCrumb](https://github.com/vado-innovation-tech/tokencrumb-mcp-proxy) (Vado Innovation, Apache-2.0, Rust, compared at `2c40bd1`, 2026-10-30): an MCP proxy checking Biscuit tokens, which holders narrow offline by tool, resource prefix, lifetime, upstream and call budget. The operator's policy maps call arguments to facts (a path as the resource, scalar arguments matched against facts the issuer signed); each call is signed by the agent's key, with a nonce. It adds endorsements and grants by third-party authorities, human approval of single calls, signed revocation lists and a signed audit chain; refusals reach the client as a generic message with a correlation id. A [Keycloak plugin](https://github.com/vado-innovation-tech/TokenCrumb---keycloak-Plugin) exchanges Keycloak access tokens for its tokens.
- [cortex9-attenuable-mcp](https://github.com/federiconbaez/cortex9-attenuable-mcp): Biscuit checks over MCP `tools/call` arguments, tokens bound to a DPoP key, delegation signed by the holder (Rust).
- [AIP, Agent Identity Protocol](https://arxiv.org/abs/2603.24775): invocation-bound capability tokens for MCP and A2A.
- [AgentCap](https://arxiv.org/abs/2611.00729): short-lived capability tokens with budgets, checked at the tool boundary through an MCP wrapper.

## Prompt-injection defences in the model

These defences make a model less likely to follow injected instructions:

- training the model to rank instructions by their source: [the instruction hierarchy](https://arxiv.org/abs/2404.13208) (Wallace et al., 2024);
- separating untrusted data from instructions: in the prompt, as in [Spotlighting](https://arxiv.org/abs/2403.14720) (Hines et al., 2024), or with a model fine-tuned to follow only the instruction part, as in [StruQ](https://arxiv.org/abs/2402.06363) (Chen et al., 2024) and [SecAlign](https://arxiv.org/abs/2410.05451) (Chen et al., 2024);
- classifiers that flag injected text, such as Meta's [Llama Prompt Guard 2](https://developer.meta.com/ai/docs/model-cards-and-prompt-formats/prompt-guard/);
- detection from the agent's behaviour: [MELON](https://arxiv.org/abs/2502.05174) (Masked re-Execution and TooL comparisON, Zhu et al., 2025) runs the agent again with the user's request masked and flags the tool calls that remain.

They act on whether the model follows an injection; Leastward acts on what a call may do, whether or not the model followed one. The two combine.

[AgentDojo](https://arxiv.org/abs/2406.13352) (Debenedetti et al., 2024) is a benchmark on which many of these defences are evaluated, with baselines of its own (a tool filter, an injection detector, delimiters). In an offline replay of its published traces, task grants derived from each task's reference solution bring attack success from 17.9 % to 1.5–3.4 %, for 3 points of utility; the method and its limits (oracle grants, replay rather than live runs) are in the [benchmarks](../benchmarks/README.md).
