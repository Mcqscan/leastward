# The Leastward profile

The profile says how an MCP (Model Context Protocol) `tools/call` is authorized with a [Biscuit](https://www.biscuitsec.org/) token: how a call becomes facts, how a tool's input schema is read, what each constraint compiles to, how a block is read back for refusals and listings, and which limits apply. Two implementations that follow it accept and refuse the same calls with the same tokens, and explain their refusals in the same words.

**Read the profile: [`profile.md`](profile.md).**

| File | Contents |
| ---- | -------- |
| [`profile.md`](profile.md) | the profile, normative; its version is at the top |
| [`rationale.md`](rationale.md) | why the rules are written the way they are, with the measurements behind them; not normative |
| [`CHANGELOG.md`](CHANGELOG.md) | changes between versions |
| [`vectors/`](vectors/) | conformance vectors, one directory per family; their version is in `vectors/VERSION` |
| [`compression/`](compression/) | the fixed dictionary of the compressed token form |

An implementation conforms in one or more roles (compiler, authorizer, reader, emitter): it follows the rules of the role's chapters and passes the vectors of the role's families. The table of [section 1.2](profile.md#12-roles) of the profile lists them.

The reference implementation is the Rust core, [`rust/leastward`](../rust/leastward), with its Python binding, [`python/leastward`](../python/leastward).

Licensed under CC BY 4.0: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
