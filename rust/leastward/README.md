# agentdiet (Rust core)

The reference implementation of the [AgentDiet profile](../../spec/profile.md),
on the `biscuit-auth` crate (6.0.0): schema reading, projection of calls, the
caveat compiler, authorization, the budgets a call spends, reading blocks back,
refusal and listing texts, compressed tokens and audit events. The module map is in
[`src/lib.rs`](src/lib.rs).

The crate is not published (`publish = false`): its one user is the Python
binding ([python/agentdiet](../../python/agentdiet)), and its Rust API may
change with any commit. Rust 1.85 or later (the workspace's `rust-version`).

## Tests

From the repository root:

```bash
cargo test -p agentdiet                                    # unit tests and the vectors
cargo test -p agentdiet --test vectors                     # the profile's vectors only
VECTOR_FILTER=forged cargo test -p agentdiet --test vectors   # cases whose name holds the text
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The vectors runner ([`tests/vectors.rs`](tests/vectors.rs)) reads every case
of `spec/vectors/<family>/<case>.json` and checks the core's result against
it, as the Python runner does through the binding.

`schema/policy.schema.json`, the JSON Schema of the constraint model, is
generated from the Rust types; `cargo test` fails when it is out of date
(`json_schema_is_up_to_date`). To write it again:

```bash
AGENTDIET_WRITE_SCHEMA=1 cargo test -p agentdiet json_schema_is_up_to_date
```

then regenerate the Python constraint classes from it
(`scripts/generate_models.py` in `python/agentdiet`).

## Fuzzing

Six targets in [`fuzz/`](fuzz), a workspace of its own: `json_reader`,
`compression` (both ways), `schema`, `projection`, `decompiler`, `decimal`.
They need the nightly toolchain and `cargo-fuzz`:

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked --version 0.13.2
python3 rust/agentdiet/fuzz/seed_corpus.py     # corpora seeded from the vectors
cd rust/agentdiet
cargo +nightly fuzz run schema -- -max_total_time=180 -timeout=10 -malloc_limit_mb=256
cargo +nightly fuzz run schema fuzz/artifacts/schema/<file>   # replay a failing input
```

An allocation past 256 MB or an input taking over 10 s counts as a failure,
like a crash. The nightly run on `main` (`scripts/long_tests.sh`) and the
release-tag run of `.github/workflows/long_properties.yaml` run each target
for 15 minutes, with the same limits, and keep the failing input. `fuzz/corpus` and
`fuzz/artifacts` are not committed.

## What callers rely on

- **No unsafe code** (`#![forbid(unsafe_code)]`).
- **No panic from input.** Every `expect`, index and slice on data derived
  from input rests on an invariant checked just before it. Builds keep
  `panic = "unwind"`: a panic from a defect reaches the binding, which raises
  `agentdiet.InternalError` instead of aborting the process.
- **Bounded recursion.** A stack overflow aborts the process, so every
  recursion on input is bounded before it recurses: JSON text at
  `HARD_MAX_DEPTH` (1,000; request bodies refused past `MAX_DEPTH`, 64),
  schema reading at 64, the projection at 62 (`MAX_ARGUMENTS_DEPTH`).
- **Bounded authorizations.** Before Biscuit evaluates a token, the cost of
  the authorization is estimated (`cost`) and an authorization past
  `MAX_AUTHORIZATION_COST` is refused: Biscuit reads its clock only between
  evaluation steps, so its time limit (`AUTHORIZER_MAX_TIME`, 200 ms) is a
  safety net, not the bound. Tokens holding a rule or a pattern other than
  the compiler's grammars are refused.
- **Bounded allocations.** Decompression stops at 128 KiB, `$ref` expansion at
  1,000 expansions and 100,000 inlined values per schema, decimals written
  out at 4,300 digits.

A change that breaks one of these needs a test that shows the new bound.
