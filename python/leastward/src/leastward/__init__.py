"""agentdiet package root.

Intention:
    Root package of the `agentdiet` Python project, managed with uv.

Implementation details:
    - src layout (`src/agentdiet`), built with maturin: the native module
      `agentdiet._core` is the core library, in Rust (`rust/agentdiet`),
      through the binding crate (`Cargo.toml`, `src/*.rs`); the Python
      modules wrap it. Building needs a Rust toolchain (rustup).
    - `py.typed` marker ships inline type information (PEP 561).
    - Biscuit tokens and keys: `agentdiet.biscuit`, biscuit-auth's types
      under biscuit-python's names. Runtime dependency: pydantic (the
      generated constraint classes).
    - `InternalError` (an `Exception`): a defect of the core library, a Rust
      panic in any call of the package; pyo3's own `PanicException` is a
      `BaseException`, which handlers that deny on any error
      (`except Exception`) would let through.

Usage tips:
    uv sync                 # create .venv and install the package
    uv run python -c "import agentdiet"
    uv add <dependency>     # add a runtime dependency
"""

from agentdiet._core import InternalError

__all__ = ["InternalError"]
