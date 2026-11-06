# Image of the demo's notes server on protocol revision 2025-11-25
# (compose.yaml, service notes_2025).
# Build context: the repository root.
#   docker build -f demo/notes_2025.Dockerfile .
# demo/notes_server_2025 is outside the uv workspace (mcp 1.x): only it is
# copied, and installed from its own uv.lock.

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src/demo/notes_server_2025
COPY demo/notes_server_2025 ./
RUN uv sync --frozen --no-dev

ENV PATH="/src/demo/notes_server_2025/.venv/bin:${PATH}"
