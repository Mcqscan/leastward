# Image of one AgentDiet Python project for the demo (compose.yaml).
# Build context: the repository root, a uv workspace (pyproject.toml there).
#   docker build -f ad_demo/python.Dockerfile --build-arg PROJECT=ad_gateway .
# PROJECT: directory of a workspace member, e.g. ad_gateway, ad_issuer,
# ad_demo/notes_server. Only it and its dependencies are installed, into the
# workspace's .venv; its console scripts end up on PATH.

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

ARG PROJECT
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src
COPY pyproject.toml uv.lock .python-version ./
# every workspace member's pyproject.toml, so uv sees the whole workspace
COPY ad_gateway/pyproject.toml ad_gateway/
COPY ad_issuer/pyproject.toml ad_issuer/
COPY ad_demo/notes_server/pyproject.toml ad_demo/notes_server/
COPY ad_framework_python ad_framework_python
COPY ${PROJECT} ${PROJECT}

WORKDIR /src/${PROJECT}
RUN uv sync --frozen --no-dev

ENV PATH="/src/.venv/bin:${PATH}"
