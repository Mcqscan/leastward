# Image of one AgentDiet Python project for the demo (compose.yaml).
# Build context: the parent folder of ad_demo, where the AgentDiet
# repositories are cloned side by side (the framework is a path dependency
# of the projects).
#   docker build -f ad_demo/python.Dockerfile --build-arg PROJECT=ad_gateway ..
# PROJECT: directory of the uv project in that folder, e.g. ad_gateway,
# ad_issuer, ad_demo/notes_server. Its console scripts end up on PATH.

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

ARG PROJECT
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src
COPY ad_framework_python ad_framework_python
COPY ${PROJECT} ${PROJECT}

WORKDIR /src/${PROJECT}
RUN uv sync --frozen --no-dev

ENV PATH="/src/${PROJECT}/.venv/bin:${PATH}"
