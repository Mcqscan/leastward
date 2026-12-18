# Image of the issuer with the built consent page (deployments/issuer/studio/frontend), for
# the demo (compose.yaml).
# Build context: the repository root, a uv workspace (pyproject.toml there).
#   docker build -f demo/issuer.Dockerfile .
#
# leastward holds a native module built from the Rust core: the `wheel` stage
# builds its wheel (the same stage as in python.Dockerfile, so BuildKit builds
# it once), and the final stage, which has no compiler, installs it.

FROM rust:1.99.1-bookworm AS wheel

COPY --from=ghcr.io/astral-sh/uv:0.8.13 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY rust/leastward/Cargo.toml rust/leastward/
COPY rust/leastward/src rust/leastward/src
# a workspace member: cargo reads its manifest, the wheel does not build it
COPY typescript/leastward/Cargo.toml typescript/leastward/
COPY typescript/leastward/src/lib.rs typescript/leastward/src/
COPY python/leastward python/leastward
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    --mount=type=cache,target=/root/.cache/uv \
    uv build --wheel --out-dir /wheels python/leastward

FROM node:22-bookworm-slim AS studio

RUN npm install --global pnpm@11.1.1
WORKDIR /studio
COPY deployments/issuer/studio/frontend/package.json deployments/issuer/studio/frontend/pnpm-lock.yaml \
     deployments/issuer/studio/frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY deployments/issuer/studio/frontend ./
RUN pnpm build

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src
COPY pyproject.toml uv.lock .python-version ./
# every workspace member's pyproject.toml, so uv sees the whole workspace
COPY python/leastward/pyproject.toml python/leastward/
COPY deployments/gateway/pyproject.toml deployments/gateway/
COPY deployments/issuer/pyproject.toml deployments/issuer/
COPY demo/notes_server/pyproject.toml demo/notes_server/
COPY demo/notes_embedded/pyproject.toml demo/notes_embedded/
COPY deployments/issuer deployments/issuer

WORKDIR /src/deployments/issuer
RUN uv sync --frozen --no-dev --no-install-package leastward
RUN --mount=type=bind,from=wheel,source=/wheels,target=/wheels \
    uv pip install --no-deps /wheels/*.whl

COPY --from=studio /studio/dist /studio
ENV PATH="/src/.venv/bin:${PATH}" \
    LW_ISSUER_STUDIO_DIR=/studio
