# Image of the issuer with the built consent page (deployments/issuer/studio/frontend), for
# the demo (compose.yaml).
# Build context: the repository root, a uv workspace (pyproject.toml there).
#   docker build -f demo/issuer.Dockerfile .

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
COPY deployments/gateway/pyproject.toml deployments/gateway/
COPY deployments/issuer/pyproject.toml deployments/issuer/
COPY demo/notes_server/pyproject.toml demo/notes_server/
COPY demo/notes_embedded/pyproject.toml demo/notes_embedded/
COPY python/agentdiet python/agentdiet
COPY deployments/issuer deployments/issuer

WORKDIR /src/deployments/issuer
RUN uv sync --frozen --no-dev

COPY --from=studio /studio/dist /studio
ENV PATH="/src/.venv/bin:${PATH}" \
    AD_ISSUER_STUDIO_DIR=/studio
