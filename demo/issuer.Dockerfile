# Image of ad_issuer with the built consent page (ad_studio/frontend), for
# the demo (compose.yaml).
# Build context: the repository root, a uv workspace (pyproject.toml there).
#   docker build -f ad_demo/issuer.Dockerfile .

FROM node:22-bookworm-slim AS studio

RUN npm install --global pnpm@11.1.1
WORKDIR /studio
COPY ad_studio/frontend/package.json ad_studio/frontend/pnpm-lock.yaml \
     ad_studio/frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY ad_studio/frontend ./
RUN pnpm build

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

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
COPY ad_issuer ad_issuer

WORKDIR /src/ad_issuer
RUN uv sync --frozen --no-dev

COPY --from=studio /studio/dist /studio
ENV PATH="/src/.venv/bin:${PATH}" \
    AD_ISSUER_STUDIO_DIR=/studio
