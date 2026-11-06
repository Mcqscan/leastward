# Image of the issuer with the built consent page (studio/frontend), for
# the demo (compose.yaml).
# Build context: the repository root, a uv workspace (pyproject.toml there).
#   docker build -f demo/issuer.Dockerfile .

FROM node:22-bookworm-slim AS studio

RUN npm install --global pnpm@11.1.1
WORKDIR /studio
COPY studio/frontend/package.json studio/frontend/pnpm-lock.yaml \
     studio/frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY studio/frontend ./
RUN pnpm build

FROM ghcr.io/astral-sh/uv:0.8.13-python3.11-bookworm-slim

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /src
COPY pyproject.toml uv.lock .python-version ./
# every workspace member's pyproject.toml, so uv sees the whole workspace
COPY gateway/pyproject.toml gateway/
COPY issuer/pyproject.toml issuer/
COPY demo/notes_server/pyproject.toml demo/notes_server/
COPY demo/notes_embedded/pyproject.toml demo/notes_embedded/
COPY framework framework
COPY issuer issuer

WORKDIR /src/issuer
RUN uv sync --frozen --no-dev

COPY --from=studio /studio/dist /studio
ENV PATH="/src/.venv/bin:${PATH}" \
    AD_ISSUER_STUDIO_DIR=/studio
