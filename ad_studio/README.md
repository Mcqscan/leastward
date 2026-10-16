# ad_studio

Configure Biscuit grants and caveats for MCP (Model Context Protocol) tool
calls. Built on the `agentdiet` framework (`../ad_framework_python`).

- `backend/`: HTTP API (FastAPI). The integration point for third parties;
  OpenAPI spec at `/openapi.json`, interactive docs at `/docs`.
- `frontend/`: web UI (React + TypeScript, Vite), one client of the API.

## Run

```bash
# backend, http://127.0.0.1:8000
cd backend
uv sync
uv run ad-studio-backend

# frontend, http://localhost:5173 (proxies /api/* to the backend)
cd frontend
pnpm install
pnpm dev
```
