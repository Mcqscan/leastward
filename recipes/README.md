# ad_recipes

Integrations of the `agentdiet` framework (`../ad_framework_python`) with
third-party agent frameworks.

Each subfolder is an independent uv project with its own `pyproject.toml`,
`uv.lock` and `.venv`, outside the repository's uv workspace, so their
dependencies never constrain the gateway or the issuer. Run `uv` commands
from inside the subfolder.

| Folder        | Framework                              |
|---------------|----------------------------------------|
| `google_adk/` | Google ADK (Agent Development Kit)     |
