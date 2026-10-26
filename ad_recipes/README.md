# ad_practices

Integrations of the `agentdiet` framework (`../ad_framework_python`) with
third-party agent frameworks.

Each subfolder is an independent uv project with its own `pyproject.toml`,
`uv.lock` and `.venv`, so framework dependencies never conflict. Run `uv`
commands from inside the subfolder.

| Folder        | Framework                              |
|---------------|----------------------------------------|
| `google_adk/` | Google ADK (Agent Development Kit)     |
