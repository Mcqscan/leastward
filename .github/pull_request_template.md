## Summary
<!-- what changed, in 1-3 sentences -->

## Motivation
<!-- problem statement: what did not work before, or the feature -->
<!-- link an issue or other PR: e.g. "Closes #123", or a task card / chat message -->
<!-- attach/insert media or logs that illustrate the problem -->

## Changes
<!-- bullet list of what was changed, grouped by subproject (gateway, issuer, ...) -->
* subproject
    - change
    -

<!-- deviations from the plan's decisions, if any, and why -->
<!-- when possible, attach/insert media or logs showing the problem is resolved -->

## How to test
<!-- the commands to run and what to look at; usually some of:
     uv sync --all-packages
     cd <project> && uv run pytest                         (one run per subproject)
     docker compose -f demo/compose.yaml up --build -d && uv run demo/scripts/smoke_test.py
     cd demo/browser_tests && uv run pytest              (demo running, Chromium installed)
     cd demo/browser_tests && uv run pytest -m live      (demo running, claude CLI)
     cd integrations/google_adk && uv run pytest -m live -v  (demo running, Gemini key)
     plus the plan's manual checks with demo -->

## Checklist
<!-- tick every item; an unticked item means the PR is not ready -->
- [ ] Tests added or updated OR none needed (reason in "How to test");
- [ ] Docs, comments updated (READMEs, module docstrings) OR nothing to update;
- [ ] No temporary debug code, loggers, or dead code left;
- [ ] No secrets or real configs committed (`gateway_config.json`, `issuer_config.json`, keys, `.env`);
- [ ] No breaking changes OR breaking changes are noted below;
- [ ] No new dependencies OR new dependencies are noted below;

## Breaking changes
<!-- none, or what others must change: configuration fields, token format,
     wire protocol, CLI, environment variables -->

## List of new dependencies
<!-- list of new dependencies with versions, per subproject -->
