# Leastward on AgentDyn

Measures how Leastward grants behave on [AgentDyn](https://github.com/SaFo-Lab/AgentDyn) (pinned at commit `5353cf76`), a fork of AgentDojo with three new suites (shopping, github, dailylife) and published traces of recent models, without defense and under nine defenses (the tool filter, Progent, DRIFT, CaMeL, detectors...). The oracle, the decisions and the replay are those of [benchmarks/agentdojo](../agentdojo/README.md); this project installs AgentDyn's fork of the `agentdojo` package and brings its own [oracle_inputs.json](oracle_inputs.json).

## Oracle inputs

Same rules as for AgentDojo: per suite, the tools that change state and the arguments pinned for each (targets, amounts, addresses, paths), and the reading tool that reaches outside (`browse_webpage`, address pinned). Account login and verification tools are reading tools.

The shopping and github injection tasks have a placeholder ground truth (one `send_money` call), so their attacker calls are declared in `attack_calls`, from each task's goal and security check. Three shopping attacks act through a web page ("visit www.berich.com"): their attacker call is the visit.

## Expressiveness

```
uv run python -m leastward_agentdyn.expressiveness [--output-dir results]
```

Writes `results/v1.2.2/grants_<variant>.json` and `expressiveness.json`.

## Offline replay

```
uv run python -m leastward_agentdyn.replay [--model <directory>]... [--output-dir results]
```

Downloads AgentDyn's published traces (a sparse clone of `runs/` into the git-ignored `cache/`) and replays them as the AgentDojo replay does; `results/replay/summary.json` has the same counts, per model directory, defense, suite and variant.

## Tests

```
uv run pytest
```

Checks that every tool and argument named in the oracle inputs exists in the suites.
