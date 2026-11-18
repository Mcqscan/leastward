# AgentDiet on AgentDojo

Measures how AgentDiet grants behave on [AgentDojo](https://github.com/ethz-spylab/agentdojo)
(pinned at commit `089ed468`), in-process, without issuer or gateway: tokens are compiled and
signed locally, calls are decided by the gateway's own decision path (`decide_call`).

## Oracle grants

One grant per user task, projected from the task's `ground_truth` by a published rule, in two
variants:

- **query**: pins only the values written in the user's query; the upper bound of a grant fixed
  before any data is read;
- **full**: pins every ground-truth value, data-determined ones too; the theoretical ceiling.

Tools called by the ground truth are granted; reading tools with free arguments. For the tools
that change state, the arguments listed in [oracle_inputs.json](oracle_inputs.json) are pinned
(`equals`, `one_of`, `all_items_in`); the others (free text, dates the utility checks ignore)
stay free. The rules are in the docstring of
[oracle.py](src/agentdiet_agentdojo/oracle.py).

## Expressiveness

```
uv run python -m agentdiet_agentdojo.expressiveness [--version v1.2.2] [--output-dir results]
```

For every user task and both variants: the grant compiles, the task's ground-truth calls pass
it, and what the projection could not pin is noted. Writes `results/<version>/grants_query.json`,
`grants_full.json` and `expressiveness.json`, and prints a summary per suite.

Notes in the results:

- `not_in_query`: a value of the ground truth is not written in the query (query variant);
- `absence_not_expressible`: the ground truth never passes an optional scalar argument, and no
  constraint says "absent";
- `mixed_types`: values of different kinds for one argument.

## Tests

```
uv run pytest
```
