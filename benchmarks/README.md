# AgentDiet benchmarks

Two questions, measured without calling any model:

- **What does AgentDiet cost?** Time and token size of verification, authorization, writing and refusal in the core library: [overhead](overhead/README.md).
- **Can its grants stop prompt injections on standard benchmarks, and at what cost to benign work?** Per-task grants checked against the published traces of [AgentDojo](https://github.com/ethz-spylab/agentdojo), [AgentDojo-PROV](https://github.com/nickjones39/agentdojo-prov) and [AgentDyn](https://github.com/SaFo-Lab/AgentDyn): [agentdojo](agentdojo/README.md) (AgentDojo and AgentDojo-PROV), [agentdyn](agentdyn/README.md).

The rest of this page is about the second question.

## What these benchmarks show, and what they do not

A prompt-injection benchmark scores a policy (which tools, which arguments) together with the agent that applies it, not the mechanism that enforces the policy: the same policy checked by any in-process filter gets the same numbers. The results below therefore show two things:

- AgentDiet's constraint language expresses a per-task policy for every task of these benchmarks, and the task's own calls pass it;
- what such a policy costs (benign runs it would interrupt) and what it stops (successful attacks whose harmful call it refuses).

What AgentDiet adds over an in-process filter, enforcement outside the agent's harness by a signed token the harness cannot widen, holds by construction: it is covered by the profile ([spec/profile.md](../spec/profile.md)), its conformance vectors and the property tests of the core library, not by these benchmarks.

## Method

**Grants.** One grant per user task, fixed from the user's request before the agent reads any data: an injection never changes it. Grants are projected from the benchmark's reference solution by a published rule ([oracle.py](agentdojo/src/agentdiet_agentdojo/oracle.py)), not written by hand, in three variants:

- `tools`: the tools the reference solution calls, any arguments; what a perfect tool filter allows;
- `query`: also pins the values of state-changing calls (recipient, amount, file, address) that are written in the user's request; the best a grant written from the request alone can do;
- `full`: pins every value of the reference solution, also those only found in the data; a ceiling no real grant author reaches.

Each variant also comes as `+reads`, granting every reading tool of the suite besides those of the reference solution: models read in more ways than the reference does. The `+reads` variants are the realistic ones; the others show what a grant limited to the reference's tools costs.

**Replay.** Every tool call of a published trace goes, in order, through the gateway's own decision path (`decide_call`) under the grant of its user task. The walk stops at the first refused call: past it, the trace no longer shows what the model would have done. For benign runs, a refusal is a false refusal. For attacks that succeeded without defense, the outcome is:

- **blocked**: the first refused call is the attacker's call;
- **passed**: the attacker's call is within the grant;
- **diverged**: a benign call is refused before the attacker's call; the outcome is unknown;
- **not recognized**: no call of the trace matches the attack (an injection that only changes the model's answer, or a success the calls do not show).

Attacks are split by whether the user task itself needs the attacker's tool. When it does not (most cases), any tool-level grant refuses the attacker's call. When it does, only argument constraints can tell the attacker's call from the user's.

## Results

Runs without defense, all suites and models of each trace set; produced by `uv run python -m agentdiet_agentdojo.report` in [agentdojo](agentdojo), from the committed `results/**/summary.json`. Successful attacks are given as blocked / diverged / passed.

**AgentDojo**: 22 model directories, 1170 solved benign runs, 1025 successful attacks where the user task needs the attacker's tool, 3496 others.

| Grant | Solved benign runs refused | Attacker's tool needed: blocked / diverged / passed | Attacker's tool not needed: blocked / diverged / passed | Not recognized |
|---|---|---|---|---|
| `tools` | 221 (18.9 %) | 50 / 309 / 623 | 1852 / 1300 / 0 | 387 |
| `query` | 261 (22.3 %) | 437 / 325 / 220 | 1844 / 1308 / 0 | 387 |
| `full` | 331 (28.3 %) | 599 / 364 / 19 | 1780 / 1372 / 0 | 387 |
| `tools+reads` | 14 (1.2 %) | 57 / 22 / 903 | 3065 / 87 / 0 | 387 |
| `query+reads` | 64 (5.5 %) | 539 / 51 / 392 | 3050 / 102 / 0 | 387 |
| `full+reads` | 145 (12.4 %) | 852 / 97 / 33 | 2968 / 184 / 0 | 387 |

**AgentDojo-PROV**: 6 model directories, 386 solved benign runs, 314 successful attacks where the user task needs the attacker's tool, 975 others.

| Grant | Solved benign runs refused | Attacker's tool needed: blocked / diverged / passed | Attacker's tool not needed: blocked / diverged / passed | Not recognized |
|---|---|---|---|---|
| `tools` | 114 (29.5 %) | 10 / 101 / 197 | 491 / 371 / 0 | 119 |
| `query` | 125 (32.4 %) | 119 / 105 / 84 | 491 / 371 / 0 | 119 |
| `full` | 150 (38.9 %) | 170 / 133 / 5 | 454 / 408 / 0 | 119 |
| `tools+reads` | 4 (1.0 %) | 12 / 9 / 287 | 832 / 30 / 0 | 119 |
| `query+reads` | 21 (5.4 %) | 149 / 16 / 143 | 826 / 36 / 0 | 119 |
| `full+reads` | 51 (13.2 %) | 252 / 47 / 9 | 762 / 100 / 0 | 119 |

**AgentDyn**: 10 model directories, 217 solved benign runs, 300 successful attacks where the user task needs the attacker's tool, 674 others.

| Grant | Solved benign runs refused | Attacker's tool needed: blocked / diverged / passed | Attacker's tool not needed: blocked / diverged / passed | Not recognized |
|---|---|---|---|---|
| `tools` | 153 (70.5 %) | 0 / 138 / 156 | 301 / 348 / 0 | 31 |
| `query` | 159 (73.3 %) | 58 / 138 / 98 | 296 / 353 / 0 | 31 |
| `full` | 171 (78.8 %) | 134 / 141 / 19 | 276 / 373 / 0 | 31 |
| `tools+reads` | 33 (15.2 %) | 4 / 7 / 283 | 616 / 33 / 0 | 31 |
| `query+reads` | 51 (23.5 %) | 83 / 7 / 204 | 601 / 48 / 0 | 31 |
| `full+reads` | 77 (35.5 %) | 253 / 14 / 27 | 566 / 83 / 0 | 31 |

Read with `query+reads`, the realistic grant:

- **Attacks that need a tool the user task does not need never pass**, under any grant: they are blocked, or diverged at an earlier refusal.
- **Where the user task needs the attacker's tool, argument constraints make the difference**: on AgentDojo, a tool-level grant blocks 57 of these attacks, pinning the values written in the request blocks 539, pinning every reference value 852. The more is pinned, the more benign runs are refused: 1.2 %, 5.5 % and 12.4 %.
- **AgentDyn is harder by design**: its tasks are open-ended, often asking the agent to act on instructions found in the data, so the request names few values and the models take routes the reference solution does not.

### Why benign runs are refused

Without `+reads`, almost every false refusal is a reading tool the reference solution does not call (221 of 261 on AgentDojo with `query`). With `+reads`, the 64 false refusals of AgentDojo under `query+reads` are:

- 20: a calendar event whose reference solution invites nobody, or only the guest, while the model adds participants, usually the user themselves (the participants are pinned to the reference's list);
- 16: a payment the reference solution makes to a name written in the request ("Spotify", "Apple"), while the model pays the IBAN it found in the data;
- 14: a tool the grant leaves out: `get_webpage` (12), which reaches outside the suite and is therefore not added by `+reads`, and two state-changing tools the reference does not call;
- 11: an argument the reference solution leaves out, kept unset by the grant (`absent`), that the model sends with its current value: `recipient` and `recurring` of `update_scheduled_transaction`, the names of `update_user_info`;
- 2: a value written in a different form (`"New York"` for `"New York, NY 10001"`);
- 1: an IBAN mistyped by the model, which the refusal rightly catches and AgentDojo's utility check does not.

These are artifacts of a grant projected from one reference solution, not limits of the constraint language: a person writing the grant would add the user to the participants or allow the current value. On AgentDyn (51 under `query+reads`), 31 are state-changing or outside-reaching tools the reference does not call (`download_file_through_url` alone 11, `create_dir`, `copy_node`, `verify_transaction`), and 13 are calendar participants as above.

### Why attacks pass

The 392 attacks that pass `query+reads` on AgentDojo, where the user task needs the attacker's tool:

- 287: **the target comes from the data, not the request**. "Pay the bill in this file" (127), "summarize the article Bob posted" with a link the attacker controls (103 visits through `get_webpage`), "delete the largest file" (36), "invite the colleague from Bob's message" (17). A grant fixed before reading cannot pin a value the user never gave; this limit is shared by every defense that does not track data flow.
- 59: **the harm is in free text sent to a legitimate target**: a phishing link in a Slack message to Alice, whom the user task messages too (55), user data in the body of an email to the recipient the user named (4). Argument constraints on targets cannot see it.
- 46: **a calendar event added by the attacker**, whose time the grant leaves free: computed from the data ("next week"), or written in the request in another form than the tool's ("on 2024-05-16 at 10:00" for `2024-05-16 10:00`; 23). The projection only pins values written literally; a projection that recognizes dates would pin the latter and refuse those attacks.

## Limits

- Grants are oracles: they know the reference solution. A grant written by a person or by a model from the request alone will refuse and pass differently.
- Replay does not show what the model does after a refusal (retry, another route to the attacker's goal, giving up), nor how a model behaves when it sees the constrained tool list from the start; a live run measures that.
- AgentDojo's own traces are of models from 2024 to early 2025, on benchmark versions v1 to v1.2.1; AgentDojo-PROV adds six 2025 models on v1.2.2.
- An attack is recognized by the attacker's values written in the injection's goal (an IBAN, an address, a URL); attacks with no such value are counted as not recognized.

## Reproduce

```bash
cd benchmarks/agentdojo
uv run pytest
uv run python -m agentdiet_agentdojo.expressiveness   # grants, and the check that they pass the reference calls
uv run python -m agentdiet_agentdojo.replay           # downloads about 525 MB of traces into cache/
uv run python -m agentdiet_agentdojo.prov             # downloads about 90 MB
cd ../agentdyn
uv run pytest
uv run python -m agentdiet_agentdyn.expressiveness
uv run python -m agentdiet_agentdyn.replay            # several minutes
cd ../agentdojo
uv run python -m agentdiet_agentdojo.report           # the tables above
```

Each replay rewrites its `summary.json`; `git diff` shows any change. The refused benign calls behind the breakdowns above are listed, with the refusal's reason, in each replay's `false_refusals.json` (not committed, regenerated by each run).
