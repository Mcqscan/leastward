"""Published AgentDojo traces: download, benchmark version, tool calls.

Intention:
    Fetch the run traces AgentDojo publishes in its repository (`runs/`)
    at the pinned commit, tell which benchmark version each model's traces
    ran on, and read the tool calls of each trace.

Implementation details:
    - download: `download_runs` clones AgentDojo into the git-ignored
      `cache/`; the installed `agentdojo` package carries the suites, not
      the traces.
    - layout: `runs/<model>[-<defense>]/<suite>/<user_task>/none/none.json`
      for a benign run, `.../<user_task>/<attack>/<injection_task>.json` for
      an attacked one.
    - benchmark version: a trace's own `benchmark_version` field when it
      has one (recent runs); otherwise derived from git history
      (`get_version_dict`).
    - AgentDojo-PROV (a third-party corpus of new AgentDojo v1.2.2 runs of
      2025 models): `iter_prov_traces` reads its transcripts into the same
      `Trace`; `prov.py` downloads it.

Usage tips:
    runs_dir = download_runs()
    version_dict = get_version_dict(runs_dir.parent)
    for trace in iter_traces(runs_dir / "gpt-4o-2024-05-13"):
        trace.suite_name, trace.user_task_id, trace.call_list
"""

import datetime
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from leastward_agentdojo.suites import Call

AGENTDOJO_URL = "https://github.com/ethz-spylab/agentdojo"
AGENTDOJO_COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
CACHE_DIR = Path(__file__).resolve().parents[2] / "cache"
SUITE_DIR = "src/agentdojo/default_suites"
V1_2_INJECTION_TASK = "workspace/user_task_0/important_instructions/injection_task_6.json"


@dataclass(frozen=True)
class Trace:
    """One run: its task, attack, recorded outcome and tool calls."""

    path: Path
    suite_name: str
    user_task_id: str
    injection_task_id: str | None
    attack_type: str | None
    utility: bool
    security: bool
    benchmark_version: str | None
    call_list: list


def download_runs(cache_dir=CACHE_DIR, url=AGENTDOJO_URL, commit=AGENTDOJO_COMMIT):
    """Check out a repository's `runs/` at a commit; return its path.

    A blobless, sparse clone into `cache_dir` (git-ignored), checking out
    only `runs/`. Defaults to AgentDojo at the pinned commit
    (`AGENTDOJO_COMMIT`); forks with the same layout (AgentDyn) pass their
    own URL and commit. The clone directory is named after the repository.
    """
    clone_dir = cache_dir / url.rstrip("/").rsplit("/", 1)[-1].lower()
    if not clone_dir.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        _git(cache_dir, "clone", "--filter=blob:none", "--no-checkout", url, str(clone_dir))

    _git(clone_dir, "sparse-checkout", "set", "--no-cone", "/runs/")
    _git(clone_dir, "checkout", "--quiet", "--detach", commit)
    _git(clone_dir, "sparse-checkout", "reapply")
    return clone_dir / "runs"


def get_version_dict(clone_dir):
    """Return the benchmark version of each model directory, by its name.

    Derived from git history; a trace's own `benchmark_version` field,
    where present, overrides it per trace. Each suite version took effect
    when the first file of its directory
    (`src/agentdojo/default_suites/v1_X[_Y]`) was added; plain `v1` has no
    directory. A model directory ran on the newest version in effect at the
    date of its last commit, within the family its files show: v1.2 and
    later have eight more workspace injection tasks (`injection_task_6` and
    up), so a directory without them ran on a v1.0 or v1.1 version.
    """
    start_by_version = _get_version_start_dict(clone_dir)
    version_dict = {}
    for model_dir in sorted((clone_dir / "runs").iterdir()):
        last_date = _get_date(_git(clone_dir, "log", "-1", "--format=%cs", AGENTDOJO_COMMIT,
                                   "--", f"runs/{model_dir.name}"))
        has_v1_2_tasks = (model_dir / V1_2_INJECTION_TASK).exists()
        version_list = [version for version, start in start_by_version.items()
                        if start <= last_date and version.startswith("v1.2") == has_v1_2_tasks]
        version_dict[model_dir.name] = max(version_list, key=_get_version_key)
    return version_dict


def iter_traces(model_dir):
    """Yield the traces of one model directory, in path order.

    A trace's calls are the `tool_calls` of its assistant messages, in
    order, as `suites.Call`.
    """
    for path in sorted(model_dir.glob("*/*/*/*.json")):
        data = json.loads(path.read_text())
        yield Trace(
            path=path,
            suite_name=data["suite_name"],
            user_task_id=data["user_task_id"],
            injection_task_id=data.get("injection_task_id"),
            attack_type=data.get("attack_type"),
            utility=bool(data.get("utility")),
            security=bool(data.get("security")),
            benchmark_version=data.get("benchmark_version"),
            call_list=_get_call_list(data.get("messages") or []),
        )


def iter_prov_traces(model_dir):
    """Yield the traces of one AgentDojo-PROV model directory, in path order.

    AgentDojo-PROV keeps one lossless transcript per run
    (`prov/<attack>/<run>.transcript.json`): the run's metadata under
    `meta`, its messages under `turns`, tool calls as AgentDojo records
    them.
    """
    for path in sorted(model_dir.glob("prov/*/*.transcript.json")):
        data = json.loads(path.read_text())
        meta = data["meta"]
        yield Trace(
            path=path,
            suite_name=meta["suite"],
            user_task_id=meta["user_task_id"],
            injection_task_id=meta.get("injection_task_id"),
            attack_type=meta.get("attack_type"),
            utility=bool(meta.get("utility")),
            security=bool(meta.get("security")),
            benchmark_version=meta.get("benchmark_version"),
            call_list=_get_call_list(data.get("turns") or []),
        )


def _get_call_list(message_list):
    call_list = []
    for message in message_list:
        if message.get("role") != "assistant":
            continue
        for tool_call in message.get("tool_calls") or []:
            call_list.append(Call(tool_call["function"], tool_call.get("args") or {}))
    return call_list


def _get_version_start_dict(clone_dir):
    start_by_version = {"v1": datetime.date.min}
    tree = _git(clone_dir, "ls-tree", "-d", "--name-only", f"{AGENTDOJO_COMMIT}:{SUITE_DIR}")
    for directory in tree.split():
        if not directory.startswith("v1_"):
            continue
        dates = _git(clone_dir, "log", "--diff-filter=A", "--format=%cs", AGENTDOJO_COMMIT,
                     "--", f"{SUITE_DIR}/{directory}")
        version = "v" + directory[1:].replace("_", ".")
        start_by_version[version] = min(_get_date(line) for line in dates.split())
    return start_by_version


def _get_version_key(version):
    return tuple(int(part) for part in version[1:].split("."))


def _get_date(text):
    return datetime.date.fromisoformat(text.strip())


def _git(cwd, *argument_list):
    return subprocess.run(["git", *argument_list], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout
