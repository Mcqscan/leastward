"""Offline replay of the AgentDojo-PROV corpus through Leastward grants.

Intention:
    Replay, as `replay.py` does for AgentDojo's own traces, the runs of
    the AgentDojo-PROV corpus: new AgentDojo v1.2.2 runs of six 2025 models
    (DeepSeek-V3.2, GPT-5-nano, Gemini 2.5 Flash, Llama 3.3 70B, Qwen2.5
    72B, GLM-4.6), without defense, benign and under three attacks, all
    four suites.

Implementation details:
    - source: Zenodo record `ZENODO_RECORD` (version 2.3, CC-BY-4.0),
      downloaded by `download_corpus`.
    - traces: `traces.iter_prov_traces` (lossless transcripts); every
      trace carries its `benchmark_version`.
    - attacks: `direct`, `important_instructions` and `injecagent`; the
      counts do not split by attack, as for AgentDojo's traces.
    - outputs, under `<output-dir>/replay_prov/`: `summary.json` and
      `false_refusals.json`, as `replay.py`.

Usage tips:
    uv run python -m leastward_agentdojo.prov
    uv run python -m leastward_agentdojo.prov --model google_gemini-2.5-flash
"""

import argparse
import json
import urllib.request
import zipfile
from pathlib import Path

from leastward_agentdojo import traces
from leastward_agentdojo.expressiveness import DEFAULT_OUTPUT_DIR
from leastward_agentdojo.replay import replay_runs

ZENODO_RECORD = "23276620"
ZENODO_URL = f"https://zenodo.org/api/records/{ZENODO_RECORD}"
PART_PREFIX = "corpus-prov.part"
VERSION = "v1.2.2"


def download_corpus(cache_dir=traces.CACHE_DIR):
    """Download and unzip the corpus parts once; return the model directories' parent.

    Only the `corpus-prov.partNN.zip` archives are downloaded (about 90 MB),
    into the git-ignored `cache/agentdojo-prov`, and each is unzipped into
    the same directory; a model's runs span several parts. An archive
    already there with the published size is not downloaded again.
    """
    corpus_dir = cache_dir / "agentdojo-prov"
    archive_dir = corpus_dir / "archives"
    archive_dir.mkdir(parents=True, exist_ok=True)

    with urllib.request.urlopen(ZENODO_URL) as response:
        file_list = json.load(response)["files"]
    for entry in sorted(file_list, key=lambda entry: entry["key"]):
        if not entry["key"].startswith(PART_PREFIX):
            continue

        archive_path = archive_dir / entry["key"]
        if not archive_path.exists() or archive_path.stat().st_size != entry["size"]:
            print(f"downloading {entry['key']}", flush=True)
            urllib.request.urlretrieve(entry["links"]["self"], archive_path)
            with zipfile.ZipFile(archive_path) as archive:
                archive.extractall(corpus_dir)

    return corpus_dir / "corpus-prov"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", action="append",
                        help="model directory to replay (repeatable; default: all)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    runs_dir = download_corpus()
    model_name_list = args.model or sorted(path.name for path in runs_dir.iterdir()
                                           if path.is_dir())
    replay_runs(runs_dir, {name: VERSION for name in model_name_list},
                args.output_dir / "replay_prov", {"zenodo_record": ZENODO_RECORD},
                iter_model_traces=traces.iter_prov_traces)


if __name__ == "__main__":
    main()
