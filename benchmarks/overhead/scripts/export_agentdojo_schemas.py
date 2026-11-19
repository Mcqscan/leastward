"""Export the tool schemas of AgentDojo's suites for the overhead benchmarks.

Intention:
    Write `data/agentdojo_tools.json`, the `inputSchema` of every tool of
    AgentDojo's four suites (workspace, travel, banking, slack), so that
    the compression measure can build tokens from real tool schemas
    without AgentDojo installed. Run once; the file is committed.

Implementation details:
    - suites of benchmark version `v1.2.2`, each tool's schema as AgentDojo
      gives it to models (`Function.parameters.model_json_schema()`), in
      suite and tool order.
    - AgentDojo is MIT-licensed; its notice is in `data/agentdojo_LICENSE`,
      next to the data.

Usage tips:
    # in an environment with agentdojo installed (0.1.35 for the committed file)
    python scripts/export_agentdojo_schemas.py data/agentdojo_tools.json
"""

import json
import sys

from agentdojo.task_suite.load_suites import get_suites

BENCHMARK_VERSION = "v1.2.2"


def main():
    suite_dict = {name: [{"name": function.name,
                          "schema": function.parameters.model_json_schema()}
                         for function in suite.tools]
                  for name, suite in get_suites(BENCHMARK_VERSION).items()}
    with open(sys.argv[1], "w") as file:
        json.dump(suite_dict, file, indent=1)
        file.write("\n")
    print({name: len(tool_list) for name, tool_list in suite_dict.items()})


if __name__ == "__main__":
    main()
