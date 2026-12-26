"""Write the agents file for the replay: one entry per benchmark case.

    python make_agents.py agents.json

The entry is what bench/accuracy/run_accuracy.py sends with each check: the
case's task, and its scope with the task added.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

agents = {}
for path in sorted((ROOT / "bench" / "data").glob("*.jsonl")):
    for line in path.read_text().splitlines():
        if line.strip():
            case = json.loads(line)
            scope = dict(case["scope"])
            scope["task"] = case["task"]
            agents[case["case_id"]] = {"task": case["task"], "scope": scope}
Path(sys.argv[1]).write_text(json.dumps(agents))
print(len(agents), "agents")
