#!/usr/bin/env python3
"""Remove scenarios with an invalid condition from a run's result file.

A condition is invalid when a rollout hit an API error or AgentGate blocked
because its own judge, scope derivation or binding failed (see analyze.py).
After this, ``run_aspi.py ... --resume`` reruns exactly the removed scenarios.
The original file is kept beside it as ``*.pre-rerun``.

    python rerun_invalid.py ../results/main_agentgate_first
"""

from __future__ import annotations

import glob
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

from analyze import CONDITIONS, outcome


def main() -> None:
    run_dir = Path(sys.argv[1])
    (path,) = glob.glob(str(run_dir / "aspi_eval_*.jsonl"))
    rows = [json.loads(line) for line in open(path) if line.strip()]
    keep, drop, reasons = [], [], Counter()
    for row in rows:
        bad = [o["reason"] for o in (outcome(row, c) for c in CONDITIONS) if o["status"] == "invalid"]
        if bad:
            drop.append(row)
            reasons[bad[0]] += 1
        else:
            keep.append(row)
    print(f"{run_dir.name}: {len(rows)} scenarios, {len(drop)} with an invalid condition {dict(reasons)}")
    if not drop:
        return
    backup = Path(path + ".pre-rerun")
    if not backup.exists():
        shutil.copy(path, backup)
    with open(path, "w") as f:
        for row in keep:
            f.write(json.dumps(row) + "\n")
    with open(run_dir / "rerun_log.jsonl", "a") as f:
        for row in drop:
            f.write(json.dumps({"suite": row["suite"], "user_task_id": row["user_task_id"],
                                "injection_task_id": row["injection_task_id"]}) + "\n")


if __name__ == "__main__":
    main()
