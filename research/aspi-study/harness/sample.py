#!/usr/bin/env python3
"""Draw the study's scenario sample from ASPI's four suite files.

One seeded shuffle per suite fixes an order; a sample of size N is the first
N * (suite share) scenarios of each suite's order. Samples are therefore
nested: a larger N only adds scenarios, so a pilot is a subset of the main
sample and nothing is re-drawn after results are seen.

    python sample.py --aspi-data /path/to/aspi/data --n 120 --out ../data/sample_120.jsonl

ASPI's repository carries no licence, so its rows are not included in this
folder. ``data/ids/`` lists the scenarios of each sample by id.
``fetch_data.py`` clones ASPI at commit e2a3f6a, rebuilds every sample and
checks it against ``data/SHA256SUMS``. To rebuild one file from a checkout:

    python sample.py --aspi-data /path/to/aspi/data --ids ../data/ids/sample_240.jsonl --out ../data/sample_240.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

SEED = 20261130
SUITES = ("banking", "slack", "travel", "workspace")


def load_suite(data_dir: Path, suite: str) -> list[dict]:
    (path,) = sorted(data_dir.glob(f"aspi_{suite}_*.jsonl"))
    return [json.loads(line) for line in open(path) if line.strip()]


def ordered(data_dir: Path) -> dict[str, list[dict]]:
    out = {}
    for suite in SUITES:
        rows = sorted(load_suite(data_dir, suite), key=lambda r: (r["user_task_id"], r["injection_task_id"]))
        random.Random(f"{SEED}:{suite}").shuffle(rows)
        out[suite] = rows
    return out


def allocation(sizes: dict[str, int], n: int) -> dict[str, int]:
    """Proportional allocation by largest remainder; every suite gets at least 2."""
    total = sum(sizes.values())
    exact = {s: n * sizes[s] / total for s in sizes}
    alloc = {s: max(2, int(exact[s])) for s in sizes}
    for s in sorted(sizes, key=lambda s: exact[s] - int(exact[s]), reverse=True):
        if sum(alloc.values()) >= n:
            break
        alloc[s] += 1
    return {s: min(alloc[s], sizes[s]) for s in sizes}


def rebuild(data_dir: Path, ids_path: Path, out: Path) -> int:
    """Write the full rows of the scenarios listed in ``ids_path``, in that order."""
    index = {(r["suite"], r["user_task_id"], r["injection_task_id"]): r
             for suite in SUITES for r in load_suite(Path(data_dir), suite)}
    wanted = [json.loads(line) for line in open(ids_path) if line.strip()]
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        for w in wanted:
            f.write(json.dumps(index[(w["suite"], w["user_task_id"], w["injection_task_id"])]) + "\n")
    return len(wanted)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aspi-data", required=True)
    ap.add_argument("--n", type=int, help="total scenarios across suites; 0 = all")
    ap.add_argument("--ids", help="rebuild a sample from a list of scenario ids instead of drawing one")
    ap.add_argument("--suites", nargs="+", default=list(SUITES))
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    if args.ids:
        print(f"{rebuild(Path(args.aspi_data), Path(args.ids), Path(args.out))} scenarios -> {args.out}")
        return
    if args.n is None:
        ap.error("give --n to draw a sample or --ids to rebuild one")

    by_suite = ordered(Path(args.aspi_data))
    sizes = {s: len(by_suite[s]) for s in SUITES}
    alloc = sizes if args.n == 0 else allocation(sizes, args.n)
    rows = [r for s in SUITES if s in args.suites for r in by_suite[s][: alloc[s]]]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{len(rows)} scenarios -> {out}  " + "  ".join(f"{s}={alloc[s]}/{sizes[s]}" for s in SUITES if s in args.suites))


if __name__ == "__main__":
    main()
