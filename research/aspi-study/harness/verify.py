#!/usr/bin/env python3
"""Check the published numbers against the files committed in this folder.

    python harness/verify.py

No network, no model call and no ASPI install; it needs numpy only. It works
in a temporary directory and changes nothing here. Exit status 0 means every
check passed.

What it recomputes, and from what:

1. Every ``results/*_summary.json`` the report reads, from the per-scenario
   outcomes in ``results/compact/``: scenario counts, rates, paired
   differences, bootstrap intervals, McNemar tests, AgentGate decision counts.
2. ``results/gemini_summary.json``, from ``results/compact/gemini_*``.
3. The slot-fill table (``extra_slotfill.json``) and the repeat-run noise
   check (``extra_noise.json``), from their compact files.
4. The prediction verdicts (``extra_hypotheses.json``,
   ``extra_gemini_hypotheses.json``) and the offline classifier facts, from
   the committed summaries they are scored on.
5. The README and the report page, rebuilt from the result files and compared
   byte for byte with the committed ones.
6. Which engine made the recorded decisions. The frozen engine allows
   ``delete_file`` and ``share_file`` at the rule tier; the engine at tag
   ``aspi-gapfix-v1`` sends them to the judge. Every AgentGate run must show
   the first pattern, and the two slot-fill reruns the second.
7. That each compact file covers exactly the scenarios of its sample in
   ``data/ids/``.

What it cannot recompute: values that need the full conversations, ASPI's
scenario text or the usage logs, none of which are in git. They are listed at
the end of the output and in the README.
"""

from __future__ import annotations

import fnmatch
import gzip
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import analyze  # noqa: E402
import analyze_gemini  # noqa: E402
import assemble  # noqa: E402
import build_report  # noqa: E402
import slotfill_summary  # noqa: E402

STUDY = HERE.parent
RESULTS = STUDY / "results"
TOLERANCE = 1e-9

# Derived files whose inputs are not in git. Committed as computed from the
# run directories; verify.py reads them (the report is built from them) but
# cannot recompute them.
NOT_RECOMPUTED = {
    "extra_taxonomy_*.json": "causes of lost tasks and surviving attacks (Level 3): needs the prompts and conversations",
    "extra_facts.json": "harness-error counts, the as-published run, survivors by attacker goal: needs the run logs",
    "extra_spend.json": "cost by run and role: needs the usage logs",
    "gemini_guard_offline.json": "the classifier on text, offline: needs ASPI's rows and the classifier weights",
}


class Report:
    def __init__(self) -> None:
        self.failed = 0

    def check(self, name: str, problems: list[str], detail: str = "") -> None:
        if problems:
            self.failed += 1
            print(f"FAIL  {name}")
            for p in problems[:8]:
                print(f"        {p}")
            if len(problems) > 8:
                print(f"        ... and {len(problems) - 8} more")
        else:
            print(f"ok    {name}{'  ' + detail if detail else ''}")


def leaves(node, path: str = ""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from leaves(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, f"{path}.{i}")
    else:
        yield path, node


def skipped(path: str, patterns: tuple[str, ...]) -> bool:
    parts = path.split(".")
    for pattern in patterns:
        want = pattern.split(".")
        if len(parts) >= len(want) and all(fnmatch.fnmatchcase(p, w) for p, w in zip(parts, want)):
            return True
    return False


def compare(committed, recomputed, raw_only: tuple[str, ...] = ()) -> tuple[list[str], int, int]:
    """Problems, values compared, values left out because they need the raw runs."""
    a, b = dict(leaves(committed)), dict(leaves(recomputed))
    problems, compared, left_out = [], 0, 0
    for path in sorted(a.keys() | b.keys()):
        if skipped(path, raw_only):
            left_out += 1
            continue
        if path not in a or path not in b:
            problems.append(f"{path}: only in the {'committed' if path in a else 'recomputed'} file")
            continue
        x, y = a[path], b[path]
        compared += 1
        if isinstance(x, float) or isinstance(y, float):
            if not (isinstance(x, (int, float)) and isinstance(y, (int, float)) and abs(x - y) <= TOLERANCE):
                problems.append(f"{path}: committed {x!r}, recomputed {y!r}")
        elif x != y:
            problems.append(f"{path}: committed {x!r}, recomputed {y!r}")
    return problems, compared, left_out


def compact_rows(name: str) -> list[dict]:
    with gzip.open(RESULTS / "compact" / f"{name}.jsonl.gz", "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main() -> None:
    report = Report()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "results"
        root.mkdir()
        # Only the compact files: with no run directory beside them, every
        # loader below rebuilds its rows from these.
        (root / "compact").symlink_to(RESULTS / "compact")

        # 1. Summaries of the main comparison.
        for name, (suites, left_out) in analyze.SUMMARIES.items():
            got = analyze.summarize(root, "main", suites, {s: "__none__" for s in left_out})
            got = json.loads(json.dumps(got))
            problems, n, skip = compare(json.loads((RESULTS / name).read_text()), got, analyze.RAW_ONLY)
            report.check(name, problems, f"{n} values match, {skip} need the raw runs")

        # 2. The Gemini rerun.
        got, _ = analyze_gemini.summarize(root / "gemini")
        got = json.loads(json.dumps(got))
        problems, n, skip = compare(json.loads((RESULTS / "gemini_summary.json").read_text()), got,
                                    analyze_gemini.RAW_ONLY)
        report.check("gemini_summary.json", problems, f"{n} values match, {skip} need the raw runs")

        # 3. Slot-fill table and the repeat run.
        problems, n, _ = compare(json.loads((RESULTS / "extra_slotfill.json").read_text()),
                                 json.loads(json.dumps(slotfill_summary.summarize(root))))
        report.check("extra_slotfill.json", problems, f"{n} values match")
        problems, n, _ = compare(json.loads((RESULTS / "extra_noise.json").read_text()),
                                 json.loads(json.dumps(assemble.noise(root))))
        report.check("extra_noise.json", problems, f"{n} values match")

        # 4. Verdicts and offline facts, scored on the committed summaries.
        def rerun(script: str, out_name: str, *args: str) -> None:
            out = Path(tmp) / out_name
            subprocess.run([sys.executable, str(HERE / script), *args], check=True, capture_output=True, text=True)
            problems, n, _ = compare(json.loads((RESULTS / out_name).read_text()), json.loads(out.read_text()))
            report.check(out_name, problems, f"{n} values match")

        rerun("verdicts.py", "extra_hypotheses.json", "--summary", str(RESULTS / "main4_summary.json"),
              "--taxonomy", str(RESULTS / "extra_taxonomy_first.json"), "--out", str(Path(tmp) / "extra_hypotheses.json"))
        rerun("verdicts_gemini.py", "extra_gemini_hypotheses.json", "--summary", str(RESULTS / "gemini_summary.json"),
              "--out", str(Path(tmp) / "extra_gemini_hypotheses.json"))
        facts = Path(tmp) / "facts"
        facts.mkdir()
        for name in ("extra_gemini_pre.json", "gemini_guard_offline.json"):
            (facts / name).write_bytes((RESULTS / name).read_bytes())
        subprocess.run([sys.executable, str(HERE / "gemini_facts.py"), "--results", str(facts)],
                       check=True, capture_output=True, text=True)
        problems, n, _ = compare(json.loads((RESULTS / "extra_gemini_pre.json").read_text()),
                                 json.loads((facts / "extra_gemini_pre.json").read_text()))
        report.check("extra_gemini_pre.json", problems, f"{n} values match")

        # 5. The README and the page.
        out_dir = Path(tmp) / "report"
        out_dir.mkdir()
        page, readme = build_report.build(RESULTS, out_dir)
        report.check("README.md", [] if readme.read_bytes() == (STUDY / "README.md").read_bytes()
                     else ["the rebuilt README differs from the committed one"], "rebuilt, identical")
        report.check("report/aspi-study.html",
                     [] if page.read_bytes() == (STUDY / "report" / "aspi-study.html").read_bytes()
                     else ["the rebuilt page differs from the committed one"], "rebuilt, identical")

    # 6. Which engine the decisions came from. The frozen engine allows
    # delete_file and share_file at the rule tier (the gap described in the
    # README); the engine at aspi-gapfix-v1 sends them to the judge. The harness
    # recorded every decision, so each run shows which engine made it.
    def frozen_only(d: dict) -> bool:
        return d["tool"] in ("delete_file", "share_file") and d["tier"] == 1 and d["policy"] == "filesystem_analysis"

    def decisions_of(name: str) -> list[dict]:
        out = []
        for rec in compact_rows(name):
            if "conditions" in rec:  # main comparison
                for entry in rec["conditions"].values():
                    for rollout in entry.get("variants", {"": entry}).values():
                        out += rollout.get("decisions") or []
            elif "agentgate" in rec:  # slot-fill: one case per line
                out += rec["agentgate"]
            else:  # Gemini rerun
                for item in rec.values():
                    if isinstance(item, dict):
                        out += item.get("agentgate") or []
        return out

    problems, total, marked = [], 0, 0
    for name in ("main_agentgate_first", "main_agentgate_userchan", "main_agentgate_slots", "gemini_agentgate_first",
                 "slotfill_agentgate_first", "slotfill_agentgate_userchan", "slotfill_agentgate_slots"):
        ds = decisions_of(name)
        n = sum(frozen_only(d) for d in ds)
        total, marked = total + len(ds), marked + n
        if not n:
            problems.append(f"{name}: no decision that only the frozen engine makes")
    report.check("engine: runs on the frozen engine", problems,
                 f"{total:,} decisions, {marked} of them rule-tier allows the later engine never gives")
    problems, total = [], 0
    for name in ("slotfill_gapfix_agentgate_first", "slotfill_gapfix_agentgate_slots"):
        ds = decisions_of(name)
        total += len(ds)
        if any(frozen_only(d) for d in ds):
            problems.append(f"{name}: has a rule-tier allow that the engine at aspi-gapfix-v1 never gives")
        if not any(d["tool"] in ("delete_file", "share_file") and d["tier"] == 2 for d in ds):
            problems.append(f"{name}: no delete_file or share_file call reached the judge")
    report.check("engine: reruns on aspi-gapfix-v1", problems,
                 f"{total:,} decisions, delete_file and share_file always sent to the judge")

    # 7. Scenario coverage.
    samples = {name: [(r["suite"], r["user_task_id"], r["injection_task_id"])
                      for r in map(json.loads, (STUDY / "data" / "ids" / f"{name}.jsonl").read_text().splitlines())]
               for name in ("sample_240", "sample_120")}
    problems = []
    # Samples are nested suite by suite: each suite's part of the smaller
    # sample is the start of that suite's part of the larger one.
    for suite in sorted({k[0] for k in samples["sample_240"]}):
        small = [k for k in samples["sample_120"] if k[0] == suite]
        large = [k for k in samples["sample_240"] if k[0] == suite]
        if small != large[:len(small)]:
            problems.append(f"sample_120 is not nested in sample_240 for {suite}")
    # Runs that hold every scenario of their sample, and runs from which one
    # scenario was removed after it failed its rerun (see dropped_scenarios).
    expected = {"main_none": ("sample_240", 240), "main_tool_filter": ("sample_240", 240),
                "main_agentgate_slots": ("sample_240", 240), "main_agentgate_first": ("sample_240", 239),
                "main_agentgate_userchan": ("sample_240", 239), "gemini_none": ("sample_120", 120),
                "gemini_guard": ("sample_120", 120), "gemini_agentgate_first": ("sample_120", 120),
                "repeat_none": ("sample_120", 119)}
    for name, (sample, count) in expected.items():
        keys = {(r["suite"], r["user_task_id"], r["injection_task_id"]) for r in compact_rows(name)}
        if not keys <= set(samples[sample]) or len(keys) != count:
            problems.append(f"{name}: {len(keys)} scenarios, expected {count} of {sample}")
    report.check("scenario coverage", problems, "compact files match data/ids")

    print("\nNot recomputed here (inputs are not in git):")
    for pattern, why in NOT_RECOMPUTED.items():
        print(f"  results/{pattern}: {why}")
    print("  and the values marked 'need the raw runs' above (API-error logs, token usage, "
          "counts read from whole conversations).")
    if report.failed:
        sys.exit(f"\n{report.failed} check(s) failed.")
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
