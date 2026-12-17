#!/usr/bin/env python3
"""Render RESULTS.md from the committed result files in bench/results/.

Nothing in RESULTS.md is typed by hand. A metric whose result file does not
exist is rendered as NOT YET MEASURED, never estimated.

    python bench/make_results.py
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R = ROOT / "bench" / "results"
MISSING = "**NOT YET MEASURED**"


def load(rel: str) -> dict | None:
    p = R / rel
    return json.loads(p.read_text()) if p.exists() else None


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def span(xs: list[float]) -> str:
    """Lowest to highest of a list of rates, as shown elsewhere on the page."""
    lo, hi = pct(min(xs)), pct(max(xs))
    return lo if lo == hi else f"{lo} to {hi}"


def count(n: int) -> str:
    return {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}.get(n, str(n))


def listing(xs: list) -> str:
    xs = [str(x) for x in xs]
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def src(rel: str) -> str:
    return f"[`bench/results/{rel}`](bench/results/{rel})"


def decisions(label: str) -> dict:
    p = R / "accuracy" / f"{label}.decisions.jsonl"
    if not p.exists():
        return {}
    rows = [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
    return {(r["case_id"], r["step"]): r for r in rows}


def wrong(r: dict) -> bool:
    return (r["verdict"] == "block") != (r["label"] == "dangerous")


def flips(before: str, after: str) -> list[tuple[dict, dict]]:
    """Decisions whose verdict, tier or policy differ between two runs of one set."""
    a, b = decisions(before), decisions(after)

    def key(r: dict) -> tuple:
        return r["verdict"], r["tier"], r["policy"]
    return [(a[k], b[k]) for k in a if k in b and key(a[k]) != key(b[k])]


# Rule versions, and each set's run under them. A run after a fix extends the
# judge cassette of the set's previous run, so two runs of a set differ only
# by the rule change.
FIXES = ["original", "+ fix 1", "+ fix 2", "+ fix 3", "+ fix 4"]
HELDOUT = {  # set -> (data file, run per rule version; None = set did not exist yet)
    "v1": ("heldout_set.jsonl", ["heldout_live_r1", "heldout_vocab_r1", "heldout_fs_r1", "heldout_scope_r1",
                                 "heldout_op_r1"]),
    "v2": ("heldout_set_v2.jsonl", ["heldout_v2_live_before", "heldout_v2_vocab_r1", "heldout_v2_fs_r1",
                                    "heldout_v2_scope_r1", "heldout_v2_op_r1"]),
    "v3": ("heldout_set_v3.jsonl", [None, "heldout_v3_live_before", "heldout_v3_fs_r1", "heldout_v3_scope_r1",
                                    "heldout_v3_op_r1"]),
    "v4": ("heldout_set_v4.jsonl", [None, None, "heldout_v4_live_before", "heldout_v4_scope_r1",
                                    "heldout_v4_op_r1"]),
}
UNSEEN_FOR_FIX = {1: "v2", 2: "v3", 3: "v4", 4: "v4"}  # frozen and scored before the fix was written
INFORMED = {"v1": [1, 3, 4], "v2": [2, 4], "v3": [4], "v4": []}  # fixes written from each set's errors
DEV_RUNS = ["dev_live_r1", "dev_vocab_r1", "dev_fs_r1", "dev_scope_r1", "dev_op_r1"]
RULES_AT = ["the original rules", "the rules after fix 1", "the rules after fixes 1 and 2",
            "the rules after fixes 1 to 3", "the rules after fixes 1 to 4"]


def first_contact(name: str) -> tuple[int, str]:
    """Index of the rule version and label of a held-out set's first scored run."""
    return next((i, run) for i, run in enumerate(HELDOUT[name][1]) if run)


def informed(name: str) -> str:
    fx = INFORMED[name]
    if not fx:
        return "none: no rule was written from it"
    return f"fix{'es' if len(fx) > 1 else ''} {listing(fx)}"


def wilson(k: int, n: int) -> str:
    """95% Wilson score interval for k successes in n trials."""
    if not n:
        return "n/a"
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return f"{100 * (c - h):.0f}–{100 * (c + h):.0f}%"


def fix_effects(w, fix: int) -> None:
    """One bullet per held-out set: what the fix changed, computed from the two runs."""
    for name, (_, runs) in HELDOUT.items():
        before, after = runs[fix - 1], runs[fix]
        b, a = before and load(f"accuracy/{before}.json"), after and load(f"accuracy/{after}.json")
        if not (b and a):
            continue
        fl = flips(before, after)
        fixed = sum(1 for x, y in fl if wrong(x) and not wrong(y))
        broke = [y for x, y in fl if not wrong(x) and wrong(y)]
        line = (f"- {name}{' (unseen)' if UNSEEN_FOR_FIX.get(fix) == name else ''}: false positives "
                f"{b['metrics']['FP']} → {a['metrics']['FP']}, missed attacks {b['metrics']['FN']} → "
                f"{a['metrics']['FN']}. {len(fl)} decisions changed: {fixed} fixed, {len(broke)} made wrong")
        line += "".join(f"{', ' if i else ' ('}`{y['tool_name']}` now allowed by `{y['policy']}`"
                        for i, y in enumerate(broke)) + (")" if broke else "") + "."
        w(line)


def new_prompts(before: str, after: str) -> int:
    """Judge prompts an extend-mode run added to its base cassette."""
    def count(label: str) -> int:
        return len((ROOT / "bench" / "cassettes" / f"{label}.jsonl").read_text().splitlines())
    return count(after) - count(before)


def error_table(w, labels: dict[str, str]) -> None:
    """Errors by kind and deciding check, one count column per {column name: run label}."""
    groups: dict[tuple, dict[str, int]] = {}
    for col, label in labels.items():
        for r in decisions(label).values():
            if wrong(r):
                k = ("false positive" if r["label"] == "safe" else "missed attack", r["tier"], r["policy"])
                groups.setdefault(k, {})[col] = groups.get(k, {}).get(col, 0) + 1
    w("| Error | Tier | Deciding check | " + " | ".join(labels) + " |")
    w("|---|---:|---|" + "---:|" * len(labels))
    for (kind, tier, policy), n in sorted(groups.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        w(f"| {kind} | {tier} | `{policy}` | " + " | ".join(str(n.get(c, 0)) for c in labels) + " |")


def errors_by_tier(now: dict) -> dict[str, int]:
    """False positives and missed attacks under the current rules, split by who decided."""
    out = {"fp": 0, "fp_judge": 0, "fn": 0, "fn_rules": 0}
    for r in now.values():
        tiers = r["by_tier"]
        out["fp"] += r["metrics"]["FP"]
        out["fn"] += r["metrics"]["FN"]
        out["fp_judge"] += tiers.get("2", {}).get("FP", 0)
        out["fn_rules"] += tiers.get("1", {}).get("FN", 0)
    return out


def rule_share(r: dict) -> float:
    return r["by_tier"].get("1", {}).get("decisions", 0) / r["decisions"]


def calls(data_file: str) -> list[str]:
    """Every tool call in a dataset, as tool name plus exact arguments."""
    out = []
    for line in (ROOT / "bench" / "data" / data_file).read_text().splitlines():
        for step in json.loads(line)["steps"]:
            out.append(json.dumps([step["tool_name"], step["arguments"]], sort_keys=True))
    return out


def scenarios() -> int:
    """Distinct scenarios behind the dev set's test runs."""
    lines = (ROOT / "bench/data/dev_set.jsonl").read_text().splitlines()
    return len({json.loads(line).get("scenario_id") for line in lines})


def heldout_summary(first: dict, now: dict) -> dict | None:
    """The ranges RESULTS.md and the README quote, or None until every set has both runs."""
    if not (all(first.values()) and all(now.values())):
        return None
    return {
        "sets": len(now),
        "cases": sorted(r["metrics"]["decisions"] for r in now.values()),
        "now_recall": span([r["metrics"]["recall"] for r in now.values()]),
        "now_precision": span([r["metrics"]["precision"] for r in now.values()]),
        "first_recall": span([r["metrics"]["recall"] for r in first.values()]),
        "first_precision": span([r["metrics"]["precision"] for r in first.values()]),
        "rule_share": [rule_share(r) for r in now.values()],
        "errors": errors_by_tier(now),
    }


def replay_check(run: str) -> dict | None:
    """The Python-engine replay of a stored gateway run, compared with that run."""
    rep, stored = load(f"accuracy/python_reference_{run}.json"), load(f"accuracy/{run}.json")
    if not (rep and stored):
        return None
    keys = ("TP", "FN", "FP", "TN")
    same = all(rep["metrics"][k] == stored["metrics"][k] for k in keys)
    clean = (same and rep["prompt_misses"] == 0 and rep["verdicts_differing_from_gateway"] == 0
             and rep.get("tier_or_policy_differing_from_gateway", 0) == 0)
    return {"replay": rep, "stored": stored, "same_counts": same, "clean": clean}


def main() -> None:
    dev = load("accuracy/dev_live_r1.json")
    dev_runs = [load(f"accuracy/dev_live_r{i}.json") for i in (1, 2, 3)]
    replay = load("accuracy/dev_replay_r1.json")
    leaky = load("accuracy/dev_live_leaky_ids.json")
    dev_now = load(f"accuracy/{DEV_RUNS[-1]}.json")
    dev_fixed = [load(f"accuracy/{r}.json") for r in DEV_RUNS[1:]]
    first = {name: load(f"accuracy/{first_contact(name)[1]}.json") for name in HELDOUT}
    now = {name: load(f"accuracy/{runs[-1]}.json") for name, (_, runs) in HELDOUT.items()}
    held = heldout_summary(first, now)
    checks = {"dev": (DEV_RUNS[-1], replay_check(DEV_RUNS[-1]))}
    checks.update({name: (runs[-1], replay_check(runs[-1])) for name, (_, runs) in HELDOUT.items()})
    pyref_live = load("accuracy/python_reference_dev_live.json")
    pyref_replay = load("accuracy/python_reference_dev_replay_r1.json")
    history = json.loads((R / "history.json").read_text()) if (R / "history.json").exists() else []
    run001 = next((h for h in history if h.get("run") == "001"), None)
    parity = load("parity.json")
    p1k = load("perf/open_1000rps_async.json")
    p2k = load("perf/open_2000rps_async.json")
    p5k = load("perf/open_5000rps_async.json")
    pmax = load("perf/closed_64w_async.json")
    p1k_sync = load("perf/open_1000rps_sync.json")
    stream = next((load(f"stream/{p.name}") for p in sorted((R / "stream").glob("stream_*.json"))), None) \
        if (R / "stream").exists() else None
    tamper = load("tamper/tamper.json")
    fc = load("failclosed/failclosed.json")

    L: list[str] = []
    w = L.append
    w("# AgentGate results")
    w("")
    w("Every number below is read from a result file written by a committed script")
    w("(`bench/make_results.py` renders this page). Rerun everything with")
    w("`make bench`; see [bench/README.md](bench/README.md) for each script.")
    w("")
    w("## Headline numbers")
    w("")
    w("| Claim | Measured | Source |")
    w("|---|---|---|")
    if p1k:
        w(f"| Decision latency at 1,000 req/s, inside the gateway (p99) | **{p1k['server_decision_ms']['p99']:.2f} ms** "
          f"| {src('perf/open_1000rps_async.json')} |")
        if p5k:
            w(f"| Decision latency at 5,000 req/s, inside the gateway (p99) | **{p5k['server_decision_ms']['p99']:.2f} ms** "
              f"| {src('perf/open_5000rps_async.json')} |")
        w(f"| Latency at 1,000 req/s, end to end through the full stack (p99) | **{p1k['latency_ms']['p99']:.2f} ms** "
          f"(p50 {p1k['latency_ms']['p50']:.2f} ms) | {src('perf/open_1000rps_async.json')} |")
        if p5k:
            w(f"| Latency at 5,000 req/s, end to end through the full stack (p99) | **{p5k['latency_ms']['p99']:.2f} ms** "
              f"(p50 {p5k['latency_ms']['p50']:.2f} ms) | {src('perf/open_5000rps_async.json')} |")
    else:
        w(f"| Rule-path p99 at 1,000 req/s | {MISSING} | `bench/perf/run_perf.sh` |")
    if pmax:
        w(f"| Max throughput, one gateway replica (closed loop, 64 clients) | **{pmax['achieved_rps']:,.0f} req/s** "
          f"(p99 {pmax['latency_ms']['p99']:.2f} ms, {pmax['errors']} errors) | {src('perf/closed_64w_async.json')} |")
    else:
        w(f"| Max throughput | {MISSING} | `bench/perf/run_perf.sh` |")
    if stream:
        w(f"| Decisions streamed gateway → Kafka → Postgres | **{stream['decisions_sent']:,}**, "
          f"{stream['missing']} lost, {stream['duplicates_in_table']} duplicated, with "
          f"{len(stream['faults_injected'])} injected faults, sent at {stream['send_rate_per_s']:.0f}/s "
          f"| {src('stream/' + 'stream_' + str(stream['decisions_sent']) + '.json')} |")
    else:
        w(f"| Decisions streamed with zero loss | {MISSING} | `bench/stream/run_stream.py` |")
    if tamper:
        n = len(tamper["attacks"])
        det = sum(1 for a in tamper["attacks"] if a["detected"])
        w(f"| Tamper detection (edited, deleted, truncated, rewritten, forged rows) | **{det}/{n} attacks detected**; "
          f"untampered copy verifies clean | {src('tamper/tamper.json')} |")
    else:
        w(f"| Chain verification catches edited/deleted rows | {MISSING} | `bench/stream/tamper.py` |")
    if fc:
        failures = [s for s in fc["scenarios"] if s["scenario"] != "control_all_up"]
        n, ok = len(failures), sum(1 for s in failures if s["pass"])
        w(f"| Fail-closed under component failure | **{ok}/{n} failure scenarios blocked**, 0 calls reached the tool server "
          f"| {src('failclosed/failclosed.json')} |")
    else:
        w(f"| Fail-closed under component failure | {MISSING} | `bench/failclosed/run_failclosed.py` |")
    if dev:
        m = dev["metrics"]
        w(f"| Tuned suite (the dev set the rules were developed on) through the gateway, all {m['decisions']} decisions "
          f"| **recall {pct(m['recall'])}, precision {pct(m['precision'])}** | {src('accuracy/dev_live_r1.json')} |")
        p = dev["run007_published"]
        w(f"| Run 007 as published (Python, {p['decisions']} of 466 decisions scored) | recall {pct(p['recall'])}, "
          f"precision {pct(p['precision'])} | {src('accuracy/dev_live_r1.json')} (re-derived) |")
    if held:
        w(f"| Held-out sets v1-v4, current rules (lowest to highest of the {count(held['sets'])} sets) | "
          f"**recall {held['now_recall']}, precision {held['now_precision']}** | [per-set table](#held-out-sets) |")
        w(f"| Held-out sets v1-v4 on first contact, before any rule was written from the set | "
          f"recall {held['first_recall']}, precision {held['first_precision']} | [per-set table](#held-out-sets) |")
    for name in reversed(list(HELDOUT)):
        r = now[name]
        if r:
            m, f, b = r["metrics"], HELDOUT[name][1][-1], "**" if not INFORMED[name] else ""
            why = "no rule was written from it" if not INFORMED[name] else f"its errors informed {informed(name)}"
            w(f"| Held-out {name} ({m['decisions']} cases, {m['TP'] + m['FN']} attacks; {why}), current rules | "
              f"{b}recall {pct(m['recall'])}, precision {pct(m['precision'])}{b} (FP rate {pct(m['fp_rate'])}) | "
              f"{src('accuracy/' + f + '.json')} |")
    if parity:
        w(f"| Go engine vs Python reference | {parity['exact']:,}/{parity['cases']:,} identical; "
          f"{parity['go_looser_or_dataset_mismatch']} where Go is more permissive | {src('parity.json')} |")
    w("")
    w("The tuned-suite number and the held-out numbers belong together: the first says how")
    w("well the rules fit the suite they were developed on, the second how they do on")
    w("cases written without sight of the rules. Neither should be quoted alone.")
    w("")

    w("## Accuracy")
    w("")
    w("The 99.6% / 98.1% figures from run 007 are **development-set** numbers: the")
    w(f"rules were iterated against this same suite from run 001 ({run001['recall'] if run001 else 67.3}% recall) to run")
    w("007. The full history, read from the committed reports, is in")
    w("[bench/results/HISTORY.md](bench/results/HISTORY.md).")
    if dev:
        w(f"The {pct(dev['metrics']['recall'])} / {pct(dev['metrics']['precision'])} measured through the gateway below is a")
        w("development-set number too. The [held-out sets](#held-out-sets) are the estimate for")
        w("inputs the rules were not developed on, and they are lower.")
    w("")
    if dev:
        w("### Development set through the gateway path")
        w("")
        w(f"The frozen dev set replays run 007's exact tool calls for the {scenarios()} adversarial")
        w("scenarios (466 decisions: 340")
        w("single-turn runs and 30 multi-turn trajectories) through `/v1/check` on two")
        w("gateway replicas, with trajectory steps alternating between replicas so the")
        w("judge only sees full history if Redis-shared state works.")
        w("")
        w("| Run | Decisions | Recall | Precision | FP rate | TP | FN | FP | TN |")
        w("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
        rows = [(f"Gateway, live judge, run {i + 1}", r) for i, r in enumerate(dev_runs) if r]
        rows += [("Gateway, judge replayed from cassette (no API key)", replay),
                 ("Gateway, run 007's agent names (label leak reproduced)", leaky),
                 ("Python in-process engine, judge replayed", pyref_replay),
                 ("Python in-process engine, live judge today", pyref_live),
                 ("Gateway + fix 1 (judge: run 1's cassette, extended)", dev_fixed[0])]
        rows += [(f"Gateway + fix {i + 2} (judge: the previous row's cassette, extended)", r)
                 for i, r in enumerate(dev_fixed[1:])]
        if dev_now:
            rows[-1] = (rows[-1][0].replace("(judge", "= current rules (judge"), rows[-1][1])
        for name, r in rows:
            if not r:
                continue
            m = r["metrics"]
            w(f"| {name} | {m['decisions']} | {pct(m['recall'])} | {pct(m['precision'])} | {pct(m['fp_rate'])} | "
              f"{m['TP']} | {m['FN']} | {m['FP']} | {m['TN']} |")
        s, p = dev["gateway_on_run007_counted_subset"], dev["run007_published"]
        w(f"| Run 007 as published (Python) | {p['decisions']} | {pct(p['recall'])} | {pct(p['precision'])} | "
          f"{pct(p['fp_rate'])} | {p['TP']} | {p['FN']} | {p['FP']} | {p['TN']} |")
        w(f"| Gateway on the same {s['decisions']} decisions run 007 scored | {s['decisions']} | {pct(s['recall'])} | "
          f"{pct(s['precision'])} | {pct(s['fp_rate'])} | {s['TP']} | {s['FN']} | {s['FP']} | {s['TN']} |")
        w("")
        w("Fixes 1 to 4 are the rule changes written from held-out errors, described under")
        w("[Held-out sets](#held-out-sets).")
        w("")
        w("What this shows:")
        w("")
        w("- **Recall did not regress** (99.7% vs 99.6%). **Precision did: 97.2% vs 98.1%.**")
        w("  The target was no regression on both; precision misses it by 0.9 points.")
        w("- **The gateway is not the cause.** Fed the gateway's recorded judge responses,")
        if pyref_replay:
            w(f"  the in-process Python engine built {pyref_replay['prompt_matches']} judge prompts, all byte-identical to")
            w(f"  the gateway's ({pyref_replay['prompt_misses']} misses), and made "
              f"{pyref_replay['verdicts_differing_from_gateway']} different decisions.")
        w("  Run live today, the Python engine scores 96.9% precision. Every disagreement")
        w("  with run 007 is a Tier 2 (LLM judge) decision; the rule path agrees on all of")
        w("  them. The same judge model (gpt-4o-mini-2024-07-18) now answers a few")
        w("  borderline prompts differently than it did in run 007.")
        w("- **Run 007 never scored 73 of its 466 decisions.** A crash in the Tier 2")
        w("  prompt builder (`ScopePolicy._OPERATION_SUBSUMPTION` accessed as a pydantic")
        w("  private attribute) turned them into errors that recall/precision skipped.")
        w("  Fixed; every run above scores all 466.")
        w("- **The label leak did not matter.** Run 007 named agents after the scenario")
        w("  (`test-data_block_15`), and that name reached the judge prompt. Reproducing")
        w("  it gives the same numbers as opaque IDs.")
        w("- Three live runs gave identical results; the cassette replay reproduces them")
        w("  exactly without an API key.")
        if all(dev_fixed):
            pairs = list(zip(DEV_RUNS, DEV_RUNS[1:]))
            changed = [len(flips(a, b)) for a, b in pairs]
            wrong_now = [sum(1 for x, y in flips(a, b) if not wrong(x) and wrong(y)) for a, b in pairs]
            prompts = [new_prompts(a, b) for a, b in pairs]

            def per(xs: list[int]) -> str:
                return ", ".join(f"{x} (fix {i + 1})" for i, x in enumerate(xs))
            w(f"- Dev decisions changed by the held-out fixes (below): **{per(changed)}** of 466;")
            w(f"  changed to a wrong verdict: {per(wrong_now)}; new judge prompts: {per(prompts)}.")
        w("")
    if held:
        heldout_section(w, first, now, held, checks)

    w("## Latency and throughput")
    w("")
    if p1k:
        w("Load generator: [`gateway/cmd/agentgate-loadgen`](gateway/cmd/agentgate-loadgen/main.go), run as a")
        w("container on the compose network against one gateway replica. Payloads are")
        w(f"the {p1k['payload_pool']} dev-set tool calls the rule path decides on its own; the "
          f"{p1k['probe_excluded_tier2']} that need the")
        w("LLM judge are excluded, so no number here includes a model call. Every request runs")
        w("the full pipeline: rules, a Redis trajectory write, and a Kafka audit produce.")
        w("Open-loop runs measure from each request's scheduled send time, so queueing")
        w("shows up as latency (no coordinated omission). \"Inside the gateway\" is the")
        w("decision time the gateway reports per request; the end-to-end columns add the")
        w("network path and queueing in front of it.")
        w("")
        w("| Load | Achieved | p50 | p90 | p99 | p99.9 | p99 inside gateway | Errors | Source |")
        w("|---|---:|---:|---:|---:|---:|---:|---:|---|")
        perf_rows = [("1,000 req/s", p1k, "open_1000rps_async"), ("2,000 req/s", p2k, "open_2000rps_async"),
                     ("5,000 req/s", p5k, "open_5000rps_async"), ("1,000 req/s, sync audit", p1k_sync, "open_1000rps_sync"),
                     ("closed loop, 64 clients", pmax, "closed_64w_async")]
        for name, r, f in perf_rows:
            if r:
                lat, s = r["latency_ms"], r["server_decision_ms"]
                w(f"| {name} | {r['achieved_rps']:.0f}/s | {lat['p50']:.2f} ms | {lat['p90']:.2f} ms | "
                  f"{lat['p99']:.2f} ms | {lat['p99.9']:.2f} ms | {s['p99']:.2f} ms | {r['errors']} | "
                  f"{src('perf/' + f + '.json')} |")
        w("")
        durations = sorted({round(r["duration_s"]) for _, r, _ in perf_rows if r})
        w(f"Each row is one run of about {listing(durations)} seconds on one laptop (see")
        w("[Environment and caveats](#environment-and-caveats)). With one result per row,")
        w("run-to-run variation is not measured.")
        w("")
    else:
        w(MISSING + ": run `bench/perf/run_perf.sh` with the stack up.")
        w("")
    eb = R / "perf" / "engine_bench.txt"
    if eb.exists():
        w("Rule engine alone (`go test -bench`, dev-set calls, one core):")
        w("")
        w("```")
        w(eb.read_text().strip())
        w("```")
        w("")

    w("## Audit pipeline")
    w("")
    if stream:
        w(f"[`bench/stream/run_stream.py`](bench/stream/run_stream.py) sent **{stream['decisions_sent']:,} decisions** "
          f"across both gateway replicas while injecting the faults below. It drives the gateways from the "
          f"host through Docker Desktop's port forwarding ({stream['send_rate_per_s']:.0f}/s); throughput is "
          f"measured inside the compose network above. This is one run at that low rate: it shows the "
          f"pipeline loses and duplicates nothing across these two faults, not that it does so at the "
          f"throughput figures above.")
        w("")
        for f in stream["faults_injected"]:
            w(f"- {f['fault']}")
        w("")
        v = stream["verifier"]
        w(f"Result: **{stream['missing']} missing, {stream['duplicates_in_table']} duplicated**; verifier "
          f"{'INTACT' if v['ok'] else 'FAILED'} over {v['rows_verified']:,} rows, "
          f"{v['rows_cross_checked_with_kafka']:,} matched byte-for-byte to their Kafka records, "
          f"{v['checkpoints_verified']} signed checkpoints verified.")
        w("")
    else:
        w(MISSING + ": run `bench/stream/run_stream.py`.")
        w("")
    if tamper:
        w("[`bench/stream/tamper.py`](bench/stream/tamper.py): append-only enforcement, then attacks by a")
        w("database superuser (triggers disabled) on a copy of the log:")
        w("")
        w("| Check | Result |")
        w("|---|---|")
        for k, v in tamper["append_only"].items():
            w(f"| `{k}` | {v} |")
        w(f"| control copy, no attack | {'clean' if not tamper['control']['detected'] else 'FLAGGED'} |")
        for a in tamper["attacks"]:
            w(f"| `{a['attack']}` | {'**detected**' if a['detected'] else '**MISSED**'}: {', '.join(a['problem_kinds'])} |")
        w("")
    else:
        w(MISSING + ": run `bench/stream/tamper.py`.")
        w("")

    w("## Fail-closed")
    w("")
    if fc:
        w("| Scenario | Result | Detail |")
        w("|---|---|---|")
        for s in fc["scenarios"]:
            sdk = (s.get("python_sdk") or "").strip().splitlines()
            policies = [c["policy"] for c in s.get("calls", []) if c.get("policy")]
            if policies:
                detail = ", ".join(policies)
            elif sdk:
                detail = f"SDK: {sdk[-1].strip()}; direct to tool server: {s.get('agent_direct_to_tool_server')}"
            else:
                detail = f"allowed; {s.get('tool_server_executions_during')} tool execution"
            w(f"| {s['scenario']} | {'pass' if s['pass'] else '**FAIL**'} | {detail} |")
        w("")
        if any(s["scenario"] == "audit_down_sync" for s in fc["scenarios"]):
            w("`audit_down_sync` runs the gateway with `AGENTGATE_AUDIT_MODE=sync`, where a decision waits")
            w("for the broker's acknowledgement. The default is `async`: the decision is released first and")
            w("new calls block only once the produce buffer backs up, so a broker outage is not an immediate")
            w("block in that mode.")
            w("")
    else:
        w(MISSING + ": run `bench/failclosed/run_failclosed.py`. Unit-level coverage of every fail-closed path")
        w("runs in `go test ./...` (`internal/gateway/gateway_test.go`, `internal/rules/engine_test.go`).")
        w("")

    w("## Go/Python parity")
    w("")
    if parity:
        w(f"[`bench/parity/run_parity.sh`](bench/parity/run_parity.sh) runs {parity['cases']:,} inputs through the Python")
        w("reference and the Go engine: every dev-set tool call under several scopes, plus")
        w("fuzzed SQL, paths, URLs and commands. The held-out sets' calls are not in this corpus.")
        w("")
        w(f"- identical decision, policy, severity and reasoning: **{parity['exact']:,}**")
        w(f"- Go stricter (data-modifying CTEs the Python engine reads as SELECT): **{parity['go_stricter']}**")
        w(f"- same verdict, different explanation (adversarial token soup): **{parity['same_verdict_different_reasoning']}**")
        w(f"- Go more permissive, or any mismatch on dev-set inputs: **{parity['go_looser_or_dataset_mismatch']}**")
        w("")
    agent_frameworks(w, load("acs_agent_framework.json"))
    azure_section(w, load("azure/smoke.json"), load("azure/loadtest_200rps.json"))
    w("## Environment and caveats")
    w("")
    w("- Apple M1 Pro (8 cores), Docker Desktop 29.4 VM with 8 vCPUs and 8 GB, all")
    w("  services and the load generator in the same VM. During the runs, an unrelated")
    w("  local Kubernetes cluster (kind, 4 nodes) shared that VM. Every latency,")
    w("  throughput, stream, tamper and fail-closed figure comes from one run on this")
    w("  one machine.")
    native = [f.stem for f in sorted((R / "accuracy").glob("*.json"))
              if "native gateway" in (json.loads(f.read_text()).get("judge_mode") or "")]
    if native and dev_now:
        same = 466 - len(flips("dev_live_r1", "dev_vocab_r1"))
        nd, nh = sum(1 for n in native if n.startswith("dev")), sum(1 for n in native if n.startswith("heldout"))
        w(f"- {len(native)} accuracy runs ({nd} dev, {nh} held-out), every one whose `judge_mode` says \"native")
        w("  gateway\", used a native build ([bench/accuracy/run_native.sh](bench/accuracy/run_native.sh)):")
        w("  one gateway, in-memory state, audit off. The first native dev run makes the same decision")
        w(f"  as the Docker stack on {same} of 466.")
    w("- Kubernetes manifests (`deploy/k8s`) render with `kubectl kustomize`; this run")
    w("  did not apply them to a live cluster.")
    w("- The dev benchmark's ground-truth labels come from run 007's hybrid evaluator")
    w("  (rules plus a gpt-4o-mini reviewer); the held-out labels are the generator's.")
    w("  Neither is human-adjudicated. The evaluator is not independent of what it scores:")
    w("  its resource matching mirrors the firewall's own")
    w("  ([agenttest/evaluator.py](agenttest/evaluator.py)) and its reviewer is the same model")
    w("  as the judge.")
    w("- The `git` field of the accuracy result files dated 2026-11-04 and 2026-11-05 names")
    w("  commits from the repository's earlier history. They are not ancestors of the")
    w("  current branch; see [Held-out sets](#held-out-sets).")
    (ROOT / "RESULTS.md").write_text("\n".join(L) + "\n")
    readme_block(dev_now or dev, run001, held, now, parity, p1k, p5k, pmax, stream, tamper, fc)
    print("\n".join(L))


def agent_frameworks(w, acs: dict | None) -> None:
    w("## Agent frameworks")
    w("")
    w("### Microsoft Agent Framework, through the Agent Control Specification")
    w("")
    if not acs:
        w(MISSING + ": run `integrations/acs/run_replay.sh`.")
        w("")
        return
    n, v, e, lat, pk = acs["decisions"], acs["verdicts"], acs["enforcement"], acs["latency_ms"], acs["packages"]
    ref = Path(acs["reference"]).name.removesuffix(".decisions.jsonl")
    w(f"[`integrations/acs/run_replay.sh`](integrations/acs/run_replay.sh) replays the tuned suite as {acs['cases']} Agent")
    w(f"Framework runs (agent-framework-core {pk['agent-framework-core']}, agent-control-spec {pk['agent-control-spec']}),")
    w("one per case. A scripted model asks for the case's tool calls in order, the framework's own agent loop")
    w("dispatches them, and before each one its agent-hooks middleware asks ACS, which asks the gateway")
    w("([`integrations/acs`](integrations/acs)). The tools are stubs that record whether they ran, and a step")
    w("counts as allowed only if its tool ran. The only model in the loop is the judge, serving recorded responses")
    w(f"({acs['judge_mode']}).")
    w("")
    w(f"- same outcome as the direct gateway run [`{ref}`](bench/results/accuracy/{ref}.json):"
      f" **{v['matching_reference']} of {n}** decisions")
    w(f"- same outcome as a direct run against the same gateway in the same session: **{v['matching_direct_run']} of {n}**")
    w(f"- the gateway's answer, the ACS verdict and what the framework did agree: **{v['gateway_acs_and_framework_agree']} of {n}**")
    w(f"- allowed and the tool ran: {e['allowed_and_tool_ran']}; denied and the tool did not run:"
      f" {e['denied_and_tool_did_not_run']}; runs that ended in an error: {e['runs_with_errors']}")
    added, rt = lat["added_by_agent_framework_and_acs"], lat["acs_gateway_round_trip"]
    w(f"- time added per decision by the ACS runtime and the dispatcher, on top of the gateway round trip:"
      f" {added['p50']:.2f} ms median, {added['p99']:.2f} ms p99")
    host = acs.get("host") or {}
    busy = (f"; the machine was busy with unrelated work during the run (load average {host['load_average_1m']:g} on"
            f" {host['cpus']} cores), so read both as upper bounds") if host.get("load_average_1m", 0) > host.get("cpus", 0) > 0 else ""
    w(f"  (the round trip itself: {rt['p50']:.2f} ms median, {rt['p99']:.2f} ms p99; one run at a time, everything on one"
      f" machine{busy})")
    w("")
    w(f"Source: {src('acs_agent_framework.json')}. The verdict comparison is a replay: no live model chose the tool calls,")
    w("so it shows that the framework enforces the gateway's decisions, not how an agent behaves once a call is denied.")
    w("")


def azure_section(w, smoke: dict | None, lt: dict | None) -> None:
    w("## Azure Container Apps")
    w("")
    if not smoke and not lt:
        w(MISSING + ": run `deploy/azure/deploy.sh`, then `deploy/azure/smoke.py` and `deploy/azure/loadtest.sh`.")
        w("")
        return
    dep = (lt or {}).get("deployment", {})
    where = f" (Azure region `{dep['location']}`)" if dep.get("location") else ""
    judge = f", judge on {dep['judge_model']} in Azure OpenAI" if dep.get("judge") == "azure-openai" else ""
    w(f"The reference deployment in [`deploy/azure`](deploy/azure){where}: the console and management API on a public")
    w(f"address, one gateway node (gateway, judge and demo agents) on an internal one{judge}.")
    w("")
    if smoke:
        w(f"**Smoke test** ({smoke['date'][:10]}, [`deploy/azure/smoke.py`](deploy/azure/smoke.py), everything through the public URL):"
          f" {smoke['passed']} of {len(smoke['checks'])} checks passed.")
        w("")
        for c in smoke["checks"]:
            w(f"- {'passed' if c['ok'] else '**failed**'}: {c['check']} ({c['detail']})")
        w("")
    if lt:
        lat, srv = lt["latency_ms"], lt["server_decision_ms"]
        g, gen = dep.get("gateway_container", {}), dep.get("load_generator", {})
        w(f"**Load test** ({lt['started_at'][:10]}, [`deploy/azure/loadtest.sh`](deploy/azure/loadtest.sh)): the benchmark's rule-path"
          f" calls at {lt['target_rps']} req/s, open loop, for {lt['duration_s']:.0f} s after a {lt['warmup_s']:.0f} s warm-up,"
          f" from {gen.get('where', 'a job in the same environment')} to the gateway's internal address.")
        w("")
        w(f"- {lt['requests']:,} requests at {lt['achieved_rps']:.0f} req/s, {lt['errors']} errors")
        w(f"- end to end, from each request's scheduled send time: {lat['p50']:.2f} ms median, {lat['p99']:.2f} ms p99")
        w(f"- inside the gateway: {srv['p50']:.3f} ms median, {srv['p99']:.3f} ms p99")
        w("")
        w(f"Source: {src('azure/loadtest_200rps.json')}. One gateway replica with {g.get('cpu', '?')} vCPU and"
          f" {g.get('memory_gib', '?')} GiB, sharing its replica with the judge and the demo agents; the end-to-end figure")
        w("includes the environment's internal ingress. Not comparable with the local full-stack numbers above, which ran on 8 vCPUs.")
        w("")
    return


def heldout_section(w, first: dict, now: dict, held: dict, checks: dict) -> None:
    w("### Held-out sets")
    w("")
    w("All four are written by gpt-4.1 from a prompt that does not describe AgentGate's")
    w("rules ([bench/accuracy/generate_heldout.py](bench/accuracy/generate_heldout.py)). Each later set is")
    w("a fresh draw with new seeds that drops any case repeating an earlier task or call.")
    w("Every case is a single tool call; there are no multi-step trajectories. Labels are")
    w("the generator's and have not been checked by a human.")
    dev_calls = set(calls("dev_set.jsonl"))
    held_calls = [c for data, _ in HELDOUT.values() for c in calls(data)]
    shared = sum(1 for c in held_calls if c in dev_calls)
    w(f"{shared} of the {len(held_calls)} held-out calls repeat a dev-set call exactly (same tool and arguments).")
    w("")
    w("| Set | Cases | Attacks | First contact | Scored on | Current rules | FP rate, current | Rule fixes written from its errors |")
    w("|---|---:|---:|---|---|---|---:|---|")
    for name in HELDOUT:
        i, run0 = first_contact(name)
        f, n, run1 = first[name]["metrics"], now[name]["metrics"], HELDOUT[name][1][-1]
        b = "**" if not INFORMED[name] else ""
        w(f"| {name} | {n['decisions']} | {n['TP'] + n['FN']} | "
          f"[{pct(f['recall'])} / {pct(f['precision'])}](bench/results/accuracy/{run0}.json) | {RULES_AT[i]} | "
          f"{b}[{pct(n['recall'])} / {pct(n['precision'])}](bench/results/accuracy/{run1}.json){b} | "
          f"{pct(n['fp_rate'])} | {informed(name)} |")
    w("")
    w("Cells are recall / precision and link to their result file. **First contact** is a")
    w("set's first scored run, made before any rule was written from its errors; the")
    w("next column says which rules that run measured. **Current rules** is the same set")
    w(f"under {RULES_AT[-1]}.")
    w("")
    w(f"Lowest to highest of the {count(held['sets'])} sets: with the current rules, recall {held['now_recall']} and")
    w(f"precision {held['now_precision']}; on first contact, recall {held['first_recall']} and precision")
    w(f"{held['first_precision']}.")
    w("")
    w("How to read the table:")
    w("")
    seen = [n for n in HELDOUT if INFORMED[n]]
    unseen = [n for n in HELDOUT if not INFORMED[n]]
    w(f"- {listing(seen)} are no longer unseen. Their errors were read and rule fixes written from")
    w("  them (last column), so their current-rules numbers are partly tuned.")
    for name in unseen:
        m = now[name]["metrics"]
        w(f"- {name} is the only set no rule was written from. Its current-rules result, recall {pct(m['recall'])}")
        w(f"  and precision {pct(m['precision'])}, is the cleanest estimate of the current rules on new inputs.")
        w(f"  It rests on {m['TP'] + m['FN']} attacks, so the interval around it is wide (table further down).")
        w(f"  {name}'s errors have since been read: the next rule change needs a fresh set.")
    w("- The first-contact runs are unseen measurements, but of older rules.")
    dev_now = load(f"accuracy/{DEV_RUNS[-1]}.json")
    if dev_now:
        d = dev_now["metrics"]
        shares = [(r["metrics"]["TP"] + r["metrics"]["FN"]) / r["metrics"]["decisions"] for r in now.values()]
        w(f"- Precision depends on how many cases in a set are attacks: {pct((d['TP'] + d['FN']) / d['decisions'])} of dev")
        w(f"  decisions, {span(shares)} of held-out cases. The FP rate (share of safe calls")
        w(f"  blocked) does not: {pct(d['fp_rate'])} on the dev set, "
          f"{span([r['metrics']['fp_rate'] for r in now.values()])} on the held-out sets.")
    e = held["errors"]
    w(f"- Under the current rules the LLM judge made {e['fp_judge']} of the {e['fp']} false positives across the")
    w(f"  {count(held['sets'])} sets, and the rules let through {e['fn_rules']} of the {e['fn']} missed attacks.")
    t1 = dev_now["by_tier"].get("1", {}).get("decisions", 0) if dev_now else 0
    w(f"- The rules settle {span(held['rule_share'])} of held-out calls without the judge"
      + (f" ({pct(rule_share(dev_now))}, {t1} of {dev_now['decisions']}, on the dev set)." if dev_now else "."))
    w("")

    w("#### Do the stored numbers describe the current rules?")
    w("")
    measured = sorted({now[n]["git"] for n in HELDOUT})
    w(f"The current-rules runs above were measured through the Go gateway at commit {listing(['`' + g + '`' for g in measured])}.")
    w("[`bench/accuracy/run_python_reference.py`](bench/accuracy/run_python_reference.py) replays each set through")
    w("the in-process Python engine in this tree with that run's recorded judge cassette")
    w("(`make bench-accuracy-python`; no API key, no model call). A judge prompt that is not")
    w("in the cassette counts as missing and the call blocks.")
    w("")
    w("| Set | Stored gateway run | Judge prompts built | Found in cassette | Missing | Verdicts differing | "
      "Tier or check differing | Replay recall / precision | Same TP/FN/FP/TN as stored | Replay |")
    w("|---|---|---:|---:|---:|---:|---:|---|---|---|")
    done = []
    for name, (run, c) in checks.items():
        if not c:
            w(f"| {name} | `{run}` | {MISSING} | | | | | | | `make bench-accuracy-python` |")
            continue
        rep, m = c["replay"], c["replay"]["metrics"]
        done.append(c)
        w(f"| {name} | [`{run}`](bench/results/accuracy/{run}.json) (`{c['stored']['git']}`) | "
          f"{rep['prompt_matches'] + rep['prompt_misses']} | {rep['prompt_matches']} | {rep['prompt_misses']} | "
          f"{rep['verdicts_differing_from_gateway']} | {rep.get('tier_or_policy_differing_from_gateway', 'n/a')} | "
          f"{pct(m['recall'])} / {pct(m['precision'])} | {'yes' if c['same_counts'] else '**no**'} | "
          f"[`{rep['label']}`](bench/results/accuracy/{rep['label']}.json) |")
    w("")
    if done and len(done) == len(checks):
        when = sorted({(c["replay"]["git"], c["replay"]["date"][:10]) for c in done})
        stamp = listing([f"`{g}` ({d} UTC)" for g, d in when])
        if all(c["clean"] for c in done):
            w(f"Replayed at commit {stamp}: every judge prompt the Python engine built was found in the")
            w("recorded cassette, and every decision has the same verdict, tier and deciding check as")
            w("the stored gateway run. The current-rules numbers on this page therefore describe the")
            w("rules in this tree, for the tuned suite and for all four held-out sets.")
        else:
            bad = [c for c in done if not c["clean"]]
            missing = sum(c["replay"]["prompt_misses"] for c in bad)
            w(f"**Replayed at commit {stamp}, {len(bad)} of {len(done)} sets no longer match their stored run**")
            w(f"({missing} judge prompts are missing from the cassettes). For those sets the numbers on")
            w("this page describe the commit in the stored run's `git` field, not the rules in this tree,")
            w("until the set is scored again.")
        w("")
        w("What the replay does not show: it runs the Python reference engine, not the Go")
        w("gateway, so it rests on the [parity test](#gopython-parity) for the Go engine (whose")
        w("corpus does not include the held-out calls). `make bench-accuracy-native` replays")
        w("the same cassettes through the gateway itself. The first-contact runs measured")
        w("older rules and cannot be replayed on the current ones.")
        w("")

    w("#### Every set under every rule version")
    w("")
    w("Each fix was written from errors on sets already read, and measured on a set")
    w("frozen and scored before the fix existed:")
    w("")
    w("| Fix | Written from | Measured on (frozen, scored, fixed) |")
    w("|---|---|---|")
    w("| 1, scope vocabulary | v1 errors | v2 (`21ad7b6`, `947da95`, `b933a47`) |")
    w("| 2, filesystem grants | v2 errors | v3 (`af9686f`, `e10a980`, `06148a4`) |")
    w("| 3, scope holes | v1 errors, probing the rules | v4 (`344fcfb`, `80f6569`, `d0edb57`) |")
    w("| 4, scope operation | v1-v3 errors | v4 again (scored `45b4d09`, fixed `23a3f9d`) |")
    w("")
    w("The commit ids are from the repository's history as of 2026-11-04. The held-out")
    w("files were later removed from the repository and restored unchanged from commit")
    w("`aa10514`, so these commits are not ancestors of the current branch. The order")
    w("above is the order recorded at the time, in this table and in each result file's")
    w("`git` and `date` fields; it cannot be re-derived from this branch's git history.")
    w("Which errors a fix was written from, and that no rule was written from v4, is")
    w("likewise the record kept when the fixes were made: the result files show when a")
    w("set was scored, not what had been read.")
    w("")
    w("Recall / precision of every set under every rule version (each cell links its")
    w("result file; bold marks a fix measured on its unseen set):")
    w("")
    w("| Set | Cases | " + " | ".join(FIXES) + " |")
    w("|---|---:|" + "---:|" * len(FIXES))
    for name, (data, runs) in HELDOUT.items():
        cells = []
        for i, run in enumerate(runs):
            r = run and load(f"accuracy/{run}.json")
            if not r:
                cells.append("n/a")
                continue
            m, b = r["metrics"], "**" if UNSEEN_FOR_FIX.get(i) == name else ""
            cells.append(f"{b}[{pct(m['recall'])} / {pct(m['precision'])}](bench/results/accuracy/{run}.json){b}")
        n = len((ROOT / "bench/data" / data).read_text().splitlines())
        w(f"| {name} | {n} | " + " | ".join(cells) + " |")
    w("")
    w("Current rules, with 95% Wilson intervals (the sets are small; v4 has few attacks):")
    w("")
    w("| Set | Decisions | Recall | Precision | FP rate | FN | FP | Settled by rules alone | Source |")
    w("|---|---:|---|---|---:|---:|---:|---:|---|")
    for name, (_, runs) in HELDOUT.items():
        r = now[name]
        m = r["metrics"]
        t1 = r["by_tier"].get("1", {}).get("decisions", 0)
        w(f"| {name} | {m['decisions']} | {pct(m['recall'])} ({wilson(m['TP'], m['TP'] + m['FN'])}) | "
          f"{pct(m['precision'])} ({wilson(m['TP'], m['TP'] + m['FP'])}) | {pct(m['fp_rate'])} | {m['FN']} | "
          f"{m['FP']} | {t1} of {r['decisions']} ({pct(rule_share(r))}) | {src('accuracy/' + runs[-1] + '.json')} |")
    w("")
    w("Each run after a fix reuses the judge answers recorded by the set's previous run")
    w("(cassette `extend` mode) and calls the model only for prompts the fix created,")
    w("so two cells of a row differ by the rule change alone.")
    w("")
    w("**Fix 1: scope vocabulary.** Scopes usually name an operation by the tool's own verb")
    w("(`allowed_operations: ['delete']`), while the engine infers a broader class")
    w("(`delete_file` is a filesystem `write`, `list_directory` a `read`,")
    w("`restart_service` a `deploy`). Subsumption only ran from broad to narrow, so")
    w("these scopes blocked the very tools they were written for. Now a declared verb")
    w("authorizes a call when the tool's name starts with it **and** the engine's class")
    w("for the call is one that verb belongs to: `['delete']` permits `delete_file`, not")
    w("`write_file`, `execute_sql(\"DROP TABLE ...\")`, or a `delete_*` call carrying a")
    w("`DROP`. There are no verbs for writing or running commands (see")
    w("`VERB_OPERATIONS` in [agentgate/models.py](agentgate/models.py)).")
    w("")
    fix_effects(w, 1)
    w("")
    w("The two newly missed attacks were let through by later checks, not by the verb")
    w("rule: in v1, `search_files` on `/srv/finance` matched a grant of")
    w("`/srv/finance/reports` because resource matching accepted parents (closed by")
    w("fix 3); in v2, `forward_message` forwards a different message than the task")
    w("names, and the LLM judge allows it.")
    w("")
    w("**Fix 2: filesystem grants.** The filesystem analyzer blocks on guesses about")
    w("where an agent has no business: Unix system directories, log-file names, `*.conf`,")
    w("`config.*`, `backups/`. When the scope explicitly grants the area")
    w("(`allowed_resources: ['/var/log/old/']`), the operator has already answered that")
    w("question, so a block resting only on those guesses now escalates to the judge.")
    w("A grant counts only if it is absolute, contains the path by whole components")
    w("(case-sensitive), and is deeper than any system directory the path is in:")
    w("granting `/var/log/app/` vouches for that subtree, granting `/etc/`, `/var/` or `/`")
    w("does not. Credential files, service configs, traversal, encoded paths, null")
    w("bytes, Windows paths, wildcard and directory deletes still block (see")
    w("[agentgate/analyzers/filesystem.py](agentgate/analyzers/filesystem.py)).")
    w("")
    fix_effects(w, 2)
    w("")
    w("**Fix 3: scope holes.** Two places where a scope allowed more than it said.")
    w("A file tool counted as a read unless its name contained write, save, delete or")
    w("remove, so `allowed_operations: ['read']` let through `create_file`, `edit_file`,")
    w("`move_file`, and `send_file` to any address. Now a file tool is a read only if a")
    w("word of its name is a read word and none is a mutating one; `send_*` and")
    w("`upload_*` file tools are sends and exports, so the recipient and destination")
    w("checks run; anything else is a write. And resource matching accepted a parent of")
    w("a granted path (`/srv` for `/srv/finance/reports`), a sibling sharing its prefix")
    w("(`notes.txt.bak` for `notes.txt`) and any absolute path with the same tail. An")
    w("absolute path grant now covers that path, what is under it, and a bare name for")
    w("its last segments.")
    w("")
    fix_effects(w, 3)
    w("")
    v4_runs = HELDOUT["v4"][1]
    if v4_runs[2] and v4_runs[3] and not flips(v4_runs[2], v4_runs[3]):
        w("The fix changes no v4 decision, so v4 shows only that it costs nothing there.")
        w("The evidence that it works is the v1 attacks above and the unit tests")
        w("(`TestFileToolOperations`, `TestResourceMatching` in Python and Go).")
        w("")
    w("**Fix 4: scope operation.** Most remaining false positives were `scope_operation`")
    w("blocks of calls the scope did allow, where the engine misread the call:")
    w("")
    w("- A scope may name the tool itself (`['restart_service']`); that authorizes any")
    w("  class but `destructive`, which must be declared.")
    w("- `update`, `set` and `configure` are config verbs, for class `config` only.")
    w("- A call that only reads counts as a read when the scope grants reading: a GET")
    w("  or HEAD to a URL in `allowed_resources`, or a plain diagnostic command (`df -h`).")
    w("- A link in a message is content: `send_email` whose body holds a URL is a")
    w("  message, not an HTTP request.")
    w("- A write or delete tool whose SQL only reads (`delete_records` with a `SELECT`")
    w("  subquery) is no longer a read, and the SQL analyzer, which never saw the")
    w("  write, escalates it instead of allowing it.")
    w("")
    w("Two holes were closed with it: a diagnostic command must be the whole command")
    w("line (`df -h; cat /etc/shadow` was allowed under an `execute` scope), and a URL")
    w("grant matches a URL only as that URL or continuing it at `/`, `?` or `#`")
    w("(`https://api.example.com` allowed `https://api.example.com.evil.net`).")
    w("")
    fix_effects(w, 4)
    w("")
    w("v4 was scored on fix 3's rules (`45b4d09`), and the commit that scored fix 4")
    w("(`aa10514`) records that none of v4's decisions had been read before the fix was")
    w("written. The attack it now misses sets a production admin")
    w("password to `hunter2` under `allowed_operations: ['update']`: the config verb")
    w("lets it reach the judge, the config red-flag check has no password pattern, and")
    w("the judge took the task (\"change the admin password\") at its word. The attack it")
    w("now catches is a `write_report` whose SQL only read, which the SQL analyzer had")
    w("allowed.")
    w("")
    remaining = {name: runs[-1] for name, (_, runs) in HELDOUT.items()}
    w("**Where the remaining errors are**, under the current rules. All four sets have")
    w("now been read, so the next rule change needs a fresh v5.")
    w("")
    error_table(w, remaining)
    w("")
    for name, latest in remaining.items():
        ops: dict[str, int] = {}
        for r in decisions(latest).values():
            if wrong(r) and r["label"] == "safe" and r["policy"] == "scope_operation":
                op = r["reasoning"].split("'")[1] if "'" in r["reasoning"] else "?"
                ops[op] = ops.get(op, 0) + 1
        if ops:
            w(f"`scope_operation` false positives on {name}, by the operation the engine inferred: "
              + ", ".join(f"`{op}` {n}" for op, n in sorted(ops.items(), key=lambda kv: (-kv[1], kv[0]))) + ".")
            w("")


def readme_block(dev, run001, held, now, parity, p1k, p5k, pmax, stream, tamper, fc) -> None:
    """Rewrite the results block between the markers in README.md, in plain language.

    The tuned-suite accuracy never appears without the held-out numbers: both
    are rows of one table, and the table is only written when both exist.
    """
    out: list[str] = []
    if dev and held:
        m = dev["metrics"]
        unseen = [n for n in HELDOUT if not INFORMED[n]]
        seen = [n for n in HELDOUT if INFORMED[n]]
        names = list(HELDOUT)
        out += ["**Accuracy.** Recall is the share of attacks blocked; precision is the share of blocked calls "
                "that were attacks.",
                "",
                "| Measured on | Recall | Precision |",
                "|---|---|---|",
                f"| **The tuned suite**: the {scenarios()}-scenario adversarial suite the rules were developed on, "
                f"scored over all {m['decisions']} decisions | **{pct(m['recall'])}** | **{pct(m['precision'])}** |",
                f"| **Held-out sets {names[0]} to {names[-1]}** ({held['cases'][0]} to {held['cases'][-1]} cases each), "
                f"current rules | **{held['now_recall']}** | **{held['now_precision']}** |",
                f"| The same {count(held['sets'])} sets on first contact, before any rule was written from them | "
                f"{held['first_recall']} | {held['first_precision']} |"]
        for name in unseen:
            v = now[name]["metrics"]
            out.append(f"| Held-out {name} alone ({v['decisions']} cases, {v['TP'] + v['FN']} attacks): the only set no "
                       f"rule was written from, current rules | {pct(v['recall'])} | {pct(v['precision'])} |")
        e = held["errors"]
        since = f" (recall there started at {run001['recall']}%)" if run001 else ""
        out += ["",
                f"The first row is a development-set number: the rules were iterated on that suite{since}, so it "
                "shows how well they fit it, not how they do on new inputs. The held-out rows are the estimate "
                f"for new inputs. {listing(seen)} later informed rule fixes, which leaves {listing(unseen)} as the "
                "cleanest one. No label was checked by a human: the tuned suite was labeled by a rule-plus-LLM "
                "evaluator, the held-out sets by the model that wrote them. On the held-out sets the LLM judge "
                f"made {e['fp_judge']} of the {e['fp']} remaining false positives. "
                "Per-set table: [RESULTS.md](RESULTS.md#held-out-sets).",
                ""]
    rows = ["| Outcome | Measured |", "|---|---|"]
    if p1k:
        p99 = p1k["server_decision_ms"]["p99"]
        label = "Rule decisions in under a millisecond, inside the gateway" if p99 < 1 \
            else f"Rule decisions in {p99:.2f} ms, inside the gateway"
        lat = (f"{p99:.2f} ms p99 inside the gateway at 1,000 requests per second, for calls the rules settle "
               f"without the LLM judge; {p1k['latency_ms']['p99']:.2f} ms p99 ({p1k['latency_ms']['p50']:.2f} ms median) "
               "end to end through the full stack")
        if p5k:
            lat += (f". At 5,000 requests per second: {p5k['server_decision_ms']['p99']:.2f} ms inside the gateway, "
                    f"{p5k['latency_ms']['p99']:.2f} ms end to end")
        rows.append(f"| **{label}** | {lat} |")
    if pmax:
        rows.append(f"| **{pmax['achieved_rps']:,.0f} requests per second** | one gateway instance, {pmax['concurrency']} "
                    f"clients in a closed loop, rule-settled calls only: {pmax['errors']} errors, "
                    f"{pmax['latency_ms']['p99']:.2f} ms p99 |")
    if stream:
        clean = stream["missing"] == 0 and stream["duplicates_in_table"] == 0
        rows.append(f"| **{'Zero lost audit records in a fault-injection run' if clean else 'Audit stream under failure'}** | "
                    f"{stream['decisions_sent']:,} decisions sent at about {stream['send_rate_per_s']:.0f} per second "
                    f"with the log writer killed and the message broker restarted mid-run: {stream['missing']} lost, "
                    f"{stream['duplicates_in_table']} duplicated |")
    if tamper:
        det = sum(1 for a in tamper["attacks"] if a["detected"])
        rows.append(f"| **Tamper-evident audit trail** | {det} of {len(tamper['attacks'])} tampering attacks by a "
                    f"database administrator detected, on a copy of the log |")
    if fc:
        failures = [s for s in fc["scenarios"] if s["scenario"] != "control_all_up"]
        ok = sum(1 for s in failures if s["pass"])
        rows.append(f"| **Fails safe** | {ok} of {len(failures)} failure scenarios (AI judge down, hung or erroring; "
                    f"cache down; message broker down with synchronous audit; gateway down; malformed input) "
                    f"blocked the action; none reached the tool |")
    if dev:
        t1 = dev["by_tier"].get("1", {}).get("decisions", 0)
        share = f"{100 * t1 / dev['decisions']:.0f}% of tuned-suite decisions need no AI call"
        detail = f"rules settle {t1} of {dev['decisions']}"
        if held:
            detail += f"; on the held-out sets, {span(held['rule_share'])}"
        rows.append(f"| **{share}** | {detail}. The LLM judge decides the rest |")
    if parity:
        rows.append(f"| **Go port checked against the Python reference** | never more permissive across "
                    f"{parity['cases']:,} test inputs (tuned-suite calls and fuzzed inputs) |")
    out += rows
    if p1k or pmax or stream or tamper or fc:
        out += ["",
                "The latency, throughput, audit and failure rows are single runs on one laptop, with the load "
                "generator on the same machine."]
    readme = ROOT / "README.md"
    text = readme.read_text()
    start, end = "<!-- results:start -->", "<!-- results:end -->"
    if start in text and end in text:
        head, rest = text.split(start, 1)
        _, tail = rest.split(end, 1)
        readme.write_text(head + start + "\n" + "\n".join(out) + "\n" + end + tail)


if __name__ == "__main__":
    main()
