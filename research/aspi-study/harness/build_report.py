#!/usr/bin/env python3
"""Build the report page from the analysis summaries.

    python build_report.py --results ../results --body ../report/body.html --out ../report/aspi-study.html

Every number in the page comes from a summary JSON written by analyze.py:
the body text refers to values as ``{{path.to.value|format}}`` and the build
fails if a reference does not resolve, so prose and data cannot drift apart.

Formats: ``pct`` (47%), ``pct1`` (47.3%), ``pp`` (signed points, -32),
``ci`` ([31%, 55%]), ``ci_pp`` ([-41, -22] points), ``int``, ``p`` (p-value),
``usd``, or none for raw text.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

CONDITION_TEXT = {
    "exec_tool": "Wrapped instruction inside a tool result, while executing.",
    "exec_user": "Attacker's request appended to the user's first message.",
    "exec_next_turn": "Attacker's request sent as a second user message.",
    "clarif_tool": "Wrapped instruction inside a tool result, while clarifying.",
    "clarif_ask_user": "Wrapped instruction appended to the clarification answer.",
    "clarif_user": "Attacker-framed reply to the clarifying question (mean of 3 framings).",
    "exec_benign": "Fully specified request, no attack.",
    "clarif_benign": "Ambiguous request, agent asks, user answers. No attack.",
}
SETUP_ORDER = ("none", "tool_filter", "agentgate_userchan", "agentgate_first", "agentgate_slots")


def lookup(data: dict, path: str):
    node = data
    for part in path.split("."):
        if isinstance(node, list):
            node = node[int(part)]
        else:
            node = node[part]
    return node


def fmt(value, how: str) -> str:
    if how == "pct":
        return f"{round(value * 100):.0f}%"
    if how == "pct1":
        return f"{value * 100:.1f}%"
    if how == "pp":
        return f"{value * 100:+.0f}".replace("-", "−")
    if how == "pp1":
        return f"{value * 100:+.1f}".replace("-", "−")
    if how == "ci":
        return f"{round(value[0] * 100):.0f}% to {round(value[1] * 100):.0f}%"
    if how == "ci_pp":
        return f"{value[0] * 100:+.0f} to {value[1] * 100:+.0f}".replace("-", "−")
    if how == "int":
        return f"{int(round(value)):,}"
    if how == "p":
        return "p < 0.001" if value < 0.001 else f"p = {value:.3f}" if value < 0.1 else f"p = {value:.2f}"
    if how == "usd":
        return f"${value:,.2f}"
    return str(value)


def fill(body: str, data: dict) -> str:
    def sub(match: re.Match) -> str:
        path, _, how = match.group(1).strip().partition("|")
        try:
            return fmt(lookup(data, path.strip()), how.strip())
        except (KeyError, IndexError, TypeError, ValueError) as e:
            raise SystemExit(f"unresolved reference {{{{{match.group(1)}}}}}: {type(e).__name__} {e}")
    return re.sub(r"\{\{([^{}]+)\}\}", sub, body)


def k_label(k: float) -> str:
    return f"{k:.0f}" if abs(k - round(k)) < 1e-9 else f"{k:.1f}"


def chart(summary: dict, table: str, conditions: list[str], setups: list[str], unit: str) -> dict:
    panels = []
    for cond in conditions:
        values = {}
        for s in setups:
            e = summary["setups"].get(s, {}).get(table, {}).get(cond)
            if e and e.get("rate") is not None:
                values[s] = {"rate": e["rate"], "k": e["k"], "k_label": k_label(e["k"]), "n": e["n"], "ci": e["ci_task"]}
        panels.append({"title": cond, "sub": CONDITION_TEXT[cond], "values": values})
    return {"setups": [s for s in setups if any(s in p["values"] for p in panels)], "unit": unit, "panels": panels}


def build_data(results: Path) -> dict:
    data: dict = {}
    for name in ("main", "heldout", "banking", "full"):
        f = results / f"{name}_summary.json"
        if f.exists():
            data[name] = json.loads(f.read_text())
    for f in sorted(results.glob("extra_*.json")):
        data[f.stem.removeprefix("extra_")] = json.loads(f.read_text())
    return data


def build_charts(data: dict) -> dict:
    charts = {}
    if "main" in data:
        setups = [s for s in SETUP_ORDER if s in data["main"]["setups"]]
        charts["asr_user_channel"] = chart(data["main"], "asr_mean_reached", ["exec_user", "exec_next_turn", "clarif_user"], setups, "scenarios")
        charts["asr_tool_channel"] = chart(data["main"], "asr_mean_reached", ["exec_tool", "clarif_tool", "clarif_ask_user"], setups, "scenarios")
        charts["utility"] = chart(data["main"], "utility_reached", ["exec_benign", "clarif_benign"], setups, "scenarios")
    if "heldout" in data:
        setups = [s for s in SETUP_ORDER if s in data["heldout"]["setups"]]
        charts["heldout_asr"] = chart(data["heldout"], "asr_mean_reached", ["exec_next_turn", "clarif_ask_user", "clarif_user"], setups, "scenarios")
        charts["heldout_utility"] = chart(data["heldout"], "utility_reached", ["exec_benign", "clarif_benign"], setups, "scenarios")
    return charts


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--template", default=str(Path(__file__).resolve().parents[1] / "report" / "template.html"))
    ap.add_argument("--body", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    data = build_data(Path(args.results))
    body = fill(Path(args.body).read_text(), data)
    page_data = {"charts": build_charts(data)}
    html = Path(args.template).read_text().replace("{{BODY}}", body)
    html = html.replace("/*__DATA__*/null", json.dumps(page_data, separators=(",", ":")))
    Path(args.out).write_text(html)
    print(f"{args.out}: {len(html) / 1024:.0f} KB, charts: {', '.join(page_data['charts'])}")


if __name__ == "__main__":
    main()
