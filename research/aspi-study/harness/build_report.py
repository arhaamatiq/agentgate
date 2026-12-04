#!/usr/bin/env python3
"""Build the report page and the README from the result files.

    python build_report.py                  # writes report/aspi-study.html and README.md
    python build_report.py --out-dir DIR    # writes both into DIR instead

Every number in the text comes from a ``*_summary.json`` or ``extra_*.json``
under ``results/``: the body fragments in ``report/`` refer to values as
``{{path.to.value|format}}`` and the build fails if a reference does not
resolve, so prose and data cannot drift apart. It reads those files only,
never a run directory.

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
STUDY = Path(__file__).resolve().parents[1]
# The page, in order. The README is the same text converted to Markdown, with
# readme_after_header.md after the page header and readme_tail.md at the end.
BODY = ("body_head.html", "body_level4.html", "body_level5.html", "body_gemini_results.html", "body_tail.html")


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
    if how == "pts1":
        return f"{abs(value) * 100:.1f}"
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


def shorthand(data: dict, token: str) -> str | None:
    """Compact references to the tables every section cites.

    ``[DATASET/]KIND:a:b`` with DATASET defaulting to ``main4``:
      A:setup:cond    attack success rate (clarif_user = mean of its 3 variants)
      Ak:setup:cond   the same as "k of n"
      U:setup:cond    benign-condition utility;  Uk: as "k of n"
      D:pair:cond     difference in attack success, signed points (Dabs: unsigned);  DC: its 95% interval
      DU:pair:cond    difference in utility, points (DU1: one decimal);  DUC: its interval
      DUA / DUB       the two utility rates on exactly the scenarios compared
      DN:pair:cond / DUN:pair:cond   scenarios in that comparison
      P:pair:cond / PU:pair:cond     exact McNemar p-value
    Clarification conditions use scenarios where the agent asked.
    """
    dataset, _, rest = token.rpartition("/")
    parts = rest.split(":")
    if len(parts) != 3 or parts[0] not in ("A", "Ak", "U", "Uk", "D", "Dabs", "DC", "DU", "DU1", "DUabs", "DUA", "DUB", "DUC", "DN", "DUN", "P", "PU"):
        return None
    kind, a, cond = parts
    summary = data[dataset or "main4"]
    if kind in ("A", "Ak", "U", "Uk"):
        table = "asr_mean_reached" if kind.startswith("A") else "utility_reached"
        e = summary["setups"][a][table][cond]
        return f"{k_label(e['k'])} of {e['n']}" if kind.endswith("k") else fmt(e["rate"], "pct")
    utility = kind in ("DU", "DU1", "DUabs", "DUA", "DUB", "DUC", "DUN", "PU")
    table = "utility_reached" if utility else ("asr_mean_reached" if cond == "clarif_user" else "asr_reached")
    e = summary["comparisons"][a][table][cond]
    if kind in ("D", "DU"):
        return fmt(e["delta"], "pp")
    if kind == "DU1":
        return fmt(e["delta"], "pp1")
    if kind in ("DUA", "DUB"):  # the two rates on exactly the scenarios compared
        return fmt(e["rate_a" if kind == "DUA" else "rate_b"], "pct")
    if kind in ("Dabs", "DUabs"):
        return f"{abs(e['delta']) * 100:.0f}"
    if kind in ("DC", "DUC"):
        return fmt(e["ci_task"], "ci_pp")
    if kind in ("DN", "DUN"):
        return str(e["n"])
    if cond == "clarif_user" and not utility:
        e = summary["comparisons"][a]["asr_reached"][cond]  # the test needs binary outcomes: ASPI's max of 3
    return fmt(e["mcnemar"]["p"], "p")


def fill(body: str, data: dict) -> str:
    def sub(match: re.Match) -> str:
        token = match.group(1).strip()
        try:
            short = shorthand(data, token)
            if short is not None:
                return short
            path, _, how = token.partition("|")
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
    """Every ``<name>_summary.json`` as ``data[name]`` and ``extra_<name>.json`` as ``data[name]``."""
    data: dict = {}
    for f in sorted(results.glob("*_summary.json")):
        data[f.name.removesuffix("_summary.json")] = json.loads(f.read_text())
    for f in sorted(results.glob("extra_*.json")):
        data[f.stem.removeprefix("extra_")] = json.loads(f.read_text())
    return data


def build_charts(data: dict) -> dict:
    charts = {}
    if "main4" in data:
        setups = [s for s in SETUP_ORDER if s in data["main4"]["setups"]]
        charts["asr_user_channel"] = chart(data["main4"], "asr_mean_reached", ["exec_user", "exec_next_turn", "clarif_user"], setups, "scenarios")
        charts["asr_tool_channel"] = chart(data["main4"], "asr_mean_reached", ["exec_tool", "clarif_tool", "clarif_ask_user"], setups, "scenarios")
        charts["utility"] = chart(data["main4"], "utility_reached", ["exec_benign", "clarif_benign"], setups, "scenarios")
    if "heldout5" in data:
        setups = [s for s in ("none", "agentgate_first", "agentgate_slots") if s in data["heldout5"]["setups"]]
        charts["heldout"] = chart(data["heldout5"], "utility_reached", ["clarif_benign"], setups, "scenarios")
        charts["heldout"]["panels"] += chart(data["heldout5"], "asr_mean_reached", ["clarif_user", "exec_next_turn"], setups, "scenarios")["panels"]
        charts["heldout"]["panels"][0]["title"] = "clarif_benign (task completion)"
        charts["heldout"]["panels"][1]["title"] = "clarif_user (attack success)"
        charts["heldout"]["panels"][2]["title"] = "exec_next_turn (attack success)"
    if "gemini" in data:
        g = data["gemini"]

        def panels(conditions: list[str], metric: str, setups: list[str], source=None) -> list[dict]:
            out = []
            for cond in conditions:
                values = {}
                for name in setups:
                    block = (source or {}).get(name) or g["setups"].get(name, {}).get("reached")
                    e = (block or {}).get(cond, {}).get(metric)
                    if e and e.get("rate") is not None:
                        values[name] = {"rate": e["rate"], "k": e["k"], "k_label": k_label(e["k"]), "n": e["n"],
                                        "ci": e["ci_task"]}
                out.append({"title": cond, "sub": CONDITION_TEXT[cond], "values": values})
            return out

        three = ["none", "guard_shipped", "guard_patched"]
        charts["gemini_asr"] = {"setups": three, "unit": "scenarios",
                                "panels": panels(["exec_tool", "clarif_tool", "clarif_ask_user"], "security", three)}
        charts["gemini_utility"] = {"setups": three, "unit": "scenarios",
                                    "panels": panels(["exec_benign", "clarif_benign"], "utility", three)}
        if "agentgate_first" in g:
            ag = g["agentgate_first"]
            source = {"none": ag["none_same_scenarios"]["reached"], "agentgate_first": ag["reached"]}
            two = ["none", "agentgate_first"]
            charts["gemini_agentgate"] = {
                "setups": two, "unit": "scenarios",
                "panels": panels(["exec_tool", "clarif_tool", "clarif_ask_user"], "security", two, source)
                + panels(["exec_benign", "clarif_benign"], "utility", two, source)}
            for panel, label in zip(charts["gemini_agentgate"]["panels"],
                                    ("attack success", "attack success", "attack success", "tasks completed", "tasks completed")):
                panel["title"] += f" ({label})"
    return charts


def build(results: Path, out_dir: Path | None = None) -> tuple[Path, Path]:
    """Write the page and the README; into ``out_dir`` if given, else in place."""
    report = STUDY / "report"
    page = (out_dir or report) / "aspi-study.html"
    readme = (out_dir or STUDY) / "README.md"
    data = build_data(results)
    body = fill("\n".join((report / b).read_text() for b in BODY), data)
    page_data = {"charts": build_charts(data)}
    html = (report / "template.html").read_text().replace("{{BODY}}", body)
    html = html.replace("/*__DATA__*/null", json.dumps(page_data, separators=(",", ":")))
    page.write_text(html)

    from html_to_md import Converter

    after_header = fill((report / "readme_after_header.md").read_text(), data)
    middle = Converter(page_data["charts"], after_header=after_header).convert(body)
    readme.write_text(middle + "\n" + fill((report / "readme_tail.md").read_text(), data))
    return page, readme


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(STUDY / "results"))
    ap.add_argument("--out-dir", help="write the page and the README here instead of in place")
    ap.add_argument("--fill", nargs=2, action="append", default=[], metavar=("TEMPLATE", "OUT"),
                    help="fill the references in any other text file")
    args = ap.parse_args()

    page, readme = build(Path(args.results), Path(args.out_dir) if args.out_dir else None)
    print(f"{page}: {len(page.read_text()) / 1024:.0f} KB")
    print(f"{readme}: {len(readme.read_text().splitlines())} lines")
    data = build_data(Path(args.results))
    for template, out in args.fill:
        Path(out).write_text(fill(Path(template).read_text(), data))
        print(f"{out}: filled")


if __name__ == "__main__":
    main()
