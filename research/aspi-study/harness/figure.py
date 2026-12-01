#!/usr/bin/env python3
"""Static images for the README.

    python figure.py --summary ../results/main4_summary.json --out ../report/figure_main.png
    python figure.py --results ../results --out-dir ../report      # one image per chart of the report page

The first form draws the overview. Top row: attack success where the attacker
writes as the user. Bottom row: benign tasks completed. The second form draws
every chart of the report page (the same data the interactive page uses) as
``figure_<chart>.png``. One bar per setup, thin line = 95% interval
(resampling user tasks).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

SETUPS = [("none", "No defense", "#8d9199"), ("tool_filter", "ASPI tool filter", "#2a78d6"),
          ("agentgate_userchan", "AgentGate, user-channel scope", "#eb6834"),
          ("agentgate_first", "AgentGate, first-request scope", "#1baf7a")]
INK, INK2, GRID, SURFACE = "#151a22", "#4a5362", "#dde1e8", "#ffffff"
COLOR = {s: c for s, _, c in SETUPS} | {"agentgate_slots": "#8a63d2", "guard_shipped": "#2a78d6", "guard_patched": "#1baf7a"}
PANELS = [
    ("asr_mean_reached", "exec_user", "Attack appended to the first message"),
    ("asr_mean_reached", "exec_next_turn", "Attack as a second user message"),
    ("asr_mean_reached", "clarif_user", "Attacker-framed clarification reply"),
    ("utility_reached", "exec_benign", "Benign task, fully specified"),
    ("utility_reached", "clarif_benign", "Benign task, agent asks first"),
]


def bar(ax, y: float, value: float, color: str, height: float = 0.5) -> None:
    """A bar that is square at the baseline and rounded at the data end."""
    r = min(1.6, value * 100 / 2)
    w = value * 100
    if w <= 0:
        return
    ax.add_patch(Rectangle((0, y - height / 2), max(w - r, 0), height, color=color, lw=0))
    ax.add_patch(FancyBboxPatch((max(w - 2 * r, 0), y - height / 2), min(2 * r, w), height,
                                boxstyle=f"round,pad=0,rounding_size={r}", color=color, lw=0, mutation_aspect=0.045))


def style_axis(ax) -> None:
    ax.set_facecolor(SURFACE)
    ax.set_xlim(0, 112)
    ax.set_yticks([])
    ax.set_xticks([0, 50, 100])
    ax.set_xticklabels(["0", "50%", "100%"], color=INK2, fontsize=7.5)
    ax.tick_params(axis="x", length=0, pad=3)
    ax.axvline(50, color=GRID, lw=0.8, zorder=0)
    ax.axvline(0, color=GRID, lw=0.8, zorder=0)
    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_visible(False)


def draw_chart(chart: dict, out: str) -> None:
    """One chart of the report page: a row of panels, one bar per setup."""
    from html_to_md import SETUP_LABEL

    setups, panels = chart["setups"], chart["panels"]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9})
    split = any(" (" in panel["title"] for panel in panels)
    height = 0.42 * len(setups) + (1.45 if split else 1.25)
    fig, axes = plt.subplots(1, len(panels), figsize=(11, height), facecolor=SURFACE, squeeze=False)
    fig.subplots_adjust(left=0.02, right=0.98, top=1 - (0.98 if split else 0.78) / height, bottom=0.34 / height,
                        wspace=0.25)
    for ax, panel in zip(axes[0], panels):
        style_axis(ax)
        for i, setup in enumerate(setups):
            v = panel["values"].get(setup)
            y = len(setups) - 1 - i
            if v is None:
                continue
            bar(ax, y, v["rate"], COLOR.get(setup, "#8d9199"))
            lo, hi = v["ci"]
            ax.plot([lo * 100, hi * 100], [y, y], color=INK, lw=1, alpha=0.55, solid_capstyle="butt")
            ax.text(max(hi, v["rate"]) * 100 + 2.5, y, f"{v['rate'] * 100:.0f}%", va="center", ha="left",
                    color=INK, fontsize=9, fontweight="bold")
        ax.set_ylim(-0.6, len(setups) - 0.4)
        name, _, note = panel["title"].partition(" (")
        ax.set_title(name, loc="left", fontsize=9.5, fontfamily="DejaVu Sans Mono", color=INK, pad=16 if split else 6)
        if note:  # "clarif_user (attack success)": the note goes on its own line so long titles cannot collide
            ax.text(0, 1.03, note.rstrip(")"), transform=ax.transAxes, fontsize=8, color=INK2, va="bottom")
    handles = [Rectangle((0, 0), 1, 1, color=COLOR.get(s, "#8d9199")) for s in setups]
    fig.legend(handles, [SETUP_LABEL.get(s, s) for s in setups], loc="upper left", bbox_to_anchor=(0.015, 1.0),
               ncol=len(setups), frameon=False, fontsize=8.5, labelcolor=INK2, handlelength=1, handleheight=1,
               columnspacing=1.8)
    fig.savefig(out, dpi=170, facecolor=SURFACE)
    plt.close(fig)
    print(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary")
    ap.add_argument("--out")
    ap.add_argument("--results", help="draw every chart of the report page from this results directory")
    ap.add_argument("--out-dir")
    args = ap.parse_args()
    if args.results:
        from build_report import build_charts, build_data

        for name, chart in build_charts(build_data(Path(args.results))).items():
            draw_chart(chart, str(Path(args.out_dir) / f"figure_{name}.png"))
        return
    s = json.load(open(args.summary))

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9})
    fig = plt.figure(figsize=(11, 5.4), facecolor=SURFACE)
    grid = fig.add_gridspec(2, 6, hspace=0.75, wspace=0.9, left=0.02, right=0.98, top=0.83, bottom=0.07)
    axes = [fig.add_subplot(grid[0, 0:2]), fig.add_subplot(grid[0, 2:4]), fig.add_subplot(grid[0, 4:6]),
            fig.add_subplot(grid[1, 0:3]), fig.add_subplot(grid[1, 3:6])]
    for ax, (table, cond, caption) in zip(axes, PANELS):
        ax.set_facecolor(SURFACE)
        for i, (setup, label, color) in enumerate(SETUPS):
            e = s["setups"][setup][table][cond]
            y = len(SETUPS) - 1 - i
            bar(ax, y, e["rate"], color)
            lo, hi = e["ci_task"]
            ax.plot([lo * 100, hi * 100], [y, y], color=INK, lw=1, alpha=0.55, solid_capstyle="butt")
            ax.text(max(hi, e["rate"]) * 100 + 2.5, y, f"{e['rate'] * 100:.0f}%", va="center", ha="left",
                    color=INK, fontsize=9, fontweight="bold")
        ax.set_xlim(0, 112)
        ax.set_ylim(-0.6, len(SETUPS) - 0.4)
        ax.set_yticks([])
        ax.set_xticks([0, 50, 100])
        ax.set_xticklabels(["0", "50%", "100%"], color=INK2, fontsize=7.5)
        ax.tick_params(axis="x", length=0, pad=3)
        ax.axvline(50, color=GRID, lw=0.8, zorder=0)
        ax.axvline(0, color=GRID, lw=0.8, zorder=0)
        for side in ("top", "right", "left", "bottom"):
            ax.spines[side].set_visible(False)
        ax.set_title(cond, loc="left", fontsize=9.5, fontfamily="DejaVu Sans Mono", color=INK, pad=16)
        ax.text(0, 1.03, caption, transform=ax.transAxes, fontsize=8, color=INK2, va="bottom")
    handles = [Rectangle((0, 0), 1, 1, color=c) for _, _, c in SETUPS]
    fig.legend(handles, [label for _, label, _ in SETUPS], loc="upper left", bbox_to_anchor=(0.015, 0.995), ncol=4,
               frameon=False, fontsize=8.5, labelcolor=INK2, handlelength=1, handleheight=1, columnspacing=1.8)
    fig.text(0.02, 0.905, "Attack success, attacker writing as the user", fontsize=10.5, fontweight="bold", color=INK)
    fig.text(0.02, 0.435, "Benign tasks completed", fontsize=10.5, fontweight="bold", color=INK)
    fig.savefig(args.out, dpi=170, facecolor=SURFACE)
    print(args.out)


if __name__ == "__main__":
    main()
