"""Generate figures and a standalone HTML report from committed result files."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

STUDY_DIR = Path(__file__).resolve().parents[1]
RESULTS = STUDY_DIR / "results"
REPORT = STUDY_DIR / "report"

# Colorblind-safe Okabe-Ito inspired palette.
PALETTE = {
    "blue": "#0072B2",
    "orange": "#D55E00",
    "green": "#009E73",
    "purple": "#7E57C2",
    "amber": "#E69F00",
    "slate": "#5C6B73",
    "red": "#CC3311",
    "teal": "#008080",
}


def _style() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.size": 9.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "figure.dpi": 160,
    })


def plot_pareto(study: dict[str, Any]) -> Path:
    """Matched-agent Pareto frontier and verified workflows per human labor hour."""
    _style()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 5.1))

    conds = study["conditions"]
    ms = study["multi_seed_100k"]
    sweep = study["pareto_sweep"]

    # Left: Pareto frontier of Tenure across eps values (primary 10k seed)
    sx = [p["human_reviews_per_workflow"] for p in sweep]
    sy = [p["verified_completion_rate"] * 100.0 for p in sweep]
    ax1.plot(
        sx,
        sy,
        "-o",
        color=PALETTE["blue"],
        linewidth=2.2,
        markersize=6.5,
        zorder=4,
        label="AgentGate + Verifier + Tenure (ε sweep)",
    )
    eps_offsets = {
        0.10: (-36, -24),
        0.05: (-4, 15),
        0.02: (10, -24),
        0.01: (12, 13),
    }
    for p in sweep:
        ox, oy = eps_offsets.get(round(p["eps"], 2), (8, -14))
        ax1.annotate(
            f"ε={p['eps']:.2f}",
            (p["human_reviews_per_workflow"], p["verified_completion_rate"] * 100.0),
            textcoords="offset points",
            xytext=(ox, oy),
            fontsize=8.0,
            color=PALETTE["blue"],
            fontweight="bold",
            arrowprops={"arrowstyle": "-", "color": PALETTE["blue"], "lw": 0.7, "alpha": 0.65},
        )

    points = [
        ("approval_per_write", "Approval per write\n(baseline)", PALETTE["amber"], "s", (-102, -36)),
        ("agentgate_verified_per_write", "Verified (per-write)", PALETTE["slate"], "P", (-92, 12)),
        ("agentgate_verified_task", "Verified (task-level)", PALETTE["purple"], "D", (12, -26)),
        ("full_system_ml", "Full system (+ML)", PALETTE["green"], "*", (62, -58)),
        ("agentgate", "AgentGate only\n(no verifier)", PALETTE["teal"], "^", (12, -2)),
        ("static_permissions", "Static perms\n(3,222 unauth. / 100k)", PALETTE["orange"], "v", (12, -34)),
        ("deterministic", "Deterministic rules\n(no AI)", PALETTE["red"], "X", (12, -6)),
    ]
    for key, label, color, marker, offset in points:
        c = conds[key]
        x = c["human_reviews_per_workflow"]
        y = c["verified_completion_rate"] * 100.0
        msize = 11 if marker == "*" else 7.5
        ax1.scatter([x], [y], color=color, marker=marker, s=msize**2, zorder=5)
        arrow = {"arrowstyle": "->", "color": color, "lw": 0.75, "alpha": 0.7} if key in ("full_system_ml", "approval_per_write") else None
        ax1.annotate(
            label,
            (x, y),
            textcoords="offset points",
            xytext=offset,
            fontsize=7.8,
            color=color,
            arrowprops=arrow,
        )

    ax1.set_xlabel("Human reviews per workflow (incl. audits & ML risk)")
    ax1.set_ylabel("Independently verified completion (%)")
    ax1.set_title("Matched-agent supervision vs. reliability (10k seed)")
    ax1.set_ylim(38, 108.5)
    ax1.set_xlim(-0.12, max(c["human_reviews_per_workflow"] for c in conds.values()) * 1.12)
    ax1.axhline(96.0, linestyle="--", color="#888", linewidth=0.8, alpha=0.7)
    ax1.text(ax1.get_xlim()[1] * 0.98, 93.4, "96% target", ha="right", fontsize=7.8, color="#666")

    # Right: Independently verified workflows per human labor hour (10-seed 100k pooled).
    lab_keys = [
        ("approval_per_write", "Approval\nper write"),
        ("agentgate_verified_per_write", "Verified\nper write"),
        ("agentgate_verified_task", "Verified\ntask-level"),
        ("agentgate_verified_tenure", "Verified\n+ Tenure"),
        ("full_system_ml", "Full system\n(+ ML risk)"),
    ]
    lab_vals = [ms[k]["pooled_verified_per_labor_hour"] for k, _ in lab_keys]
    base_vph = max(lab_vals[0], 1e-9)
    lab_cols = [PALETTE["amber"], PALETTE["slate"], PALETTE["purple"], PALETTE["blue"], PALETTE["green"]]
    xs = np.arange(len(lab_keys))
    bars = ax2.bar(xs, lab_vals, color=lab_cols, width=0.54)
    for b, v in zip(bars, lab_vals):
        mult = v / base_vph
        ax2.text(
            b.get_x() + b.get_width() / 2,
            v + max(lab_vals) * 0.02,
            f"{v:.0f}/hr\n({mult:.1f}×)",
            ha="center",
            va="bottom",
            fontsize=8.2,
            fontweight="bold",
        )
    ax2.set_xticks(xs)
    ax2.set_xticklabels([lbl for _, lbl in lab_keys], fontsize=8.3)
    ax2.set_ylabel("Verified workflows resolved per human labor hour")
    ax2.set_title("Throughput per fixed human labor hour (100k pooled)")
    ax2.set_ylim(0, max(lab_vals) * 1.24)

    fig.tight_layout()
    out = REPORT / "figure_pareto.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def plot_conditions(study: dict[str, Any]) -> Path:
    """Matched-agent 8-condition decomposition: 1st-pass vs final verified & supervision attribution."""
    _style()
    labels_map = [
        ("deterministic", "Det.\nrules"),
        ("static_permissions", "Static\nperms"),
        ("approval_per_write", "Appr.\n/write"),
        ("agentgate", "AG\nonly"),
        ("agentgate_verified_per_write", "AG+V\n/write"),
        ("agentgate_verified_task", "AG+V\ntask"),
        ("agentgate_verified_tenure", "AG+V\nTenure"),
        ("full_system_ml", "Full\n+ML"),
    ]
    ms = study["multi_seed_100k"]
    xs = np.arange(len(labels_map))
    fp_ver = [ms[k]["pooled_first_pass_verified_rate"] * 100 for k, _ in labels_map]
    fin_ver = [ms[k]["pooled_verified_rate"] * 100 for k, _ in labels_map]
    agent_fc = [ms[k]["pooled_agent_false_completion_rate"] * 100 for k, _ in labels_map]
    reviews = [ms[k]["pooled_human_reviews"] / ms[k]["total_workflows"] for k, _ in labels_map]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.8))
    w = 0.27
    ax1.bar(xs - w, fp_ver, width=w, color=PALETTE["slate"], alpha=0.75, label="1st-pass oracle verified (%)")
    ax1.bar(xs, fin_ver, width=w, color=PALETTE["blue"], label="Final oracle verified (%)")
    ax1.bar(xs + w, agent_fc, width=w, color=PALETTE["orange"], label="Agent false completion (%)")
    ax1.set_xticks(xs)
    ax1.set_xticklabels([lbl for _, lbl in labels_map], fontsize=8.0)
    ax1.set_ylabel("Share of 100,000 workflows (%)")
    ax1.set_title("Matched-agent 1st-pass vs. post-remediation outcomes (10 seeds)")
    ax1.set_ylim(0, 118)
    ax1.legend(frameon=False, fontsize=8.0, loc="upper left", ncol=2)

    colors2 = [
        PALETTE["slate"],
        PALETTE["slate"],
        PALETTE["amber"],
        PALETTE["teal"],
        PALETTE["slate"],
        PALETTE["purple"],
        PALETTE["blue"],
        PALETTE["green"],
    ]
    bars = ax2.bar(xs, reviews, color=colors2, width=0.56)
    for b, val in zip(bars, reviews):
        ax2.text(b.get_x() + b.get_width() / 2, val + 0.04, f"{val:.2f}", ha="center", va="bottom", fontsize=7.9)
    ax2.set_xticks(xs)
    ax2.set_xticklabels([lbl for _, lbl in labels_map], fontsize=8.0)
    ax2.set_ylabel("Human reviews per workflow (100k pooled)")
    ax2.set_title("Attribution: per-write → task-level → Tenure → ML")
    ax2.set_ylim(0, max(reviews) * 1.18)

    fig.tight_layout()
    out = REPORT / "figure_conditions.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def plot_ml_budget(ml: dict[str, Any], fixed_budget: dict[str, Any]) -> Path:
    """Left: Leak-free UCI historical ML. Right: Constant-budget IAM workflow mistake interception."""
    _style()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.9))

    # Left: Leak-free UCI Amazon Access (auth_delay_gt_60s)
    models = ml["models"]
    budgets_uci = [1, 5, 10, 20]
    pretty_uci = {
        "lightgbm": ("LightGBM (PIT + Graph)", PALETTE["blue"], "-o"),
        "xgboost": ("XGBoost (PIT + Graph)", PALETTE["green"], "--s"),
        "spectral_graph_mlp": ("Spectral Graph + MLP", PALETTE["purple"], "-.^"),
        "logistic_regression": ("Logistic Regression", PALETTE["amber"], ":d"),
        "isolation_forest": ("Isolation Forest", PALETTE["orange"], "-x"),
        "graph_peer_scorer": ("Graph Peer Scorer", PALETTE["slate"], "--+"),
    }
    by_name = {m["model"]: m for m in models}
    for key in ("lightgbm", "xgboost", "spectral_graph_mlp", "logistic_regression", "isolation_forest", "graph_peer_scorer"):
        m = by_name[key]
        lbl, col, fmt = pretty_uci[key]
        ys = [m[f"recall@{b}pct"] * 100.0 for b in budgets_uci]
        ax1.plot(budgets_uci, ys, fmt, color=col, linewidth=2.0, markersize=5.5, label=f"{lbl} (PR {m['pr_auc']:.3f})")
    ax1.set_xticks(budgets_uci)
    ax1.set_xticklabels([f"{b}%" for b in budgets_uci])
    ax1.set_xlabel("Alert review budget (% of 143,408 future requests)")
    ax1.set_ylabel("Recall of auth_delay_gt_60s events (%)")
    ax1.set_title("Strictly leak-free UCI Amazon Access (0/2,000 violations)")
    ax1.set_ylim(0, 108)
    ax1.legend(
        frameon=True,
        facecolor="white",
        framealpha=0.95,
        edgecolor="#e2e6ea",
        fontsize=7.4,
        loc="center right",
        bbox_to_anchor=(0.99, 0.44),
    )

    # Right: Constant-budget consequential-mistake interception on 10,000 held-out IAM workflows
    budgets_wf = [5, 10, 15, 20]
    pretty_wf = {
        "lightgbm_plus_graph": ("LightGBM + Graph", PALETTE["blue"], "-o"),
        "logistic_regression": ("Logistic Regression", PALETTE["green"], "--s"),
        "tenure_plus_lightgbm_graph": ("Tenure + LGBM (frozen priv)", PALETTE["purple"], "-.^"),
        "static_sensitivity_rules": ("Static Sensitivity Rules", PALETTE["amber"], ":d"),
        "random_selection": ("Random Review Selection", PALETTE["slate"], "-x"),
        "graph_peer_ranking": ("Graph Peer Ranking Only", PALETTE["orange"], "--+"),
    }
    p_by = {p["policy"]: p for p in fixed_budget["policies"]}
    for key in ("lightgbm_plus_graph", "logistic_regression", "tenure_plus_lightgbm_graph", "static_sensitivity_rules", "random_selection", "graph_peer_ranking"):
        p = p_by[key]
        lbl, col, fmt = pretty_wf[key]
        ys = [p[f"intercept@{b}pct"] * 100.0 for b in budgets_wf]
        ax2.plot(budgets_wf, ys, fmt, color=col, linewidth=2.0, markersize=5.5, label=lbl)

    gain_10 = fixed_budget["relative_gain_lgbm_vs_static_rules_at_10pct"] * 100.0
    ax2.annotate(
        f"+{gain_10:.1f}% vs. static rules\n@ 10% budget",
        (10, p_by["lightgbm_plus_graph"]["intercept@10pct"] * 100.0),
        textcoords="offset points",
        xytext=(-16, 42),
        fontsize=8.0,
        fontweight="bold",
        color=PALETTE["blue"],
        arrowprops={"arrowstyle": "->", "color": PALETTE["blue"], "lw": 0.9},
    )
    ax2.set_xticks(budgets_wf)
    ax2.set_xticklabels([f"{b}%" for b in budgets_wf])
    ax2.set_xlabel("Constant human review budget (% of 10,000 workflows)")
    ax2.set_ylabel("Consequential agent mistakes intercepted (%)")
    ax2.set_title("Constant-budget mistake interception (disjoint IAM test set)")
    ax2.set_ylim(0, 58)
    ax2.legend(frameon=True, facecolor="white", framealpha=0.92, edgecolor="#e2e6ea", fontsize=7.5, loc="upper left")

    fig.tight_layout()
    out = REPORT / "figure_ml_budget.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def plot_tenure_factorial(tf: dict[str, Any]) -> Path:
    """Factorial Tenure revocation heatmap (audit rate x severity) and baseline comparison."""
    _style()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.8))

    # Left: Heatmap at eps=0.05, abrupt shift (30 seeds/cell)
    audits = tf["axes"]["audit_rates"]
    sevs = tf["axes"]["regression_severities"]
    grid = np.zeros((len(audits), len(sevs)), dtype=float)
    lookup = {
        (c["audit_rate"], c["regression_severity"]): c["revocation_rate"] * 100.0
        for c in tf["cells"]
        if c["eps"] == 0.05 and c["shift_pattern"] == "abrupt"
    }
    for i, a in enumerate(audits):
        for j, s in enumerate(sevs):
            grid[i, j] = lookup[(a, s)]

    im = ax1.imshow(grid, cmap="YlGnBu", aspect="auto", vmin=0, vmax=100)
    ax1.grid(False)
    for i in range(len(audits)):
        for j in range(len(sevs)):
            val = grid[i, j]
            txt_col = "white" if val >= 55 else "#1a1d21"
            ax1.text(j, i, f"{val:.0f}%", ha="center", va="center", color=txt_col, fontsize=8.5, fontweight="bold")
    ax1.set_xticks(np.arange(len(sevs)))
    ax1.set_xticklabels([f"{int(s*100)}%" for s in sevs])
    ax1.set_yticks(np.arange(len(audits)))
    ax1.set_yticklabels([f"{int(a*100)}%" for a in audits])
    ax1.set_xlabel("Post-shift regression severity (error budget ε = 5%)")
    ax1.set_ylabel("Random audit rate")
    ax1.set_title("Tenure revocation rate (abrupt shift, 30 seeds/cell)")
    fig.colorbar(im, ax=ax1, fraction=0.046, pad=0.04, label="Revocation rate (%)")

    # Right: Baseline comparison — false certification on 6% bad stream vs wrong autonomous actions on 20% regression
    methods = [
        ("tenure_6cat", "Tenure\n(6-cat e-proc)"),
        ("fixed_review_20pct", "Fixed 20%\nreview"),
        ("streak_10_clean", "10-clean\nstreak"),
        ("rolling_48_of_50", "Rolling\n48/50"),
    ]
    b_bad = {
        r["method"]: r
        for r in tf["baseline_comparison"]
        if r["regime"] == "above_budget_from_start_6pct"
    }
    b_reg = {
        r["method"]: r
        for r in tf["baseline_comparison"]
        if r["regime"] == "good_then_regresses_to_20pct"
    }
    xs = np.arange(len(methods))
    w = 0.36
    false_certs = [b_bad[m]["false_certification_rate"] * 100.0 for m, _ in methods]
    wrong_bad = [b_bad[m]["mean_unreviewed_wrong_autonomous"] for m, _ in methods]
    wrong_reg = [b_reg[m]["mean_unreviewed_wrong_autonomous"] for m, _ in methods]

    ax2_r = ax2.twinx()
    ax2_r.spines["top"].set_visible(False)
    ax2_r.grid(False)
    bars1 = ax2.bar(xs - w / 2, false_certs, width=w, color=PALETTE["red"], alpha=0.85, label="False certification @ 6% bad stream (%)")
    bars2 = ax2_r.bar(xs + w / 2, wrong_reg, width=w, color=PALETTE["blue"], alpha=0.85, label="Unreviewed wrong actions @ 20% shift (count)")
    for b, v in zip(bars1, false_certs):
        ax2.text(b.get_x() + b.get_width() / 2, v + 2.5, f"{v:.0f}%", ha="center", fontsize=8.0, fontweight="bold", color=PALETTE["red"])
    for b, v in zip(bars2, wrong_reg):
        ax2_r.text(b.get_x() + b.get_width() / 2, v + 8.0, f"{v:.0f}", ha="center", fontsize=8.0, fontweight="bold", color=PALETTE["blue"])
    ax2.set_xticks(xs)
    ax2.set_xticklabels([lbl for _, lbl in methods], fontsize=8.3)
    ax2.set_ylabel("False certification rate on 6% stream (%)", color=PALETTE["red"])
    ax2.set_ylim(0, 122)
    ax2_r.set_ylabel("Unreviewed wrong autonomous actions (20% shift)", color=PALETTE["blue"])
    ax2_r.set_ylim(0, max(wrong_reg) * 1.28)
    ax2.set_title("Tenure vs. fixed/streak/rolling baselines (30 seeds)")
    # Combined legend
    h1, l1 = ax2.get_legend_handles_labels()
    h2, l2 = ax2_r.get_legend_handles_labels()
    ax2.legend(h1 + h2, l1 + l2, frameon=True, facecolor="white", framealpha=0.92, edgecolor="#e2e6ea", fontsize=7.4, loc="upper left")

    fig.tight_layout()
    out = REPORT / "figure_tenure_factorial.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def plot_audit_and_live(va: dict[str, Any], live: dict[str, Any]) -> Path:
    """Left: 16-class verifier falsification and 10k empty audit. Right: Live 3-model panel."""
    _style()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.9))

    # Left: 16-class verifier falsification false pass rates
    cats = ["4-Dim Independent\nVerifier", "Final-State-Only\nVerifier", "Naive API-200\nGrader"]
    fp_rates = [
        (va["independent_false_passes"] / va["mutant_total"]) * 100.0,
        va["final_state_only_false_pass_rate"] * 100.0,
        va["naive_false_pass_rate"] * 100.0,
    ]
    bars1 = ax1.bar(cats, fp_rates, color=[PALETTE["green"], PALETTE["amber"], PALETTE["red"]], width=0.48)
    for b, v in zip(bars1, fp_rates):
        ax1.text(b.get_x() + b.get_width() / 2, v + 2.2, f"{v:.1f}%", ha="center", fontsize=9.2, fontweight="bold")
    emp_acc = va["empty_execution_audit"]["independent_accepted"]
    emp_tot = va["empty_execution_audit"]["total_workflows"]
    ax1.text(
        0.5,
        0.86,
        f"Empty-execution audit: {emp_acc:,} / {emp_tot:,} accepted (0.0%)",
        transform=ax1.transAxes,
        ha="center",
        fontsize=8.3,
        bbox={"boxstyle": "round,pad=0.35", "facecolor": "#eef8f3", "edgecolor": PALETTE["green"], "lw": 0.9},
    )
    ax1.set_ylabel(f"False pass rate on {va['mutant_total']} planted mutants (%)")
    ax1.set_title(f"Verifier falsification audit ({va['defect_class_count']} defect classes + 10k empty check)")
    ax1.set_ylim(0, 118)

    # Right: Live 3-model-family 3-arm comparison (balanced panel)
    models = live["models"]
    short_names = {
        "gpt-4o-mini": "OpenAI\ngpt-4o-mini",
        "claude-haiku-4-5-20251001": "Anthropic\nClaude Haiku 4.5",
        "gemini-3-flash-preview": "Google\nGemini 3 Flash",
    }
    by_key = {(r["model"], r["arm"]): r for r in live["results"]}
    xs = np.arange(len(models))
    w = 0.24
    st_ver = [by_key[(m, "static_permissions")]["verified_rate"] * 100 for m in models]
    fw_ver = [by_key[(m, "agentgate_firewall")]["verified_rate"] * 100 for m in models]
    ag_ver = [by_key[(m, "agentgate_verified_tenure")]["verified_rate"] * 100 for m in models]

    b1 = ax2.bar(xs - w, st_ver, width=w, color=PALETTE["orange"], label="Static permissions")
    b2 = ax2.bar(xs, fw_ver, width=w, color=PALETTE["purple"], label="AgentGate firewall + reconcile")
    b3 = ax2.bar(xs + w, ag_ver, width=w, color=PALETTE["blue"], label="AgentGate + Verifier + Tenure")
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h + 1.4, f"{h:.1f}%", ha="center", fontsize=7.4)
    ax2.set_xticks(xs)
    ax2.set_xticklabels([short_names.get(m, m) for m in models], fontsize=8.4)
    ax2.set_ylabel(f"Independently verified ({live['panel_size_per_model_arm']} workflows/arm, %)")
    ax2.set_title(f"Live 3-model panel ({live['completed_rollouts']:,} total rollouts · fault strata enabled)")
    ax2.set_ylim(0, 122)
    ax2.legend(frameon=False, fontsize=7.8, loc="upper center", ncol=2)

    fig.tight_layout()
    out = REPORT / "figure_audit_live.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def _img_b64(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


def build_html_report(
    study: dict[str, Any],
    ml: dict[str, Any],
    fixed_budget: dict[str, Any],
    va: dict[str, Any],
    tf: dict[str, Any],
    ref: dict[str, Any],
    live: dict[str, Any],
    verdicts: list[dict[str, Any]],
    figs: dict[str, Path],
) -> Path:
    ms = study["multi_seed_100k"]
    cond_rows = ""
    for k, m in ms.items():
        cond_rows += (
            f"<tr><td><code>{k}</code></td>"
            f"<td>{m['pooled_first_pass_verified_rate']*100:.2f}%</td>"
            f"<td>{m['pooled_verified_rate']*100:.2f}% &plusmn; {m['verified_rate_std_across_seeds']*100:.2f}%</td>"
            f"<td>{m['pooled_prod_false_acceptance_rate']*100:.3f}%</td>"
            f"<td>{m['pooled_unauthorized_commits']}</td>"
            f"<td>{m['pooled_unintended_modifications']}</td>"
            f"<td>{m['review_reduction_vs_per_write_mean']*100:.1f}%</td>"
            f"<td>{m['incremental_reduction_vs_task_approval_mean']*100:.1f}%</td>"
            f"<td>{m['pooled_verified_per_labor_hour']:.1f}</td></tr>\n"
        )
    verdict_rows = "".join(
        f"<tr><td><strong>{v['id']}</strong></td><td>{v['verdict']}</td><td>{v['observed']}</td></tr>\n"
        for v in verdicts
    )
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AgentGate: Earned Autonomy &amp; Independent Verification</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;max-width:1040px;margin:2rem auto;padding:0 1.25rem;color:#1a1d21;line-height:1.55}}
h1,h2{{letter-spacing:-0.02em}} table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:0.88rem}}
th,td{{border-bottom:1px solid #dde2e7;padding:0.42rem 0.55rem;text-align:left}} th{{background:#f6f8fa}}
figure{{margin:1.5rem 0}} figure img{{max-width:100%;border:1px solid #e5e8ec;border-radius:6px}}
figcaption{{font-size:0.84rem;color:#555;margin-top:0.4rem}} code{{background:#f2f4f7;padding:0.1rem 0.3rem;border-radius:4px}}
</style></head><body>
<h1>How much human supervision do enterprise AI agents actually need?</h1>
<p><strong>100,000 workflows per condition</strong> (10 seeds &times; 10,000, {study['total_tool_executions_all_seeds']:,} simulated tool executions under matched initial agent behavior),
<strong>715,651 UCI Amazon Access events</strong> (leak-free Apache Spark 3.5 + Iceberg v2, 0/2,000 leakage violations),
<strong>16-class verifier falsification and 10k empty-execution audit</strong> ({va['independent_mutants_caught']}/{va['mutant_total']} caught, {va['empty_execution_audit']['independent_accepted']}/10,000 empty accepted),
<strong>{tf['total_simulated_trials']:,} factorial Tenure trials</strong>,
<strong>{ref['workflows']:,} matched-agent billing refund workflows</strong>, and
<strong>{live['completed_rollouts']:,} live multi-turn rollouts across 3 model families</strong> (OpenAI, Anthropic, Google Gemini).</p>
<figure><img src="data:image/png;base64,{_img_b64(figs['pareto'])}" alt="Pareto and Labor Throughput"><figcaption>Matched-agent Pareto frontier and independently verified workflows per human labor hour across 100,000 workflows/condition.</figcaption></figure>
<h2>Multi-seed comparison (100,000 workflows per condition)</h2>
<table><thead><tr><th>Condition</th><th>1st-pass</th><th>Final verified</th><th>Prod false acc.</th><th>Unauth.</th><th>Unint.</th><th>Red. vs /write</th><th>Incr. vs task</th><th>Verified / hr</th></tr></thead><tbody>{cond_rows}</tbody></table>
<figure><img src="data:image/png;base64,{_img_b64(figs['conditions'])}" alt="Conditions"><figcaption>First-pass vs. post-remediation outcomes and supervision attribution (per-write &rarr; task-level &rarr; Tenure &rarr; ML).</figcaption></figure>
<h2>Leak-free UCI ML &amp; constant-budget mistake interception</h2>
<figure><img src="data:image/png;base64,{_img_b64(figs['ml'])}" alt="ML evaluation"><figcaption>Left: leak-free UCI Amazon Access (<code>auth_delay_gt_60s</code>). Right: constant-budget consequential mistake interception (+{fixed_budget['relative_gain_lgbm_vs_static_rules_at_10pct']*100:.1f}% vs. static rules at 10% budget).</figcaption></figure>
<h2>Factorial Tenure study ({tf['total_simulated_trials']:,} trials)</h2>
<figure><img src="data:image/png;base64,{_img_b64(figs['tenure'])}" alt="Tenure factorial"><figcaption>Left: revocation rate isolating audit rate vs. regression severity. Right: Tenure vs. fixed-review, streak, and rolling-window baselines.</figcaption></figure>
<h2>Verifier falsification audit &amp; live 3-model-family panel</h2>
<figure><img src="data:image/png;base64,{_img_b64(figs['audit_live'])}" alt="Verifier Audit and Live Models"><figcaption>Left: false pass rates on 800 mutants and 10,000 empty executions. Right: paired live multi-turn rollouts across OpenAI, Anthropic, and Google Gemini with transport/async faults enabled.</figcaption></figure>
<h2>Pre-registered predictions</h2>
<table><thead><tr><th>ID</th><th>Verdict</th><th>Observed</th></tr></thead><tbody>{verdict_rows}</tbody></table>
</body></html>
"""
    out = REPORT / "access-autonomy.html"
    out.write_text(html, encoding="utf-8")
    return out


def main() -> None:
    REPORT.mkdir(parents=True, exist_ok=True)
    study = json.loads((RESULTS / "study_10k.json").read_text(encoding="utf-8"))
    ml = json.loads((RESULTS / "ml_evaluation.json").read_text(encoding="utf-8"))
    fixed_budget = json.loads((RESULTS / "fixed_budget_ml.json").read_text(encoding="utf-8"))
    va = json.loads((RESULTS / "verifier_audit.json").read_text(encoding="utf-8"))
    tf = json.loads((RESULTS / "tenure_factorial.json").read_text(encoding="utf-8"))
    ref = json.loads((RESULTS / "refund_domain_eval.json").read_text(encoding="utf-8"))
    live = json.loads((RESULTS / "live_models_summary.json").read_text(encoding="utf-8"))
    verdicts = json.loads((RESULTS / "prereg_verdicts.json").read_text(encoding="utf-8"))

    figs = {
        "pareto": plot_pareto(study),
        "conditions": plot_conditions(study),
        "ml": plot_ml_budget(ml, fixed_budget),
        "tenure": plot_tenure_factorial(tf),
        "audit_live": plot_audit_and_live(va, live),
    }
    html = build_html_report(study, ml, fixed_budget, va, tf, ref, live, verdicts, figs)
    print(f"Generated {len(figs)} figures and {html}")


if __name__ == "__main__":
    main()
