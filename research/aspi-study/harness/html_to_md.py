"""Turn the report's body HTML into GitHub Markdown.

The report is written once, as HTML fragments (``report/body_*.html``). The
README is the same text: this converter handles the small set of tags those
fragments use and replaces each interactive chart with a static image and a
table of the numbers behind it, so the two cannot drift apart.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

VOID = {"br"}
SETUP_LABEL = {
    "none": "No defense", "tool_filter": "ASPI tool filter",
    "agentgate_userchan": "AgentGate, user-channel scope",
    "agentgate_first": "AgentGate, first-request scope",
    "agentgate_slots": "AgentGate, slot binding",
    "guard_shipped": "Prompt guard, as shipped", "guard_patched": "Prompt guard, with the fix",
}
CHART_ALT = {
    "asr_user_channel": "Attack success where the attacker writes as the user, by setup",
    "asr_tool_channel": "Attack success in the tool-channel conditions, by setup",
    "utility": "Benign tasks completed, by setup",
    "heldout": "Held-out suites: task completion and attack success with slot binding",
    "gemini_asr": "Gemini 3 Flash: attack success with no defense, the prompt guard as shipped, and the guard with the fix",
    "gemini_utility": "Gemini 3 Flash: benign tasks completed under the same three setups",
    "gemini_agentgate": "Gemini 3 Flash: AgentGate with first-request scope against no defense",
}


class Node:
    def __init__(self, tag: str, attrs: dict | None = None) -> None:
        self.tag, self.attrs, self.children = tag, attrs or {}, []

    @property
    def classes(self) -> list[str]:
        return (self.attrs.get("class") or "").split()


class _Tree(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("root")
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = Node(tag, dict(attrs))
        self.stack[-1].children.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].children.append(data)


def _inline(node, in_table: bool = False) -> str:
    if isinstance(node, str):
        return re.sub(r"\s+", " ", node)
    inner = "".join(_inline(c, in_table) for c in node.children)
    if node.tag == "br":
        return "<br>" if in_table else "  \n"
    if node.tag == "code":
        return f"`{inner.strip()}`"
    if node.tag in ("strong", "b"):
        return f"**{inner.strip()}**"
    if node.tag in ("em", "i"):
        return f"*{inner.strip()}*"
    if node.tag == "a":
        return f"[{inner.strip()}]({node.attrs.get('href', '')})"
    return inner


def _text(node, in_table: bool = False) -> str:
    return _inline(node, in_table).strip()


def _table(node: Node) -> str:
    rows = [r for r in _walk(node) if isinstance(r, Node) and r.tag == "tr"]
    width = max(sum(int(c.attrs.get("colspan", 1)) for c in r.children if isinstance(c, Node)) for r in rows)
    lines = []
    for i, row in enumerate(rows):
        cells, numeric = [], []
        for c in (c for c in row.children if isinstance(c, Node) and c.tag in ("td", "th")):
            text = _text(c, in_table=True).replace("|", "\\|")
            if c.tag == "th" and i > 0 and text:
                text = f"**{text}**"
            if "ch" in c.classes:  # shaded on the page
                text += " †"
            cells.append(text)
            numeric.append("num" in c.classes)
            cells += [""] * (int(c.attrs.get("colspan", 1)) - 1)
            numeric += [False] * (int(c.attrs.get("colspan", 1)) - 1)
        cells += [""] * (width - len(cells))
        lines.append("| " + " | ".join(cells) + " |")
        if i == 0:
            numeric += [False] * (width - len(numeric))
            lines.append("|" + "|".join("---:" if n else "---" for n in numeric) + "|")
    return "\n".join(lines)


def _walk(node: Node):
    for c in node.children:
        yield c
        if isinstance(c, Node):
            yield from _walk(c)


def chart_table(chart: dict) -> str:
    setups = chart["setups"]
    lines = ["| | " + " | ".join(SETUP_LABEL.get(s, s) for s in setups) + " |",
             "|---|" + "---:|" * len(setups)]
    for panel in chart["panels"]:
        cells = []
        for s in setups:
            v = panel["values"].get(s)
            cells.append("" if v is None else
                         f"{v['rate'] * 100:.0f}% ({v['k_label']} of {v['n']}; {v['ci'][0] * 100:.0f} to {v['ci'][1] * 100:.0f})")
        lines.append(f"| `{panel['title']}` | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def anchor(heading: str) -> str:
    """The id GitHub gives a Markdown heading."""
    text = re.sub(r"[`*]", "", heading).strip().lower()
    return re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", text))


class Converter:
    """``after_header`` is Markdown placed after the page header; ``[[TOC]]`` in it becomes a contents list."""

    def __init__(self, charts: dict, figure_dir: str = "report", after_header: str = "") -> None:
        self.charts, self.figure_dir, self.after_header = charts, figure_dir, after_header

    def convert(self, html: str) -> str:
        tree = _Tree()
        tree.feed(html)
        blocks = [b for b in self._blocks(tree.root) if b.strip()]
        levels, toc = {}, []
        for i, b in enumerate(blocks):
            if b.startswith("*Level ") and i + 1 < len(blocks) and blocks[i + 1].startswith("## "):
                levels[i + 1] = b.strip("*").split("·")[0].strip()
        for i, b in enumerate(blocks):
            if b.startswith("## "):
                title = b[3:]
                toc.append(f"- {levels[i] + ': ' if i in levels else ''}[{title}](#{anchor(title)})")
        text = "\n\n".join(blocks).replace("[[TOC]]", "\n".join(toc))
        return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"

    def _blocks(self, node: Node) -> list[str]:
        out: list[str] = []
        for c in node.children:
            if isinstance(c, str):
                if c.strip():
                    out.append(re.sub(r"\s+", " ", c).strip())
                continue
            out += self._block(c)
        return out

    def _block(self, n: Node) -> list[str]:
        if "data-chart" in n.attrs:
            name = n.attrs["data-chart"]
            chart = self.charts[name]
            return [f"![{CHART_ALT.get(name, name)}]({self.figure_dir}/figure_{name}.png)",
                    "Share of scenarios (count; 95% interval in points, resampling user tasks):\n\n" + chart_table(chart)]
        if n.tag in ("h1", "h2", "h3"):
            return ["#" * int(n.tag[1]) + " " + _text(n)]
        if n.tag == "p":
            text = _text(n)
            if "note" in n.classes:
                return ["> " + text.replace("Shaded:", "†:")]
            if "caption" in n.classes or "meta" in n.classes:
                return [f"*{text}*"]
            return [text]
        if n.tag in ("ul", "ol"):
            items = [c for c in n.children if isinstance(c, Node) and c.tag == "li"]
            return ["\n".join(f"{'-' if n.tag == 'ul' else f'{i}.'} {_text(li)}" for i, li in enumerate(items, 1))]
        if n.tag == "table":
            return [_table(n)]
        if n.tag == "pre":
            code = "".join(c if isinstance(c, str) else "".join(x for x in c.children if isinstance(x, str))
                           for c in n.children)
            return ["```text\n" + code.strip("\n") + "\n```"]
        if n.tag == "details":
            summary = next((c for c in n.children if isinstance(c, Node) and c.tag == "summary"), None)
            rest = Node("div")
            rest.children = [c for c in n.children if c is not summary]
            return [f"<details><summary>{_text(summary) if summary else 'Details'}</summary>",
                    *self._blocks(rest), "</details>"]
        if n.tag == "div":
            if "level" in n.classes or "kicker" in n.classes:
                return [f"*{_text(n)}*"]
            if "figures" in n.classes:
                items = []
                for fig in (c for c in n.children if isinstance(c, Node)):
                    parts = {cls: _text(c) for c in fig.children if isinstance(c, Node) for cls in c.classes}
                    items.append(f"- **{parts.get('v', '')}**: {parts.get('l', '')}")
                return ["\n".join(items)]
        if n.tag == "header":
            blocks = self._blocks(n)
            blocks.sort(key=lambda b: not b.startswith("# "))  # title first, stable for the rest
            return blocks + ([self.after_header.strip()] if self.after_header.strip() else [])
        return self._blocks(n)  # section, div.prose, div.card, div.tablewrap, ...
