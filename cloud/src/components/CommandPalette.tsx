import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { Agent, Node, Policy, Project } from "../api/types";
import { useApp } from "../app/AppContext";
import type { ThemePreference } from "../lib/theme";
import {
  ActivityIcon,
  AgentsIcon,
  ArrowRightIcon,
  BlockIcon,
  EnterIcon,
  IntegrationsIcon,
  MonitorIcon,
  MoonIcon,
  NodesIcon,
  OverviewIcon,
  PlusIcon,
  PoliciesIcon,
  ProjectsIcon,
  SearchIcon,
  ShieldIcon,
  SunIcon,
} from "./icons";

interface Command {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: ReactNode;
  /** Extra words that should find this command. */
  keywords?: string;
  run: () => void;
}

interface Records {
  projects: Project[];
  agents: Agent[];
  policies: Policy[];
  nodes: Node[];
}

const GROUP_ORDER = ["Go to", "Create", "Agents", "Projects", "Policies", "Nodes", "Views", "Theme"];
const MAX_PER_GROUP = 6;

/** Lower is better; null means no match. */
function score(c: Command, q: string): number | null {
  if (q === "") return 0;
  const label = c.label.toLowerCase();
  if (label.startsWith(q)) return 0;
  if (label.split(/[\s/·-]+/).some((w) => w.startsWith(q))) return 1;
  if (label.includes(q)) return 2;
  if (`${c.hint ?? ""} ${c.keywords ?? ""}`.toLowerCase().includes(q)) return 3;
  return null;
}

export const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);

/** ⌘K anywhere: jump to a page, a record or an action by typing a few letters. */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const { canEdit, setTheme, theme } = useApp();
  const base = useId();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [records, setRecords] = useState<Records | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
      inputRef.current?.focus();
    }
    if (!open && el.open) el.close();
  }, [open]);

  // Records are fetched each time the palette opens, so new ones show up.
  useEffect(() => {
    if (!open) return;
    const ctrl = new AbortController();
    Promise.all([api.projects(ctrl.signal), api.agents(undefined, ctrl.signal), api.policies(ctrl.signal), api.nodes(ctrl.signal)]).then(
      ([projects, agents, policies, nodes]) => {
        if (!ctrl.signal.aborted) setRecords({ projects, agents, policies, nodes });
      },
      () => undefined, // the palette still works for pages and actions
    );
    return () => ctrl.abort();
  }, [open]);

  const close = () => {
    setQuery("");
    setActive(0);
    onClose();
  };

  const commands = useMemo<Command[]>(() => {
    const go = (to: string) => () => navigate(to);
    const theming = (t: ThemePreference) => () => setTheme(t);
    const list: Command[] = [
      { id: "p-overview", group: "Go to", label: "Overview", icon: <OverviewIcon />, keywords: "home dashboard", run: go("/") },
      { id: "p-activity", group: "Go to", label: "Activity", icon: <ActivityIcon />, keywords: "live decisions feed stream", run: go("/activity") },
      { id: "p-outcomes", group: "Go to", label: "Outcomes", icon: <ShieldIcon />, keywords: "tenure approvals verification runs", run: go("/outcomes") },
      { id: "p-projects", group: "Go to", label: "Projects", icon: <ProjectsIcon />, run: go("/projects") },
      { id: "p-agents", group: "Go to", label: "Agents", icon: <AgentsIcon />, run: go("/agents") },
      { id: "p-policies", group: "Go to", label: "Policies", icon: <PoliciesIcon />, keywords: "scope rules", run: go("/policies") },
      { id: "p-nodes", group: "Go to", label: "Nodes", icon: <NodesIcon />, keywords: "gateways health", run: go("/nodes") },
      { id: "p-integrations", group: "Go to", label: "Integrations", icon: <IntegrationsIcon />, keywords: "frameworks registry", run: go("/integrations") },
    ];
    if (canEdit) {
      list.push(
        { id: "c-agent", group: "Create", label: "Connect agent", icon: <PlusIcon />, keywords: "new agent add", run: go("/agents/new") },
        { id: "c-project", group: "Create", label: "New project", icon: <PlusIcon />, keywords: "add", run: go("/projects?new=1") },
        { id: "c-policy", group: "Create", label: "New policy", icon: <PlusIcon />, keywords: "add scope", run: go("/policies/new") },
        { id: "c-node", group: "Create", label: "Register node", icon: <PlusIcon />, keywords: "new gateway add", run: go("/nodes?new=1") },
      );
    }
    list.push({
      id: "v-blocked",
      group: "Views",
      label: "Blocked decisions",
      icon: <BlockIcon />,
      keywords: "activity denied",
      run: go("/activity?verdict=block"),
    });
    for (const a of records?.agents ?? []) {
      list.push({ id: `a-${a.id}`, group: "Agents", label: a.name, hint: a.agent_id, icon: <AgentsIcon />, run: go(`/agents/${a.id}`) });
    }
    for (const p of records?.projects ?? []) {
      list.push({ id: `pr-${p.id}`, group: "Projects", label: p.name, icon: <ProjectsIcon />, run: go(`/projects/${p.id}`) });
    }
    for (const p of records?.policies ?? []) {
      list.push({ id: `po-${p.id}`, group: "Policies", label: p.name, icon: <PoliciesIcon />, run: go(`/policies/${p.id}`) });
    }
    for (const n of records?.nodes ?? []) {
      list.push({ id: `n-${n.id}`, group: "Nodes", label: n.name, hint: n.url, icon: <NodesIcon />, run: go("/nodes") });
    }
    const themes: [ThemePreference, string, ReactNode][] = [
      ["light", "Light theme", <SunIcon key="l" />],
      ["dark", "Dark theme", <MoonIcon key="d" />],
      ["system", "System theme", <MonitorIcon key="s" />],
    ];
    for (const [t, label, icon] of themes) {
      list.push({
        id: `t-${t}`,
        group: "Theme",
        label,
        hint: theme === t ? "Current" : undefined,
        icon,
        keywords: "appearance mode colour color",
        run: theming(t),
      });
    }
    return list;
  }, [canEdit, navigate, records, setTheme, theme]);

  const q = query.trim().toLowerCase();
  // With no query, records stay out of the way: pages, actions and the theme first.
  const groups = useMemo(() => {
    const out: { name: string; items: Command[] }[] = [];
    for (const name of GROUP_ORDER) {
      if (q === "" && ["Agents", "Projects", "Policies", "Nodes"].includes(name)) continue;
      const items = commands
        .map((c) => ({ c, s: c.group === name ? score(c, q) : null }))
        .filter((x): x is { c: Command; s: number } => x.s !== null)
        .sort((a, b) => a.s - b.s)
        .slice(0, MAX_PER_GROUP)
        .map((x) => x.c);
      if (items.length > 0) out.push({ name, items });
    }
    return out;
  }, [commands, q]);
  const flat = groups.flatMap((g) => g.items);
  const current = flat[Math.min(active, flat.length - 1)];
  const optionId = (c: Command) => `${base}-opt-${c.id}`;

  useEffect(() => {
    if (!current) return;
    document.getElementById(optionId(current))?.scrollIntoView({ block: "nearest" });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- optionId only depends on base
  }, [current?.id]);

  // Close first, so the dialog gives focus back before the next page takes it.
  const execute = (c: Command, from: Element) => {
    from.closest("dialog")?.close();
    c.run();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((i) => (flat.length === 0 ? 0 : (Math.min(i, flat.length - 1) + 1) % flat.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((i) => (flat.length === 0 ? 0 : (Math.min(i, flat.length - 1) - 1 + flat.length) % flat.length));
    } else if (e.key === "Home" && e.ctrlKey) {
      setActive(0);
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (current) execute(current, e.currentTarget);
    }
  };

  const listId = `${base}-list`;
  const titleId = `${base}-title`;
  return (
    <dialog ref={ref} className="palette" aria-labelledby={titleId} onClose={close}>
      {open && (
        <>
          <h2 id={titleId} className="sr-only">
            Search and jump to
          </h2>
          <div className="palette-input">
            <SearchIcon width={18} height={18} />
            <input
              ref={inputRef}
              type="text"
              role="combobox"
              aria-expanded="true"
              aria-controls={listId}
              aria-autocomplete="list"
              aria-activedescendant={current ? optionId(current) : undefined}
              aria-label="Search pages, records and actions"
              placeholder="Search pages, agents, policies, actions…"
              autoComplete="off"
              spellCheck={false}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setActive(0);
              }}
              onKeyDown={onKeyDown}
            />
            <kbd>esc</kbd>
          </div>
          <div className="palette-list" id={listId} role="listbox" aria-label="Results" ref={listRef}>
            {flat.length === 0 ? (
              <p className="palette-empty">Nothing matches “{query.trim()}”.</p>
            ) : (
              groups.map((g) => (
                <div className="palette-group" role="group" aria-labelledby={`${base}-g-${g.name}`} key={g.name}>
                  <p className="palette-group-label" id={`${base}-g-${g.name}`}>
                    {g.name}
                  </p>
                  {g.items.map((c) => (
                    // Keyboard users reach options from the combobox (aria-activedescendant); a click is the pointer path.
                    // eslint-disable-next-line jsx-a11y/click-events-have-key-events
                    <div
                      key={c.id}
                      id={optionId(c)}
                      role="option"
                      tabIndex={-1}
                      aria-selected={current?.id === c.id}
                      className="palette-option"
                      onMouseMove={() => {
                        const i = flat.indexOf(c);
                        if (i !== active) setActive(i);
                      }}
                      onClick={(e) => execute(c, e.currentTarget)}
                    >
                      {c.icon}
                      <span>{c.label}</span>
                      {c.hint && <span className="palette-hint mono">{c.hint}</span>}
                    </div>
                  ))}
                </div>
              ))
            )}
          </div>
          <div className="palette-footer" aria-hidden="true">
            <span>
              <kbd>↑</kbd>
              <kbd>↓</kbd> to move
            </span>
            <span>
              <kbd>
                <EnterIcon width={11} height={11} />
              </kbd>{" "}
              to open
            </span>
            <span>
              <kbd>esc</kbd> to close
            </span>
            <span style={{ marginLeft: "auto" }}>
              <ArrowRightIcon width={12} height={12} /> {isMac ? "⌘K" : "Ctrl K"} opens this anywhere
            </span>
          </div>
        </>
      )}
    </dialog>
  );
}
