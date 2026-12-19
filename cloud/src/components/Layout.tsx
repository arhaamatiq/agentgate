import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { ApiError } from "../api/client";
import { useApp } from "../app/AppContext";
import { useAction } from "../hooks/useAction";
import { THEMES, type ThemePreference } from "../lib/theme";
import { CommandPalette, isMac } from "./CommandPalette";
import {
  ActivityIcon,
  AgentsIcon,
  IntegrationsIcon,
  LockIcon,
  LogoMark,
  MenuIcon,
  MonitorIcon,
  MoonIcon,
  NodesIcon,
  OverviewIcon,
  PoliciesIcon,
  ProjectsIcon,
  SearchIcon,
  ShieldIcon,
  SunIcon,
  UnlockIcon,
  WarnIcon,
} from "./icons";
import { Avatar, Field, FormDialog } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  end?: boolean;
  live?: boolean;
}

const NAV: { label: string; items: NavItem[] }[] = [
  {
    label: "Monitor",
    items: [
      { to: "/", label: "Overview", icon: <OverviewIcon />, end: true },
      { to: "/activity", label: "Activity", icon: <ActivityIcon />, live: true },
      { to: "/outcomes", label: "Outcomes", icon: <ShieldIcon /> },
    ],
  },
  {
    label: "Build",
    items: [
      { to: "/projects", label: "Projects", icon: <ProjectsIcon /> },
      { to: "/agents", label: "Agents", icon: <AgentsIcon /> },
      { to: "/policies", label: "Policies", icon: <PoliciesIcon /> },
    ],
  },
  {
    label: "Infrastructure",
    items: [
      { to: "/nodes", label: "Nodes", icon: <NodesIcon /> },
      { to: "/integrations", label: "Integrations", icon: <IntegrationsIcon /> },
    ],
  },
];

const THEME_ICONS: Record<ThemePreference, ReactNode> = {
  system: <MonitorIcon width={14} height={14} />,
  light: <SunIcon width={14} height={14} />,
  dark: <MoonIcon width={14} height={14} />,
};

function ThemeSwitch() {
  const { theme, setTheme } = useApp();
  return (
    <fieldset className="theme-switch">
      <legend>Theme</legend>
      {THEMES.map((t) => (
        <label key={t.id} className="theme-option" title={`${t.label} theme`}>
          <input
            type="radio"
            name="theme"
            value={t.id}
            checked={theme === t.id}
            onChange={() => setTheme(t.id)}
            aria-label={`${t.label} theme`}
          />
          {THEME_ICONS[t.id]}
        </label>
      ))}
    </fieldset>
  );
}

function UnlockDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { unlock, announce } = useApp();
  const [token, setToken] = useState("");
  const [fieldError, setFieldError] = useState<string | undefined>(undefined);
  const action = useAction(async () => {
    setFieldError(undefined);
    if (token.trim() === "") {
      setFieldError("Enter the admin token.");
      return;
    }
    try {
      await unlock(token.trim());
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setFieldError("That token was not accepted.");
        return;
      }
      throw err;
    }
    setToken("");
    announce("Editing unlocked.", { toast: true });
    onClose();
  });
  const close = () => {
    setToken("");
    setFieldError(undefined);
    action.reset();
    onClose();
  };
  return (
    <FormDialog
      open={open}
      title="Unlock editing"
      submitLabel="Unlock"
      pending={action.pending}
      error={action.error}
      onSubmit={() => void action.run()}
      onClose={close}
    >
      <p>
        This workspace is view-only until you enter its admin token. The token is kept for this browser tab only.
      </p>
      <Field label="Admin token" error={fieldError} required>
        {(c) => (
          <input
            {...c}
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        )}
      </Field>
    </FormDialog>
  );
}

export function Layout() {
  const { meta, locked, canEdit, lock, announce } = useApp();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [unlockOpen, setUnlockOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const firstRender = useRef(true);

  // A route change is a new page: put keyboard and screen-reader focus on its heading.
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    document.querySelector<HTMLElement>("main h1")?.focus();
    window.scrollTo(0, 0);
  }, [location.pathname]);

  // ⌘K / Ctrl+K opens the command palette from anywhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <header className="sidebar">
        <div className="sidebar-top">
          <NavLink to="/" className="brand" onClick={() => setMenuOpen(false)}>
            <LogoMark />
            <span className="brand-name">
              <strong>AgentGate</strong>
              <span>Cloud</span>
            </span>
          </NavLink>
          <button
            type="button"
            className="btn menu-button"
            aria-expanded={menuOpen}
            aria-controls="primary-nav"
            onClick={() => setMenuOpen((o) => !o)}
          >
            <MenuIcon /> Menu
          </button>
        </div>
        <div className={`sidebar-body${menuOpen ? " is-open" : ""}`} id="primary-nav">
          <div className="workspace">
            <Avatar name={meta.workspace.name} id={meta.workspace.id} size={30} />
            <div className="workspace-text">
              <span className="workspace-label">Workspace</span>
              <span className="workspace-name">{meta.workspace.name}</span>
            </div>
          </div>
          <button type="button" className="search-trigger" onClick={() => setPaletteOpen(true)} aria-keyshortcuts={isMac ? "Meta+K" : "Control+K"}>
            <SearchIcon />
            Search
            <kbd aria-hidden="true">{isMac ? "⌘K" : "Ctrl K"}</kbd>
          </button>
          <nav aria-label="Workspace">
            {NAV.map((group) => (
              <div className="nav-group" key={group.label}>
                <p className="nav-label" id={`nav-${group.label}`}>
                  {group.label}
                </p>
                <ul aria-labelledby={`nav-${group.label}`}>
                  {group.items.map((item) => (
                    <li key={item.to}>
                      <NavLink to={item.to} end={item.end} onClick={() => setMenuOpen(false)}>
                        {item.icon}
                        {item.label}
                        {item.live && <span className="nav-live" aria-hidden="true" title="Streams live" />}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
          <div className="sidebar-footer">
            {meta.auth === "token" &&
              (locked ? (
                <div className="lock-state is-locked">
                  <p>
                    <LockIcon /> View only
                  </p>
                  <button type="button" className="btn btn-small" onClick={() => setUnlockOpen(true)}>
                    Unlock editing
                  </button>
                </div>
              ) : (
                <div className="lock-state is-unlocked">
                  <p>
                    <UnlockIcon /> Editing unlocked
                  </p>
                  <button
                    type="button"
                    className="btn btn-small"
                    onClick={() => {
                      lock();
                      announce("Editing locked.", { toast: true });
                    }}
                  >
                    Lock
                  </button>
                </div>
              ))}
            {meta.store === "memory" && canEdit && (
              <p className="sidebar-note">
                <WarnIcon width={14} height={14} />
                In-memory store: changes are lost when the server restarts.
              </p>
            )}
            <div className="sidebar-meta">
              <p className="sidebar-version">{/^v?\d/.test(meta.version) ? `v${meta.version.replace(/^v/, "")}` : `${meta.version} build`}</p>
              <ThemeSwitch />
            </div>
          </div>
        </div>
      </header>
      <div className="main-col">
        <main id="main" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
      <UnlockDialog open={unlockOpen} onClose={() => setUnlockOpen(false)} />
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
