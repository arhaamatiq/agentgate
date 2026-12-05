import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { ApiError } from "../api/client";
import { useApp } from "../app/AppContext";
import { useAction } from "../hooks/useAction";
import { LockIcon, MenuIcon, ShieldIcon } from "./icons";
import { Field, FormDialog } from "./ui";

const NAV: { to: string; label: string; end?: boolean }[] = [
  { to: "/", label: "Overview", end: true },
  { to: "/projects", label: "Projects" },
  { to: "/agents", label: "Agents" },
  { to: "/policies", label: "Policies" },
  { to: "/nodes", label: "Nodes" },
  { to: "/integrations", label: "Integrations" },
  { to: "/activity", label: "Activity" },
];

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
    announce("Editing unlocked.");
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

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <header className="sidebar">
        <div className="sidebar-top">
          <NavLink to="/" className="brand" onClick={() => setMenuOpen(false)}>
            <ShieldIcon width={22} height={22} />
            <span>AgentGate</span>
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
            <p className="workspace-label">Workspace</p>
            <p className="workspace-name">{meta.workspace.name}</p>
          </div>
          <nav aria-label="Workspace">
            <p className="nav-label" aria-hidden="true">
              Workspace
            </p>
            <ul>
              {NAV.map((item) => (
                <li key={item.to}>
                  <NavLink to={item.to} end={item.end} onClick={() => setMenuOpen(false)}>
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
          <div className="sidebar-footer">
            {meta.auth === "token" &&
              (locked ? (
                <div className="lock-state">
                  <p>
                    <LockIcon /> View only
                  </p>
                  <button type="button" className="btn btn-small" onClick={() => setUnlockOpen(true)}>
                    Unlock editing
                  </button>
                </div>
              ) : (
                <div className="lock-state">
                  <p>Editing unlocked</p>
                  <button
                    type="button"
                    className="btn btn-small"
                    onClick={() => {
                      lock();
                      announce("Editing locked.");
                    }}
                  >
                    Lock
                  </button>
                </div>
              ))}
            {meta.store === "memory" && canEdit && (
              <p className="sidebar-note">In-memory store: changes are lost when the server restarts.</p>
            )}
            <p className="sidebar-version">AgentGate Cloud {meta.version}</p>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        <Outlet />
      </main>
      <UnlockDialog open={unlockOpen} onClose={() => setUnlockOpen(false)} />
    </div>
  );
}
