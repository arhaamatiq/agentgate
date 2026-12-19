import {
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import { errorMessage } from "../api/client";
import type { FeedState, NodeStatus, Setup, SetupFile } from "../api/types";
import { useApp } from "../app/AppContext";
import { inlineCode } from "../lib/format";
import { initials, toneOf, type Tone } from "../lib/stats";
import { BlockIcon, CheckIcon, ClockIcon, CopyIcon, DoneIcon, DownloadIcon, LockIcon, RingIcon, SearchIcon, WarnIcon } from "./icons";

const APP_NAME = "AgentGate Cloud";

// ---- page frame ------------------------------------------------------------

export interface Crumb {
  to: string;
  label: string;
}

interface PageProps {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  /** The trail above the title; the page itself is the last step and is not a link. */
  crumbs?: Crumb[];
  /** Shown before the title, on its line (an avatar). */
  lead?: ReactNode;
  /** Shown under the description (tags). */
  meta?: ReactNode;
  children: ReactNode;
}

/** One page: sets the document title and renders the single h1 that route changes move focus to. */
export function Page({ title, description, actions, crumbs, lead, meta, children }: PageProps) {
  useEffect(() => {
    document.title = `${title} · ${APP_NAME}`;
  }, [title]);
  return (
    <>
      <header className="page-header">
        <div className="page-heading">
          {crumbs && crumbs.length > 0 && (
            <nav className="crumbs" aria-label="Breadcrumb">
              <ol>
                {crumbs.map((c) => (
                  <li key={c.to}>
                    <Link to={c.to}>{c.label}</Link>
                  </li>
                ))}
                <li aria-current="page">{title}</li>
              </ol>
            </nav>
          )}
          <div className="page-title-row">
            {lead}
            <h1 tabIndex={-1}>{title}</h1>
          </div>
          {description && <p className="page-description">{description}</p>}
          {meta && <div className="inline-row">{meta}</div>}
        </div>
        {actions && <div className="page-actions">{actions}</div>}
      </header>
      {children}
    </>
  );
}

interface SectionProps {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  /** Draw the section as a card with its header inside. */
  panel?: boolean;
  /** With `panel`: the content runs to the card's edges (a table or a list). */
  flush?: boolean;
  className?: string;
  children: ReactNode;
}

export function Section({ title, description, actions, panel, flush, className, children }: SectionProps) {
  const id = useId();
  const classes = ["section", panel ? "panel" : "", panel && flush ? "panel-flush" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return (
    <section className={classes} aria-labelledby={id}>
      <div className="section-header">
        <h2 id={id}>{title}</h2>
        {actions && <div className="section-actions">{actions}</div>}
        {description && <p className="section-description">{description}</p>}
      </div>
      {panel && !flush ? <div className="panel-body">{children}</div> : children}
    </section>
  );
}

// ---- states ----------------------------------------------------------------

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <p className="loading" role="status">
      {label}…
    </p>
  );
}

export function ErrorNotice({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div className="notice notice-error" role="alert">
      <WarnIcon />
      <p>{errorMessage(error)}</p>
      {onRetry && (
        <button type="button" className="btn btn-small" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

interface EmptyProps {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  icon?: ReactNode;
}

export function EmptyState({ title, children, action, icon }: EmptyProps) {
  return (
    <div className="empty">
      <span className="empty-icon">{icon ?? <SearchIcon />}</span>
      <p className="empty-title">{title}</p>
      {children && <p className="empty-body">{children}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

/** Shown where a write control would be when the workspace is view-only. */
export function LockedNotice({ what }: { what: string }) {
  return (
    <div className="notice notice-info">
      <p>Editing is locked. Unlock editing with the admin token to {what}.</p>
    </div>
  );
}

// ---- badges, tags, avatars -------------------------------------------------

export function VerdictBadge({ verdict, large }: { verdict: string; large?: boolean }) {
  const size = large ? " badge-lg" : "";
  if (verdict === "allow") {
    return (
      <span className={`badge badge-allow${size}`}>
        <CheckIcon /> Allowed
      </span>
    );
  }
  if (verdict === "block") {
    return (
      <span className={`badge badge-block${size}`}>
        <BlockIcon /> Blocked
      </span>
    );
  }
  if (verdict === "hold") {
    return (
      <span className={`badge badge-warn${size}`}>
        <ClockIcon /> Held
      </span>
    );
  }
  return <span className={`badge${size}`}>{verdict}</span>;
}

export function TierBadge({ tier }: { tier: string }) {
  if (tier === "autonomous") {
    return (
      <span className="badge badge-allow">
        <CheckIcon /> Autonomous
      </span>
    );
  }
  if (tier === "frozen") {
    return (
      <span className="badge badge-block">
        <LockIcon /> Frozen
      </span>
    );
  }
  return (
    <span className="badge badge-warn">
      <ClockIcon /> Supervised
    </span>
  );
}

export function FailClosedBadge() {
  return (
    <span className="badge badge-warn">
      <WarnIcon /> Fail-closed
    </span>
  );
}

const NODE_STATUS: Record<NodeStatus, { label: string; cls: string; icon: ReactNode }> = {
  online: { label: "Online", cls: "badge-allow", icon: <CheckIcon /> },
  degraded: { label: "Degraded", cls: "badge-warn", icon: <WarnIcon /> },
  offline: { label: "Offline", cls: "badge-block", icon: <BlockIcon /> },
  unknown: { label: "Not checked", cls: "", icon: <RingIcon /> },
};

export function NodeStatusBadge({ status }: { status: NodeStatus }) {
  const s = NODE_STATUS[status] ?? NODE_STATUS.unknown;
  return (
    <span className={`badge ${s.cls}`}>
      {s.icon} {s.label}
    </span>
  );
}

const FEED: Record<FeedState, { label: string; cls: string; icon: ReactNode }> = {
  enabled: { label: "Feed on", cls: "badge-allow", icon: <CheckIcon /> },
  disabled: { label: "Feed off", cls: "", icon: <RingIcon /> },
  unauthorized: { label: "Feed token rejected", cls: "badge-block", icon: <BlockIcon /> },
  unknown: { label: "Feed unknown", cls: "", icon: <RingIcon /> },
};

export function FeedBadge({ feed }: { feed: FeedState }) {
  const s = FEED[feed] ?? FEED.unknown;
  return (
    <span className={`badge ${s.cls}`}>
      {s.icon} {s.label}
    </span>
  );
}

export function AvailabilityBadge({ status }: { status: "available" | "planned" }) {
  return status === "available" ? (
    <span className="badge badge-allow">
      <CheckIcon /> Available
    </span>
  ) : (
    <span className="badge">
      <RingIcon /> Planned
    </span>
  );
}

interface TagProps {
  tone?: Tone;
  mono?: boolean;
  dot?: boolean;
  children: ReactNode;
}

/** A label with a colour that helps tell things apart. The text always carries the meaning. */
export function Tag({ tone = "neutral", mono, dot, children }: TagProps) {
  return <span className={`tag tone-${tone}${mono ? " mono" : ""}${dot ? " tag-dot" : ""}`}>{children}</span>;
}

/** Initials in a tile whose colour follows the id, so an agent looks the same on every page. */
export function Avatar({ name, id, size }: { name: string; id?: string; size?: number }) {
  const style = size ? ({ "--avatar": `${size}px` } as CSSProperties) : undefined;
  return (
    <span className={`avatar tone-${toneOf(id ?? name)}`} style={style} aria-hidden="true">
      {initials(name)}
    </span>
  );
}

// ---- figures ---------------------------------------------------------------

interface KpiProps {
  label: string;
  icon?: ReactNode;
  value: ReactNode;
  unit?: string;
  sub?: ReactNode;
  children?: ReactNode;
}

/** A stat tile: label, one number, a line of context. */
export function Kpi({ label, icon, value, unit, sub, children }: KpiProps) {
  return (
    <div className="kpi">
      <p className="kpi-label">
        {icon}
        {label}
      </p>
      <p className="kpi-value">
        {value}
        {unit && <small>{unit}</small>}
      </p>
      {sub && <p className="kpi-sub">{sub}</p>}
      {children}
    </div>
  );
}

/** A thin bar for a share between 0 and 1. Decorative: the number beside it is the value. */
export function Meter({ value, kind }: { value: number | null; kind?: "block" }) {
  const pct = value === null ? 0 : Math.max(0, Math.min(1, value)) * 100;
  return (
    <span className={`meter${kind ? ` meter-${kind}` : ""}`} aria-hidden="true">
      <span style={{ width: `${pct}%` }} />
    </span>
  );
}

// ---- forms -----------------------------------------------------------------

/** The number of a form section, for the eye only: the legend says what the section is. */
export function StepNumber({ n }: { n: number }) {
  return (
    <span className="step-number" aria-hidden="true">
      {n}
    </span>
  );
}

export interface ControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
  required?: boolean;
}

interface FieldProps {
  label: string;
  hint?: ReactNode;
  error?: string;
  required?: boolean;
  optional?: boolean;
  children: (control: ControlProps) => ReactNode;
}

/** Label, control, hint and error wired together so the control announces all three. */
export function Field({ label, hint, error, required, optional, children }: FieldProps) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy = [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className={`field${error ? " field-invalid" : ""}`}>
      <label htmlFor={id}>
        {label}
        {optional && <span className="field-optional"> (optional)</span>}
      </label>
      {children({
        id,
        "aria-describedby": describedBy,
        "aria-invalid": error ? true : undefined,
        required: required || undefined,
      })}
      {hint && (
        <p className="field-hint" id={hintId}>
          {hint}
        </p>
      )}
      {error && (
        <p className="field-error" id={errorId}>
          <WarnIcon /> {error}
        </p>
      )}
    </div>
  );
}

// ---- dialog ----------------------------------------------------------------

interface DialogProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  /** "drawer" docks the dialog to the right edge on wide screens. */
  variant?: "modal" | "drawer";
  wide?: boolean;
}

/**
 * A native modal <dialog>: the browser traps focus, closes on Escape and gives
 * focus back to the control that opened it.
 */
export function Dialog({ open, title, onClose, children, footer, variant = "modal", wide }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    if (!open && el.open) el.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      className={`dialog dialog-${variant}${wide ? " dialog-wide" : ""}`}
      aria-labelledby={titleId}
      onClose={onClose}
    >
      {open && (
        <>
          <div className="dialog-header">
            <h2 id={titleId}>{title}</h2>
          </div>
          <div className="dialog-body">{children}</div>
          {footer && <div className="dialog-footer">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

interface FormDialogProps {
  open: boolean;
  title: string;
  submitLabel: string;
  pending: boolean;
  error: unknown;
  onSubmit: () => void;
  onClose: () => void;
  children: ReactNode;
  danger?: boolean;
}

/** A dialog whose body is one form. Enter submits; Cancel and Escape close. */
export function FormDialog({ open, title, submitLabel, pending, error, onSubmit, onClose, children, danger }: FormDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    if (!open && el.open) el.close();
  }, [open]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!pending) onSubmit();
  };
  return (
    <dialog ref={ref} className="dialog dialog-modal" aria-labelledby={titleId} onClose={onClose}>
      {open && (
        <form onSubmit={submit} noValidate>
          <div className="dialog-header">
            <h2 id={titleId}>{title}</h2>
          </div>
          <div className="dialog-body">
            {children}
            <ErrorNotice error={error} />
          </div>
          <div className="dialog-footer">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className={`btn ${danger ? "btn-danger" : "btn-primary"}`} disabled={pending}>
              {pending ? "Working…" : submitLabel}
            </button>
          </div>
        </form>
      )}
    </dialog>
  );
}

// ---- code ------------------------------------------------------------------

export function CopyButton({ text, what }: { text: string; what: string }) {
  const { announce } = useApp();
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      announce(`Copied ${what} to the clipboard.`, { toast: true });
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 2000);
    } catch {
      announce("Copying failed. Select the text and copy it manually.");
    }
  };
  return (
    <button type="button" className="btn btn-small" onClick={copy} aria-label={`${copied ? "Copied" : "Copy"} ${what}`}>
      {copied ? <DoneIcon /> : <CopyIcon />}
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function download(file: SetupFile) {
  const url = URL.createObjectURL(new Blob([file.content], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = file.path.split("/").pop() || "file.txt";
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** One generated file: its path, what it is for, and the content in a keyboard-scrollable block. */
export function CodeFile({ file, canDownload }: { file: SetupFile; canDownload?: boolean }) {
  return (
    <div className="code">
      <div className="code-header">
        <div>
          <p className="code-path">{file.path}</p>
          {file.description && <p className="code-description">{file.description}</p>}
        </div>
        <div className="code-actions">
          {canDownload && (
            <button type="button" className="btn btn-small" onClick={() => download(file)} aria-label={`Download ${file.path}`}>
              <DownloadIcon />
              Download
            </button>
          )}
          <CopyButton text={file.content} what={file.path} />
        </div>
      </div>
      {/* Focusable so keyboard users can scroll long lines. */}
      <div className="code-scroll" role="region" aria-label={`Contents of ${file.path}`} tabIndex={0}>
        <pre>
          <code>{file.content}</code>
        </pre>
      </div>
    </div>
  );
}

// ---- tabs ------------------------------------------------------------------

export interface TabItem {
  id: string;
  label: string;
  content: ReactNode;
}

/** ARIA tabs with automatic activation: arrow keys, Home and End move between tabs. */
export function Tabs({ label, items, className }: { label: string; items: TabItem[]; className?: string }) {
  const base = useId();
  const [picked, setPicked] = useState(items[0]?.id ?? "");
  const refs = useRef(new Map<string, HTMLButtonElement>());
  const active = items.find((t) => t.id === picked) ?? items[0];
  if (!active) return null;

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = items.findIndex((t) => t.id === active.id);
    let next = -1;
    if (e.key === "ArrowRight") next = (i + 1) % items.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + items.length) % items.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = items.length - 1;
    const target = items[next];
    if (!target) return;
    e.preventDefault();
    setPicked(target.id);
    refs.current.get(target.id)?.focus();
  };

  return (
    <div className={`tabs${className ? ` ${className}` : ""}`}>
      {/* eslint-disable-next-line jsx-a11y/interactive-supports-focus -- focus lives on the tabs (roving tabindex) */}
      <div className="tablist" role="tablist" aria-label={label} onKeyDown={onKeyDown}>
        {items.map((t) => (
          <button
            key={t.id}
            ref={(el) => {
              if (el) refs.current.set(t.id, el);
              else refs.current.delete(t.id);
            }}
            type="button"
            role="tab"
            id={`${base}-tab-${t.id}`}
            aria-selected={t.id === active.id}
            aria-controls={`${base}-panel-${t.id}`}
            tabIndex={t.id === active.id ? 0 : -1}
            className="tab"
            onClick={() => setPicked(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div
        className="tabpanel"
        role="tabpanel"
        id={`${base}-panel-${active.id}`}
        aria-labelledby={`${base}-tab-${active.id}`}
      >
        {active.content}
      </div>
    </div>
  );
}

export function FileTabs({ label, files, canDownload }: { label: string; files: SetupFile[]; canDownload?: boolean }) {
  if (files.length === 0) return null;
  return (
    <Tabs
      label={label}
      className="file-tabs"
      items={files.map((f, i) => ({
        id: `${i}`,
        label: f.path,
        content: <CodeFile file={f} canDownload={canDownload} />,
      }))}
    />
  );
}

/** The numbered steps of a generated setup. Backticks in a step mark code. */
export function SetupSteps({ steps }: { steps: Setup["steps"] }) {
  if (steps.length === 0) return null;
  return (
    <ol className="steps">
      {steps.map((s) => (
        <li key={s.title}>
          <strong>{s.title}</strong>
          {s.detail && (
            <span>
              {inlineCode(s.detail).map((part, i) => (part.code ? <code key={i}>{part.text}</code> : part.text))}
            </span>
          )}
        </li>
      ))}
    </ol>
  );
}

// ---- tables ----------------------------------------------------------------

/** Wide tables scroll sideways inside a focusable region instead of breaking the page width. */
export function TableScroll({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}

export function DefinitionList({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="dl">
      {items.map(([term, value]) => (
        <div className="dl-row" key={term}>
          <dt>{term}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
