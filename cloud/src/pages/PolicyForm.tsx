import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Policy, PolicyInput, PolicyOperation } from "../api/types";
import { useApp } from "../app/AppContext";
import { WarnIcon } from "../components/icons";
import { ErrorNotice, Field, Loading, LockedNotice, Page } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { splitError } from "../lib/errors";
import { splitList } from "../lib/format";

const FIELD_LABELS: Record<string, string> = {
  name: "Name",
  description: "Description",
  allowed_operations: "Allowed operations",
  allowed_resources: "Allowed resources",
  deny_operations: "Denied operations",
  max_rate: "Calls per minute",
};

export function PolicyFormPage() {
  const { id } = useParams();
  const { canEdit } = useApp();
  const editing = id !== undefined;
  const policy = useQuery(`policy:${id ?? ""}`, (s) => (id ? api.policy(id, s) : Promise.resolve(null)));

  return (
    <Page
      title={editing ? "Edit policy" : "New policy"}
      back={editing ? { to: `/policies/${id}`, label: "Policy" } : { to: "/policies", label: "Policies" }}
    >
      {!canEdit ? (
        <LockedNotice what={editing ? "edit this policy" : "write a policy"} />
      ) : policy.error ? (
        <ErrorNotice error={policy.error} onRetry={policy.reload} />
      ) : policy.data === undefined ? (
        <Loading label="Loading policy" />
      ) : (
        <PolicyForm key={id ?? "new"} policy={policy.data} />
      )}
    </Page>
  );
}

interface OperationPickerProps {
  legend: string;
  help: string;
  operations: PolicyOperation[];
  picked: Set<string>;
  onToggle: (id: string) => void;
  extra: string;
  onExtra: (value: string) => void;
  extraHint: string;
  error?: string;
}

/** The engine's operation classes as checkboxes, plus free-form entries (a tool's verb or full name). */
function OperationPicker({ legend, help, operations, picked, onToggle, extra, onExtra, extraHint, error }: OperationPickerProps) {
  const base = useId();
  return (
    <fieldset className="form-section" aria-describedby={`${base}-help${error ? ` ${base}-error` : ""}`}>
      <legend>{legend}</legend>
      <p className="choice-help" id={`${base}-help`}>
        {help}
      </p>
      <div className="check-grid">
        {operations.map((op) => (
          <div className="check" key={op.id}>
            <input
              type="checkbox"
              id={`${base}-${op.id}`}
              checked={picked.has(op.id)}
              onChange={() => onToggle(op.id)}
              aria-describedby={`${base}-${op.id}-desc`}
            />
            <div>
              <label htmlFor={`${base}-${op.id}`} className="mono">
                {op.id}
              </label>
              <p className="check-description" id={`${base}-${op.id}-desc`}>
                {op.description}
              </p>
            </div>
          </div>
        ))}
      </div>
      <Field label="Other operations" optional hint={extraHint}>
        {(c) => (
          <input
            {...c}
            type="text"
            className="mono"
            autoCapitalize="none"
            spellCheck={false}
            value={extra}
            onChange={(e) => onExtra(e.target.value)}
          />
        )}
      </Field>
      {error && (
        <p className="field-error" id={`${base}-error`}>
          <WarnIcon /> {error}
        </p>
      )}
    </fieldset>
  );
}

function split(values: string[], known: Set<string>): { picked: Set<string>; extra: string } {
  return {
    picked: new Set(values.filter((v) => known.has(v))),
    extra: values.filter((v) => !known.has(v)).join(", "),
  };
}

function toggle(set: Set<string>, id: string): Set<string> {
  const next = new Set(set);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  return next;
}

function PolicyForm({ policy }: { policy: Policy | null }) {
  const { meta, announce } = useApp();
  const navigate = useNavigate();
  const operations = meta.policy_operations;
  const known = new Set(operations.map((o) => o.id));
  const initialAllowed = split(policy?.allowed_operations ?? [], known);
  const initialDenied = split(policy?.deny_operations ?? [], known);

  const [name, setName] = useState(policy?.name ?? "");
  const [description, setDescription] = useState(policy?.description ?? "");
  const [allowed, setAllowed] = useState(initialAllowed.picked);
  const [allowedExtra, setAllowedExtra] = useState(initialAllowed.extra);
  const [denied, setDenied] = useState(initialDenied.picked);
  const [deniedExtra, setDeniedExtra] = useState(initialDenied.extra);
  const [resources, setResources] = useState((policy?.allowed_resources ?? []).join("\n"));
  const [maxRate, setMaxRate] = useState(String(policy?.max_rate ?? 0));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [attempt, setAttempt] = useState(0);
  const summaryRef = useRef<HTMLDivElement>(null);

  // Checked classes in the engine's order, then the free-form entries.
  const collect = (picked: Set<string>, extra: string) => [
    ...operations.filter((o) => picked.has(o.id)).map((o) => o.id),
    ...splitList(extra, true).filter((v) => !picked.has(v)),
  ];

  const save = useAction(async () => {
    const input: PolicyInput = {
      name: name.trim(),
      description: description.trim(),
      allowed_operations: collect(allowed, allowedExtra),
      allowed_resources: splitList(resources),
      deny_operations: collect(denied, deniedExtra),
      max_rate: Number.parseInt(maxRate, 10) || 0,
    };
    const saved = policy ? await api.updatePolicy(policy.id, input) : await api.createPolicy(input);
    announce(policy ? "Policy saved." : `Policy ${saved.name} created.`);
    navigate(`/policies/${saved.id}`);
  });
  const server = splitError(save.error, FIELD_LABELS);

  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    if (save.pending) return;
    const found: Record<string, string> = {};
    if (name.trim() === "") found.name = "Give the policy a name.";
    if (collect(allowed, allowedExtra).length === 0) {
      found.allowed_operations = "Allow at least one operation; a policy that allows nothing blocks every call.";
    }
    const rate = Number(maxRate);
    if (maxRate.trim() !== "" && (!Number.isInteger(rate) || rate < 0)) {
      found.max_rate = "Enter a whole number of calls per minute, or 0 for no limit.";
    }
    setErrors(found);
    setAttempt((n) => n + 1);
    if (Object.keys(found).length === 0) void save.run();
  };

  const problems = Object.entries({ ...server.fields, ...errors }).filter(([, msg]) => msg);
  useEffect(() => {
    if (attempt > 0 && summaryRef.current) summaryRef.current.focus();
  }, [attempt]);
  const err = (field: string): string | undefined => errors[field] || server.fields[field] || undefined;

  return (
    <form className="form-page" onSubmit={submit} noValidate aria-label={policy ? "Edit policy" : "New policy"}>
      {problems.length > 0 && (
        <div className="notice notice-error" role="alert" tabIndex={-1} ref={summaryRef}>
          <WarnIcon />
          <div>
            <p>
              <strong>{problems.length === 1 ? "One thing needs fixing:" : `${problems.length} things need fixing:`}</strong>
            </p>
            <ul>
              {problems.map(([field, msg]) => (
                <li key={field}>{msg}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      <fieldset className="form-section">
        <legend>Policy</legend>
        <Field label="Name" error={err("name")} required>
          {(c) => <input {...c} type="text" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <Field label="Description" error={err("description")} optional>
          {(c) => <textarea {...c} rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />}
        </Field>
      </fieldset>

      <OperationPicker
        legend="Allowed operations"
        help="What the agent may do. Anything not allowed is blocked or, when genuinely ambiguous, sent to the LLM judge."
        operations={operations}
        picked={allowed}
        onToggle={(id) => setAllowed((s) => toggle(s, id))}
        extra={allowedExtra}
        onExtra={setAllowedExtra}
        extraHint="A tool's own verb or full name, separated by commas: for example delete, restart_service."
        error={err("allowed_operations")}
      />

      <fieldset className="form-section">
        <legend>Allowed resources</legend>
        <Field
          label="Resources"
          error={err("allowed_resources")}
          optional
          hint="One per line: table or service names, absolute paths, URLs, recipients. A path covers what is under it; a URL never covers another host."
        >
          {(c) => (
            <textarea
              {...c}
              rows={5}
              className="mono"
              autoCapitalize="none"
              spellCheck={false}
              value={resources}
              onChange={(e) => setResources(e.target.value)}
            />
          )}
        </Field>
      </fieldset>

      <OperationPicker
        legend="Denied operations"
        help="Operations that are never allowed under this policy. A denial always wins over an allowance."
        operations={operations}
        picked={denied}
        onToggle={(id) => setDenied((s) => toggle(s, id))}
        extra={deniedExtra}
        onExtra={setDeniedExtra}
        extraHint="A tool's own verb or full name, separated by commas."
        error={err("deny_operations")}
      />

      <fieldset className="form-section">
        <legend>Rate limit</legend>
        <Field label="Calls per minute" error={err("max_rate")} hint="0 means no limit.">
          {(c) => (
            <input
              {...c}
              type="number"
              min={0}
              step={1}
              inputMode="numeric"
              className="input-short"
              value={maxRate}
              onChange={(e) => setMaxRate(e.target.value)}
            />
          )}
        </Field>
      </fieldset>

      <ErrorNotice error={server.general} />
      <div className="form-actions">
        <Link className="btn" to={policy ? `/policies/${policy.id}` : "/policies"}>
          Cancel
        </Link>
        <button type="submit" className="btn btn-primary" disabled={save.pending}>
          {save.pending ? "Working…" : policy ? "Save changes" : "Create policy"}
        </button>
      </div>
    </form>
  );
}
