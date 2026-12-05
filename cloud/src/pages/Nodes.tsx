import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Node, NodeInput } from "../api/types";
import { useApp } from "../app/AppContext";
import { EditIcon, NodesIcon, PlusIcon, RefreshIcon, TrashIcon } from "../components/icons";
import {
  CodeFile,
  Dialog,
  EmptyState,
  ErrorNotice,
  FeedBadge,
  Field,
  FormDialog,
  Loading,
  NodeStatusBadge,
  Page,
  TableScroll,
  Tag,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { splitError, withConflictHint } from "../lib/errors";
import { formatDateTime, formatWhen, plural } from "../lib/format";
import { integrationName, integrationsOfKind } from "../lib/registry";

interface NodeDialogProps {
  open: boolean;
  node?: Node;
  onClose: () => void;
  onSaved: (node: Node) => void;
}

function NodeDialog({ open, node, onClose, onSaved }: NodeDialogProps) {
  const { registry } = useApp();
  const targets = integrationsOfKind(registry, "deployment").filter((d) => d.status === "available");
  const [name, setName] = useState(node?.name ?? "");
  const [url, setUrl] = useState(node?.url ?? "");
  const [deployment, setDeployment] = useState(node?.deployment ?? "");
  const [token, setToken] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const action = useAction(async () => {
    const found: Record<string, string> = {};
    if (name.trim() === "") found.name = "Give the node a name.";
    if (!/^https?:\/\/\S+$/i.test(url.trim())) found.url = "Enter the gateway's address, starting with http:// or https://.";
    if (deployment === "") found.deployment = "Choose where this gateway runs.";
    setErrors(found);
    if (Object.keys(found).length > 0) return;
    const input: NodeInput = { name: name.trim(), url: url.trim().replace(/\/+$/, ""), deployment };
    if (token !== "") input.token = token;
    const saved = node ? await api.updateNode(node.id, input) : await api.createNode(input);
    onSaved(saved);
  });
  const server = splitError(action.error, { name: "Name", url: "Gateway URL", deployment: "Deployment target", token: "Feed token" });
  const err = (f: string) => errors[f] || server.fields[f] || undefined;
  return (
    <FormDialog
      open={open}
      title={node ? "Edit node" : "Register node"}
      submitLabel={node ? "Save changes" : "Register node"}
      pending={action.pending}
      error={server.general}
      onSubmit={() => void action.run()}
      onClose={onClose}
    >
      {!node && (
        <p>
          A node is an AgentGate gateway you already run. Registering it lets this workspace check its health and show
          its decisions; the gateway keeps enforcing on its own either way.
        </p>
      )}
      <Field label="Name" error={err("name")} required>
        {(c) => <input {...c} type="text" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field
        label="Gateway URL"
        error={err("url")}
        required
        hint="The address this server can reach the gateway on, for example http://localhost:8080."
      >
        {(c) => (
          <input
            {...c}
            type="url"
            className="mono"
            autoCapitalize="none"
            spellCheck={false}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        )}
      </Field>
      <Field label="Deployment target" error={err("deployment")} required>
        {(c) => (
          <select {...c} value={deployment} onChange={(e) => setDeployment(e.target.value)}>
            <option value="">Choose a target</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        )}
      </Field>
      <Field
        label="Feed token"
        error={err("token")}
        optional
        hint={
          node?.has_token
            ? "A token is stored. Leave this empty to keep it; it is never shown again."
            : "Only if the gateway's decision feed requires one. It is stored on the server and never shown again."
        }
      >
        {(c) => (
          <input {...c} type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
        )}
      </Field>
    </FormDialog>
  );
}

function PolicyFileDialog({ node, onClose }: { node: Node | null; onClose: () => void }) {
  const file = useQuery(`node-policy:${node?.id ?? ""}`, (s) =>
    node ? api.nodePolicy(node.id, s) : Promise.resolve(null),
  );
  return (
    <Dialog
      open={node !== null}
      title={node ? `Policy file for ${node.name}` : "Policy file"}
      onClose={onClose}
      wide
      footer={
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Close
        </button>
      }
    >
      <p>
        The gateway&apos;s policy file for every agent assigned to this node. Save it and start the gateway with{" "}
        <code>--config policy.yaml</code>.
      </p>
      <ErrorNotice error={file.error} onRetry={file.reload} />
      {file.loading && <Loading label="Generating policy file" />}
      {file.data && <CodeFile file={file.data} canDownload />}
    </Dialog>
  );
}

/** The node's own /readyz answer, or why it could not be reached. */
function checksText(node: Node): string {
  const entries = Object.entries(node.checks ?? {});
  if (entries.length === 0) return node.status_detail || "";
  return entries.map(([k, v]) => `${k} ${v}`).join(" · ");
}

export function NodesPage() {
  const { canEdit, registry, announce } = useApp();
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const [dialog, setDialog] = useState<{ key: number; open: boolean; node?: Node }>({ key: 0, open: false });
  const [policyFor, setPolicyFor] = useState<Node | null>(null);
  const [deleting, setDeleting] = useState<Node | null>(null);
  const [fresh, setFresh] = useState<Record<string, Node>>({});
  const [checking, setChecking] = useState<string | null>(null);
  const [checkError, setCheckError] = useState<unknown>(undefined);

  const remove = useAction(async () => {
    if (!deleting) return;
    await api.deleteNode(deleting.id);
    announce(`Node ${deleting.name} removed.`, { toast: true });
    setDeleting(null);
    nodes.reload();
  });

  const check = async (node: Node) => {
    setChecking(node.id);
    setCheckError(undefined);
    try {
      const updated = await api.checkNode(node.id);
      setFresh((f) => ({ ...f, [updated.id]: updated }));
      announce(`${updated.name} is ${updated.status}. Decision feed ${updated.feed}.`, { toast: true });
    } catch (err) {
      setCheckError(err);
    } finally {
      setChecking(null);
    }
  };

  const openDialog = (node?: Node) => setDialog((d) => ({ key: d.key + 1, open: true, node }));

  // ?new=1 (from the command palette) opens the form straight away, then leaves the address.
  const [params, setParams] = useSearchParams();
  const wantsNew = params.get("new") === "1";
  const [seenNew, setSeenNew] = useState(false);
  if (wantsNew !== seenNew) {
    setSeenNew(wantsNew);
    if (wantsNew && canEdit) setDialog((d) => ({ key: d.key + 1, open: true }));
  }
  useEffect(() => {
    if (wantsNew) setParams({}, { replace: true });
  }, [wantsNew, setParams]);
  // A "Check now" result is newer than the list it was loaded with.
  const list = (nodes.data ?? []).map((n) => {
    const f = fresh[n.id];
    return f && (f.last_checked_at ?? "") >= (n.last_checked_at ?? "") ? f : n;
  });

  return (
    <Page
      title="Nodes"
      description="Nodes are the gateways that enforce policy next to your agents. They run on infrastructure you own; this workspace only checks on them."
      meta={
        nodes.data && nodes.data.length > 0 ? (
          <span className="count-line">
            {list.filter((n) => n.status === "online").length} of {plural(list.length, "node")} online
          </span>
        ) : undefined
      }
      actions={
        canEdit ? (
          <button type="button" className="btn btn-primary" onClick={() => openDialog()}>
            <PlusIcon /> Register node
          </button>
        ) : undefined
      }
    >
      <ErrorNotice error={nodes.error} onRetry={nodes.reload} />
      <ErrorNotice error={checkError} />
      {!nodes.data ? (
        nodes.loading && <Loading label="Loading nodes" />
      ) : list.length === 0 ? (
        <EmptyState
          title="No nodes registered"
          icon={<NodesIcon />}
          action={
            canEdit ? (
              <button type="button" className="btn btn-primary" onClick={() => openDialog()}>
                Register node
              </button>
            ) : undefined
          }
        >
          Start an AgentGate gateway, then register its address here to see its health and its decisions.
        </EmptyState>
      ) : (
        <TableScroll label="Nodes">
          <table className="table">
            <caption className="sr-only">Registered nodes</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Status</th>
                <th scope="col">Decision feed</th>
                <th scope="col">Target</th>
                <th scope="col" className="num">
                  Agents
                </th>
                <th scope="col">Last checked</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.map((n) => (
                <tr key={n.id}>
                  <th scope="row" className="cell-main">
                    <span className="name-cell">
                      <span className="node-icon">
                        <NodesIcon />
                      </span>
                      <span>
                        {n.name}
                        <span className="cell-sub mono wrap-anywhere">{n.url}</span>
                      </span>
                    </span>
                  </th>
                  <td>
                    <NodeStatusBadge status={n.status} />
                    <span className="cell-sub">{checksText(n)}</span>
                  </td>
                  <td>
                    <FeedBadge feed={n.feed} />
                  </td>
                  <td>
                    <Tag tone={n.deployment === "azure" ? "blue" : n.deployment === "local" ? "slate" : "teal"}>
                      {integrationName(registry, n.deployment)}
                    </Tag>
                  </td>
                  <td className="num">{n.agent_count}</td>
                  <td className="ts nowrap">
                    {n.last_checked_at ? (
                      <time dateTime={n.last_checked_at} title={formatDateTime(n.last_checked_at)}>
                        {formatWhen(n.last_checked_at)}
                      </time>
                    ) : (
                      "Never"
                    )}
                  </td>
                  <td>
                    <div className="row-actions">
                      {canEdit && (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => void check(n)}
                          disabled={checking === n.id}
                          aria-label={`${checking === n.id ? "Checking…" : "Check now"}: ${n.name}`}
                        >
                          <RefreshIcon />
                          {checking === n.id ? "Checking…" : "Check now"}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-small"
                        onClick={() => setPolicyFor(n)}
                        aria-label={`Policy file for ${n.name}`}
                      >
                        Policy file
                      </button>
                      {canEdit && (
                        <>
                          <button
                            type="button"
                            className="btn btn-small btn-icon-sm"
                            onClick={() => openDialog(n)}
                            aria-label={`Edit ${n.name}`}
                            title="Edit"
                          >
                            <EditIcon />
                          </button>
                          <button
                            type="button"
                            className="btn btn-small btn-icon-sm btn-danger-quiet"
                            onClick={() => {
                              remove.reset();
                              setDeleting(n);
                            }}
                            aria-label={`Remove ${n.name}`}
                            title="Remove"
                          >
                            <TrashIcon />
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}

      <NodeDialog
        key={dialog.key}
        open={dialog.open}
        node={dialog.node}
        onClose={() => setDialog((d) => ({ ...d, open: false }))}
        onSaved={(saved) => {
          setDialog((d) => ({ ...d, open: false }));
          setFresh((f) => ({ ...f, [saved.id]: saved }));
          announce(`Node ${saved.name} saved. It is ${saved.status}.`, { toast: true });
          nodes.reload();
        }}
      />
      <PolicyFileDialog node={policyFor} onClose={() => setPolicyFor(null)} />
      <FormDialog
        open={deleting !== null}
        title="Remove node"
        submitLabel="Remove node"
        danger
        pending={remove.pending}
        error={withConflictHint(
          remove.error,
          "Agents are still assigned to this node. Move them to another node (or to none) first.",
        )}
        onSubmit={() => void remove.run()}
        onClose={() => setDeleting(null)}
      >
        <p>
          Remove <strong>{deleting?.name}</strong> from this workspace? The gateway itself is not touched and keeps
          running.
        </p>
      </FormDialog>
    </Page>
  );
}
