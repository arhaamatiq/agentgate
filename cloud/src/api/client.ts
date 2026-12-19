import type {
  ActivityPage,
  Agent,
  AgentInput,
  AgentQualifications,
  ApiErrorBody,
  Approval,
  CategoriesInput,
  Meta,
  Node,
  NodeInput,
  Policy,
  PolicyInput,
  Project,
  ProjectInput,
  Registry,
  Setup,
  SetupFile,
  TaskRun,
  TaskRunsPage,
} from "./types";

const TOKEN_KEY = "agentgate.cloud.admin_token";

// The admin token lives in sessionStorage: it is gone when the tab closes and
// is never written anywhere that outlives the session.
export const tokenStore = {
  get(): string | null {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  },
  set(token: string): void {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, token);
    } catch {
      /* storage unavailable: the token then only lasts for this page */
    }
  },
  clear(): void {
    try {
      window.sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* nothing to clear */
    }
  },
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fields: Record<string, string>;

  constructor(status: number, code: string, message: string, fields: Record<string, string> = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

/** Listeners told when the server rejects the stored token, so the UI can lock again. */
const unauthorizedListeners = new Set<() => void>();
export function onUnauthorized(fn: () => void): () => void {
  unauthorizedListeners.add(fn);
  return () => unauthorizedListeners.delete(fn);
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  token?: string | null;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  // Reads are open; only writes carry the token.
  const token = opts.token !== undefined ? opts.token : method === "GET" ? null : tokenStore.get();
  if (token) headers["Authorization"] = `Bearer ${token}`;

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: opts.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "network", "Could not reach the AgentGate Cloud API. Check that it is running.");
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = undefined;
    }
  }
  if (!res.ok) {
    const body = data as Partial<ApiErrorBody> | undefined;
    const code = body?.error?.code ?? `http_${res.status}`;
    const message = body?.error?.message ?? `The server answered ${res.status} ${res.statusText}.`;
    if (res.status === 401 && method !== "GET" && path !== "/api/v1/auth/check") {
      unauthorizedListeners.forEach((fn) => fn());
    }
    throw new ApiError(res.status, code, message, body?.error?.fields ?? {});
  }
  return data as T;
}

function query(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

export interface ActivityQuery {
  node_id?: string;
  agent?: string;
  tool?: string;
  verdict?: string;
  since?: string;
  limit?: number;
}

export const api = {
  meta: (signal?: AbortSignal) => request<Meta>("/api/v1/meta", { signal }),
  /** Resolves when the token is accepted (or auth is open); rejects with a 401 ApiError otherwise. */
  checkToken: (token: string) => request<void>("/api/v1/auth/check", { method: "POST", token }),

  projects: (signal?: AbortSignal) =>
    request<{ projects: Project[] }>("/api/v1/projects", { signal }).then((r) => r.projects ?? []),
  project: (id: string, signal?: AbortSignal) => request<Project>(`/api/v1/projects/${encodeURIComponent(id)}`, { signal }),
  createProject: (input: ProjectInput) => request<Project>("/api/v1/projects", { method: "POST", body: input }),
  updateProject: (id: string, input: Partial<ProjectInput>) =>
    request<Project>(`/api/v1/projects/${encodeURIComponent(id)}`, { method: "PATCH", body: input }),
  deleteProject: (id: string) => request<void>(`/api/v1/projects/${encodeURIComponent(id)}`, { method: "DELETE" }),

  agents: (projectId?: string, signal?: AbortSignal) =>
    request<{ agents: Agent[] }>(`/api/v1/agents${query({ project_id: projectId })}`, { signal }).then(
      (r) => r.agents ?? [],
    ),
  agent: (id: string, signal?: AbortSignal) => request<Agent>(`/api/v1/agents/${encodeURIComponent(id)}`, { signal }),
  createAgent: (input: AgentInput) => request<Agent>("/api/v1/agents", { method: "POST", body: input }),
  updateAgent: (id: string, input: Partial<AgentInput>) =>
    request<Agent>(`/api/v1/agents/${encodeURIComponent(id)}`, { method: "PATCH", body: input }),
  deleteAgent: (id: string) => request<void>(`/api/v1/agents/${encodeURIComponent(id)}`, { method: "DELETE" }),
  agentSetup: (id: string, signal?: AbortSignal) =>
    request<Setup>(`/api/v1/agents/${encodeURIComponent(id)}/setup`, { signal }),
  qualifications: (id: string, signal?: AbortSignal) =>
    request<AgentQualifications>(`/api/v1/agents/${encodeURIComponent(id)}/qualifications`, { signal }),
  setCategories: (id: string, input: CategoriesInput) =>
    request<AgentQualifications>(`/api/v1/agents/${encodeURIComponent(id)}/categories`, { method: "PUT", body: input }),
  // A preview persists nothing, so the server needs no token for it.
  setupPreview: (input: AgentInput, signal?: AbortSignal) =>
    request<Setup>("/api/v1/agents/setup-preview", { method: "POST", body: input, token: null, signal }),

  policies: (signal?: AbortSignal) =>
    request<{ policies: Policy[] }>("/api/v1/policies", { signal }).then((r) => r.policies ?? []),
  policy: (id: string, signal?: AbortSignal) => request<Policy>(`/api/v1/policies/${encodeURIComponent(id)}`, { signal }),
  createPolicy: (input: PolicyInput) => request<Policy>("/api/v1/policies", { method: "POST", body: input }),
  updatePolicy: (id: string, input: Partial<PolicyInput>) =>
    request<Policy>(`/api/v1/policies/${encodeURIComponent(id)}`, { method: "PATCH", body: input }),
  deletePolicy: (id: string) => request<void>(`/api/v1/policies/${encodeURIComponent(id)}`, { method: "DELETE" }),
  policyYaml: (id: string, signal?: AbortSignal) =>
    request<SetupFile>(`/api/v1/policies/${encodeURIComponent(id)}/yaml`, { signal }),

  nodes: (signal?: AbortSignal) => request<{ nodes: Node[] }>("/api/v1/nodes", { signal }).then((r) => r.nodes ?? []),
  createNode: (input: NodeInput) => request<Node>("/api/v1/nodes", { method: "POST", body: input }),
  updateNode: (id: string, input: Partial<NodeInput>) =>
    request<Node>(`/api/v1/nodes/${encodeURIComponent(id)}`, { method: "PATCH", body: input }),
  deleteNode: (id: string) => request<void>(`/api/v1/nodes/${encodeURIComponent(id)}`, { method: "DELETE" }),
  checkNode: (id: string) => request<Node>(`/api/v1/nodes/${encodeURIComponent(id)}/check`, { method: "POST" }),
  nodePolicy: (id: string, signal?: AbortSignal) =>
    request<SetupFile>(`/api/v1/nodes/${encodeURIComponent(id)}/policy`, { signal }),

  integrations: (signal?: AbortSignal) => request<Registry>("/api/v1/integrations", { signal }),

  activity: (q: ActivityQuery = {}, signal?: AbortSignal) =>
    request<ActivityPage>(`/api/v1/activity${query({ ...q })}`, { signal }).then((r) => ({
      decisions: r.decisions ?? [],
      sources: r.sources ?? [],
    })),

  approvals: (q: { status?: string; agent_id?: string } = {}, signal?: AbortSignal) =>
    request<{ approvals: Approval[] }>(`/api/v1/approvals${query(q)}`, { signal }).then((r) => r.approvals ?? []),
  resolveApproval: (id: string, input: { decision: "approve" | "reject"; reviewer: string; note?: string }) =>
    request<Approval>(`/api/v1/approvals/${encodeURIComponent(id)}/resolve`, { method: "POST", body: input }),

  runs: (q: { agent_id?: string; category?: string; status?: string; limit?: number } = {}, signal?: AbortSignal) =>
    request<TaskRunsPage>(`/api/v1/runs${query(q)}`, { signal }).then((r) => ({
      runs: r.runs ?? [],
      summary: r.summary,
    })),
  run: (id: string, signal?: AbortSignal) => request<TaskRun>(`/api/v1/runs/${encodeURIComponent(id)}`, { signal }),
};

export const ACTIVITY_STREAM_URL = "/api/v1/activity/stream";

/** A sentence a person can act on, whatever went wrong. */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return "Something went wrong.";
}
