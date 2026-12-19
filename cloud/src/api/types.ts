// Shapes of the management API (agentgate-cloud, /api/v1). Field names are the
// wire names, so nothing is renamed between the server and the views.

export interface Workspace {
  id: string;
  name: string;
  kind: string;
}

export interface PolicyOperation {
  id: string;
  description: string;
}

export interface Meta {
  version: string;
  auth: "open" | "token";
  store: "memory" | "postgres";
  workspace: Workspace;
  policy_operations: PolicyOperation[];
}

export interface Project {
  id: string;
  name: string;
  description: string;
  agent_count: number;
  created_at: string;
  updated_at: string;
}

export interface ProjectInput {
  name: string;
  description?: string;
}

export interface Agent {
  id: string;
  project_id: string;
  name: string;
  agent_id: string;
  task: string;
  framework: string;
  enforcement: string;
  deployment: string | null;
  node_id: string | null;
  policy_id: string | null;
  model?: string;
  prompt_sha?: string;
  tools_sha?: string;
  created_at: string;
  updated_at: string;
}

export interface AgentInput {
  project_id?: string;
  name?: string;
  agent_id: string;
  task: string;
  framework: string;
  enforcement: string;
  deployment: string | null;
  node_id: string | null;
  policy_id: string | null;
  model?: string;
  prompt_sha?: string;
  tools_sha?: string;
}

export interface Policy {
  id: string;
  name: string;
  description: string;
  allowed_operations: string[];
  allowed_resources: string[];
  deny_operations: string[];
  max_rate: number;
  agent_count: number;
  created_at: string;
  updated_at: string;
}

export interface PolicyInput {
  name: string;
  description?: string;
  allowed_operations: string[];
  allowed_resources: string[];
  deny_operations?: string[];
  max_rate?: number;
}

export type NodeStatus = "online" | "degraded" | "offline" | "unknown";
export type FeedState = "enabled" | "disabled" | "unauthorized" | "unknown";

export interface Node {
  id: string;
  name: string;
  url: string;
  deployment: string;
  has_token: boolean;
  status: NodeStatus;
  feed: FeedState;
  checks?: Record<string, string> | null;
  status_detail?: string;
  last_checked_at?: string | null;
  agent_count: number;
  created_at: string;
  updated_at: string;
}

export interface NodeInput {
  name: string;
  url: string;
  deployment: string;
  token?: string;
}

export interface IntegrationKind {
  id: string;
  name: string;
  description: string;
}

export interface Integration {
  id: string;
  kind: string;
  name: string;
  vendor?: string;
  summary: string;
  status: "available" | "planned";
  /** Other kinds this integration constrains: kind id -> the ids it works with. */
  requires?: Record<string, string[]>;
  capabilities?: { needs_node?: boolean; live_activity?: boolean };
  docs_url?: string;
}

export interface Registry {
  kinds: IntegrationKind[];
  integrations: Integration[];
}

export interface SetupFile {
  path: string;
  language: "yaml" | "python" | "bash" | "json" | "text";
  description: string;
  content: string;
}

export interface Setup {
  summary: string;
  steps: { title: string; detail: string }[];
  files: SetupFile[];
}

/** One gateway decision (the gateway's audit event) plus the node it came from. */
export interface Decision {
  v: number;
  event_id: string;
  ts: string;
  gateway: string;
  source: string;
  agent_id: string;
  session_id: string;
  user_id?: string;
  tool_name: string;
  arguments?: unknown;
  args_sha256: string;
  verdict: "allow" | "block" | "hold" | string;
  tier: number;
  policy: string;
  severity: string;
  reasoning: string;
  fail_closed: boolean;
  cached: boolean;
  latency_us: number;
  tenure_tier?: string;
  tenure_category?: string;
  tenure_decision?: string;
  audit_selected?: boolean;
  approval_id?: string;
  node_id: string;
  node_name: string;
}

export type TenureTier = "supervised" | "autonomous" | "frozen";

export interface CategoryConfig {
  category: string;
  eps: number;
  frozen: boolean;
  audit_rate: number;
  tools: string[];
}

export interface CategoriesInput {
  alpha?: number;
  risk_hold_threshold?: number;
  categories: CategoryConfig[];
}

export interface TransitionRecord {
  event: "promoted" | "revoked";
  n: number;
  k: number;
  at: string;
}

export interface Qualification {
  category: string;
  eps: number;
  alpha: number;
  frozen: boolean;
  audit_rate: number;
  tools: string[];
  tier: TenureTier;
  cycle: number;
  n: number;
  k: number;
  audit_n: number;
  audit_k: number;
  promotion_log_e: number;
  promotion_threshold: number;
  revocation_log_e: number;
  revocation_threshold: number;
  history: TransitionRecord[];
  updated_at: string;
}

export interface EvidenceRecord {
  id: string;
  version_key: string;
  category: string;
  observation_id: string;
  stream: "observe" | "audit";
  failed: boolean;
  source: string;
  note: string;
  recorded_at: string;
}

export interface AgentQualifications {
  agent_id: string;
  version_key: string;
  alpha: number;
  risk_hold_threshold: number;
  categories: Qualification[];
  recent_evidence: EvidenceRecord[];
}

export interface Approval {
  id: string;
  agent_id: string;
  decision_id: string;
  tool_name: string;
  category: string;
  args_sha256: string;
  arguments?: unknown;
  task_id: string;
  reasoning: string;
  risk_score?: number | null;
  status: "pending" | "approved" | "rejected";
  reviewer: string;
  note: string;
  delivery_status?: "not_applicable" | "pending" | "delivered" | "failed";
  delivery_attempts?: number;
  delivery_error?: string;
  delivered_at?: string | null;
  created_at: string;
  resolved_at: string | null;
}

export interface TaskRun {
  id: string;
  agent_id: string;
  contract_id: string;
  category: string;
  title: string;
  status: "verified" | "failed" | "escalated" | "reconciled" | "pending";
  outcome_verified: boolean;
  unintended_changes: number;
  human_reviews: number;
  autonomous: boolean;
  authority: unknown;
  changes: unknown;
  verification: unknown;
  steps: unknown;
  created_at: string;
  updated_at: string;
}

export interface TaskRunsSummary {
  total: number;
  verified: number;
  autonomous: number;
  human_reviews: number;
  unresolved: number;
  unintended_changes: number;
}

export interface TaskRunsPage {
  runs: TaskRun[];
  summary: TaskRunsSummary;
}

export type SourceState = "connected" | "reconnecting" | "unavailable";

export interface Source {
  node_id: string;
  node_name: string;
  state: SourceState;
  error?: string;
}

export interface ActivityPage {
  decisions: Decision[];
  sources: Source[];
}

export interface ApiErrorBody {
  error: { code: string; message: string; fields?: Record<string, string> };
}
