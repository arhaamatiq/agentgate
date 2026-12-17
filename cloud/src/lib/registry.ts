import type { Integration, Registry } from "../api/types";

/** What is picked for each registry kind (kind id -> integration id). */
export type Selection = Record<string, string | null>;

export function integrationsOfKind(registry: Registry, kind: string): Integration[] {
  return registry.integrations.filter((i) => i.kind === kind);
}

export function findIntegration(registry: Registry | undefined, id: string | null | undefined): Integration | undefined {
  if (!registry || !id) return undefined;
  return registry.integrations.find((i) => i.id === id);
}

export function integrationName(registry: Registry | undefined, id: string | null | undefined): string {
  if (!id) return "—";
  return findIntegration(registry, id)?.name ?? id;
}

function selected(registry: Registry, selection: Selection): Integration[] {
  const out: Integration[] = [];
  for (const id of Object.values(selection)) {
    const found = findIntegration(registry, id);
    if (found) out.push(found);
  }
  return out;
}

/** True when some selected integration needs a node (a gateway the agent's calls go through). */
export function needsNode(registry: Registry, selection: Selection): boolean {
  return selected(registry, selection).some((i) => i.capabilities?.needs_node === true);
}

/** True when a selected integration explicitly runs without a node (in the agent's own process). */
export function runsWithoutNode(registry: Registry, selection: Selection): Integration | undefined {
  return selected(registry, selection).find((i) => i.capabilities?.needs_node === false);
}

/**
 * Why `option` cannot be picked given the rest of the selection, or null when it
 * can. Rules come from the registry only: an integration's `requires` lists the
 * ids of another kind it works with, and a "planned" integration is not built yet.
 */
export function unavailableReason(registry: Registry, selection: Selection, option: Integration): string | null {
  if (option.status === "planned") return "Planned: not available yet.";
  for (const other of selected(registry, selection)) {
    if (other.kind === option.kind) continue;
    const allowed = other.requires?.[option.kind];
    if (allowed && !allowed.includes(option.id)) return `Not supported by ${other.name}.`;
  }
  return null;
}

/**
 * After picking `integration`, drop choices in other kinds that it rules out,
 * and where it leaves exactly one possibility, take it.
 */
export function reconcile(registry: Registry, selection: Selection, changedKind: string): Selection {
  const next: Selection = { ...selection };
  const changed = findIntegration(registry, next[changedKind]);
  if (!changed?.requires) return next;
  for (const [kind, allowed] of Object.entries(changed.requires)) {
    const current = next[kind];
    if (current && !allowed.includes(current)) next[kind] = null;
    if (!next[kind]) {
      const candidates = integrationsOfKind(registry, kind).filter(
        (i) => i.status === "available" && allowed.includes(i.id),
      );
      if (candidates.length === 1 && candidates[0]) next[kind] = candidates[0].id;
    }
  }
  return next;
}

/** Names of the integrations of `kind` that `integration` works with, for display. */
export function requiredNames(registry: Registry, integration: Integration, kind: string): string[] {
  return (integration.requires?.[kind] ?? []).map((id) => integrationName(registry, id));
}
