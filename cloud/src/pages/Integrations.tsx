import { useId } from "react";
import type { Integration, IntegrationKind } from "../api/types";
import { useApp } from "../app/AppContext";
import { ArrowRightIcon } from "../components/icons";
import { Avatar, AvailabilityBadge, Page } from "../components/ui";
import { integrationsOfKind, requiredNames } from "../lib/registry";

function IntegrationCard({ integration }: { integration: Integration }) {
  const { registry } = useApp();
  // What this integration works with, for each other kind it constrains.
  const requirements = Object.keys(integration.requires ?? {}).map((kindId) => ({
    kind: registry.kinds.find((k) => k.id === kindId)?.name ?? kindId,
    names: requiredNames(registry, integration, kindId),
  }));
  const caps = integration.capabilities;
  return (
    <li className={`card integration-card${integration.status === "planned" ? " is-planned" : ""}`}>
      <div className="integration-head">
        <div className="integration-title">
          <Avatar name={integration.name} id={integration.id} size={36} />
          <div>
            <h3>{integration.name}</h3>
            {integration.vendor && <p className="card-meta">{integration.vendor}</p>}
          </div>
        </div>
        <AvailabilityBadge status={integration.status} />
      </div>
      <p className="card-description">{integration.summary}</p>
      {(requirements.length > 0 || caps) && (
        <dl className="facts">
          {requirements.map((r) => (
            <div key={r.kind}>
              <dt>Works with ({r.kind.toLowerCase()})</dt>
              <dd>{r.names.join(", ")}</dd>
            </div>
          ))}
          {caps?.needs_node !== undefined && (
            <div>
              <dt>Node</dt>
              <dd>{caps.needs_node ? "Needs a gateway node" : "Runs inside the agent's process"}</dd>
            </div>
          )}
          {caps?.live_activity !== undefined && (
            <div>
              <dt>Live activity</dt>
              <dd>{caps.live_activity ? "Decisions stream to this workspace" : "Decisions stay in the agent's own log"}</dd>
            </div>
          )}
        </dl>
      )}
      {integration.docs_url && (
        <p>
          <a className="docs-link" href={integration.docs_url} rel="noreferrer">
            Documentation<span className="sr-only"> for {integration.name}</span>
            <ArrowRightIcon width={14} height={14} />
          </a>
        </p>
      )}
    </li>
  );
}

function KindSection({ kind }: { kind: IntegrationKind }) {
  const { registry } = useApp();
  const id = useId();
  const items = integrationsOfKind(registry, kind.id);
  if (items.length === 0) return null;
  return (
    <section className="section" aria-labelledby={id}>
      <div className="section-header">
        <h2 id={id}>{kind.name}</h2>
        <span className="count-line">
          {items.filter((i) => i.status === "available").length} available
          {items.some((i) => i.status === "planned") ? ` · ${items.filter((i) => i.status === "planned").length} planned` : ""}
        </span>
        {kind.description && <p className="section-description">{kind.description}</p>}
      </div>
      <ul className="card-grid">
        {items.map((i) => (
          <IntegrationCard key={i.id} integration={i} />
        ))}
      </ul>
    </section>
  );
}

export function IntegrationsPage() {
  const { registry } = useApp();
  return (
    <Page
      title="Integrations"
      description="Everything an agent can be connected with. Available items work today; planned items are listed so you can see what is coming, and cannot be selected."
    >
      {registry.kinds.map((k) => (
        <KindSection key={k.id} kind={k} />
      ))}
    </Page>
  );
}
