import { Route, Routes } from "react-router-dom";
import { api } from "./api/client";
import { AppProvider } from "./app/AppContext";
import { LogoMark } from "./components/icons";
import { Layout } from "./components/Layout";
import { ErrorNotice } from "./components/ui";
import { useQuery } from "./hooks/useQuery";
import { ActivityPage } from "./pages/Activity";
import { AgentDetailPage } from "./pages/AgentDetail";
import { AgentFormPage } from "./pages/AgentForm";
import { AgentsPage } from "./pages/Agents";
import { IntegrationsPage } from "./pages/Integrations";
import { NodesPage } from "./pages/Nodes";
import { NotFoundPage } from "./pages/NotFound";
import { OutcomesPage } from "./pages/Outcomes";
import { OverviewPage } from "./pages/Overview";
import { PoliciesPage } from "./pages/Policies";
import { PolicyDetailPage } from "./pages/PolicyDetail";
import { PolicyFormPage } from "./pages/PolicyForm";
import { ProjectDetailPage } from "./pages/ProjectDetail";
import { ProjectsPage } from "./pages/Projects";

export function App() {
  // Everything else depends on these two: who we are talking to and what can be connected.
  const boot = useQuery("boot", (signal) => Promise.all([api.meta(signal), api.integrations(signal)]));

  if (!boot.data) {
    return (
      <main className="boot">
        <LogoMark size={44} />
        <h1>AgentGate Cloud</h1>
        {boot.error ? (
          <ErrorNotice error={boot.error} onRetry={boot.reload} />
        ) : (
          <p className="loading" role="status">
            Loading the workspace…
          </p>
        )}
      </main>
    );
  }
  const [meta, registry] = boot.data;

  return (
    <AppProvider meta={meta} registry={registry}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<OverviewPage />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:id" element={<ProjectDetailPage />} />
          <Route path="agents" element={<AgentsPage />} />
          <Route path="agents/new" element={<AgentFormPage />} />
          <Route path="agents/:id" element={<AgentDetailPage />} />
          <Route path="agents/:id/edit" element={<AgentFormPage />} />
          <Route path="policies" element={<PoliciesPage />} />
          <Route path="policies/new" element={<PolicyFormPage />} />
          <Route path="policies/:id" element={<PolicyDetailPage />} />
          <Route path="policies/:id/edit" element={<PolicyFormPage />} />
          <Route path="nodes" element={<NodesPage />} />
          <Route path="integrations" element={<IntegrationsPage />} />
          <Route path="activity" element={<ActivityPage />} />
          <Route path="outcomes" element={<OutcomesPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </AppProvider>
  );
}
