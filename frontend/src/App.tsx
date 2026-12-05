import { useCallback, useEffect, useState } from "react";
import { api, API_BASE_URL } from "./api/client";
import AlertsPanel from "./components/AlertsPanel";
import BatchesPanel from "./components/BatchesPanel";
import EventsPanel from "./components/EventsPanel";
import IncidentDetailPanel from "./components/IncidentDetailPanel";
import IncidentsPanel from "./components/IncidentsPanel";
import IngestPanel from "./components/IngestPanel";
import SummaryPanel from "./components/SummaryPanel";
import type { DashboardSummary, HealthResponse, ModelMetadata } from "./types/api";

type ActiveTab = "overview" | "incidents" | "alerts" | "batches" | "events" | "ingest";

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [modelMeta, setModelMeta] = useState<ModelMetadata | null>(null);

  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [selectedBatchId, setSelectedBatchId] = useState<string>("");
  const [refreshSignal, setRefreshSignal] = useState(0);

  const loadAll = useCallback(async () => {
    setHealthError(null);
    setSummaryLoading(true);
    setSummaryError(null);

    try {
      const h = await api.getHealth();
      setHealth(h);
    } catch {
      setHealth(null);
      setHealthError(`Backend unreachable at ${API_BASE_URL}/health`);
    }

    try {
      const s = await api.getSummary();
      setSummary(s);
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : "Failed to load summary.");
    } finally {
      setSummaryLoading(false);
    }

    try {
      const m = await api.getModelMetadata();
      setModelMeta(m);
    } catch {
      setModelMeta(null);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const triggerRefresh = () => setRefreshSignal((prev) => prev + 1);

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="container header-inner">
          <div>
            <h1 style={{ margin: 0, fontSize: "1.5rem" }}>SentinelAI SOC</h1>
            <p className="muted" style={{ margin: "0.15rem 0 0", fontSize: "0.85rem" }}>
              AI-Assisted Threat Detection, Correlation &amp; Investigation Platform
            </p>
          </div>
          <div className="health-strip" aria-label="Backend Health Status">
            {healthError ? (
              <span className="badge badge-err" role="status">
                Backend Unreachable
              </span>
            ) : health ? (
              <>
                <span className={`badge ${health.status === "healthy" ? "badge-ok" : "badge-warn"}`}>
                  API: {health.status}
                </span>
                <span
                  className={`badge ${
                    health.database === "connected" ? "badge-ok" : "badge-err"
                  }`}
                >
                  DB: {health.database}
                </span>
              </>
            ) : (
              <span className="badge badge-planned">Checking health...</span>
            )}
            <button type="button" className="btn-secondary" onClick={triggerRefresh}>
              Refresh All
            </button>
          </div>
        </div>
      </header>

      <nav className="nav-bar" aria-label="Main Navigation">
        <div className="container nav-inner" role="tablist">
          {(
            [
              ["overview", "Overview"],
              ["incidents", "Incidents"],
              ["alerts", "Alerts"],
              ["batches", "Batches"],
              ["events", "Events"],
              ["ingest", "Upload & Pipeline"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={activeTab === key}
              className={activeTab === key ? "nav-btn nav-btn-active" : "nav-btn"}
              onClick={() => setActiveTab(key)}
            >
              {label}
            </button>
          ))}
        </div>
      </nav>

      <main className="container">
        {healthError && (
          <div className="card alert-box" role="alert">
            {healthError} — Ensure FastAPI is running on <code>{API_BASE_URL}</code>.
          </div>
        )}

        {activeTab === "overview" && (
          <>
            <SummaryPanel summary={summary} loading={summaryLoading} error={summaryError} />
            <IncidentsPanel
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={(id) => {
                setSelectedIncidentId(id);
                setActiveTab("incidents");
              }}
              refreshSignal={refreshSignal}
            />
          </>
        )}

        {activeTab === "incidents" && (
          <>
            <IncidentsPanel
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              refreshSignal={refreshSignal}
            />
            {selectedIncidentId && (
              <IncidentDetailPanel incidentId={selectedIncidentId} onUpdated={triggerRefresh} />
            )}
          </>
        )}

        {activeTab === "alerts" && (
          <AlertsPanel refreshSignal={refreshSignal} onUpdated={triggerRefresh} />
        )}

        {activeTab === "batches" && (
          <BatchesPanel
            onViewBatchEvents={(batchId) => {
              setSelectedBatchId(batchId);
              setActiveTab("events");
            }}
            refreshSignal={refreshSignal}
          />
        )}

        {activeTab === "events" && (
          <EventsPanel
            selectedBatchId={selectedBatchId}
            onSelectBatchId={setSelectedBatchId}
            refreshSignal={refreshSignal}
          />
        )}

        {activeTab === "ingest" && (
          <IngestPanel modelMetadata={modelMeta} onPipelineComplete={triggerRefresh} />
        )}
      </main>
    </div>
  );
}
