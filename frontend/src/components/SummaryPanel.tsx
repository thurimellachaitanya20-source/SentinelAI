import type { DashboardSummary } from "../types/api";

interface Props {
  summary: DashboardSummary | null;
  loading: boolean;
  error: string | null;
}

function BreakdownBars({ title, counts }: { title: string; counts: Record<string, number> }) {
  const entries = Object.entries(counts);
  const maxVal = entries.reduce((acc, [, v]) => Math.max(acc, v), 1);

  return (
    <div className="card">
      <h3 className="section-title">{title}</h3>
      {entries.length === 0 ? (
        <p className="muted">No records yet.</p>
      ) : (
        <div className="bar-list">
          {entries.map(([label, val]) => (
            <div key={label} className="bar-row">
              <span className="bar-label">{label}</span>
              <div className="bar-track" aria-hidden="true">
                <div
                  className="bar-fill"
                  style={{ width: `${Math.round((val / maxVal) * 100)}%` }}
                />
              </div>
              <span className="bar-value">{val}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function SummaryPanel({ summary, loading, error }: Props) {
  if (loading && !summary) {
    return (
      <section className="card" aria-busy="true">
        Loading dashboard metrics...
      </section>
    );
  }

  if (error) {
    return (
      <section className="card alert-box" role="alert">
        Failed to load summary metrics: {error}
      </section>
    );
  }

  if (!summary) {
    return null;
  }

  return (
    <section aria-label="SOC Summary Metrics">
      <div className="metrics-grid">
        <div className="card metric-card">
          <span className="metric-label">Ingestion Batches</span>
          <strong className="metric-value">{summary.total_batches}</strong>
        </div>
        <div className="card metric-card">
          <span className="metric-label">Normalized Events</span>
          <strong className="metric-value">{summary.total_events}</strong>
        </div>
        <div className="card metric-card">
          <span className="metric-label">Detection Alerts</span>
          <strong className="metric-value">{summary.total_alerts}</strong>
        </div>
        <div className="card metric-card">
          <span className="metric-label">Correlated Incidents</span>
          <strong className="metric-value">{summary.total_incidents}</strong>
        </div>
      </div>

      <div className="two-col-grid">
        <BreakdownBars title="Incidents by Status" counts={summary.incidents_by_status} />
        <BreakdownBars title="Alerts by Detector Type" counts={summary.alerts_by_detector_type} />
        <BreakdownBars title="Alerts by Disposition" counts={summary.alerts_by_disposition ?? {}} />
      </div>
    </section>
  );
}
