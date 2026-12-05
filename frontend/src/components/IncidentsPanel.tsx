import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { AlertSeverity, IncidentItem, IncidentStatus } from "../types/api";
import { DEFAULT_PAGE_SIZE, getPaginationState } from "../utils/pagination";

interface Props {
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
  refreshSignal: number;
}

export default function IncidentsPanel({
  selectedIncidentId,
  onSelectIncident,
  refreshSignal,
}: Props) {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "">("");
  const [severityFilter, setSeverityFilter] = useState<AlertSeverity | "">("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listIncidents({
        status: statusFilter,
        severity: severityFilter,
        limit: DEFAULT_PAGE_SIZE,
        offset,
      });
      setIncidents(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load incidents.");
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, offset]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents, refreshSignal]);

  const pagination = getPaginationState(offset, DEFAULT_PAGE_SIZE, total, incidents.length);

  return (
    <section className="card" aria-label="Correlated Incidents">
      <div className="toolbar">
        <h2 className="section-title" style={{ margin: 0 }}>
          Correlated Incidents ({total})
        </h2>
        <div className="filters">
          <label className="filter-label">
            Status
            <select
              value={statusFilter}
              onChange={(e) => {
                setOffset(0);
                setStatusFilter(e.target.value as IncidentStatus | "");
              }}
            >
              <option value="">All</option>
              <option value="new">new</option>
              <option value="investigating">investigating</option>
              <option value="resolved">resolved</option>
              <option value="false_positive">false_positive</option>
            </select>
          </label>
          <label className="filter-label">
            Severity
            <select
              value={severityFilter}
              onChange={(e) => {
                setOffset(0);
                setSeverityFilter(e.target.value as AlertSeverity | "");
              }}
            >
              <option value="">All</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
            </select>
          </label>
          <button type="button" onClick={() => void loadIncidents()} disabled={loading}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </div>

      {error && (
        <p className="alert-box" role="alert">
          {error}
        </p>
      )}

      {!loading && !error && incidents.length === 0 ? (
        <p className="muted">
          {offset > 0 ? "No incidents on this page." : "No incidents match the selected filters."}
        </p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Entity</th>
                <th>Risk Score</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Alerts</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr
                  key={inc.id}
                  className={selectedIncidentId === inc.id ? "row-selected" : undefined}
                >
                  <td>{inc.title}</td>
                  <td>
                    <code>{inc.entity_key}</code>
                  </td>
                  <td>
                    <strong>{inc.risk_score}</strong>/100
                  </td>
                  <td>
                    <span className={`badge badge-sev-${inc.severity}`}>{inc.severity}</span>
                  </td>
                  <td>
                    <span className="badge badge-planned">{inc.status}</span>
                  </td>
                  <td>{inc.alert_count}</td>
                  <td>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => onSelectIncident(inc.id)}
                    >
                      {selectedIncidentId === inc.id ? "Selected" : "Inspect"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <nav className="pagination-bar" aria-label="Incidents Pagination">
        <span className="muted">
          Page {pagination.currentPage} of {pagination.totalPages} ({pagination.rangeLabel})
        </span>
        <div className="actions-row">
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setOffset(pagination.previousOffset)}
            disabled={loading || !pagination.hasPrevious}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setOffset(pagination.nextOffset)}
            disabled={loading || !pagination.hasNext}
          >
            Next
          </button>
        </div>
      </nav>
    </section>
  );
}
