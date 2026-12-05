import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { IngestionBatchItem, NormalizedEventItem, SourceType } from "../types/api";
import { DEFAULT_PAGE_SIZE, getPaginationState } from "../utils/pagination";

interface Props {
  selectedBatchId: string;
  onSelectBatchId: (batchId: string) => void;
  refreshSignal: number;
}

export default function EventsPanel({ selectedBatchId, onSelectBatchId, refreshSignal }: Props) {
  const [events, setEvents] = useState<NormalizedEventItem[]>([]);
  const [batches, setBatches] = useState<IngestionBatchItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [sourceType, setSourceType] = useState<SourceType | "">("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void api
      .listBatches({ limit: 200, offset: 0 })
      .then((res) => {
        if (active) setBatches(res.items);
      })
      .catch(() => {
        // Batch dropdown is an optional helper; main events query surfaces API errors
      });
    return () => {
      active = false;
    };
  }, [refreshSignal]);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listEvents({
        source_type: sourceType,
        batch_id: selectedBatchId || undefined,
        limit: DEFAULT_PAGE_SIZE,
        offset,
      });
      setEvents(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load normalized events.");
    } finally {
      setLoading(false);
    }
  }, [sourceType, selectedBatchId, offset]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents, refreshSignal]);

  const pagination = getPaginationState(offset, DEFAULT_PAGE_SIZE, total, events.length);

  return (
    <section className="card" aria-label="Normalized Events">
      <div className="toolbar">
        <h2 className="section-title" style={{ margin: 0 }}>
          Normalized Events ({total})
        </h2>
        <div className="filters">
          <label className="filter-label">
            Source Type
            <select
              value={sourceType}
              onChange={(e) => {
                setOffset(0);
                setSourceType(e.target.value as SourceType | "");
              }}
            >
              <option value="">All</option>
              <option value="auth">auth</option>
              <option value="nids_flow">nids_flow</option>
              <option value="firewall">firewall</option>
              <option value="linux_sys">linux_sys</option>
              <option value="windows_sec">windows_sec</option>
            </select>
          </label>
          <label className="filter-label">
            Batch
            <select
              value={selectedBatchId}
              onChange={(e) => {
                setOffset(0);
                onSelectBatchId(e.target.value);
              }}
            >
              <option value="">All Batches</option>
              {batches.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.filename} ({b.source_type})
                </option>
              ))}
            </select>
          </label>
          <button type="button" onClick={() => void loadEvents()} disabled={loading}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </div>

      {error && (
        <p className="alert-box" role="alert">
          {error}
        </p>
      )}

      {!loading && !error && events.length === 0 ? (
        <p className="muted">
          {offset > 0 ? "No events on this page." : "No normalized events match the selected filters."}
        </p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source</th>
                <th>Action &amp; Outcome</th>
                <th>Network</th>
                <th>User / Host</th>
                <th>Raw &amp; Features</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td>{new Date(ev.timestamp).toLocaleString()}</td>
                  <td>
                    <code>{ev.source_type}</code>
                    <div className="muted" style={{ fontSize: "0.78rem" }}>
                      {ev.source_name}
                    </div>
                  </td>
                  <td>
                    <code>{ev.event_action}</code>{" "}
                    <span
                      className={`badge ${
                        ev.outcome === "success"
                          ? "badge-ok"
                          : ev.outcome === "failure"
                          ? "badge-warn"
                          : "badge-planned"
                      }`}
                    >
                      {ev.outcome}
                    </span>
                  </td>
                  <td>
                    <code>
                      {ev.src_ip ?? "-"}
                      {ev.src_port !== null ? `:${ev.src_port}` : ""} → {ev.dst_ip ?? "-"}
                      {ev.dst_port !== null ? `:${ev.dst_port}` : ""}
                    </code>
                    {ev.protocol && (
                      <div className="muted" style={{ fontSize: "0.78rem" }}>
                        {ev.protocol}
                      </div>
                    )}
                  </td>
                  <td>
                    <span>{ev.username ?? "-"}</span>
                    {ev.hostname && (
                      <div className="muted" style={{ fontSize: "0.78rem" }}>
                        {ev.hostname}
                      </div>
                    )}
                  </td>
                  <td>
                    <details>
                      <summary style={{ cursor: "pointer" }}>Inspect</summary>
                      <div style={{ marginTop: "0.4rem", maxWidth: "340px" }}>
                        <p className="muted" style={{ margin: "0 0 0.25rem", fontSize: "0.76rem" }}>
                          Event ID: <code>{ev.id}</code>
                          {ev.batch_id && (
                            <>
                              {" "}
                              | Batch: <code>{ev.batch_id}</code>
                            </>
                          )}
                        </p>
                        {ev.ml_features && (
                          <pre className="json-block" style={{ marginBottom: "0.35rem" }}>
                            {JSON.stringify(ev.ml_features, null, 2)}
                          </pre>
                        )}
                        <pre className="json-block">
                          {typeof ev.raw_log === "string"
                            ? ev.raw_log
                            : JSON.stringify(ev.raw_log, null, 2)}
                        </pre>
                      </div>
                    </details>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <nav className="pagination-bar" aria-label="Events Pagination">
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
