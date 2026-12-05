import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { IngestionBatchItem, SourceType } from "../types/api";
import { DEFAULT_PAGE_SIZE, getPaginationState } from "../utils/pagination";

interface Props {
  onViewBatchEvents: (batchId: string) => void;
  refreshSignal: number;
}

export default function BatchesPanel({ onViewBatchEvents, refreshSignal }: Props) {
  const [batches, setBatches] = useState<IngestionBatchItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [sourceType, setSourceType] = useState<SourceType | "">("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadBatches = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listBatches({
        source_type: sourceType,
        limit: DEFAULT_PAGE_SIZE,
        offset,
      });
      setBatches(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load ingestion batches.");
    } finally {
      setLoading(false);
    }
  }, [sourceType, offset]);

  useEffect(() => {
    void loadBatches();
  }, [loadBatches, refreshSignal]);

  const pagination = getPaginationState(offset, DEFAULT_PAGE_SIZE, total, batches.length);

  return (
    <section className="card" aria-label="Ingestion Batches">
      <div className="toolbar">
        <h2 className="section-title" style={{ margin: 0 }}>
          Ingestion Batches ({total})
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
          <button type="button" onClick={() => void loadBatches()} disabled={loading}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </div>

      {error && (
        <p className="alert-box" role="alert">
          {error}
        </p>
      )}

      {!loading && !error && batches.length === 0 ? (
        <p className="muted">
          {offset > 0 ? "No batches on this page." : "No ingestion batches match the selected filter."}
        </p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Filename</th>
                <th>Source Type</th>
                <th>Total</th>
                <th>Parsed</th>
                <th>Failed</th>
                <th>Created</th>
                <th>Batch ID</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {batches.map((b) => (
                <tr key={b.id}>
                  <td>{b.filename}</td>
                  <td>
                    <code>{b.source_type}</code>
                  </td>
                  <td>{b.total_records}</td>
                  <td>{b.parsed_records}</td>
                  <td>{b.failed_records}</td>
                  <td>{new Date(b.created_at).toLocaleString()}</td>
                  <td>
                    <code>{b.id}</code>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => onViewBatchEvents(b.id)}
                    >
                      View Events
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <nav className="pagination-bar" aria-label="Batches Pagination">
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
